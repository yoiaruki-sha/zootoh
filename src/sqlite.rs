//! SQLite データベースの一貫したスナップショット。
//! 書き込み中の DB ファイルをそのまま読むと、途中の状態や -wal にしかない更新を取りこぼす。
//! macOS 同梱の /usr/bin/sqlite3 の `.backup` (オンラインバックアップ API) で 1 ファイルに書き出してから送る。

use crate::bail;
use crate::util::Result;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const SQLITE3: &str = "/usr/bin/sqlite3";
/// 他のプロセスが書き込みロックを持っているとき待つ時間 (ミリ秒)
const BUSY_TIMEOUT_MS: u32 = 30_000;
/// sqlite3 プロセス全体の制限 (ロック待ち + コピー)。超えたら止めてそのファイルだけエラーにする
const SNAPSHOT_LIMIT: Duration = Duration::from_secs(10 * 60);

/// 変更検出用: DB 本体と -wal のうち新しい方の mtime。
/// WAL モードでは更新が -wal にだけ入って本体の mtime が変わらないことがあるため両方見る。
pub fn stamp(db: &Path) -> Result<(i64, i64)> {
    let m = fs::metadata(db)?;
    let mut t = (m.mtime(), m.mtime_nsec());
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    if let Ok(w) = fs::metadata(PathBuf::from(wal)) {
        t = t.max((w.mtime(), w.mtime_nsec()));
    }
    Ok(t)
}

/// `db` のスナップショットを `out` に書く (既存の `out` は消す)。
pub fn snapshot(db: &Path, out: &Path) -> Result<()> {
    // ドットコマンドの引数はクォートで囲むので、パスに " や改行があると壊れる (out は自前の状態ディレクトリ配下)
    if out.as_os_str().as_bytes().iter().any(|&b| b == b'"' || b == b'\n' || b == b'\r') {
        bail!("unsupported characters in snapshot path {}", out.display());
    }
    match fs::remove_file(out) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    // db は絶対パスなので `-` 始まりのオプションと取り違えられることはない
    let mut cmd = Command::new(SQLITE3);
    cmd.arg("-bail")
        .arg("-cmd")
        .arg(format!(".timeout {BUSY_TIMEOUT_MS}"))
        .arg(db)
        .arg(format!(".backup \"{}\"", out.display()));
    let output = crate::watchdog::output(&mut cmd, None, SNAPSHOT_LIMIT);
    let output = match output {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_file(out);
            bail!("cannot run {SQLITE3}: {e}")
        }
    };
    // sqlite3 はエラーでも終了コード 0 を返すことがあるので stderr も見る
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() || !stderr.trim().is_empty() {
        let _ = fs::remove_file(out);
        bail!("sqlite3 backup failed ({}): {}", output.status, stderr.trim());
    }
    if !out.is_file() {
        bail!("sqlite3 backup produced no file");
    }
    // 壊れた DB で S3 上の正常な版を上書きしないよう、送る前に確かめる
    let checked = check(out);
    // WAL モードの DB を開くと -wal / -shm ができることがあるので片付ける (送るのは out だけ)
    for suffix in ["-wal", "-shm"] {
        let mut side = out.as_os_str().to_owned();
        side.push(suffix);
        let _ = fs::remove_file(PathBuf::from(side));
    }
    if let Err(e) = checked {
        let _ = fs::remove_file(out);
        return Err(e);
    }
    Ok(())
}

/// `PRAGMA quick_check` が `ok` を返すか (ページ・レコードの構造を確かめる。索引と表の中身の照合は省く)。
/// スナップショットは元の WAL モードを引き継ぎ、-shm が無いと読み取り専用では開けないので、
/// 自前の一時コピーを読み書きで開く (読むだけなので中身は変えない)。
fn check(db: &Path) -> Result<()> {
    let mut cmd = Command::new(SQLITE3);
    cmd.arg("-bail").arg(db).arg("PRAGMA quick_check;");
    let o = match crate::watchdog::output(&mut cmd, None, SNAPSHOT_LIMIT) {
        Ok(o) => o,
        Err(e) => bail!("cannot run {SQLITE3} for integrity check: {e}"),
    };
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    if o.status.success() && stderr.trim().is_empty() && stdout.trim() == "ok" {
        return Ok(());
    }
    // 問題の一覧は長くなりうるので先頭だけ
    let detail: Vec<&str> = stderr.lines().chain(stdout.lines()).filter(|l| !l.trim().is_empty()).take(3).collect();
    bail!("database failed integrity check (not uploaded; the previous backup is kept): {}", detail.join(" / "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sql(db: &Path, s: &str) {
        let o = Command::new(SQLITE3).arg(db).arg(s).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }

    #[test]
    fn snapshot_includes_wal_contents() {
        let d = std::env::temp_dir().join(format!("zootoh-sqlite-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let db = d.join("a b.db");
        let out = d.join("snap.db");
        let _ = fs::remove_file(&db);
        // WAL モードにして、チェックポイントを止めたまま書く (更新は -wal にだけある状態)
        sql(&db, "PRAGMA journal_mode=WAL; CREATE TABLE t(x); PRAGMA wal_autocheckpoint=0;");
        // 終了時のチェックポイントも止めて、更新が -wal にだけ残るようにする
        let mut c = Command::new(SQLITE3)
            .arg("-cmd")
            .arg(".dbconfig no_ckpt_on_close on")
            .arg(&db)
            .arg("PRAGMA wal_autocheckpoint=0; INSERT INTO t VALUES (42);")
            .output()
            .unwrap();
        assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
        let mut wal = db.as_os_str().to_owned();
        wal.push("-wal");
        assert!(fs::metadata(PathBuf::from(wal)).map(|m| m.len() > 0).unwrap_or(false), "update should be only in -wal");
        snapshot(&db, &out).unwrap();
        c = Command::new(SQLITE3).arg(&out).arg("SELECT x FROM t;").output().unwrap();
        assert_eq!(String::from_utf8_lossy(&c.stdout).trim(), "42");
        assert!(stamp(&db).is_ok());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn snapshot_rejects_corrupted_database() {
        let d = std::env::temp_dir().join(format!("zootoh-sqlite-corrupt-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let db = d.join("c.db");
        let _ = fs::remove_file(&db);
        sql(
            &db,
            "PRAGMA page_size=1024; CREATE TABLE t(x TEXT); \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2000) \
             INSERT INTO t SELECT printf('row-%08d-padding-padding', i) FROM n;",
        );
        let out = d.join("snap.db");
        snapshot(&db, &out).unwrap();

        // 3 ページ目 (表の B-tree の中身) をごみで潰す
        let mut bytes = fs::read(&db).unwrap();
        bytes[2048..3072].fill(0xA5);
        fs::write(&db, &bytes).unwrap();
        let err = snapshot(&db, &out).unwrap_err().to_string();
        assert!(!out.exists(), "a failed snapshot must not be left behind");
        assert!(err.contains("integrity") || err.contains("malformed"), "{err}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn snapshot_rejects_non_database() {
        let d = std::env::temp_dir().join(format!("zootoh-sqlite-bad-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let db = d.join("not.db");
        fs::write(&db, b"this is not a sqlite database at all, just some text padding padding").unwrap();
        assert!(snapshot(&db, &d.join("snap.db")).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
