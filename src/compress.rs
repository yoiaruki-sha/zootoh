//! gzip による圧縮 (対象ごとに `compress = true`)。macOS 同梱の /usr/bin/gzip を使う
//! (依存クレートを暗号と TLS だけに絞るため。SQLite ファイルならおおむね 1/4 程度になる)。

use crate::bail;
use crate::util::{create_private, HashReader, Result};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const GZIP: &str = "/usr/bin/gzip";
/// gzip 1 回の制限 (5 GiB でも十分間に合う長さ)
const LIMIT: Duration = Duration::from_secs(30 * 60);

/// 子プロセスの終了を待つ (制限付き)。標準エラーは別スレッドで読み切って返す。
fn wait(mut child: Child, what: &str) -> Result<()> {
    let err = child.stderr.take().map(|mut r| {
        thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.read_to_end(&mut v);
            v
        })
    });
    let deadline = Instant::now() + LIMIT;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{what} did not finish within {} minutes", LIMIT.as_secs() / 60);
        }
        crate::watchdog::progress();
        thread::sleep(Duration::from_millis(50));
    };
    let stderr = err.and_then(|h| h.join().ok()).unwrap_or_default();
    if !status.success() {
        bail!("{what} failed ({status}): {}", String::from_utf8_lossy(&stderr).trim());
    }
    Ok(())
}

/// `src` を gzip して `dst` に書く。圧縮した元の中身の (SHA-256, バイト数) を返す
/// (読んだものそのもののハッシュなので、途中でファイルが変わってもマニフェストと食い違わない)。
pub fn gzip_file(src: &Path, dst: &Path) -> Result<(String, u64)> {
    let input = File::open(src)?;
    let mut child = Command::new(GZIP)
        .args(["-c", "-6", "-n"])
        .stdin(Stdio::piped())
        .stdout(Stdio::from(create_private(dst)?))
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let feeder = thread::spawn(move || -> io::Result<(String, u64)> {
        let mut r = HashReader::new(BufReader::new(input));
        io::copy(&mut r, &mut stdin)?;
        drop(stdin); // gzip に入力の終わりを知らせる
        Ok(r.finish())
    });
    let waited = wait(child, "gzip");
    let fed = feeder.join().map_err(|_| "gzip input thread panicked")?;
    waited?;
    Ok(fed?)
}

/// gzip された `src` を展開して `dst` に書く。
pub fn gunzip_file(src: &Path, dst: &Path) -> Result<()> {
    let child = Command::new(GZIP)
        .args(["-d", "-c"])
        .stdin(Stdio::from(File::open(src)?))
        .stdout(Stdio::from(create_private(dst)?))
        .stderr(Stdio::piped())
        .spawn()?;
    wait(child, "gunzip")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::sha256_file;
    use std::fs;

    #[test]
    fn roundtrip_and_hash() {
        let d = std::env::temp_dir().join(format!("zootoh-gz-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let (a, z, b) = (d.join("a"), d.join("a.gz"), d.join("b"));
        let data: Vec<u8> = (0..300_000u32).flat_map(|i| (i % 251).to_le_bytes()).collect();
        fs::write(&a, &data).unwrap();
        let (sha, len) = gzip_file(&a, &z).unwrap();
        assert_eq!((sha.clone(), len), sha256_file(&a).unwrap());
        assert!(fs::metadata(&z).unwrap().len() < len / 2);
        gunzip_file(&z, &b).unwrap();
        assert_eq!(fs::read(&b).unwrap(), data);

        // 壊れた gzip はエラー
        fs::write(&z, b"not gzip").unwrap();
        assert!(gunzip_file(&z, &b).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn empty_file() {
        let d = std::env::temp_dir().join(format!("zootoh-gz-empty-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let (a, z, b) = (d.join("a"), d.join("a.gz"), d.join("b"));
        fs::write(&a, b"").unwrap();
        assert_eq!(gzip_file(&a, &z).unwrap().1, 0);
        gunzip_file(&z, &b).unwrap();
        assert_eq!(fs::read(&b).unwrap(), b"");
        let _ = fs::remove_dir_all(&d);
    }
}
