//! 無人実行 (launchd) 向け: ログに残す時刻、失敗時の macOS 通知、ログのローテーション。

use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// date / osascript の制限
const CMD_LIMIT: Duration = Duration::from_secs(15);

/// これを超えたらローテーションする
const LOG_MAX: u64 = 1024 * 1024;
/// 残す古いログの数 (zootoh.log.1 〜 .3)
const LOG_KEEP: u32 = 3;

/// ローカル時刻 (例: `2026-12-05 14:00:03 +0900`)。std にはタイムゾーン変換が無いので /bin/date に任せる。
pub fn local_time() -> String {
    crate::watchdog::output(Command::new("/bin/date").arg("+%Y-%m-%d %H:%M:%S %z"), None, CMD_LIMIT)
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| crate::util::amz_datetime(std::time::SystemTime::now()))
}

/// 通知センターに出す。失敗してもバックアップ自体の結果は変えない (ログに一言残すだけ)。
pub fn send(title: &str, message: &str) {
    // 文字列は AppleScript に埋め込まず argv で渡す (クォートを気にしなくてよい)
    let msg: String = message.chars().take(200).collect();
    let r = crate::watchdog::output(
        Command::new("/usr/bin/osascript")
            .args(["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run"])
            .arg(title)
            .arg(msg),
        None,
        CMD_LIMIT,
    );
    match r {
        Ok(o) if o.status.success() => {}
        Ok(o) => eprintln!("warning: notification failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => eprintln!("warning: notification failed: {e}"),
    }
}

/// 標準出力が `log` そのもの (launchd の StandardOutPath) なら、大きくなったログを回す。
/// 実行の最後に呼ぶ: launchd は起動のたびにパスを開き直すので、次の実行から新しいファイルに書かれる。
/// 手動実行 (端末やパイプ) では何もしない。
pub fn rotate_log_if_ours(log: &Path) {
    let Ok(log_meta) = fs::metadata(log) else { return };
    let Ok(out_meta) = io::stdout().as_fd().try_clone_to_owned().map(fs::File::from).and_then(|f| f.metadata()) else {
        return;
    };
    if (out_meta.dev(), out_meta.ino()) != (log_meta.dev(), log_meta.ino()) {
        return;
    }
    if let Err(e) = rotate(log, LOG_MAX, LOG_KEEP) {
        eprintln!("warning: log rotation failed: {e}");
    }
}

fn numbered(log: &Path, n: u32) -> PathBuf {
    let mut p = log.as_os_str().to_owned();
    p.push(format!(".{n}"));
    PathBuf::from(p)
}

/// `log` が `max` バイト以上なら log.(keep-1) → log.keep, …, log → log.1 と名前をずらす (一番古いものは消える)。
fn rotate(log: &Path, max: u64, keep: u32) -> io::Result<bool> {
    if fs::metadata(log)?.len() < max {
        return Ok(false);
    }
    for n in (1..keep).rev() {
        match fs::rename(numbered(log, n), numbered(log, n + 1)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    fs::rename(log, numbered(log, 1))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_and_keeps_generations() {
        let d = std::env::temp_dir().join(format!("zootoh-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let log = d.join("z.log");

        fs::write(&log, b"small").unwrap();
        assert!(!rotate(&log, 100, 3).unwrap());

        for gen in ["a", "b", "c", "d"] {
            fs::write(&log, gen.repeat(100)).unwrap();
            assert!(rotate(&log, 100, 3).unwrap());
        }
        assert!(!log.exists());
        assert_eq!(fs::read_to_string(numbered(&log, 1)).unwrap(), "d".repeat(100));
        assert_eq!(fs::read_to_string(numbered(&log, 2)).unwrap(), "c".repeat(100));
        assert_eq!(fs::read_to_string(numbered(&log, 3)).unwrap(), "b".repeat(100));
        assert!(!numbered(&log, 4).exists());
        let _ = fs::remove_dir_all(&d);
    }
}
