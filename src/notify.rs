//! 無人実行 (launchd) 向け: ログに残す時刻と、失敗時の macOS 通知。

use std::process::{Command, Stdio};

/// ローカル時刻 (例: `2026-12-05 14:00:03 +0900`)。std にはタイムゾーン変換が無いので /bin/date に任せる。
pub fn local_time() -> String {
    Command::new("/bin/date")
        .arg("+%Y-%m-%d %H:%M:%S %z")
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| crate::util::amz_datetime(std::time::SystemTime::now()))
}

/// 通知センターに出す。失敗してもバックアップ自体の結果は変えない (ログに一言残すだけ)。
pub fn send(title: &str, message: &str) {
    // 文字列は AppleScript に埋め込まず argv で渡す (クォートを気にしなくてよい)
    let msg: String = message.chars().take(200).collect();
    let r = Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run"])
        .arg(title)
        .arg(msg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output();
    match r {
        Ok(o) if o.status.success() => {}
        Ok(o) => eprintln!("warning: notification failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => eprintln!("warning: notification failed: {e}"),
    }
}
