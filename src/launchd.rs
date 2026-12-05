//! launchd の LaunchAgent (plist) を書き出す。読み込みは利用者が launchctl で行う。

use crate::bail;
use crate::util::{home, Result};
use std::fs;

pub const LABEL: &str = "local.zootoh.backup";

/// launchd から動くときの出力先 (標準出力・標準エラー)。
pub fn log_path() -> Result<std::path::PathBuf> {
    Ok(home()?.join("Library/Logs/zootoh.log"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn write(interval_secs: u64) -> Result<i32> {
    if interval_secs < 300 {
        bail!("interval must be at least 300 seconds");
    }
    let exe = fs::canonicalize(std::env::current_exe()?)?;
    let exe = exe.to_str().ok_or("executable path is not UTF-8")?;
    let home = home()?;
    let log = log_path()?;
    let log = log.to_str().ok_or("home path is not UTF-8")?;
    let dir = home.join("Library/LaunchAgents");
    fs::create_dir_all(&dir)?;
    let plist_path = dir.join(format!("{LABEL}.plist"));

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>backup</string>
        <string>--notify</string>
    </array>
    <key>StartInterval</key>
    <integer>{interval_secs}</integer>
    <key>RunAtLoad</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>LowPriorityIO</key>
    <true/>
    <key>Nice</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        exe = xml_escape(exe),
        log = xml_escape(log),
    );
    fs::write(&plist_path, plist)?;
    println!("wrote {}", plist_path.display());
    println!("load it with:");
    println!("  launchctl bootstrap gui/$(id -u) {}", plist_path.display());
    println!("unload with:");
    println!("  launchctl bootout gui/$(id -u)/{LABEL}");
    println!("log: {log}");
    Ok(0)
}
