//! 最後の実行・最後の成功の記録と `zootoh status`。
//! launchd の登録が外れたり Mac が長く止まっていたりすると zootoh 自体が起動しないので、
//! 通知では気づけない。`zootoh status --check` をシェルの起動時などに呼べば、異常なときだけ警告が出る。

use crate::launchd::LABEL;
use crate::localtime;
use crate::util::{format_time, state_dir, write_private, Result};
use std::fs;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 最後の成功からこれだけ経っていたら警告する
const STALE_AFTER: i64 = 24 * 3600;

#[derive(Default, Debug, PartialEq)]
pub struct Status {
    /// (時刻, 終了コード)
    pub last_run: Option<(i64, i32)>,
    pub last_success: Option<i64>,
    /// 最後の実行が失敗したときの理由 (1 行)
    pub last_error: Option<String>,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn path() -> Result<std::path::PathBuf> {
    Ok(state_dir()?.join("status"))
}

impl Status {
    fn parse(text: &str) -> Status {
        let mut s = Status::default();
        for line in text.lines() {
            let (k, v) = line.split_once(' ').unwrap_or((line, ""));
            match k {
                "last_run" => {
                    let mut it = v.split(' ');
                    if let (Some(t), Some(c)) = (it.next().and_then(|t| t.parse().ok()), it.next().and_then(|c| c.parse().ok())) {
                        s.last_run = Some((t, c));
                    }
                }
                "last_success" => s.last_success = v.parse().ok(),
                "last_error" if !v.is_empty() => s.last_error = Some(v.to_string()),
                _ => {}
            }
        }
        s
    }

    fn serialize(&self) -> String {
        let mut out = String::new();
        if let Some((t, c)) = self.last_run {
            out.push_str(&format!("last_run {t} {c}\n"));
        }
        if let Some(t) = self.last_success {
            out.push_str(&format!("last_success {t}\n"));
        }
        if let Some(e) = &self.last_error {
            out.push_str(&format!("last_error {}\n", e.replace(['\n', '\r'], " ")));
        }
        out
    }
}

pub fn load() -> Status {
    path().ok().and_then(|p| fs::read_to_string(p).ok()).map(|t| Status::parse(&t)).unwrap_or_default()
}

/// バックアップ 1 回の結果を残す。0 なら成功。記録に失敗してもバックアップの結果は変えない。
pub fn record(code: i32, error: Option<&str>) {
    let mut s = load();
    let t = now();
    s.last_run = Some((t, code));
    if code == 0 {
        s.last_success = Some(t);
        s.last_error = None;
    } else {
        s.last_error = Some(error.unwrap_or("some files failed; see ~/Library/Logs/zootoh.log").to_string());
    }
    if let Err(e) = path().and_then(|p| Ok(write_private(&p, s.serialize().as_bytes())?)) {
        eprintln!("warning: cannot record status: {e}");
    }
}

fn ago(secs: i64) -> String {
    match secs {
        s if s < 3600 => format!("{} 分前", s / 60),
        s if s < 86400 => format!("{} 時間前", s / 3600),
        s => format!("{} 日前", s / 86400),
    }
}

fn exit_meaning(code: i32) -> &'static str {
    match code {
        0 => "成功",
        1 => "一部のファイルでエラー",
        2 => "失敗",
        3 => "固まったので中断",
        _ => "不明",
    }
}

/// launchd に登録されているか。調べられなければ None。
fn launchd_loaded() -> Option<bool> {
    let limit = Duration::from_secs(15);
    let id = crate::watchdog::output(Command::new("/usr/bin/id").arg("-u"), None, limit).ok()?;
    let uid = String::from_utf8_lossy(&id.stdout).trim().to_string();
    let o = crate::watchdog::output(
        Command::new("/bin/launchctl").arg("print").arg(format!("gui/{uid}/{LABEL}")),
        None,
        limit,
    )
    .ok()?;
    Some(o.status.success())
}

/// 異常の一覧 (無ければ空)。
fn problems(s: &Status, now: i64, loaded: Option<bool>) -> Vec<String> {
    let mut out = Vec::new();
    if loaded == Some(false) {
        out.push(format!("launchd に登録されていません ({LABEL})。定期実行は動いていません"));
    }
    match s.last_success {
        None => out.push("まだ一度も成功していません".to_string()),
        Some(t) if now - t > STALE_AFTER => out.push(format!("最後の成功が {} です", ago(now - t))),
        Some(_) => {}
    }
    if let (Some((_, c)), Some(e)) = (s.last_run, &s.last_error) {
        if c != 0 {
            out.push(format!("直近の実行は{} でした: {e}", exit_meaning(c)));
        }
    }
    out
}

/// `zootoh status [--check]`。--check は異常があるときだけ出力し、終了コード 1 を返す。
pub fn show(check: bool) -> Result<i32> {
    let s = load();
    let n = now();
    let loaded = launchd_loaded();
    let ps = problems(&s, n, loaded);
    if check {
        for p in &ps {
            eprintln!("zootoh: {p}");
        }
        return Ok(if ps.is_empty() { 0 } else { 1 });
    }
    let off = localtime::offset_secs();
    let when = |t: i64| format!("{} ({})", format_time(t, off), ago(n - t));
    match s.last_success {
        Some(t) => println!("最後の成功:   {}", when(t)),
        None => println!("最後の成功:   なし"),
    }
    match s.last_run {
        Some((t, c)) => println!("最後の実行:   {}  終了コード {c} ({})", when(t), exit_meaning(c)),
        None => println!("最後の実行:   なし"),
    }
    match loaded {
        Some(true) => println!("launchd:      登録済み ({LABEL})"),
        Some(false) => println!("launchd:      未登録"),
        None => println!("launchd:      確認できません"),
    }
    if ps.is_empty() {
        println!("状態:         正常");
    } else {
        for p in &ps {
            println!("要確認:       {p}");
        }
    }
    Ok(if ps.is_empty() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = Status { last_run: Some((100, 1)), last_success: Some(50), last_error: Some("a\nb".into()) };
        let back = Status::parse(&s.serialize());
        assert_eq!(back.last_run, Some((100, 1)));
        assert_eq!(back.last_success, Some(50));
        assert_eq!(back.last_error.as_deref(), Some("a b"));
        assert_eq!(Status::parse(""), Status::default());
    }

    #[test]
    fn detects_problems() {
        let now = 1_000_000;
        let ok = Status { last_run: Some((now - 60, 0)), last_success: Some(now - 60), last_error: None };
        assert!(problems(&ok, now, Some(true)).is_empty());
        assert_eq!(problems(&ok, now, Some(false)).len(), 1);
        let stale = Status { last_success: Some(now - 2 * 86400), ..ok };
        assert_eq!(problems(&stale, now, Some(true)).len(), 1);
        let failing = Status { last_run: Some((now, 2)), last_success: Some(now - 100), last_error: Some("x".into()) };
        assert_eq!(problems(&failing, now, Some(true)).len(), 1);
        assert_eq!(problems(&Status::default(), now, None).len(), 1);
    }
}
