//! 地方時 (Mac のタイムゾーン) との変換。std にはタイムゾーン変換が無いので /bin/date に任せる。

use crate::bail;
use crate::util::Result;
use std::process::Command;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(15);

fn date(args: &[&str]) -> Option<String> {
    let o = crate::watchdog::output(Command::new("/bin/date").args(args), None, LIMIT).ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// 今の時刻 (例: `2026-12-05 14:00:03 +0900`)。ログ用。
pub fn now_string() -> String {
    date(&["+%Y-%m-%d %H:%M:%S %z"]).unwrap_or_else(|| crate::util::amz_datetime(std::time::SystemTime::now()))
}

/// 今の UTC からのずれ (秒)。表示用 (夏時間の切り替えをまたぐ表示は 1 時間ずれうる)。
pub fn offset_secs() -> i64 {
    let Some(z) = date(&["+%z"]) else { return 0 };
    let (sign, rest) = match z.as_bytes().first() {
        Some(b'-') => (-1, &z[1..]),
        Some(b'+') => (1, &z[1..]),
        _ => return 0,
    };
    match (rest.get(0..2).and_then(|h| h.parse::<i64>().ok()), rest.get(2..4).and_then(|m| m.parse::<i64>().ok())) {
        (Some(h), Some(m)) => sign * (h * 3600 + m * 60),
        _ => 0,
    }
}

/// `YYYY-MM-DD HH:MM[:SS]` (間は空白か T) を地方時として UNIX 秒にする。
pub fn parse(s: &str) -> Result<i64> {
    let s = s.trim().replacen('T', " ", 1);
    let full = match s.len() {
        16 => format!("{s}:00"),
        19 => s.clone(),
        _ => bail!("time must look like `2026-12-04 18:00` or `2026-12-04 18:00:30` (local time), got `{s}`"),
    };
    match date(&["-j", "-f", "%Y-%m-%d %H:%M:%S", &full, "+%s"]).and_then(|t| t.parse().ok()) {
        Some(t) => Ok(t),
        None => bail!("cannot parse time `{s}` (expected `YYYY-MM-DD HH:MM[:SS]`, local time)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::format_time;

    #[test]
    fn parse_roundtrips_with_offset() {
        let t = parse("2026-12-04 18:00").unwrap();
        assert_eq!(format_time(t, offset_secs()), "2026-12-04 18:00:00");
        assert_eq!(parse("2026-12-04T18:00:30").unwrap(), t + 30);
        assert!(parse("2026-12-04").is_err());
        assert!(parse("2026-13-04 18:00").is_err());
    }
}
