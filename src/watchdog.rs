//! 固まったまま終わらない状態を防ぐ。
//!
//! - 進捗の見張り: ファイルの読み書き・送受信・リトライなどで `progress()` を呼び、
//!   一定時間まったく呼ばれなければ見張りスレッドがプロセスを終わらせる。
//!   launchd は前の実行が終わるまで次を起動しないので、固まると以後のバックアップが止まってしまうため。
//!   全体の所要時間には上限を付けない (大きなアップロードが時間がかかるだけなら止めない)。
//! - 外部コマンドの時間制限: `output()` は制限を超えたら子プロセスを止めてエラーにする。

use std::io::{self, Read, Write};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 最後に進んだ時刻 (UNIX 秒)。0 は見張りを始めていない。
static LAST: AtomicU64 = AtomicU64::new(0);

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 処理が進んでいることを知らせる。何度呼んでも安い。
pub fn progress() {
    LAST.store(now_secs(), Ordering::Relaxed);
}

/// 見張りを始める。`stall` の間 `progress()` が呼ばれなければ `on_stall` を呼ぶ (戻らない想定)。
pub fn start(stall: Duration, on_stall: impl FnOnce() + Send + 'static) {
    progress();
    thread::spawn(move || watch(&LAST, stall, Duration::from_secs(5), on_stall));
}

/// `last` (UNIX 秒) が `stall` 以上更新されなくなるまで `poll` ごとに確かめ、そうなったら `on_stall` を呼んで戻る。
fn watch(last: &AtomicU64, stall: Duration, poll: Duration, on_stall: impl FnOnce()) {
    loop {
        thread::sleep(poll);
        if now_secs().saturating_sub(last.load(Ordering::Relaxed)) >= stall.as_secs() {
            on_stall();
            return;
        }
    }
}

/// 読み書きのたびに `progress()` を呼ぶ Reader / Writer。
pub struct Progress<T>(pub T);

impl<R: Read> Read for Progress<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        progress();
        Ok(n)
    }
}

impl<W: Write> Write for Progress<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.0.write(buf)?;
        progress();
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// `Command::output()` の時間制限付き版。標準出力・標準エラーは取り込み、`input` があれば標準入力に渡す
/// (無ければ標準入力は空)。`limit` を超えたら子プロセスを kill して TimedOut を返す。
/// 待っている間は `progress()` を呼ぶ (止まっていないことはこの制限で保証されるので)。
pub fn output(cmd: &mut Command, input: Option<&[u8]>, limit: Duration) -> io::Result<Output> {
    let mut child = cmd
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(data) = input {
        // 渡すのは短い文字列だけなので、パイプのバッファに収まりブロックしない
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(data)?;
    }
    // パイプが詰まって子が止まらないよう、別スレッドで読み切る
    let drain = |r: Option<Box<dyn Read + Send>>| {
        thread::spawn(move || {
            let mut v = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut v);
            }
            v
        })
    };
    let out = drain(child.stdout.take().map(|r| Box::new(r) as Box<dyn Read + Send>));
    let err = drain(child.stderr.take().map(|r| Box::new(r) as Box<dyn Read + Send>));

    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{} did not finish within {}s", cmd.get_program().to_string_lossy(), limit.as_secs()),
            ));
        }
        progress();
        thread::sleep(Duration::from_millis(50));
    };
    Ok(Output {
        status,
        stdout: out.join().unwrap_or_default(),
        stderr: err.join().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_fires_only_after_progress_stops() {
        static T: AtomicU64 = AtomicU64::new(0);
        T.store(now_secs(), Ordering::Relaxed);
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f = fired.clone();
        let h = thread::spawn(move || {
            watch(&T, Duration::from_secs(2), Duration::from_millis(100), || f.store(true, Ordering::SeqCst))
        });
        // 進んでいる間は止めない
        for _ in 0..30 {
            T.store(now_secs(), Ordering::Relaxed);
            thread::sleep(Duration::from_millis(100));
        }
        assert!(!fired.load(Ordering::SeqCst));
        // 止まったら止める
        h.join().unwrap();
        assert!(fired.load(Ordering::SeqCst));
    }

    #[test]
    fn command_finishes() {
        let o = output(Command::new("/bin/cat").arg("-"), Some(b"hello"), Duration::from_secs(5)).unwrap();
        assert!(o.status.success());
        assert_eq!(o.stdout, b"hello");
    }

    #[test]
    fn command_times_out() {
        let t = Instant::now();
        let e = output(Command::new("/bin/sleep").arg("10"), None, Duration::from_millis(300)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(3));
    }
}
