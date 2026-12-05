mod backup;
mod compress;
mod config;
mod creds;
mod crypto;
mod http;
mod keychain;
mod launchd;
mod localtime;
mod manifest;
mod notify;
mod restore;
mod s3;
mod sigv4;
mod sqlite;
mod status;
mod util;
mod watchdog;

use std::io::{self, Read};
use std::path::PathBuf;
use util::{hex, unhex, write_private, Result};

const USAGE: &str = "\
zootoh — ローカルファイルを S3 にバックアップする

使い方:
  zootoh init                       設定ファイルのひな形と暗号化鍵 (キーチェーン) を作る
  zootoh backup [--dry-run] [--notify]
                                    変更されたファイルをアップロードする
                                    (--notify: 失敗したら macOS の通知を出す。launchd 用)
  zootoh list [--all] [--at <time>] バックアップ済みファイルの一覧 (--all で消えたものも)
  zootoh restore <dir> [--only <path-prefix>] [--all] [--overwrite] [--at <time>]
                                    <dir> 配下に元の絶対パス構造で復元する
  zootoh versions [<path>]          バックアップの時点の一覧 (<path> ならそのファイルの版の一覧)
                                    --at <time>: その時点のバックアップを使う (例: --at \"2026-12-04 18:00\"、
                                    この Mac の地方時。S3 バケットのバージョニングが必要)
  zootoh status [--check]           最後の成功・最後の実行・launchd の登録状況
                                    (--check: 異常なときだけ警告して終了コード 1。シェルの起動時用)
  zootoh key export                 暗号化鍵を hex で標準出力に出す (別の安全な場所に保管用)
  zootoh key import [--force]       標準入力の hex 鍵をキーチェーンに入れる
  zootoh launchd <seconds>          定期実行用の LaunchAgent を書き出す
  zootoh --version                  バージョンとビルド元の git コミットを表示する

設定: ~/.config/zootoh/config (ZOOTOH_CONFIG で変更可)
";

/// 例: `zootoh 0.1.0 (c4a9e7c 2026-12-05)`。コミットしていない変更を含むビルドは `-dirty` が付く。
const VERSION: &str = concat!("zootoh ", env!("CARGO_PKG_VERSION"), " (", env!("ZOOTOH_GIT_INFO"), ")");

/// これだけの間まったく進まなければ固まったとみなして終了する
const STALL_LIMIT: std::time::Duration = std::time::Duration::from_secs(10 * 60);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let is_backup = args.first().map(String::as_str) == Some("backup");
    // 試し実行は「バックアップした」記録に数えない
    let record = is_backup && !flag(&args, "--dry-run");
    if is_backup {
        // launchd のログは追記されていくので、1 回分の区切りと時刻を残す
        println!("--- {} {VERSION} backup start", localtime::now_string());
        let notify = flag(&args, "--notify");
        watchdog::start(STALL_LIMIT, move || {
            eprintln!(
                "error: no progress for {} minutes (network or a subprocess seems stuck); aborting",
                STALL_LIMIT.as_secs() / 60
            );
            println!("--- {} backup end (exit 3, stalled)", localtime::now_string());
            if record {
                status::record(3, Some("no progress for 10 minutes; aborted"));
            }
            if notify {
                notify::send("zootoh", "バックアップが 10 分間進まないため中断しました。次回の実行でやり直します");
            }
            std::process::exit(3);
        });
    }
    let (code, fatal) = match run(&args) {
        Ok(c) => (c, None),
        Err(e) => {
            eprintln!("error: {e}");
            (2, Some(e.to_string()))
        }
    };
    if is_backup {
        println!("--- {} backup end (exit {code})", localtime::now_string());
        if record {
            status::record(code, fatal.as_deref());
        }
        if code != 0 && flag(&args, "--notify") {
            let msg = match fatal {
                Some(e) => format!("バックアップできませんでした: {e}"),
                None => "一部のファイルでエラーがありました。~/Library/Logs/zootoh.log を確認してください".to_string(),
            };
            notify::send("zootoh", &msg);
        }
        if let Ok(log) = launchd::log_path() {
            notify::rotate_log_if_ours(&log);
        }
    }
    std::process::exit(code);
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

/// `--at <time>` があれば UNIX 秒にする。
fn at_option(args: &[String]) -> Result<Option<i64>> {
    match args.iter().position(|a| a == "--at") {
        None => Ok(None),
        Some(i) => match args.get(i + 1) {
            Some(t) => Ok(Some(localtime::parse(t)?)),
            None => bail!("--at needs a time, e.g. --at \"2026-12-04 18:00\""),
        },
    }
}

fn run(args: &[String]) -> Result<i32> {
    let rest = args.get(1..).unwrap_or(&[]);
    match args.first().map(String::as_str) {
        Some("init") => init(),
        Some("backup") => {
            let cfg = config::load()?;
            let need = if cfg.any_encrypted() { backup::KeyNeed::Required } else { backup::KeyNeed::NotUsed };
            backup::run(&backup::Ctx::new(cfg, need)?, flag(rest, "--dry-run"))
        }
        Some("list") => {
            let at = at_option(rest)?;
            restore::list(&backup::Ctx::new(config::load()?, backup::KeyNeed::Optional)?, flag(rest, "--all"), at)
        }
        Some("status") => status::show(flag(rest, "--check")),
        Some("versions") => {
            let path = rest.first().filter(|p| !p.starts_with("--")).map(String::as_str);
            restore::versions(&backup::Ctx::new(config::load()?, backup::KeyNeed::Optional)?, path)
        }
        Some("restore") => {
            let Some(dest) = rest.first().filter(|d| !d.starts_with("--")) else {
                bail!("usage: zootoh restore <dir> [--only <path-prefix>] [--all] [--overwrite] [--at <time>]");
            };
            let only = rest.iter().position(|a| a == "--only").and_then(|i| rest.get(i + 1)).cloned();
            let opts = restore::Options {
                dest: PathBuf::from(dest),
                only,
                include_gone: flag(rest, "--all"),
                overwrite: flag(rest, "--overwrite"),
                at: at_option(rest)?,
            };
            restore::run(&backup::Ctx::new(config::load()?, backup::KeyNeed::Optional)?, &opts)
        }
        Some("key") => match rest.first().map(String::as_str) {
            Some("export") => {
                let Some(k) = keychain::load()? else { bail!("no key in keychain") };
                println!("{}", hex(&k));
                Ok(0)
            }
            Some("import") => {
                let mut s = String::new();
                io::stdin().read_to_string(&mut s)?;
                let Some(k) = unhex(s.trim()).and_then(|v| <[u8; 32]>::try_from(v).ok()) else {
                    bail!("expected 64 hex characters on stdin");
                };
                if keychain::load()?.is_some() && !flag(rest, "--force") {
                    bail!("a key already exists in the keychain; use --force to replace it");
                }
                keychain::store(&k, true)?;
                println!("key stored in keychain");
                Ok(0)
            }
            _ => bail!("usage: zootoh key export | zootoh key import [--force]"),
        },
        Some("launchd") => {
            let Some(secs) = rest.first().and_then(|s| s.parse().ok()) else {
                bail!("usage: zootoh launchd <seconds>");
            };
            launchd::write(secs)
        }
        Some("-V" | "--version" | "version") => {
            println!("{VERSION}");
            Ok(0)
        }
        Some("-h" | "--help" | "help") | None => {
            print!("{USAGE}");
            Ok(0)
        }
        Some(other) => bail!("unknown command `{other}`\n\n{USAGE}"),
    }
}

fn init() -> Result<i32> {
    let path = config::path()?;
    if path.exists() {
        println!("config already exists: {}", path.display());
    } else {
        if let Some(dir) = path.parent() {
            util::mkdir_private(dir)?;
        }
        write_private(&path, config::TEMPLATE.as_bytes())?;
        println!("wrote config template: {} (edit it before running backup)", path.display());
    }

    if keychain::load()?.is_some() {
        println!("encryption key already in keychain");
    } else {
        let k = crypto::random_key()?;
        keychain::store(&k, false)?;
        println!("generated a new encryption key and stored it in the login keychain.");
        println!();
        println!("IMPORTANT: without this key, encrypted backups cannot be restored.");
        println!("Save it somewhere safe and offline now:  zootoh key export");
    }
    Ok(0)
}
