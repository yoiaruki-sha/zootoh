//! マスター鍵を macOS のログインキーチェーンに置く。
//! OS 付属の /usr/bin/security を使う。鍵をコマンドライン引数に載せない (ps で見えるため) よう、
//! 保存は `security -i` に標準入力から渡す。

use crate::bail;
use crate::util::{hex, unhex, Result};
use std::io::Write;
use std::process::{Command, Stdio};

const SECURITY: &str = "/usr/bin/security";
const SERVICE: &str = "zootoh";
const ACCOUNT: &str = "master-key";
/// `security` の「項目が見つからない」終了コード (errSecItemNotFound)。
const NOT_FOUND: i32 = 44;

pub fn load() -> Result<Option<[u8; 32]>> {
    let out = Command::new(SECURITY)
        .args(["find-generic-password", "-s", SERVICE, "-a", ACCOUNT, "-w"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if !out.status.success() {
        if out.status.code() == Some(NOT_FOUND) {
            return Ok(None);
        }
        bail!(
            "cannot read key from keychain (is it locked?): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let s = String::from_utf8_lossy(&out.stdout);
    match unhex(s.trim()).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
        Some(k) => Ok(Some(k)),
        None => bail!("keychain item {SERVICE}/{ACCOUNT} is not a 32-byte hex key"),
    }
}

pub fn store(key: &[u8; 32], overwrite: bool) -> Result<()> {
    let mut child = Command::new(SECURITY)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        writeln!(
            stdin,
            "add-generic-password {} -s {SERVICE} -a {ACCOUNT} -l zootoh-master-key -w {}",
            if overwrite { "-U" } else { "" },
            hex(key)
        )?;
    }
    let out = child.wait_with_output()?;
    // `security -i` は個々のコマンドの失敗を終了コードに出さないことがあるので、読み戻して確かめる
    match load()? {
        Some(k) if &k == key => Ok(()),
        _ => bail!(
            "failed to store key in keychain: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}
