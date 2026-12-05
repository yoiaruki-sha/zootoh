//! リストアと一覧表示。S3 上のマニフェストを正とする。

use crate::backup::Ctx;
use crate::bail;
use crate::crypto;
use crate::manifest::{Entry, Manifest};
use crate::util::*;
use std::ffi::OsStr;
use std::fs::{self, File, FileTimes};
use std::io::{BufReader, BufWriter};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

pub struct Options {
    pub dest: PathBuf,
    /// このパスで始まるものだけ
    pub only: Option<String>,
    /// ローカルから消えたファイルも戻す
    pub include_gone: bool,
    pub overwrite: bool,
}

fn remote_manifest(ctx: &Ctx) -> Result<Manifest> {
    match ctx.fetch_remote_manifest()? {
        Some(m) => Ok(m),
        None => bail!("no manifest at s3://{}/{}", ctx.cfg.bucket, ctx.manifest_key()),
    }
}

pub fn list(ctx: &Ctx, include_gone: bool) -> Result<i32> {
    let m = remote_manifest(ctx)?;
    for (path, e) in &m.entries {
        if e.gone && !include_gone {
            continue;
        }
        println!(
            "{:>10}  {}{}{}",
            human(e.size),
            if e.encrypted { "E " } else { "  " },
            String::from_utf8_lossy(path),
            if e.gone { "  (missing locally)" } else { "" }
        );
    }
    Ok(0)
}

/// マニフェスト内のパスを dest 配下の安全な相対パスにする。
fn target_path(dest: &Path, raw: &[u8]) -> Result<PathBuf> {
    let p = Path::new(OsStr::from_bytes(raw));
    let mut rel = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => rel.push(n),
            _ => bail!("refusing unsafe path in manifest: {}", p.display()),
        }
    }
    if rel.as_os_str().is_empty() {
        bail!("empty path in manifest");
    }
    Ok(dest.join(rel))
}

pub fn run(ctx: &Ctx, opts: &Options) -> Result<i32> {
    let m = remote_manifest(ctx)?;
    fs::create_dir_all(&opts.dest)?;
    let dest = fs::canonicalize(&opts.dest)?;
    let (mut restored, mut skipped, mut errors) = (0u64, 0u64, 0u64);
    for (raw, e) in &m.entries {
        if e.gone && !opts.include_gone {
            continue;
        }
        if let Some(only) = &opts.only {
            if !raw.starts_with(only.as_bytes()) {
                continue;
            }
        }
        let shown = String::from_utf8_lossy(raw);
        let target = match target_path(&dest, raw) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("error: {err}");
                errors += 1;
                continue;
            }
        };
        if !opts.overwrite && fs::symlink_metadata(&target).is_ok() {
            eprintln!("skip (exists): {}", target.display());
            skipped += 1;
            continue;
        }
        match restore_one(ctx, e, &target) {
            Ok(()) => {
                println!("restored {shown}");
                restored += 1;
            }
            Err(err) => {
                eprintln!("error: {shown}: {err}");
                errors += 1;
            }
        }
    }
    println!("{restored} restored, {skipped} skipped, {errors} errors");
    Ok(if errors > 0 { 1 } else { 0 })
}

fn restore_one(ctx: &Ctx, e: &Entry, target: &Path) -> Result<()> {
    let parent = target.parent().ok_or("no parent directory")?;
    fs::create_dir_all(parent)?;
    let dl = parent.join(".zootoh-download.part");
    let out = parent.join(".zootoh-restore.part");

    let result = (|| -> Result<()> {
        let got = ctx.s3.get(&e.object_key, || create_private(&dl).map(BufWriter::new))?;
        let Some(w) = got else { bail!("object {} not found in S3", e.object_key) };
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;

        let sha = if e.encrypted {
            let keys = ctx.keys.as_ref().ok_or("encrypted object but no key in keychain")?;
            let len = fs::metadata(&dl)?.len();
            let mut r = BufReader::new(File::open(&dl)?);
            let mut w = HashWriter::new(BufWriter::new(create_private(&out)?));
            crypto::decrypt_stream(&keys.content, e.object_key.as_bytes(), &mut r, len, &mut w)?;
            let (sha, _, w) = w.finish()?;
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            fs::remove_file(&dl)?;
            sha
        } else {
            fs::rename(&dl, &out)?;
            sha256_file(&out)?.0
        };
        if sha != e.sha256 {
            // 検証できない中身は置かない。暗号化ありなら改ざんは AEAD で弾かれているので、ここに来るのは
            // 破損か、マニフェストを送る前に中断したバックアップがオブジェクトだけ上書きした場合
            bail!(
                "content does not match the manifest hash (corrupted, or overwritten by an interrupted backup); \
                 not restored. Older versions may exist if bucket versioning is on"
            );
        }
        let mtime = if e.mtime_s >= 0 {
            UNIX_EPOCH + Duration::new(e.mtime_s as u64, e.mtime_ns.clamp(0, 999_999_999) as u32)
        } else {
            UNIX_EPOCH
        };
        File::options().write(true).open(&out)?.set_times(FileTimes::new().set_modified(mtime))?;
        fs::rename(&out, target)?;
        Ok(())
    })();
    let _ = fs::remove_file(&dl);
    let _ = fs::remove_file(&out);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_paths() {
        let d = Path::new("/r");
        assert_eq!(target_path(d, b"/Users/a/b").unwrap(), PathBuf::from("/r/Users/a/b"));
        assert!(target_path(d, b"/Users/../etc/passwd").is_err());
        assert!(target_path(d, b"/").is_err());
    }
}
