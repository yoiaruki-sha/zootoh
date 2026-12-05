//! リストアと一覧表示。S3 上のマニフェストを正とする。

use crate::backup::Ctx;
use crate::bail;
use crate::{compress, crypto};
use crate::localtime;
use crate::manifest::{Entry, Manifest};
use crate::s3::version_at;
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
    /// この時刻 (UNIX 秒) の時点のバックアップを戻す。None なら最新
    pub at: Option<i64>,
}

/// どの時点のマニフェストを使っているか。
struct Snapshot {
    manifest: Manifest,
    /// `--at` で選んだマニフェストの版の時刻。各ファイルはこれ以前で一番新しい版を使う
    as_of: Option<i64>,
}

fn remote_manifest(ctx: &Ctx, at: Option<i64>) -> Result<Snapshot> {
    let Some(at) = at else {
        return match ctx.fetch_remote_manifest()? {
            Some(manifest) => Ok(Snapshot { manifest, as_of: None }),
            None => bail!("no manifest at s3://{}/{}", ctx.cfg.bucket, ctx.manifest_key()),
        };
    };
    let versions = ctx.s3.list_versions(&ctx.manifest_key())?;
    let off = localtime::offset_secs();
    let Some(v) = version_at(&versions, at) else {
        match versions.first() {
            Some(first) => bail!("no backup at or before that time (oldest is {})", format_time(first.last_modified, off)),
            None => bail!("no manifest versions at s3://{}/{}", ctx.cfg.bucket, ctx.manifest_key()),
        }
    };
    eprintln!("using backup as of {}", format_time(v.last_modified, off));
    match ctx.fetch_manifest_version(Some(&v.version_id))? {
        Some(manifest) => Ok(Snapshot { manifest, as_of: Some(v.last_modified) }),
        None => bail!("manifest version {} disappeared", v.version_id),
    }
}

/// `zootoh versions`: マニフェストの版 (= 何かが変わったバックアップの時点) か、1 ファイルの版の一覧。
pub fn versions(ctx: &Ctx, path: Option<&str>) -> Result<i32> {
    let off = localtime::offset_secs();
    let key = match path {
        None => ctx.manifest_key(),
        Some(p) => {
            let m = remote_manifest(ctx, None)?.manifest;
            match m.entries.get(p.as_bytes()) {
                Some(e) => e.object_key.clone(),
                None => bail!("{p} is not in the backup (see `zootoh list --all` for exact paths)"),
            }
        }
    };
    for v in ctx.s3.list_versions(&key)? {
        if path.is_some() {
            println!("{}  {:>10}{}", format_time(v.last_modified, off), human(v.size), if v.is_latest { "  (latest)" } else { "" });
        } else {
            println!("{}{}", format_time(v.last_modified, off), if v.is_latest { "  (latest)" } else { "" });
        }
    }
    Ok(0)
}

pub fn list(ctx: &Ctx, include_gone: bool, at: Option<i64>) -> Result<i32> {
    let m = remote_manifest(ctx, at)?.manifest;
    for (path, e) in &m.entries {
        if e.gone && !include_gone {
            continue;
        }
        println!(
            "{:>10}  {}{}{}{}",
            human(e.size),
            if e.encrypted { "E" } else { " " },
            if e.compressed { "Z " } else { "  " },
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
    let snap = remote_manifest(ctx, opts.at)?;
    let m = &snap.manifest;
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
        match restore_one(ctx, e, &target, snap.as_of) {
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

fn restore_one(ctx: &Ctx, e: &Entry, target: &Path, as_of: Option<i64>) -> Result<()> {
    // 時点指定なら、マニフェストの版より前で一番新しいオブジェクトの版を使う
    // (バックアップはオブジェクトを送ってからマニフェストを送るので、対応する版はマニフェスト以前にある)
    let version_id = match as_of {
        None => None,
        Some(t) => match version_at(&ctx.s3.list_versions(&e.object_key)?, t) {
            Some(v) => Some(v.version_id.clone()),
            None => bail!("no version of {} at or before the manifest", e.object_key),
        },
    };
    let parent = target.parent().ok_or("no parent directory")?;
    fs::create_dir_all(parent)?;
    let dl = parent.join(".zootoh-download.part");
    let out = parent.join(".zootoh-restore.part");
    let un = parent.join(".zootoh-uncompress.part");

    let result = (|| -> Result<()> {
        let got = ctx.s3.get_version(&e.object_key, version_id.as_deref(), || create_private(&dl).map(BufWriter::new))?;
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
        // 圧縮して送ったものは展開してからハッシュを確かめる
        let sha = if e.compressed {
            compress::gunzip_file(&out, &un)?;
            fs::rename(&un, &out)?;
            sha256_file(&out)?.0
        } else {
            sha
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
    let _ = fs::remove_file(&un);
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
