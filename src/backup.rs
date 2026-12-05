//! バックアップ本体と、backup / restore / list 共通の文脈。

use crate::bail;
use crate::config::{Config, Source};
use crate::crypto::{self, Keys};
use crate::manifest::{Entry, Manifest};
use crate::s3::{S3, MAX_PUT};
use crate::util::*;
use crate::{compress, creds, keychain, sqlite};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufReader, BufWriter, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// 何件アップロードするごとにマニフェストを途中保存するか。
const CHECKPOINT_EVERY: u32 = 100;

/// 暗号化鍵 (キーチェーン) をどう扱うか。
pub enum KeyNeed {
    /// 無ければエラー (暗号化する対象があるバックアップ)
    Required,
    /// あれば使う。読めなくても続ける (一覧・復元)
    Optional,
    /// キーチェーンに触らない (暗号化する対象が無いバックアップ)
    NotUsed,
}

pub struct Ctx {
    pub cfg: Config,
    pub s3: S3,
    pub keys: Option<Keys>,
}

impl Ctx {
    pub fn new(cfg: Config, need: KeyNeed) -> Result<Ctx> {
        let creds = creds::load(&cfg.aws_profile)?;
        let keys = match need {
            KeyNeed::NotUsed => None,
            KeyNeed::Required => match keychain::load()? {
                Some(m) => Some(Keys::derive(&m)),
                None => bail!("no encryption key in keychain; run `zootoh init` or `zootoh key import`"),
            },
            // 暗号化したものが無ければ鍵は要らないので、読めなくても警告だけにする
            // (必要になったファイルはそのファイルだけエラーになる)
            KeyNeed::Optional => match keychain::load() {
                Ok(m) => m.map(|m| Keys::derive(&m)),
                Err(e) => {
                    eprintln!("warning: {e}; encrypted files cannot be read");
                    None
                }
            },
        };
        let s3 = S3 {
            bucket: cfg.bucket.clone(),
            region: cfg.region.clone(),
            creds,
            sse: cfg.sse.clone(),
            storage_class: cfg.storage_class.clone(),
        };
        Ok(Ctx { cfg, s3, keys })
    }

    pub fn key(&self, suffix: &str) -> String {
        if self.cfg.prefix.is_empty() {
            suffix.to_string()
        } else {
            format!("{}/{suffix}", self.cfg.prefix)
        }
    }

    pub fn manifest_key(&self) -> String {
        self.key("manifest")
    }

    fn keys(&self) -> Result<&Keys> {
        match &self.keys {
            Some(k) => Ok(k),
            None => bail!("this backup is encrypted but no key is in the keychain; run `zootoh key import`"),
        }
    }

    fn local_manifest_path(&self) -> Result<PathBuf> {
        let id = sha256_hex(format!("{}/{}", self.cfg.bucket, self.cfg.prefix).as_bytes());
        Ok(state_dir()?.join(format!("manifest-{}", &id[..16])))
    }

    pub fn fetch_remote_manifest(&self) -> Result<Option<Manifest>> {
        self.fetch_manifest_version(None)
    }

    /// `version_id` を指定すると、その版のマニフェストを取る。
    pub fn fetch_manifest_version(&self, version_id: Option<&str>) -> Result<Option<Manifest>> {
        let mk = self.manifest_key();
        let Some(data) = self.s3.get_version(&mk, version_id, || Ok(Vec::new()))? else { return Ok(None) };
        if data.starts_with(crypto::MAGIC) {
            let mut plain = Vec::new();
            crypto::decrypt_stream(&self.keys()?.content, mk.as_bytes(), &mut &data[..], data.len() as u64, &mut plain)?;
            Ok(Some(Manifest::parse(&plain)?))
        } else {
            Ok(Some(Manifest::parse(&data)?))
        }
    }

    /// 最後に S3 へ送ったマニフェストが暗号化されていたかの記録。
    /// ローカルのマニフェストと揃っているときだけ存在する (送信前に消し、送信後に書く)。
    fn pushed_marker_path(&self) -> Result<PathBuf> {
        let mut p = self.local_manifest_path()?.into_os_string();
        p.push("-pushed");
        Ok(PathBuf::from(p))
    }

    /// マニフェストを S3 に送る。前回送ったものと中身も暗号化の有無も同じなら何もしない
    /// (変更の無い定期実行で S3 へのリクエストを出さないため)。送ったら true。
    fn push_manifest(&self, m: &Manifest) -> Result<bool> {
        let mk = self.manifest_key();
        let plain = m.serialize();
        // 暗号化する対象が 1 つでもあれば、パス一覧を隠すためにマニフェストも暗号化する
        let encrypt = self.cfg.any_encrypted();
        let marker = self.pushed_marker_path()?;
        let flag: &[u8] = if encrypt { b"encrypted" } else { b"plain" };
        let local = self.local_manifest_path()?;
        if fs::read(&marker).ok().as_deref() == Some(flag) && fs::read(&local).ok().as_deref() == Some(&plain[..]) {
            return Ok(false);
        }
        let body = if encrypt {
            let mut ct = Vec::new();
            crypto::encrypt_stream(&self.keys()?.content, mk.as_bytes(), &mut &plain[..], &mut ct)?;
            ct
        } else {
            plain.clone()
        };
        let sha = sha256_hex(&body);
        match fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.s3.put(&mk, body.len() as u64, &sha, &|| Ok(Box::new(io::Cursor::new(body.clone())) as Box<dyn Read>))?;
        write_private(&local, &plain)?;
        write_private(&marker, flag)?;
        Ok(true)
    }
}

fn lock() -> Result<File> {
    let f = OpenOptions::new().create(true).write(true).truncate(false).mode(0o600).open(state_dir()?.join("lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(TryLockError::WouldBlock) => bail!("another zootoh backup is already running"),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

fn excluded(name: &[u8], excludes: &[String]) -> bool {
    excludes.iter().any(|p| glob_match(p.as_bytes(), name))
}

/// シンボリックリンクはたどらず、通常ファイルだけを集める。
/// 別の対象として設定されているパス (`roots`) に入ったら、そちらの設定に任せて飛ばす。
fn walk(path: &Path, excludes: &[String], roots: &HashSet<&Path>, out: &mut Vec<PathBuf>, errors: &mut u64) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: {}: {e}", path.display());
            *errors += 1;
            return;
        }
    };
    crate::watchdog::progress();
    if meta.is_file() {
        out.push(path.to_path_buf());
    } else if meta.is_dir() {
        let rd = match fs::read_dir(path) {
            Ok(rd) => rd,
            Err(e) => {
                eprintln!("error: {}: {e}", path.display());
                *errors += 1;
                return;
            }
        };
        for ent in rd {
            match ent {
                Ok(ent) => {
                    let p = ent.path();
                    if !excluded(ent.file_name().as_bytes(), excludes) && !roots.contains(p.as_path()) {
                        walk(&p, excludes, roots, out, errors);
                    }
                }
                Err(e) => {
                    eprintln!("error: {}: {e}", path.display());
                    *errors += 1;
                }
            }
        }
    }
}

/// `path` が `root` 自身かその配下か (パス区切りの境界で比べる)。
fn is_under(path: &[u8], root: &[u8]) -> bool {
    let root = root.strip_suffix(b"/").unwrap_or(root);
    path.starts_with(root) && (path.len() == root.len() || path[root.len()] == b'/')
}

enum Outcome {
    Unchanged,
    Uploaded(u64),
}

pub fn run(ctx: &Ctx, dry_run: bool) -> Result<i32> {
    // S3 に触る前に、対象が 1 つでも残っているか確かめる
    let mut errors = 0u64;
    let (available, missing): (Vec<&Source>, Vec<&Source>) =
        ctx.cfg.sources.iter().partition(|s| s.unavailable.is_none());
    for src in &missing {
        eprintln!("error: source {}: {} (skipped)", src.path.display(), src.unavailable.as_deref().unwrap_or(""));
        errors += 1;
    }
    if available.is_empty() {
        bail!("none of the configured sources are available; nothing was backed up");
    }
    let _lock = lock()?;
    let local = ctx.local_manifest_path()?;
    let mut m = match fs::read(&local) {
        Ok(d) => Manifest::parse(&d)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprintln!("no local state; fetching manifest from S3");
            ctx.fetch_remote_manifest()?.unwrap_or_default()
        }
        Err(e) => return Err(e.into()),
    };

    let roots: HashSet<&Path> = available.iter().map(|s| s.path.as_path()).collect();
    let mut files: Vec<(PathBuf, &Source)> = Vec::new();
    for src in available {
        let mut found = Vec::new();
        walk(&src.path, &src.excludes, &roots, &mut found, &mut errors);
        files.extend(found.into_iter().map(|p| (p, src)));
    }

    let mut seen = HashSet::new();
    let (mut uploaded, mut unchanged, mut bytes, mut since_checkpoint) = (0u64, 0u64, 0u64, 0u32);
    for (path, src) in &files {
        crate::watchdog::progress();
        let key = path.as_os_str().as_bytes().to_vec();
        let r = if src.sqlite {
            process_sqlite(ctx, &mut m, path, &key, src, dry_run)
        } else {
            process(ctx, &mut m, path, &key, src, dry_run)
        };
        match r {
            Ok(Outcome::Unchanged) => unchanged += 1,
            Ok(Outcome::Uploaded(n)) => {
                uploaded += 1;
                bytes += n;
                since_checkpoint += 1;
            }
            Err(e) => {
                eprintln!("error: {}: {e}", path.display());
                errors += 1;
            }
        }
        seen.insert(key);
        if !dry_run && since_checkpoint >= CHECKPOINT_EVERY {
            ctx.push_manifest(&m)?;
            since_checkpoint = 0;
        }
    }

    let mut newly_gone = 0u64;
    for (k, e) in m.entries.iter_mut() {
        // 今回見つからなかった対象の配下は、消えたのか一時的に見えないだけか分からないので印を変えない
        if missing.iter().any(|s| is_under(k, s.path.as_os_str().as_bytes())) {
            continue;
        }
        let gone = !seen.contains(k);
        if gone && !e.gone {
            newly_gone += 1;
        }
        e.gone = gone;
    }

    if !dry_run {
        ctx.push_manifest(&m)?;
    }
    println!(
        "{}{uploaded} uploaded ({}), {unchanged} unchanged, {newly_gone} newly missing locally, {errors} errors",
        if dry_run { "[dry run] " } else { "" },
        human(bytes)
    );
    Ok(if errors > 0 { 1 } else { 0 })
}

fn process(ctx: &Ctx, m: &mut Manifest, path: &Path, key: &[u8], src: &Source, dry_run: bool) -> Result<Outcome> {
    let meta = fs::symlink_metadata(path)?;
    let (size, mtime_s, mtime_ns) = (meta.len(), meta.mtime(), meta.mtime_nsec());
    let (want_enc, want_comp) = (src.client_encryption, src.compress);

    if let Some(e) = m.entries.get(key) {
        if e.size == size
            && e.mtime_s == mtime_s
            && e.mtime_ns == mtime_ns
            && e.encrypted == want_enc
            && e.compressed == want_comp
        {
            return Ok(Outcome::Unchanged);
        }
    }
    if dry_run {
        println!("would upload {} ({})", path.display(), human(size));
        return Ok(Outcome::Uploaded(size));
    }

    // mtime だけ変わって中身が同じなら送らない
    let (sha, len) = sha256_file(path)?;
    if let Some(e) = m.entries.get_mut(key) {
        if e.sha256 == sha && e.size == len && e.encrypted == want_enc && e.compressed == want_comp {
            e.mtime_s = mtime_s;
            e.mtime_ns = mtime_ns;
            return Ok(Outcome::Unchanged);
        }
    }

    let (entry, stored) = upload(ctx, path, key, want_enc, want_comp, (&sha, len))?;
    let entry = Entry { mtime_s, mtime_ns, ..entry };
    println!("uploaded {} ({})", path.display(), sent(&entry, stored));
    let n = entry.size;
    m.entries.insert(key.to_vec(), entry);
    Ok(Outcome::Uploaded(n))
}

/// SQLite: スナップショットを取ってから送る。変更検出は DB 本体と -wal の mtime で行う。
fn process_sqlite(ctx: &Ctx, m: &mut Manifest, path: &Path, key: &[u8], src: &Source, dry_run: bool) -> Result<Outcome> {
    let (mtime_s, mtime_ns) = sqlite::stamp(path)?;
    let (want_enc, want_comp) = (src.client_encryption, src.compress);
    if let Some(e) = m.entries.get(key) {
        if e.mtime_s == mtime_s && e.mtime_ns == mtime_ns && e.encrypted == want_enc && e.compressed == want_comp {
            return Ok(Outcome::Unchanged);
        }
    }
    if dry_run {
        println!("would snapshot and upload {} (sqlite)", path.display());
        return Ok(Outcome::Uploaded(fs::metadata(path)?.len()));
    }

    let tmp_dir = state_dir()?.join("tmp");
    mkdir_private(&tmp_dir)?;
    let snap = tmp_dir.join("sqlite-snapshot.db");
    let result = (|| -> Result<Outcome> {
        sqlite::snapshot(path, &snap)?;
        let (sha, len) = sha256_file(&snap)?;
        if let Some(e) = m.entries.get_mut(key) {
            if e.sha256 == sha && e.size == len && e.encrypted == want_enc && e.compressed == want_comp {
                e.mtime_s = mtime_s;
                e.mtime_ns = mtime_ns;
                return Ok(Outcome::Unchanged);
            }
        }
        let (entry, stored) = upload(ctx, &snap, key, want_enc, want_comp, (&sha, len))?;
        let entry = Entry { mtime_s, mtime_ns, ..entry };
        println!("uploaded {} (sqlite snapshot, {})", path.display(), sent(&entry, stored));
        let n = entry.size;
        m.entries.insert(key.to_vec(), entry);
        Ok(Outcome::Uploaded(n))
    })();
    let _ = fs::remove_file(&snap);
    result
}

/// 送った量の表示 (圧縮したなら圧縮後も)。
fn sent(e: &Entry, stored: Option<u64>) -> String {
    match stored {
        Some(n) => format!("{}, {} compressed", human(e.size), human(n)),
        None => human(e.size),
    }
}

/// 1 ファイルを送る: 必要なら gzip し、必要なら暗号化して PUT する。
/// `plain` は呼び出し側で計った (ハッシュ, サイズ)。圧縮するときは gzip に流した中身から計り直す。
/// 圧縮したときは圧縮後のサイズも返す (表示用)。
fn upload(ctx: &Ctx, path: &Path, key: &[u8], enc: bool, comp: bool, plain: (&str, u64)) -> Result<(Entry, Option<u64>)> {
    if !comp {
        let e = if enc { upload_encrypted(ctx, path, key)? } else { upload_plain(ctx, path, key, plain.0, plain.1, false)? };
        return Ok((e, None));
    }
    let tmp_dir = state_dir()?.join("tmp");
    mkdir_private(&tmp_dir)?;
    let gz = tmp_dir.join("compress.gz");
    let result = (|| -> Result<(Entry, Option<u64>)> {
        let (sha, len) = compress::gzip_file(path, &gz)?;
        let stored = fs::metadata(&gz)?.len();
        let mut e = if enc {
            upload_encrypted(ctx, &gz, key)?
        } else {
            let (gz_sha, gz_len) = sha256_file(&gz)?;
            upload_plain(ctx, &gz, key, &gz_sha, gz_len, true)?
        };
        // マニフェストには圧縮前の中身を記録する (復元後の検証に使う)
        e.sha256 = sha;
        e.size = len;
        e.compressed = true;
        Ok((e, Some(stored)))
    })();
    let _ = fs::remove_file(&gz);
    result
}

fn upload_plain(ctx: &Ctx, path: &Path, key: &[u8], sha: &str, len: u64, gz: bool) -> Result<Entry> {
    // 圧縮したものは名前で分かるように .gz を付ける (圧縮の有無を切り替えると別のオブジェクトになる)
    let ext = if gz { ".gz" } else { "" };
    let object_key = match std::str::from_utf8(key) {
        Ok(s) => ctx.key(&format!("files{s}{ext}")),
        Err(_) => ctx.key(&format!("files-hex/{}{ext}", hex(key))),
    };
    // 送信中にファイルが変わると S3 側で x-amz-content-sha256 が合わず拒否される (次回再送)
    let p = path.to_path_buf();
    ctx.s3.put(&object_key, len, sha, &|| Ok(Box::new(File::open(&p)?.take(len)) as Box<dyn Read>))?;
    Ok(Entry {
        size: len,
        mtime_s: 0,
        mtime_ns: 0,
        sha256: sha.to_string(),
        object_key,
        encrypted: false,
        compressed: false,
        gone: false,
    })
}

fn upload_encrypted(ctx: &Ctx, path: &Path, key: &[u8]) -> Result<Entry> {
    let keys = ctx.keys()?;
    let object_key = ctx.key(&format!("objects/{}", keys.object_id(key)));
    let tmp_dir = state_dir()?.join("tmp");
    mkdir_private(&tmp_dir)?;
    let tmp = tmp_dir.join("upload.part");

    let result = (|| -> Result<Entry> {
        // 暗号文を一時ファイルに書きつつ、平文と暗号文の両方のハッシュを取る
        let mut src = HashReader::new(BufReader::new(File::open(path)?));
        let mut dst = HashWriter::new(BufWriter::new(create_private(&tmp)?));
        crypto::encrypt_stream(&keys.content, object_key.as_bytes(), &mut src, &mut dst)?;
        let (plain_sha, plain_len) = src.finish();
        let (cipher_sha, cipher_len, w) = dst.finish()?;
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        if cipher_len > MAX_PUT {
            bail!("file too large ({}); multipart upload is not implemented", human(plain_len));
        }
        ctx.s3.put(&object_key, cipher_len, &cipher_sha, &|| Ok(Box::new(File::open(&tmp)?) as Box<dyn Read>))?;
        Ok(Entry {
            size: plain_len,
            mtime_s: 0,
            mtime_ns: 0,
            sha256: plain_sha,
            object_key: object_key.clone(),
            encrypted: true,
            compressed: false,
            gone: false,
        })
    })();
    let _ = fs::remove_file(&tmp);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn under_root() {
        assert!(is_under(b"/a/b/c", b"/a/b"));
        assert!(is_under(b"/a/b", b"/a/b"));
        assert!(is_under(b"/a/b/c", b"/a/b/"));
        assert!(!is_under(b"/a/bc", b"/a/b"));
        assert!(!is_under(b"/a", b"/a/b"));
    }
}
