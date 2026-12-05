//! 設定ファイル (~/.config/zootoh/config)。`key = value` の行形式で、`source` と `exclude` は複数書ける。
//! `[<絶対パス>]` の見出しで対象を足し、その下に対象ごとの設定 (暗号化の有無・除外・SQLite) を書ける。

use crate::bail;
use crate::s3::Sse;
use crate::util::{home, Result};
use std::fs;
use std::path::PathBuf;

/// バックアップ対象 1 つ (ファイルかディレクトリ) と、それに効く設定。
#[derive(Debug)]
pub struct Source {
    /// 正規化済みの絶対パス (`unavailable` のときは書かれたまま)
    pub path: PathBuf,
    /// 設定を読んだ時点で見つからなかった・読めなかった理由。
    /// その対象だけ飛ばしてエラーに数え、ほかの対象のバックアップは続ける。
    pub unavailable: Option<String>,
    pub client_encryption: bool,
    /// 全体の exclude + この対象だけの exclude
    pub excludes: Vec<String>,
    /// SQLite データベースとして一貫したスナップショットを取ってから送る (ファイルのみ)
    pub sqlite: bool,
    /// gzip してから送る
    pub compress: bool,
}

pub struct Config {
    pub bucket: String,
    pub region: String,
    /// 末尾スラッシュなし。空ならバケット直下。
    pub prefix: String,
    pub sources: Vec<Source>,
    pub sse: Sse,
    pub storage_class: Option<String>,
    pub aws_profile: String,
}

impl Config {
    /// 1 つでもクライアント側暗号化する対象があるか。あればマニフェストも暗号化する。
    pub fn any_encrypted(&self) -> bool {
        self.sources.iter().any(|s| s.client_encryption)
    }
}

pub const TEMPLATE: &str = "\
# zootoh 設定ファイル
# 書式: key = value  (# で始まる行はコメント)
# [<絶対パス>] の見出しから下は、その対象だけの設定になる (見出しより前が全体設定)

bucket = my-backup-bucket
region = ap-northeast-1
# バケット内の置き場所 (空ならバケット直下)
prefix = zootoh/my-mac

# 除外 (ファイル名・ディレクトリ名に対する glob、* と ? のみ、複数可)。全対象に効く
exclude = .DS_Store
exclude = *.tmp

# クライアント側暗号化の既定値: true なら送る前に AES-256-GCM で暗号化し、ファイル名も隠す
# (鍵は macOS キーチェーンに保存。zootoh init で作成)。対象ごとに上書きできる
client_encryption = true

# S3 側暗号化: none | s3 (SSE-S3) | kms (SSE-KMS)。client_encryption と併用できる
sse = s3
# sse = kms のとき、使う KMS キー (省略で aws/s3 既定キー)
# kms_key_id = arn:aws:kms:ap-northeast-1:123456789012:key/...

# ストレージクラス (省略で STANDARD)。例: STANDARD_IA, GLACIER_IR
# storage_class = STANDARD_IA

# ~/.aws/credentials のプロファイル名
aws_profile = default

# バックアップ対象 (絶対パス、ファイルでもディレクトリでもよい、複数可)
# 既定値のままでよければ 1 行で書ける
source = /Users/me/Documents/secret

# 圧縮 (gzip) の既定値。対象ごとに上書きできる (省略で false)
# compress = false

# 対象ごとに設定を変えるときは見出しを使う。書ける key: client_encryption, exclude, sqlite, compress
# [/Users/me/Projects/notes]
# client_encryption = false
# exclude = node_modules

# SQLite データベースは sqlite = true にすると、書き込み中でも壊れないスナップショットを送る
# [/Users/me/.local/share/mytool/data.db]
# sqlite = true
# compress = true
# client_encryption = false
";

pub fn path() -> Result<PathBuf> {
    match std::env::var_os("ZOOTOH_CONFIG") {
        Some(p) => Ok(PathBuf::from(p)),
        None => Ok(home()?.join(".config/zootoh/config")),
    }
}

pub fn load() -> Result<Config> {
    let path = path()?;
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => bail!("cannot read config {}: {e} (run `zootoh init` first)", path.display()),
    };
    parse(&text)
}

/// 読んだままの対象設定 (既定値の適用前)。
struct RawSource {
    path: PathBuf,
    line: usize,
    client_encryption: Option<bool>,
    excludes: Vec<String>,
    sqlite: Option<bool>,
    compress: Option<bool>,
}

fn parse_bool(k: &str, v: &str, line: usize) -> Result<bool> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("config line {line}: {k} must be true or false"),
    }
}

fn parse(text: &str) -> Result<Config> {
    let (mut bucket, mut region, mut prefix) = (None, None, String::new());
    let (mut raw_sources, mut excludes): (Vec<RawSource>, Vec<String>) = (Vec::new(), Vec::new());
    let (mut client_encryption, mut compress) = (None, None);
    let (mut sse, mut kms_key_id, mut storage_class) = (None, None, None);
    let mut aws_profile = "default".to_string();
    // いま [見出し] の中なら、その対象の添字
    let mut section: Option<usize> = None;

    for (i, raw) in text.lines().enumerate() {
        let ln = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[') {
            let Some(p) = inner.strip_suffix(']') else {
                bail!("config line {ln}: expected `[<absolute path>]`");
            };
            raw_sources.push(RawSource {
                path: PathBuf::from(p.trim()),
                line: ln,
                client_encryption: None,
                excludes: Vec::new(),
                sqlite: None,
                compress: None,
            });
            section = Some(raw_sources.len() - 1);
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            bail!("config line {ln}: expected `key = value`");
        };
        let (k, v) = (k.trim(), v.trim().to_string());
        if let Some(si) = section {
            let s = &mut raw_sources[si];
            match k {
                "client_encryption" => s.client_encryption = Some(parse_bool(k, &v, ln)?),
                "exclude" => s.excludes.push(v),
                "sqlite" => s.sqlite = Some(parse_bool(k, &v, ln)?),
                "compress" => s.compress = Some(parse_bool(k, &v, ln)?),
                _ => bail!(
                    "config line {ln}: `{k}` cannot be set per source (allowed: client_encryption, exclude, sqlite, compress); \
                     global settings must come before the first [section]"
                ),
            }
            continue;
        }
        match k {
            "bucket" => bucket = Some(v),
            "region" => region = Some(v),
            "prefix" => prefix = v.trim_matches('/').to_string(),
            "source" => raw_sources.push(RawSource {
                path: PathBuf::from(v),
                line: ln,
                client_encryption: None,
                excludes: Vec::new(),
                sqlite: None,
                compress: None,
            }),
            "compress" => compress = Some(parse_bool(k, &v, ln)?),
            "exclude" => excludes.push(v),
            "client_encryption" => client_encryption = Some(parse_bool(k, &v, ln)?),
            "sse" => sse = Some(v),
            "kms_key_id" => kms_key_id = Some(v),
            "storage_class" => storage_class = Some(v),
            "aws_profile" => aws_profile = v,
            "sqlite" => bail!("config line {ln}: `sqlite` must be set inside a [<path>] section"),
            _ => bail!("config line {ln}: unknown key `{k}`"),
        }
    }

    let Some(bucket) = bucket else { bail!("config: `bucket` is required") };
    let Some(region) = region else { bail!("config: `region` is required") };
    if bucket.is_empty() || !bucket.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-') {
        bail!("config: invalid bucket name");
    }
    if region.is_empty() || !region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        bail!("config: invalid region");
    }
    if let Some(sc) = &storage_class {
        if !sc.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            bail!("config: invalid storage_class");
        }
    }
    let sse = match sse.as_deref().unwrap_or("none") {
        "none" => Sse::None,
        "s3" => Sse::S3,
        "kms" => Sse::Kms(kms_key_id),
        other => bail!("config: sse must be none, s3 or kms (got `{other}`)"),
    };
    if raw_sources.is_empty() {
        bail!("config: at least one `source` or [<path>] section is required");
    }

    let mut sources: Vec<Source> = Vec::new();
    for r in raw_sources {
        let ln = r.line;
        if !r.path.is_absolute() {
            bail!("config line {ln}: source must be an absolute path: {}", r.path.display());
        }
        let (path, unavailable) = match fs::canonicalize(&r.path) {
            Ok(c) => (c, None),
            Err(e) => (r.path.clone(), Some(e.to_string())),
        };
        if let Some(prev) = sources.iter().find(|s| s.path == path) {
            bail!("config line {ln}: {} is listed more than once", prev.path.display());
        }
        // 暗号化の有無は黙って決めない: 対象側か全体のどちらかで明示させる
        let Some(enc) = r.client_encryption.or(client_encryption) else {
            bail!(
                "config line {ln}: client_encryption is not set for {} (set it globally or in its section)",
                path.display()
            );
        };
        let sqlite = r.sqlite.unwrap_or(false);
        if sqlite && unavailable.is_none() && !fs::metadata(&path)?.is_file() {
            bail!("config line {ln}: sqlite = true needs a database file, not a directory: {}", path.display());
        }
        let mut ex = excludes.clone();
        ex.extend(r.excludes);
        let compress = r.compress.or(compress).unwrap_or(false);
        sources.push(Source { path, unavailable, client_encryption: enc, excludes: ex, sqlite, compress });
    }

    Ok(Config {
        bucket,
        region,
        prefix,
        sources,
        sse,
        storage_class,
        aws_profile,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zootoh-cfg-{}-{name}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(d).unwrap()
    }

    #[test]
    fn parses_template_shape() {
        let text = TEMPLATE.replace("/Users/me/Documents/secret", "/tmp");
        let c = parse(&text).unwrap();
        assert_eq!(c.bucket, "my-backup-bucket");
        assert_eq!(c.prefix, "zootoh/my-mac");
        assert_eq!(c.sse, Sse::S3);
        assert_eq!(c.sources.len(), 1);
        assert!(c.sources[0].client_encryption);
        assert!(!c.sources[0].sqlite);
        assert_eq!(c.sources[0].excludes, vec![".DS_Store", "*.tmp"]);
    }

    #[test]
    fn per_source_sections() {
        let d = tmpdir("sections");
        let db = d.join("data.db");
        fs::write(&db, b"").unwrap();
        let notes = d.join("notes");
        fs::create_dir_all(&notes).unwrap();
        let text = format!(
            "bucket = b\nregion = r\nexclude = .DS_Store\nclient_encryption = true\n\
             [{}]\nclient_encryption = false\nexclude = *.log\n\
             [{}]\nsqlite = true\ncompress = true\n",
            notes.display(),
            db.display()
        );
        let c = parse(&text).unwrap();
        assert!(!c.sources[0].compress);
        assert!(c.sources[1].compress);
        assert_eq!(c.sources.len(), 2);
        assert_eq!(c.sources[0].path, notes);
        assert!(!c.sources[0].client_encryption);
        assert_eq!(c.sources[0].excludes, vec![".DS_Store", "*.log"]);
        assert!(c.sources[1].client_encryption);
        assert!(c.sources[1].sqlite);
        assert!(c.any_encrypted());
    }

    #[test]
    fn encryption_must_be_explicit() {
        let d = tmpdir("explicit");
        let ok = format!("bucket = b\nregion = r\n[{}]\nclient_encryption = false\n", d.display());
        assert!(!parse(&ok).unwrap().any_encrypted());
        let missing = format!("bucket = b\nregion = r\n[{}]\nexclude = x\n", d.display());
        assert!(parse(&missing).is_err());
    }

    #[test]
    fn rejects_bad_sections() {
        let d = tmpdir("bad");
        let base = "bucket = b\nregion = r\nclient_encryption = true\n";
        // 見出しの後に全体設定
        assert!(parse(&format!("{base}[{}]\nbucket = c\n", d.display())).is_err());
        // ディレクトリに sqlite
        assert!(parse(&format!("{base}[{}]\nsqlite = true\n", d.display())).is_err());
        // 同じ対象を 2 回
        assert!(parse(&format!("{base}source = {0}\n[{0}]\n", d.display())).is_err());
        // 相対パス
        assert!(parse(&format!("{base}[relative/path]\n")).is_err());
    }

    #[test]
    fn missing_source_is_kept_as_unavailable() {
        let d = tmpdir("missing");
        let gone = d.join("does-not-exist.db");
        let text = format!(
            "bucket = b\nregion = r\nclient_encryption = false\nsource = {}\n[{}]\nsqlite = true\n",
            d.display(),
            gone.display()
        );
        let c = parse(&text).unwrap();
        assert!(c.sources[0].unavailable.is_none());
        assert_eq!(c.sources[1].path, gone);
        assert!(c.sources[1].unavailable.is_some());
    }

    #[test]
    fn rejects_unknown_key() {
        assert!(parse("bucket = b\nregion = r\nclient_encryption = true\nsource = /tmp\nfoo = 1\n").is_err());
    }
}
