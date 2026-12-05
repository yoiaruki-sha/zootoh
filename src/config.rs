//! 設定ファイル (~/.config/zootoh/config)。`key = value` の行形式で、`source` と `exclude` は複数書ける。

use crate::bail;
use crate::s3::Sse;
use crate::util::{home, Result};
use std::fs;
use std::path::PathBuf;

pub struct Config {
    pub bucket: String,
    pub region: String,
    /// 末尾スラッシュなし。空ならバケット直下。
    pub prefix: String,
    pub sources: Vec<PathBuf>,
    pub excludes: Vec<String>,
    pub client_encryption: bool,
    pub sse: Sse,
    pub storage_class: Option<String>,
    pub aws_profile: String,
}

pub const TEMPLATE: &str = "\
# zootoh 設定ファイル
# 書式: key = value  (# で始まる行はコメント)

bucket = my-backup-bucket
region = ap-northeast-1
# バケット内の置き場所 (空ならバケット直下)
prefix = zootoh/my-mac

# バックアップ対象 (絶対パス、複数可)
source = /Users/me/Documents/secret

# 除外 (ファイル名・ディレクトリ名に対する glob、* と ? のみ、複数可)
exclude = .DS_Store
exclude = *.tmp

# クライアント側暗号化: true なら送る前に AES-256-GCM で暗号化し、ファイル名も隠す
# (鍵は macOS キーチェーンに保存。zootoh init で作成)
client_encryption = true

# S3 側暗号化: none | s3 (SSE-S3) | kms (SSE-KMS)。client_encryption と併用できる
sse = s3
# sse = kms のとき、使う KMS キー (省略で aws/s3 既定キー)
# kms_key_id = arn:aws:kms:ap-northeast-1:123456789012:key/...

# ストレージクラス (省略で STANDARD)。例: STANDARD_IA, GLACIER_IR
# storage_class = STANDARD_IA

# ~/.aws/credentials のプロファイル名
aws_profile = default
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

fn parse(text: &str) -> Result<Config> {
    let (mut bucket, mut region, mut prefix) = (None, None, String::new());
    let (mut sources, mut excludes) = (Vec::new(), Vec::new());
    let mut client_encryption = None;
    let (mut sse, mut kms_key_id, mut storage_class) = (None, None, None);
    let mut aws_profile = "default".to_string();

    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            bail!("config line {}: expected `key = value`", i + 1);
        };
        let (k, v) = (k.trim(), v.trim().to_string());
        match k {
            "bucket" => bucket = Some(v),
            "region" => region = Some(v),
            "prefix" => prefix = v.trim_matches('/').to_string(),
            "source" => sources.push(PathBuf::from(v)),
            "exclude" => excludes.push(v),
            "client_encryption" => {
                client_encryption = Some(match v.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => bail!("config line {}: client_encryption must be true or false", i + 1),
                })
            }
            "sse" => sse = Some(v),
            "kms_key_id" => kms_key_id = Some(v),
            "storage_class" => storage_class = Some(v),
            "aws_profile" => aws_profile = v,
            _ => bail!("config line {}: unknown key `{k}`", i + 1),
        }
    }

    let Some(bucket) = bucket else { bail!("config: `bucket` is required") };
    let Some(region) = region else { bail!("config: `region` is required") };
    let Some(client_encryption) = client_encryption else {
        bail!("config: `client_encryption` is required (true or false)")
    };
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
    if sources.is_empty() {
        bail!("config: at least one `source` is required");
    }
    let mut canon = Vec::new();
    for s in sources {
        if !s.is_absolute() {
            bail!("config: source must be an absolute path: {}", s.display());
        }
        match fs::canonicalize(&s) {
            Ok(c) => canon.push(c),
            Err(e) => bail!("config: source {}: {e}", s.display()),
        }
    }

    Ok(Config {
        bucket,
        region,
        prefix,
        sources: canon,
        excludes,
        client_encryption,
        sse,
        storage_class,
        aws_profile,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_template_shape() {
        let text = TEMPLATE.replace("/Users/me/Documents/secret", "/tmp");
        let c = parse(&text).unwrap();
        assert_eq!(c.bucket, "my-backup-bucket");
        assert_eq!(c.prefix, "zootoh/my-mac");
        assert!(c.client_encryption);
        assert_eq!(c.sse, Sse::S3);
        assert_eq!(c.excludes, vec![".DS_Store", "*.tmp"]);
    }

    #[test]
    fn rejects_unknown_key() {
        assert!(parse("bucket = b\nregion = r\nclient_encryption = true\nsource = /tmp\nfoo = 1\n").is_err());
    }
}
