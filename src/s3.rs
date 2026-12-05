//! S3 の PutObject / GetObject / ListObjectVersions だけを持つクライアント。

use crate::bail;
use crate::http::{self, Body, Response};
use crate::sigv4::{self, Credentials};
use crate::util::{amz_datetime, parse_s3_time, Result};
use std::io::{self, Read, Write};
use std::thread::sleep;
use std::time::{Duration, SystemTime};

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// 単一 PUT の上限。マルチパートは未実装。
pub const MAX_PUT: u64 = 5 * 1024 * 1024 * 1024;
const ATTEMPTS: u32 = 4;

#[derive(Clone, Debug, PartialEq)]
pub enum Sse {
    None,
    S3,
    Kms(Option<String>),
}

pub struct S3 {
    pub bucket: String,
    pub region: String,
    pub creds: Credentials,
    pub sse: Sse,
    pub storage_class: Option<String>,
}

impl S3 {
    /// (Host, 署名と送信に使うエンコード済みパス)
    fn endpoint(&self, key: &str) -> (String, String) {
        let key = sigv4::uri_encode(key, false);
        if self.bucket.contains('.') {
            // ドット入りバケットは仮想ホスト形式だと証明書が合わないのでパス形式
            (format!("s3.{}.amazonaws.com", self.region), format!("/{}/{key}", self.bucket))
        } else {
            (format!("{}.s3.{}.amazonaws.com", self.bucket, self.region), format!("/{key}"))
        }
    }

    /// バケット自体への要求 (一覧) の (Host, パス)。
    fn bucket_endpoint(&self) -> (String, String) {
        if self.bucket.contains('.') {
            (format!("s3.{}.amazonaws.com", self.region), format!("/{}", self.bucket))
        } else {
            (format!("{}.s3.{}.amazonaws.com", self.bucket, self.region), "/".to_string())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_headers(
        &self,
        method: &str,
        host: &str,
        uri: &str,
        query: &str,
        payload_hash: &str,
        mut headers: Vec<(String, String)>,
    ) -> Vec<(String, String)> {
        let now = amz_datetime(SystemTime::now());
        headers.push(("host".into(), host.into()));
        headers.push(("x-amz-date".into(), now.clone()));
        headers.push(("x-amz-content-sha256".into(), payload_hash.into()));
        if let Some(t) = &self.creds.session_token {
            headers.push(("x-amz-security-token".into(), t.clone()));
        }
        let auth = sigv4::authorization(&self.creds, &self.region, "s3", &now, method, uri, query, &headers, payload_hash);
        headers.push(("authorization".into(), auth));
        headers
    }

    /// オブジェクトを PUT する。`open` は試行ごとに本文の Reader を作り直す。
    /// `sha256_hex` は本文の SHA-256 で、S3 側で一致を検証させる。
    pub fn put(
        &self,
        key: &str,
        len: u64,
        sha256_hex: &str,
        open: &dyn Fn() -> io::Result<Box<dyn Read>>,
    ) -> Result<()> {
        if len > MAX_PUT {
            bail!("object too large for single PUT ({len} bytes); multipart upload is not implemented");
        }
        let (host, uri) = self.endpoint(key);
        let mut extra: Vec<(String, String)> = vec![("content-type".into(), "application/octet-stream".into())];
        match &self.sse {
            Sse::None => {}
            Sse::S3 => extra.push(("x-amz-server-side-encryption".into(), "AES256".into())),
            Sse::Kms(id) => {
                extra.push(("x-amz-server-side-encryption".into(), "aws:kms".into()));
                if let Some(id) = id {
                    extra.push(("x-amz-server-side-encryption-aws-kms-key-id".into(), id.clone()));
                }
            }
        }
        if let Some(sc) = &self.storage_class {
            extra.push(("x-amz-storage-class".into(), sc.clone()));
        }
        self.with_retry(key, false, &mut || {
            let headers = self.signed_headers("PUT", &host, &uri, "", sha256_hex, extra.clone());
            let mut body = open()?;
            http::send(&host, "PUT", &uri, &headers, Body::Reader(&mut *body, len), &mut io::sink())
        })?;
        Ok(())
    }

    /// オブジェクトを GET する。`make_sink` は試行ごとに書き込み先を作り直す (途中失敗の残骸を捨てるため)。
    /// 存在しなければ None。
    /// `version_id` を指定すると、その版を取る (バケットのバージョニングが必要)。None なら最新。
    pub fn get_version<W: Write>(
        &self,
        key: &str,
        version_id: Option<&str>,
        mut make_sink: impl FnMut() -> io::Result<W>,
    ) -> Result<Option<W>> {
        let (host, uri) = self.endpoint(key);
        let query = match version_id {
            Some(v) => canonical_query(&[("versionId", v)]),
            None => String::new(),
        };
        let target = if query.is_empty() { uri.clone() } else { format!("{uri}?{query}") };
        let mut out = None;
        let resp = self.with_retry(key, true, &mut || {
            let mut w = make_sink()?;
            let headers = self.signed_headers("GET", &host, &uri, &query, EMPTY_SHA256, Vec::new());
            let resp = http::send(&host, "GET", &target, &headers, Body::Empty, &mut w)?;
            w.flush()?;
            out = Some(w);
            Ok(resp)
        })?;
        if resp.status == 404 {
            return Ok(None);
        }
        Ok(out)
    }

    /// `key` ちょうどのオブジェクトの版の一覧 (古い順)。削除マーカーは含めない。
    pub fn list_versions(&self, key: &str) -> Result<Vec<ObjectVersion>> {
        let (host, uri) = self.bucket_endpoint();
        let mut out = Vec::new();
        let mut marker: Option<(String, String)> = None;
        loop {
            let mut params: Vec<(&str, &str)> = vec![("versions", ""), ("prefix", key), ("encoding-type", "url")];
            if let Some((k, v)) = &marker {
                params.push(("key-marker", k));
                params.push(("version-id-marker", v));
            }
            let query = canonical_query(&params);
            let target = format!("{uri}?{query}");
            let mut body = Vec::new();
            self.with_retry(key, false, &mut || {
                body.clear();
                let headers = self.signed_headers("GET", &host, &uri, &query, EMPTY_SHA256, Vec::new());
                http::send(&host, "GET", &target, &headers, Body::Empty, &mut body)
            })
            .map_err(|e| {
                if e.to_string().contains("AccessDenied") {
                    format!("{e} (listing versions needs s3:ListBucketVersions; see README)").into()
                } else {
                    e
                }
            })?;
            let xml = String::from_utf8_lossy(&body);
            for block in blocks(&xml, "Version") {
                // prefix 一致なので、別のキー (例: 名前が key で始まる別ファイル) を除く
                let Some(k) = tag(block, "Key").and_then(url_decode) else { continue };
                if k != key {
                    continue;
                }
                let (Some(version_id), Some(lm)) = (tag(block, "VersionId"), tag(block, "LastModified")) else {
                    bail!("unexpected ListObjectVersions response");
                };
                let Some(last_modified) = parse_s3_time(lm) else { bail!("cannot parse LastModified `{lm}`") };
                out.push(ObjectVersion {
                    version_id: version_id.to_string(),
                    last_modified,
                    size: tag(block, "Size").and_then(|s| s.parse().ok()).unwrap_or(0),
                    is_latest: tag(block, "IsLatest") == Some("true"),
                });
            }
            if tag(&xml, "IsTruncated") != Some("true") {
                break;
            }
            let next = (
                tag(&xml, "NextKeyMarker").and_then(url_decode),
                tag(&xml, "NextVersionIdMarker").map(str::to_string),
            );
            match next {
                (Some(k), Some(v)) => marker = Some((k, v)),
                _ => bail!("truncated version listing without markers"),
            }
        }
        out.sort_by_key(|v| (v.last_modified, v.is_latest));
        Ok(out)
    }

    fn with_retry(
        &self,
        key: &str,
        allow_404: bool,
        f: &mut dyn FnMut() -> io::Result<Response>,
    ) -> Result<Response> {
        let mut last_err = String::new();
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                sleep(Duration::from_secs(1 << attempt));
            }
            // 1 回の試行は接続 30 秒 + 読み書き 120 秒で必ず終わるので、試行の開始は「進んでいる」とみなす
            crate::watchdog::progress();
            match f() {
                Ok(r) if (200..300).contains(&r.status) || (allow_404 && r.status == 404) => return Ok(r),
                Ok(r) => {
                    let (code, msg) = parse_error(&r.error_body);
                    last_err = format!("S3 {} {code}: {msg} (key {key})", r.status);
                    let retryable = matches!(r.status, 429 | 500 | 502 | 503 | 504)
                        || code == "RequestTimeout"
                        || code == "SlowDown";
                    if !retryable {
                        bail!("{last_err}");
                    }
                }
                Err(e) => last_err = format!("network error: {e} (key {key})"),
            }
            eprintln!("  retrying after: {last_err}");
        }
        bail!("{last_err}")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ObjectVersion {
    pub version_id: String,
    /// UNIX 秒
    pub last_modified: i64,
    pub size: u64,
    pub is_latest: bool,
}

/// `at` (UNIX 秒) 以前で一番新しい版。
pub fn version_at(versions: &[ObjectVersion], at: i64) -> Option<&ObjectVersion> {
    versions.iter().filter(|v| v.last_modified <= at).max_by_key(|v| (v.last_modified, v.is_latest))
}

/// SigV4 の正規クエリ文字列 (キーで並べ、キーと値を URI エンコード)。そのまま URL にも使える。
fn canonical_query(params: &[(&str, &str)]) -> String {
    let mut ps: Vec<(String, String)> =
        params.iter().map(|(k, v)| (sigv4::uri_encode(k, true), sigv4::uri_encode(v, true))).collect();
    ps.sort();
    ps.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

/// `<name>...</name>` の中身をすべて (入れ子なしの単純な XML 前提)。
fn blocks<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    blocks(xml, name).into_iter().next()
}

/// encoding-type=url で返るキーを戻す (%XX と、念のため +)。
fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn parse_error(body: &[u8]) -> (String, String) {
    let s = String::from_utf8_lossy(body);
    let tag = |name: &str| -> String {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        s.find(&open)
            .and_then(|i| {
                let rest = &s[i + open.len()..];
                rest.find(&close).map(|j| rest[..j].to_string())
            })
            .unwrap_or_default()
    };
    (tag("Code"), tag("Message"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_is_sorted_and_encoded() {
        assert_eq!(
            canonical_query(&[("versions", ""), ("prefix", "p/files/a b+c"), ("encoding-type", "url")]),
            "encoding-type=url&prefix=p%2Ffiles%2Fa%20b%2Bc&versions="
        );
    }

    #[test]
    fn parses_version_listing() {
        let xml = "<ListVersionsResult><IsTruncated>false</IsTruncated>\
            <Version><Key>p/manifest</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest><LastModified>2026-12-05T03:15:22.000Z</LastModified><Size>10</Size></Version>\
            <DeleteMarker><Key>p/manifest</Key><VersionId>d1</VersionId></DeleteMarker>\
            <Version><Key>p/manifest</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest><LastModified>2026-12-04T00:00:00.000Z</LastModified><Size>9</Size></Version>\
            <Version><Key>p/manifest2</Key><VersionId>x</VersionId><IsLatest>true</IsLatest><LastModified>2026-12-05T00:00:00.000Z</LastModified></Version>\
            </ListVersionsResult>";
        let vs: Vec<_> = blocks(xml, "Version")
            .into_iter()
            .filter(|b| tag(b, "Key").and_then(url_decode).as_deref() == Some("p/manifest"))
            .map(|b| tag(b, "VersionId").unwrap())
            .collect();
        assert_eq!(vs, vec!["v2", "v1"]);
        assert_eq!(url_decode("p/files/a%20b%2Bc").unwrap(), "p/files/a b+c");
    }

    #[test]
    fn picks_version_at_time() {
        let v = |id: &str, t: i64, latest: bool| ObjectVersion { version_id: id.into(), last_modified: t, size: 0, is_latest: latest };
        let vs = vec![v("a", 100, false), v("b", 200, false), v("c", 300, true)];
        assert_eq!(version_at(&vs, 50), None);
        assert_eq!(version_at(&vs, 200).unwrap().version_id, "b");
        assert_eq!(version_at(&vs, 250).unwrap().version_id, "b");
        assert_eq!(version_at(&vs, 999).unwrap().version_id, "c");
    }

    #[test]
    fn error_xml() {
        let body = b"<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
        assert_eq!(parse_error(body), ("AccessDenied".into(), "Access Denied".into()));
    }
}
