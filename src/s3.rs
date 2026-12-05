//! S3 の PutObject / GetObject だけを持つクライアント。

use crate::bail;
use crate::http::{self, Body, Response};
use crate::sigv4::{self, Credentials};
use crate::util::{amz_datetime, Result};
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

    fn signed_headers(
        &self,
        method: &str,
        host: &str,
        uri: &str,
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
        let auth = sigv4::authorization(&self.creds, &self.region, "s3", &now, method, uri, "", &headers, payload_hash);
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
            let headers = self.signed_headers("PUT", &host, &uri, sha256_hex, extra.clone());
            let mut body = open()?;
            http::send(&host, "PUT", &uri, &headers, Body::Reader(&mut *body, len), &mut io::sink())
        })?;
        Ok(())
    }

    /// オブジェクトを GET する。`make_sink` は試行ごとに書き込み先を作り直す (途中失敗の残骸を捨てるため)。
    /// 存在しなければ None。
    pub fn get<W: Write>(&self, key: &str, mut make_sink: impl FnMut() -> io::Result<W>) -> Result<Option<W>> {
        let (host, uri) = self.endpoint(key);
        let mut out = None;
        let resp = self.with_retry(key, true, &mut || {
            let mut w = make_sink()?;
            let headers = self.signed_headers("GET", &host, &uri, EMPTY_SHA256, Vec::new());
            let resp = http::send(&host, "GET", &uri, &headers, Body::Empty, &mut w)?;
            w.flush()?;
            out = Some(w);
            Ok(resp)
        })?;
        if resp.status == 404 {
            return Ok(None);
        }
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
    fn error_xml() {
        let body = b"<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
        assert_eq!(parse_error(body), ("AccessDenied".into(), "Access Denied".into()));
    }
}
