//! 最小限の HTTPS/1.1 クライアント。1 リクエスト 1 接続 (Connection: close)。
//! TLS は rustls、ルート証明書は Mozilla のもの (webpki-roots) を使う。

use crate::watchdog::Progress;
use rustls::pki_types::ServerName;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const MAX_ERROR_BODY: u64 = 64 * 1024;
const MAX_HEADER_LINE: usize = 16 * 1024;

fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("rustls default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

pub enum Body<'a> {
    Empty,
    Reader(&'a mut dyn Read, u64),
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// 2xx 以外のときの本文 (先頭 64 KiB まで)。
    pub error_body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// `headers` には host を含め、送るヘッダーをすべて渡す。content-length と connection はここで付ける。
/// 2xx のときだけ本文を `sink` に書く。
pub fn send(
    host: &str,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: Body,
    sink: &mut dyn Write,
) -> io::Result<Response> {
    let addr = (host, 443)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {host}")))?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(30))?;
    tcp.set_read_timeout(Some(Duration::from_secs(120)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(120)))?;
    tcp.set_nodelay(true)?;

    let name = ServerName::try_from(host.to_string()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let conn = rustls::ClientConnection::new(tls_config(), name).map_err(io::Error::other)?;
    // ソケットの読み書きのたびに進捗を知らせる (送受信が続いている限り見張りに止められない)
    let tls = Progress(rustls::StreamOwned::new(conn, tcp));

    let mut w = BufWriter::with_capacity(64 * 1024, tls);
    write!(w, "{method} {target} HTTP/1.1\r\n")?;
    for (k, v) in headers {
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid header"));
        }
        write!(w, "{k}: {v}\r\n")?;
    }
    match &body {
        Body::Reader(_, n) => write!(w, "content-length: {n}\r\n")?,
        Body::Empty if method == "PUT" || method == "POST" => write!(w, "content-length: 0\r\n")?,
        Body::Empty => {}
    }
    write!(w, "connection: close\r\n\r\n")?;
    if let Body::Reader(r, n) = body {
        let copied = io::copy(&mut r.take(n), &mut w)?;
        if copied != n {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request body shorter than declared"));
        }
    }
    w.flush()?;
    let tls = w.into_inner().map_err(|e| e.into_error())?;
    let mut r = BufReader::with_capacity(64 * 1024, tls);

    // ステータス行とヘッダー (100 Continue は読み飛ばす)
    let (status, headers) = loop {
        let line = read_line(&mut r)?;
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| bad(format!("bad status line: {line:?}")))?;
        let mut hs = Vec::new();
        loop {
            let l = read_line(&mut r)?;
            if l.is_empty() {
                break;
            }
            let (k, v) = l.split_once(':').ok_or_else(|| bad("bad header line"))?;
            hs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
        if status != 100 {
            break (status, hs);
        }
    };
    let mut resp = Response { status, headers, error_body: Vec::new() };
    let chunked = resp.header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    let content_length = match resp.header("content-length") {
        Some(v) => Some(v.parse::<u64>().map_err(|_| bad("bad content-length"))?),
        None => None,
    };

    let ok = (200..300).contains(&status);
    let mut error_body = Vec::new();
    let mut err_sink = Limited(&mut error_body);
    let out: &mut dyn Write = if ok { sink } else { &mut err_sink };

    if method == "HEAD" || status == 204 || status == 304 {
        // 本文なし
    } else if chunked {
        loop {
            let line = read_line(&mut r)?;
            let size_str = line.split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(size_str, 16).map_err(|_| bad("bad chunk size"))?;
            if size == 0 {
                while !read_line(&mut r)?.is_empty() {}
                break;
            }
            if io::copy(&mut (&mut r).take(size), out)? != size {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated chunk"));
            }
            if !read_line(&mut r)?.is_empty() {
                return Err(bad("missing CRLF after chunk"));
            }
        }
    } else if let Some(len) = content_length {
        if io::copy(&mut (&mut r).take(len), out)? != len {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated response body"));
        }
    } else {
        match io::copy(&mut r, out) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
            Err(e) => return Err(e),
        }
    }
    resp.error_body = error_body;
    Ok(resp)
}

fn read_line(r: &mut impl BufRead) -> io::Result<String> {
    let mut buf = Vec::new();
    let n = r.take(MAX_HEADER_LINE as u64).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed"));
    }
    if buf.last() != Some(&b'\n') {
        return Err(bad("header line too long"));
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| bad("non-UTF-8 header"))
}

/// エラー本文を上限付きで溜める Writer。上限を超えた分は捨てる。
struct Limited<'a>(&'a mut Vec<u8>);

impl Write for Limited<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = (MAX_ERROR_BODY as usize).saturating_sub(self.0.len());
        self.0.extend_from_slice(&buf[..buf.len().min(room)]);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 実ネットワークに出る (認証なしの GET で S3 のエラー XML が返ることを確かめる)。
    /// `cargo test -- --ignored` で実行。
    #[test]
    #[ignore]
    fn real_s3_tls_roundtrip() {
        let host = "s3.ap-northeast-1.amazonaws.com";
        let headers = vec![("host".to_string(), host.to_string())];
        let resp = send(host, "GET", "/zootoh-nonexistent-bucket-test/x", &headers, Body::Empty, &mut io::sink()).unwrap();
        assert!(resp.status >= 400, "status {}", resp.status);
        assert!(String::from_utf8_lossy(&resp.error_body).contains("<Code>"), "{:?}", String::from_utf8_lossy(&resp.error_body));
    }
}
