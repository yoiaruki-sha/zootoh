//! クライアント側暗号化。
//!
//! 形式: `"ZTH1"` (4B) || nonce prefix (7B) || チャンク列
//! 各チャンクは平文 1 MiB を AES-256-GCM で暗号化したもの (+16B タグ)。最後のチャンクだけ短くてよい。
//! nonce は STREAM 構成 (prefix || 32bit カウンタ || 最終フラグ) で、`aead::stream` に任せる。
//! これでチャンクの並べ替え・削除・末尾切り詰めは復号時に検出される。
//! AAD にはヘッダーと S3 オブジェクトキーを入れ、別オブジェクトとの差し替えも検出する。
//!
//! 鍵: 32B のマスター鍵から HMAC-SHA256 で用途別に導出する。
//!   内容用 = HMAC(master, "zootoh/v1/content")
//!   名前用 = HMAC(master, "zootoh/v1/name")   … パスから S3 キー名を作る (ファイル名を隠す)

use crate::bail;
use crate::util::{hex, hmac_sha256, Result};
use aead::generic_array::GenericArray;
use aead::stream::{DecryptorBE32, EncryptorBE32};
use aead::{KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use std::io::{self, Read, Write};

pub const MAGIC: &[u8; 4] = b"ZTH1";
pub const CHUNK: usize = 1 << 20;
const TAG: usize = 16;
const NONCE_PREFIX: usize = 7;
const HEADER: usize = MAGIC.len() + NONCE_PREFIX;

pub struct Keys {
    pub content: [u8; 32],
    name: [u8; 32],
}

impl Keys {
    pub fn derive(master: &[u8; 32]) -> Keys {
        Keys {
            content: hmac_sha256(master, b"zootoh/v1/content"),
            name: hmac_sha256(master, b"zootoh/v1/name"),
        }
    }

    /// パスから決定的に作る不透明な ID。
    pub fn object_id(&self, path: &[u8]) -> String {
        hex(&hmac_sha256(&self.name, path))
    }
}

pub fn random_key() -> Result<[u8; 32]> {
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k)?;
    Ok(k)
}

/// 暗号化後のサイズ。
#[cfg(test)]
pub fn encrypted_len(plain: u64) -> u64 {
    let chunks = if plain == 0 { 1 } else { plain.div_ceil(CHUNK as u64) };
    HEADER as u64 + plain + chunks * TAG as u64
}

fn read_full(r: &mut dyn Read, buf: &mut Vec<u8>) -> io::Result<()> {
    buf.clear();
    r.take(CHUNK as u64).read_to_end(buf)?;
    Ok(())
}

/// `ctx` は AAD に入れる文脈 (S3 オブジェクトキー)。
pub fn encrypt_stream(key: &[u8; 32], ctx: &[u8], r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let mut nonce = [0u8; NONCE_PREFIX];
    getrandom::getrandom(&mut nonce)?;
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&nonce);
    w.write_all(&header)?;
    let aad = [header.as_slice(), ctx].concat();

    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let mut enc = EncryptorBE32::from_aead(cipher, GenericArray::from_slice(&nonce));
    let (mut cur, mut next) = (Vec::with_capacity(CHUNK), Vec::with_capacity(CHUNK));
    read_full(r, &mut cur)?;
    loop {
        if cur.len() == CHUNK {
            read_full(r, &mut next)?;
            if !next.is_empty() {
                let ct = enc.encrypt_next(Payload { msg: &cur, aad: &aad }).map_err(|_| "encryption failed")?;
                w.write_all(&ct)?;
                std::mem::swap(&mut cur, &mut next);
                continue;
            }
        }
        let ct = enc.encrypt_last(Payload { msg: &cur, aad: &aad }).map_err(|_| "encryption failed")?;
        w.write_all(&ct)?;
        return Ok(());
    }
}

/// `total_len` は暗号文全体の長さ (最終チャンクの位置を知るため)。
pub fn decrypt_stream(
    key: &[u8; 32],
    ctx: &[u8],
    r: &mut dyn Read,
    total_len: u64,
    w: &mut dyn Write,
) -> Result<()> {
    if total_len < (HEADER + TAG) as u64 {
        bail!("encrypted object too short");
    }
    let mut header = [0u8; HEADER];
    r.read_exact(&mut header)?;
    if &header[..4] != MAGIC {
        bail!("not a zootoh encrypted object");
    }
    let aad = [header.as_slice(), ctx].concat();
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let mut dec = DecryptorBE32::from_aead(cipher, GenericArray::from_slice(&header[4..]));

    let full = (CHUNK + TAG) as u64;
    let mut remaining = total_len - HEADER as u64;
    let mut buf = vec![0u8; CHUNK + TAG];
    while remaining > full {
        r.read_exact(&mut buf)?;
        let pt = dec
            .decrypt_next(Payload { msg: &buf, aad: &aad })
            .map_err(|_| "decryption failed: wrong key or corrupted/tampered data")?;
        w.write_all(&pt)?;
        remaining -= full;
    }
    let n = remaining as usize;
    if n < TAG {
        bail!("encrypted object truncated");
    }
    r.read_exact(&mut buf[..n])?;
    let pt = dec
        .decrypt_last(Payload { msg: &buf[..n], aad: &aad })
        .map_err(|_| "decryption failed: wrong key or corrupted/tampered data")?;
    w.write_all(&pt)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(len: usize) {
        let key = random_key().unwrap();
        let plain: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let mut ct = Vec::new();
        encrypt_stream(&key, b"obj", &mut &plain[..], &mut ct).unwrap();
        assert_eq!(ct.len() as u64, encrypted_len(len as u64), "len {len}");
        let mut out = Vec::new();
        decrypt_stream(&key, b"obj", &mut &ct[..], ct.len() as u64, &mut out).unwrap();
        assert_eq!(out, plain, "len {len}");
    }

    #[test]
    fn roundtrips() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 7] {
            roundtrip(len);
        }
    }

    fn encrypt(len: usize) -> ([u8; 32], Vec<u8>) {
        let key = random_key().unwrap();
        let plain = vec![7u8; len];
        let mut ct = Vec::new();
        encrypt_stream(&key, b"obj", &mut &plain[..], &mut ct).unwrap();
        (key, ct)
    }

    fn decrypts(key: &[u8; 32], ctx: &[u8], ct: &[u8]) -> bool {
        decrypt_stream(key, ctx, &mut &ct[..], ct.len() as u64, &mut Vec::new()).is_ok()
    }

    #[test]
    fn detects_tampering() {
        let (key, mut ct) = encrypt(100);
        ct[20] ^= 1;
        assert!(!decrypts(&key, b"obj", &ct));
    }

    #[test]
    fn detects_wrong_context() {
        let (key, ct) = encrypt(100);
        assert!(!decrypts(&key, b"other", &ct));
    }

    #[test]
    fn detects_wrong_key() {
        let (_, ct) = encrypt(100);
        assert!(!decrypts(&random_key().unwrap(), b"obj", &ct));
    }

    #[test]
    fn detects_dropped_last_chunk() {
        let (key, ct) = encrypt(2 * CHUNK + 10);
        let cut = HEADER + 2 * (CHUNK + TAG);
        assert!(!decrypts(&key, b"obj", &ct[..cut]));
    }

    #[test]
    fn object_ids_are_stable_and_distinct() {
        let k = Keys::derive(&[1u8; 32]);
        assert_eq!(k.object_id(b"/a"), k.object_id(b"/a"));
        assert_ne!(k.object_id(b"/a"), k.object_id(b"/b"));
        assert_ne!(Keys::derive(&[2u8; 32]).object_id(b"/a"), k.object_id(b"/a"));
    }
}
