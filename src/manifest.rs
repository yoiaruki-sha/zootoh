//! マニフェスト: ローカルパス → S3 オブジェクトの対応表。
//! 1 行 1 エントリのタブ区切り。パスとオブジェクトキーは hex で持つ (タブや改行を含みうるため)。
//! S3 にも置き (client_encryption 時は暗号化)、リストアはこれを元に行う。
//! 9 列目 (圧縮) は後から足したもので、8 列の行は圧縮なしとして読む。

use crate::bail;
use crate::util::{hex, unhex, Result};
use std::collections::BTreeMap;

const MAGIC: &str = "ZTHM1";

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub size: u64,
    pub mtime_s: i64,
    pub mtime_ns: i64,
    /// 平文の SHA-256
    pub sha256: String,
    pub object_key: String,
    pub encrypted: bool,
    /// gzip してから (暗号化して) 送った。size と sha256 は圧縮前の中身のもの
    pub compressed: bool,
    /// 最後のバックアップ時にローカルに無かった
    pub gone: bool,
}

#[derive(Default, Debug, PartialEq)]
pub struct Manifest {
    /// キーはパスの生バイト列
    pub entries: BTreeMap<Vec<u8>, Entry>,
}

impl Manifest {
    pub fn serialize(&self) -> Vec<u8> {
        let mut s = String::from(MAGIC);
        s.push('\n');
        for (path, e) in &self.entries {
            s.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                hex(path),
                e.size,
                e.mtime_s,
                e.mtime_ns,
                e.sha256,
                hex(e.object_key.as_bytes()),
                e.encrypted as u8,
                e.gone as u8,
                e.compressed as u8,
            ));
        }
        s.into_bytes()
    }

    pub fn parse(data: &[u8]) -> Result<Manifest> {
        let Ok(text) = std::str::from_utf8(data) else { bail!("manifest is not UTF-8") };
        let mut lines = text.lines();
        if lines.next() != Some(MAGIC) {
            bail!("not a zootoh manifest");
        }
        let mut m = Manifest::default();
        for (i, line) in lines.enumerate() {
            let f: Vec<&str> = line.split('\t').collect();
            let bad = || format!("manifest line {} is malformed", i + 2);
            if f.len() != 8 && f.len() != 9 {
                return Err(bad().into());
            }
            let flag = |s: &str| match s {
                "0" => Ok(false),
                "1" => Ok(true),
                _ => Err(bad()),
            };
            let path = unhex(f[0]).ok_or_else(bad)?;
            let object_key = unhex(f[5]).and_then(|b| String::from_utf8(b).ok()).ok_or_else(bad)?;
            if f[4].len() != 64 || unhex(f[4]).is_none() {
                return Err(bad().into());
            }
            let e = Entry {
                size: f[1].parse().map_err(|_| bad())?,
                mtime_s: f[2].parse().map_err(|_| bad())?,
                mtime_ns: f[3].parse().map_err(|_| bad())?,
                sha256: f[4].to_string(),
                object_key,
                encrypted: flag(f[6])?,
                gone: flag(f[7])?,
                compressed: match f.get(8) {
                    Some(c) => flag(c)?,
                    None => false,
                },
            };
            m.entries.insert(path, e);
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut m = Manifest::default();
        m.entries.insert(
            b"/Users/x/a\tb\nc".to_vec(),
            Entry {
                size: 12,
                mtime_s: -5,
                mtime_ns: 999,
                sha256: "ab".repeat(32),
                object_key: "p/files/a\tb".into(),
                encrypted: true,
                compressed: true,
                gone: false,
            },
        );
        assert_eq!(Manifest::parse(&m.serialize()).unwrap(), m);
    }

    #[test]
    fn reads_old_eight_column_rows() {
        let line = format!("ZTHM1\n{}\t1\t2\t3\t{}\t{}\t0\t1\n", hex(b"/a"), "cd".repeat(32), hex(b"k"));
        let m = Manifest::parse(line.as_bytes()).unwrap();
        let e = &m.entries[&b"/a".to_vec()];
        assert!(!e.compressed && e.gone && !e.encrypted);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Manifest::parse(b"nope\n").is_err());
        assert!(Manifest::parse(b"ZTHM1\nx\t1\n").is_err());
    }
}
