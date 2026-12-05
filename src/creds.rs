//! AWS 認証情報: 環境変数、なければ ~/.aws/credentials の指定プロファイル。

use crate::bail;
use crate::sigv4::Credentials;
use crate::util::{home, Result};
use std::env;
use std::fs;
use std::path::PathBuf;

pub fn load(profile: &str) -> Result<Credentials> {
    if let (Ok(ak), Ok(sk)) = (env::var("AWS_ACCESS_KEY_ID"), env::var("AWS_SECRET_ACCESS_KEY")) {
        if !ak.is_empty() && !sk.is_empty() {
            return Ok(Credentials {
                access_key: ak,
                secret_key: sk,
                session_token: env::var("AWS_SESSION_TOKEN").ok().filter(|s| !s.is_empty()),
            });
        }
    }
    let profile = env::var("AWS_PROFILE").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| profile.to_string());
    let path = match env::var_os("AWS_SHARED_CREDENTIALS_FILE") {
        Some(p) => PathBuf::from(p),
        None => home()?.join(".aws/credentials"),
    };
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => bail!("no AWS credentials in environment and cannot read {}: {e}", path.display()),
    };
    let (mut ak, mut sk, mut tok) = (None, None, None);
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_section = name.trim() == profile;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().to_string();
            match k.trim() {
                "aws_access_key_id" => ak = Some(v),
                "aws_secret_access_key" => sk = Some(v),
                "aws_session_token" => tok = Some(v),
                _ => {}
            }
        }
    }
    match (ak, sk) {
        (Some(access_key), Some(secret_key)) => Ok(Credentials { access_key, secret_key, session_token: tok }),
        _ => bail!("profile [{profile}] in {} has no aws_access_key_id / aws_secret_access_key", path.display()),
    }
}
