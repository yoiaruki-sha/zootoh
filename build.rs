//! ビルドしたソースの git コミットを埋め込み、`zootoh --version` で出せるようにする。
//! git が無い / リポジトリ外からのビルドでは "unknown" になる。

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}

fn main() {
    let commit = git(&["rev-parse", "--short=7", "HEAD"]);
    let date = git(&["log", "-1", "--format=%cd", "--date=short"]);
    // 追跡しているファイルにコミットしていない変更があるか
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some_and(|s| !s.is_empty());

    let info = match (commit, date) {
        (Some(c), Some(d)) => format!("{c}{} {d}", if dirty { "-dirty" } else { "" }),
        _ => "unknown".to_string(),
    };
    println!("cargo:rustc-env=ZOOTOH_GIT_INFO={info}");

    // コミット・チェックアウト・ステージ・ソース変更のたびに取り直す
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/logs/HEAD");
    println!("cargo:rerun-if-changed=.git/index");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=README.md");
}
