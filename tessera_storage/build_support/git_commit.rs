//! Git paths for the build script that records `sdk_commit`.
//!
//! Cargo runs `build.rs` with the package directory as its working
//! directory. `.git` lives at the repository root, so a literal
//! `.git/HEAD` next to this package does not exist and a reused `target/`
//! can keep a stale commit.

use std::path::Path;
use std::process::Command;

/// `HEAD` file body `ref: refs/heads/...` yields that ref. A detached
/// commit does not.
pub fn symbolic_ref(head_body: &str) -> Option<&str> {
    let rest = head_body.trim().strip_prefix("ref:")?.trim();
    if rest.is_empty() { None } else { Some(rest) }
}

/// Paths Cargo should rebuild on: the `HEAD` file, plus the loose ref it
/// points at, or `packed-refs` when that ref is packed.
pub fn rerun_paths() -> Option<Vec<String>> {
    let head_path = git_line(&["rev-parse", "--git-path", "HEAD"])?;
    let mut paths = vec![head_path.clone()];
    let Ok(body) = std::fs::read_to_string(&head_path) else {
        return Some(paths);
    };
    let Some(git_ref) = symbolic_ref(&body) else {
        return Some(paths);
    };
    let Some(ref_path) = git_line(&["rev-parse", "--git-path", git_ref]) else {
        return Some(paths);
    };
    if Path::new(&ref_path).is_file() {
        paths.push(ref_path);
    } else if let Some(packed) = git_line(&["rev-parse", "--git-path", "packed-refs"]) {
        paths.push(packed);
    }
    Some(paths)
}

/// Current commit, when git can print one. Empty or non-hex output is
/// treated as unavailable.
pub fn head_commit() -> Option<String> {
    let commit = git_line(&["rev-parse", "HEAD"])?;
    if commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(commit)
    } else {
        None
    }
}

fn git_line(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbolic_ref_reads_a_branch_and_ignores_a_detached_commit() {
        assert_eq!(
            symbolic_ref("ref: refs/heads/tessera\n"),
            Some("refs/heads/tessera")
        );
        assert_eq!(symbolic_ref("ref:   "), None);
        assert_eq!(
            symbolic_ref("0123456789abcdef0123456789abcdef01234567"),
            None
        );
    }

    #[test]
    fn git_available_paths_exist_and_track_head() {
        let paths = rerun_paths();
        let commit = head_commit();
        if paths.is_none() && commit.is_none() {
            // Git is not available. The report omits sdk_commit.
            return;
        }
        let paths = paths.expect("git resolved HEAD");
        let commit = commit.expect("git printed HEAD");
        assert_eq!(commit.len(), 40, "{commit}");
        assert!(
            paths.iter().any(|path| {
                Path::new(path).file_name().and_then(|name| name.to_str()) == Some("HEAD")
            }),
            "missing HEAD among {paths:?}"
        );
        for path in &paths {
            assert!(
                Path::new(path).exists(),
                "{path} is not visible from {:?}",
                std::env::current_dir().ok()
            );
        }
        let head = paths
            .iter()
            .find(|path| Path::new(path).file_name().and_then(|name| name.to_str()) == Some("HEAD"))
            .expect("HEAD");
        let body = std::fs::read_to_string(head).unwrap();
        if symbolic_ref(&body).is_some() {
            assert!(
                paths.len() >= 2,
                "a branch HEAD must also watch its ref file or packed-refs, got {paths:?}"
            );
        }
    }
}
