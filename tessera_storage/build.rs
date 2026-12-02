#[path = "build_support/git_commit.rs"]
mod git_commit;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Paths come from `git rev-parse --git-path`, so they resolve when .git
    // is at the repository root rather than beside this package. If git
    // cannot answer, sdk_commit is left unset and the report omits it.
    if let Some(paths) = git_commit::rerun_paths() {
        for path in paths {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    if let Some(commit) = git_commit::head_commit() {
        println!("cargo:rustc-env=TESSERA_SDK_GIT_COMMIT={commit}");
    }
}
