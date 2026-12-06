//! Links libghostty-vt into `sandbox` on Linux, where a terminal session of `umpio ui` keeps its
//! screen (`src/vt.rs`): from `LIBGHOSTTY_VT_DIR`, or `target/libghostty-vt`, which
//! `just libghostty` fills (`libghostty.sh`).

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=LIBGHOSTTY_VT_DIR");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let dir = std::env::var_os("LIBGHOSTTY_VT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let manifest = std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default();
            PathBuf::from(manifest).join("../target/libghostty-vt")
        });
    let lib = dir.join("lib");
    let archive = lib.join("libghostty-vt.a");
    assert!(
        archive.is_file(),
        "no libghostty-vt in {}: `just libghostty` builds it (or set LIBGHOSTTY_VT_DIR)",
        dir.display()
    );
    println!("cargo:rerun-if-changed={}", archive.display());
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=ghostty-vt");
}
