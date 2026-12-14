use std::env;
use std::path::{Path, PathBuf};

fn platform_dir() -> &'static str {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    match (target_os.as_str(), target_arch.as_str()) {
        ("macos", "aarch64") => "macos-arm64",
        ("macos", "x86_64") => "macos-x86_64",
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("windows", "x86_64") => "windows-x86_64",
        ("windows", "aarch64") => "windows-aarch64",
        (os, arch) => panic!(
            "Unsupported target for crane-mock v0.3.0 static library: os={os}, arch={arch}. \
             Supported targets: macos-arm64, macos-x86_64, linux-x86_64, linux-aarch64, \
             windows-x86_64, windows-aarch64."
        ),
    }
}

fn find_lib_in_dir(dir: &Path, platform: &str) -> Option<(PathBuf, Option<PathBuf>)> {
    let candidates = [
        dir.join("native").join(platform),
        dir.join(platform),
        dir.to_path_buf(),
    ];
    for lib_dir in candidates {
        let lib_path = lib_dir.join("libcrane_mock.a");
        if lib_path.is_file() {
            let header = dir.join("include").join("crane_mock.h");
            let header_opt = header.is_file().then_some(header);
            return Some((lib_dir, header_opt));
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-env-changed=FYRE_CRANE_MOCK_DIR");
    println!("cargo:rerun-if-changed=build.rs");

    let platform = platform_dir();
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"));

    // 1. Explicit override via FYRE_CRANE_MOCK_DIR
    if let Ok(explicit_dir) = env::var("FYRE_CRANE_MOCK_DIR")
        && !explicit_dir.trim().is_empty()
    {
        let root = PathBuf::from(&explicit_dir);
        if let Some((lib_dir, header)) = find_lib_in_dir(&root, platform) {
            emit_link(&lib_dir, header.as_deref());
            return;
        }
        panic!(
            "FYRE_CRANE_MOCK_DIR is set to '{}', but libcrane_mock.a for '{platform}' was not found under it.",
            root.display()
        );
    }

    // 2. Crate-local vendored third_party/crane-mock/native/<target>
    let crate_vendor = manifest_dir.join("third_party").join("crane-mock");
    if let Some((lib_dir, header)) = find_lib_in_dir(&crate_vendor, platform) {
        emit_link(&lib_dir, header.as_deref());
        return;
    }

    // 3. Workspace ancestor third_party/crane-mock/native/<target>
    let mut cursor = manifest_dir.parent();
    while let Some(ancestor) = cursor {
        let candidate = ancestor.join("third_party").join("crane-mock");
        if let Some((lib_dir, header)) = find_lib_in_dir(&candidate, platform) {
            emit_link(&lib_dir, header.as_deref());
            return;
        }
        cursor = ancestor.parent();
    }

    panic!(
        "Missing libcrane_mock.a for target '{platform}'. \
         Run `./scripts/sync-crane-mock.sh` or set FYRE_CRANE_MOCK_DIR to a directory containing \
         native/{platform}/libcrane_mock.a."
    );
}

fn emit_link(lib_dir: &Path, header: Option<&Path>) {
    let lib_path = lib_dir.join("libcrane_mock.a");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=crane_mock");
    println!("cargo:rerun-if-changed={}", lib_path.display());
    if let Some(h) = header {
        println!("cargo:rerun-if-changed={}", h.display());
    }
}
