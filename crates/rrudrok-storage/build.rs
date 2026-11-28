use sha2::{Digest, Sha256};
use std::{fs, path::Path};

fn main() {
    // Source identity is independent of checkout path, timestamps and Git line endings.
    let source = Path::new("src");
    println!("cargo:rerun-if-changed=src");
    let mut paths: Vec<_> = fs::read_dir(source)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("attack")
                && p.file_name().unwrap() != "attack_storage.rs"
        })
        .collect();
    paths.sort();
    let mut hash = Sha256::new();
    for path in paths {
        hash.update(path.file_name().unwrap().to_str().unwrap().as_bytes());
        hash.update([0]);
        hash.update(fs::read_to_string(path).unwrap().replace("\r\n", "\n"));
        hash.update([0]);
    }
    println!(
        "cargo:rustc-env=RRUDROK_ATTACK_RULE_SHA256={:x}",
        hash.finalize()
    );
}
