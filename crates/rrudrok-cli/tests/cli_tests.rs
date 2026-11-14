use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rrudrok")
}

#[test]
fn cli_help_commands_work_and_read_memory_exposes_length_alias() {
    for args in [
        &["--help"][..],
        &["analyze", "--help"][..],
        &["show", "--help"][..],
        &["inspect", "--help"][..],
        &["read-memory", "--help"][..],
    ] {
        let out = Command::new(bin()).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "command {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let rm_help = Command::new(bin())
        .args(["read-memory", "--help"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&rm_help.stdout);
    assert!(text.contains("--size"));
    assert!(text.contains("--length"));

    let show_help = Command::new(bin())
        .args(["show", "--help"])
        .output()
        .unwrap();
    let show_text = String::from_utf8_lossy(&show_help.stdout);
    assert!(show_text.contains("between"));
    assert!(show_text.contains("goroutines"));
    assert!(show_text.contains("timeline"));
    assert!(show_text.contains("cases"));

    let analyze_help = Command::new(bin())
        .args(["analyze", "--help"])
        .output()
        .unwrap();
    let analyze_text = String::from_utf8_lossy(&analyze_help.stdout);
    assert!(analyze_text.contains("--daemon-core"));

    for args in [
        &["show", "cases", "--help"][..],
        &["show", "pod", "--help"][..],
    ] {
        let out = Command::new(bin()).args(args).output().unwrap();
        assert!(out.status.success(), "{:?} failed", args);
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains("--section"));
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn collect_src_rs_files(crates_dir: &Path, out: &mut Vec<PathBuf>) {
    for crate_entry in fs::read_dir(crates_dir).unwrap() {
        let src_dir = crate_entry.unwrap().path().join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, out);
        }
    }
}

#[test]
fn workspace_sources_use_neutral_forensic_terminology() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir.parent().unwrap();
    let mut rs_files = Vec::new();
    collect_src_rs_files(crates_dir, &mut rs_files);
    assert!(!rs_files.is_empty());

    let banned = ["ATTACK PATH", "COMPROMISED", "DECOY"];
    for path in rs_files {
        let body = fs::read_to_string(&path).unwrap();
        for term in banned {
            assert!(
                !body.contains(term),
                "prohibited verdict label '{}' found in {}",
                term,
                path.display()
            );
        }
    }
}

#[test]
fn show_help_lists_v030_semantic_subcommands() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rrudrok"))
        .args(["show", "--help"])
        .output()
        .expect("run rrudrok show --help");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for sub in ["chains", "secrets", "sessions", "drift", "--all"] {
        assert!(
            text.contains(sub),
            "expected `{sub}` in `rrudrok show --help`, got:\n{text}"
        );
    }
}
