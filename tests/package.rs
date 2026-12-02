//! The signing secret never leaves a trusted server: the crate has no way to
//! print or log, forbids unsafe code, and depends only on the signing crates,
//! the client and, behind the `http-publish` feature, the HTTP client and
//! `serde_json` (AUTH-05).

use std::fs;
use std::path::{Path, PathBuf};

fn source_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();

    for entry in fs::read_dir(directory).unwrap().flatten() {
        let path = entry.path();

        // The unit tests are not part of the built crate.
        if path.is_dir() && path.file_name().is_some_and(|name| name != "tests") {
            files.extend(source_files(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }

    files
} // end fn source_files

#[test]
fn the_crate_neither_prints_nor_logs() {
    let forbidden = [
        "print!",
        "println!",
        "eprint!",
        "eprintln!",
        "dbg!",
        "stdout",
        "stderr",
        "log::",
        "tracing::",
        "info!",
        "warn!",
        "error!",
        "debug!",
        "trace!",
    ];

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = source_files(&root.join("src"));
    let library = fs::read_to_string(root.join("src/lib.rs")).unwrap();

    assert!(library.contains("#![forbid(unsafe_code)]"));

    assert!(files.len() >= 6, "found {} source files", files.len());

    for path in files {
        let source = fs::read_to_string(&path).unwrap();

        for word in forbidden {
            let uses = source
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .any(|line| line.contains(word));

            assert!(!uses, "{} uses {word}", path.display());
        }
    }
} // end fn the_crate_neither_prints_nor_logs

#[test]
fn the_runtime_dependencies_are_pinned() {
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();

    let section = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap();

    let dependencies: Vec<(&str, &str)> = section
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, rest)| (name.trim(), rest)))
        .collect();

    let names: Vec<&str> = dependencies.iter().map(|(name, _)| *name).collect();

    assert_eq!(
        names,
        [
            "base64",
            "hmac",
            "reqwest",
            "serde_json",
            "sha2",
            "useceleris-client"
        ]
    );

    // Only the http-publish feature, which is off by default, brings reqwest and
    // serde_json.
    let optional: Vec<&str> = dependencies
        .iter()
        .filter(|(_, rest)| rest.contains("optional = true"))
        .map(|(name, _)| *name)
        .collect();

    assert_eq!(optional, ["reqwest", "serde_json"]);
    assert!(manifest.contains("http-publish = [\"dep:reqwest\", \"dep:serde_json\"]"));
    assert!(!manifest.contains("default = ["));
} // end fn the_runtime_dependencies_are_pinned
