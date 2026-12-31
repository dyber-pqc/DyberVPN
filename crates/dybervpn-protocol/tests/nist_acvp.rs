//! NIST ACVP known-answer tests for ML-KEM-768 and ML-DSA-65.
//!
//! Fetch the official vectors first (pinned commit, SHA-256 checked):
//!
//! ```text
//! scripts/fetch-acvp-vectors.sh            # -> target/acvp-vectors/
//! cargo test -p dybervpn-protocol --test nist_acvp -- --nocapture
//! ```
//!
//! Without the vectors the test is skipped, unless `DYBERVPN_ACVP_REQUIRED=1`
//! (set in CI), in which case it fails. `DYBERVPN_ACVP_DIR` overrides the
//! directory.

use std::path::PathBuf;

use dybervpn_protocol::{acvp, select_backend};

fn vector_dir() -> PathBuf {
    std::env::var_os("DYBERVPN_ACVP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/acvp-vectors")
        })
}

#[test]
fn nist_acvp_vectors() {
    let dir = vector_dir();
    let required = std::env::var("DYBERVPN_ACVP_REQUIRED").as_deref() == Ok("1");
    if !dir.is_dir() {
        assert!(
            !required,
            "DYBERVPN_ACVP_REQUIRED=1 but {} does not exist; run scripts/fetch-acvp-vectors.sh",
            dir.display()
        );
        eprintln!(
            "skipping: no NIST ACVP vectors in {} (run scripts/fetch-acvp-vectors.sh)",
            dir.display()
        );
        return;
    }

    let backend = select_backend();
    let report = acvp::run_dir(&dir, backend.as_ref());

    for g in &report.groups {
        let status = match (&g.skip_reason, g.failed) {
            (Some(reason), _) => format!("skipped ({reason})"),
            (None, 0) => "ok".to_string(),
            (None, n) => format!("{n} FAILED"),
        };
        eprintln!(
            "{:<28} tg {:>2}  {:<48} pass {:>3}  via backend {:>3}  {}",
            g.file, g.tg_id, g.description, g.passed, g.via_backend, status
        );
        for f in &g.failures {
            eprintln!("    tc {}: {}", f.tc_id, f.detail);
        }
    }
    eprintln!(
        "total: {} passed, {} failed, {} skipped, {} also through the DyberVPN backend",
        report.passed(),
        report.failed(),
        report.skipped(),
        report.via_backend()
    );

    assert!(
        report.missing_files.is_empty(),
        "missing ACVP files: {:?}",
        report.missing_files
    );
    assert_eq!(report.failed(), 0, "NIST ACVP cases failed");
    // Guard against a format change that would silently skip a whole file.
    for file in acvp::ACVP_FILES {
        assert!(
            report.groups.iter().any(|g| g.file == file && g.passed > 0),
            "{file}: no test case ran"
        );
    }
}

/// The known-answer vectors compiled into the binary for the startup
/// self-test (`kat/cast-vectors.json`) must be copies of NIST test cases.
/// Each entry names its ACVP file and `tcId`; every value it carries is
/// compared with that test case (fields ending in `_sha256` against the
/// SHA-256 of the NIST value).
#[test]
fn embedded_self_test_vectors_are_nist_test_cases() {
    use sha2::{Digest, Sha256};

    let dir = vector_dir();
    let required = std::env::var("DYBERVPN_ACVP_REQUIRED").as_deref() == Ok("1");
    if !dir.is_dir() {
        assert!(
            !required,
            "DYBERVPN_ACVP_REQUIRED=1 but {} is missing",
            dir.display()
        );
        eprintln!("skipping: no NIST ACVP vectors in {}", dir.display());
        return;
    }

    let embedded: serde_json::Value =
        serde_json::from_str(include_str!("../kat/cast-vectors.json"))
            .expect("cast-vectors.json parses");
    let mut checked = 0;
    for (name, entry) in embedded.as_object().unwrap() {
        if name.starts_with('_') {
            continue;
        }
        let file = entry["file"].as_str().unwrap();
        let tc_id = entry["tcId"].as_u64().unwrap();
        let path = dir.join(format!("{file}.json"));
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let (group, case) = doc["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|g| {
                g["tests"]
                    .as_array()?
                    .iter()
                    .find(|t| t["tcId"].as_u64() == Some(tc_id))
                    .map(|t| (g, t))
            })
            .unwrap_or_else(|| panic!("{name}: tcId {tc_id} not in {file}"));
        let nist = |key: &str| -> String {
            case.get(key)
                .or_else(|| group.get(key))
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("{name}: NIST tc {tc_id} has no {key}"))
                .to_ascii_lowercase()
        };
        for (key, value) in entry.as_object().unwrap() {
            if matches!(key.as_str(), "file" | "tcId" | "interface") {
                continue;
            }
            let ours = value.as_str().unwrap().to_ascii_lowercase();
            if let Some(field) = key.strip_suffix("_sha256") {
                let digest = hex::encode(Sha256::digest(hex::decode(nist(field)).unwrap()));
                assert_eq!(ours, digest, "{name}.{key} differs from NIST tc {tc_id}");
            } else {
                assert_eq!(ours, nist(key), "{name}.{key} differs from NIST tc {tc_id}");
            }
            checked += 1;
        }
    }
    eprintln!("{checked} embedded self-test values match the NIST ACVP files");
    assert!(checked >= 30, "only {checked} embedded values checked");
}
