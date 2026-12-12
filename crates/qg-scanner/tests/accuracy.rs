use qg_scanner::{ScanTarget, ScannerOptions, scan_files};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("fixtures")
}

fn collect_files(root: &Path, relative: &str, output: &mut Vec<ScanTarget>) {
    let path = root.join(relative);
    let Ok(entries) = std::fs::read_dir(&path) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let child = format!("{relative}/{name}");
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            collect_files(root, &child, output);
        } else if file_type.is_file() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            output.push(ScanTarget {
                absolute: entry.path(),
                relative: child,
                size: metadata.len(),
            });
        }
    }
}

#[test]
fn measured_accuracy_on_labeled_fixture_corpus() {
    let root = fixture_root();
    let labels: Value = serde_json::from_str(include_str!("labels.json")).unwrap();
    let labels = labels["files"].as_object().expect("files labels");
    let mut targets = Vec::new();
    for directory in [
        "python",
        "javascript",
        "typescript",
        "go",
        "certificates",
        "configs",
        "dependencies",
    ] {
        collect_files(&root, directory, &mut targets);
    }
    targets.sort_by(|a, b| a.relative.cmp(&b.relative));
    let output = scan_files(&targets, &ScannerOptions::default()).unwrap();

    let mut detected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for finding in &output.findings {
        detected
            .entry(finding.path.clone())
            .or_default()
            .insert(finding.algorithm.clone());
    }

    let mut true_positive = 0usize;
    let mut false_positive = 0usize;
    let mut false_negative = 0usize;
    let mut mismatches = Vec::new();
    for (path, expected) in labels {
        let expected: BTreeSet<String> = expected
            .as_array()
            .expect("expected array")
            .iter()
            .map(|value| value.as_str().expect("algorithm string").to_string())
            .collect();
        let actual = detected.remove(path).unwrap_or_default();
        for algorithm in &actual {
            if expected.contains(algorithm) {
                true_positive += 1;
            } else {
                false_positive += 1;
                mismatches.push(format!("{path}: unexpected {algorithm}"));
            }
        }
        for algorithm in &expected {
            if !actual.contains(algorithm) {
                false_negative += 1;
                mismatches.push(format!("{path}: missing {algorithm}"));
            }
        }
    }
    for (path, actual) in detected {
        for algorithm in actual {
            false_positive += 1;
            mismatches.push(format!("{path}: unlabeled file produced {algorithm}"));
        }
    }

    let precision = true_positive as f64 / (true_positive + false_positive).max(1) as f64;
    let recall = true_positive as f64 / (true_positive + false_negative).max(1) as f64;
    eprintln!(
        "labeled fixture accuracy: precision={:.3} ({true_positive} TP, {false_positive} FP), recall={:.3} ({true_positive} TP, {false_negative} FN), files={}",
        precision,
        recall,
        targets.len()
    );
    if !mismatches.is_empty() {
        eprintln!("mismatches: {mismatches:?}");
    }
    assert!(
        precision >= 0.90,
        "precision {precision:.3} is below the MVP fixture target; mismatches: {mismatches:?}"
    );
    assert!(
        recall >= 0.85,
        "recall {recall:.3} is below the MVP fixture target; mismatches: {mismatches:?}"
    );
}
