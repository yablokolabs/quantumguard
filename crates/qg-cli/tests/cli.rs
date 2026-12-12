use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .expect("workspace root")
        .join("fixtures")
}

fn quantumguard() -> Command {
    Command::cargo_bin("quantumguard").expect("binary")
}

#[test]
fn json_scan_is_machine_readable_and_deterministic() {
    let first = quantumguard()
        .args(["scan", fixture_root().to_str().unwrap(), "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(report["schema_version"], "quantumguard.scan/v1");
    assert!(report["findings"].as_array().unwrap().len() > 5);
    assert!(report["stats"]["files_scanned"].as_u64().unwrap() > 0);
    assert!(
        std::str::from_utf8(&first)
            .unwrap()
            .trim_start()
            .starts_with('{')
    );

    let second = quantumguard()
        .args(["scan", fixture_root().to_str().unwrap(), "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report_two: Value = serde_json::from_slice(&second).unwrap();
    let ids_one: Vec<&Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| &finding["id"])
        .collect();
    let ids_two: Vec<&Value> = report_two["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| &finding["id"])
        .collect();
    assert_eq!(ids_one, ids_two);
}

#[test]
fn sarif_and_cbom_are_json_and_contain_required_shape() {
    let sarif = quantumguard()
        .args([
            "scan",
            fixture_root().to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let sarif: Value = serde_json::from_slice(&sarif).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "QuantumGuard");

    let cbom = quantumguard()
        .args(["scan", fixture_root().to_str().unwrap(), "--format", "cbom"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let cbom: Value = serde_json::from_slice(&cbom).unwrap();
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    assert!(!cbom["components"].as_array().unwrap().is_empty());
}

#[test]
fn fail_on_threshold_returns_one() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("weak.py"),
        "from cryptography.hazmat.primitives.asymmetric import rsa\n\
         key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
    )
    .unwrap();
    quantumguard()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--fail-on",
            "critical",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("threshold"));
}

#[test]
fn missing_path_and_invalid_config_return_two() {
    quantumguard().args(["scan"]).assert().code(2);
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("quantumguard.toml"),
        "[scan]\nunknown = true\n",
    )
    .unwrap();
    quantumguard()
        .current_dir(dir.path())
        .args(["scan", "."])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("configuration"));
}

#[test]
fn config_init_does_not_overwrite_without_force() {
    let dir = tempfile::tempdir().unwrap();
    quantumguard()
        .current_dir(dir.path())
        .args(["config", "init"])
        .assert()
        .success();
    let config = fs::read_to_string(dir.path().join("quantumguard.toml")).unwrap();
    assert!(config.contains("[scan]"));
    assert!(config.contains("telemetry = false"));
    quantumguard()
        .current_dir(dir.path())
        .args(["config", "init"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn rules_and_providers_list_are_usable() {
    let rules = quantumguard()
        .args(["rules", "list", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let rules: Value = serde_json::from_slice(&rules).unwrap();
    assert!(rules["rules"].as_array().unwrap().len() >= 20);
    assert!(!rules["version"].as_str().unwrap().is_empty());

    let providers = quantumguard()
        .args(["providers", "list", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let providers: Value = serde_json::from_slice(&providers).unwrap();
    assert!(providers.is_array() || providers["providers"].is_array());
}

#[test]
fn doctor_never_prints_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let config =
        "[ai]\nenabled = false\nprovider = \"openai\"\napi_key_env = \"QG_TEST_API_KEY\"\n";
    fs::write(dir.path().join("quantumguard.toml"), config).unwrap();
    quantumguard()
        .current_dir(dir.path())
        .env("QG_TEST_API_KEY", "super-secret-test-value")
        .args(["doctor"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("value not displayed").or(predicate::str::contains("not set")),
        )
        .stdout(predicate::str::contains("super-secret-test-value").not());
}

#[cfg(feature = "ai")]
#[test]
fn advise_requires_explicit_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let scan_path = dir.path().join("scan.json");
    quantumguard()
        .args([
            "scan",
            fixture_root().to_str().unwrap(),
            "--format",
            "json",
            "-o",
            scan_path.to_str().unwrap(),
        ])
        .assert()
        .success();
    quantumguard()
        .current_dir(dir.path())
        .args([
            "advise",
            scan_path.to_str().unwrap(),
            "--provider",
            "ollama",
            "--model",
            "test",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("disabled"));
}
