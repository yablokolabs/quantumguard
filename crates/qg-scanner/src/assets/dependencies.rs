use super::AssetScan;
use crate::util::finding;
use qg_core::TOOL_VERSION;
use qg_core::redact::redact_evidence;
use qg_core::{AssetType, Confidence, Language, Purpose};
use serde_json::Value as JsonValue;
use std::collections::BTreeSet;
use std::path::Path;
use toml::Value as TomlValue;

const SCANNER: &str = "dependencies";

const PYTHON_LIBRARIES: &[&str] = &[
    "cryptography",
    "pycryptodome",
    "pycryptodomex",
    "pyopenssl",
    "pyjwt",
    "python-jose",
    "paramiko",
    "pynacl",
    "pqcrypto",
    "liboqs-python",
    "tink",
];

const JS_LIBRARIES: &[&str] = &[
    "node-forge",
    "crypto-js",
    "tweetnacl",
    "libsodium-wrappers",
    "@noble/hashes",
    "@noble/curves",
    "@noble/ciphers",
    "jose",
    "jsonwebtoken",
    "node-rsa",
    "jsrsasign",
];

const GO_LIBRARIES: &[&str] = &[
    "golang.org/x/crypto",
    "github.com/cloudflare/circl",
    "github.com/open-quantum-safe/liboqs-go",
    "github.com/tink-crypto/tink-go",
    "filippo.io/edwards25519",
];

const RUST_LIBRARIES: &[&str] = &[
    "ring",
    "rustls",
    "openssl",
    "sha2",
    "aes",
    "rsa",
    "ed25519-dalek",
    "x25519-dalek",
    "ml-kem",
    "pqcrypto",
    "libcrux-ml-kem",
    "chacha20poly1305",
    "hmac",
    "p256",
    "k256",
    "curve25519-dalek",
];

pub fn scan(path: &str, text: &str) -> AssetScan {
    let mut scan = AssetScan::default();
    let name = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut dependencies: BTreeSet<String> = BTreeSet::new();
    let ecosystem = if name.starts_with("requirements") && name.ends_with(".txt") {
        collect_requirements(text, &mut dependencies);
        "python"
    } else if name == "pyproject.toml" {
        collect_pyproject(text, &mut dependencies);
        "python"
    } else if name == "go.mod" || name == "go.sum" {
        collect_paths(text, GO_LIBRARIES, &mut dependencies);
        "go"
    } else if name == "cargo.toml" {
        collect_cargo(text, &mut dependencies);
        "rust"
    } else if name == "cargo.lock" {
        collect_cargo_lock(text, &mut dependencies);
        "rust"
    } else if name == "package.json" {
        collect_package_json(text, &mut dependencies);
        "npm"
    } else if name == "package-lock.json" {
        collect_package_lock(text, &mut dependencies);
        "npm"
    } else if name == "yarn.lock" || name == "pnpm-lock.yaml" {
        collect_lockfile(text, JS_LIBRARIES, &mut dependencies);
        "npm"
    } else {
        return scan;
    };

    for dependency in dependencies {
        let line = line_for(text, &dependency).unwrap_or(1);
        let evidence_line = text
            .lines()
            .nth(line.saturating_sub(1) as usize)
            .unwrap_or("");
        let evidence = if evidence_line.trim().is_empty() {
            format!("{name}: dependency '{dependency}'")
        } else {
            evidence_line.to_string()
        };
        let mut finding = finding(
            SCANNER,
            &format!("dependencies.{ecosystem}"),
            path,
            Language::Dependency,
            AssetType::Dependency,
            1.max(line),
            1.max(line),
            &crate::rules::DetectedAlgorithm {
                algorithm: "Unknown",
                family: "Unknown",
                purpose: Purpose::Unknown,
                key_size: None,
                curve: None,
                parameter_set: None,
            },
            Some(&dependency),
            "manifest dependency",
            redact_evidence(&evidence),
            Confidence::Low,
            vec![format!(
                "Cryptographic library '{dependency}' is declared in {name}; presence does not prove that any specific algorithm is used."
            )],
        );
        finding.algorithm = dependency.clone();
        finding.algorithm_family = "Cryptographic library".to_string();
        finding.rule_version = "1".to_string();
        finding.scanner_version = TOOL_VERSION.to_string();
        scan.findings.push(finding);
    }
    scan
}

fn collect_requirements(text: &str, out: &mut BTreeSet<String>) {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let name = normalize_python_name(line);
        if PYTHON_LIBRARIES.iter().any(|library| *library == name) {
            out.insert(name);
        }
    }
}

fn collect_pyproject(text: &str, out: &mut BTreeSet<String>) {
    let Ok(value) = text.parse::<TomlValue>() else {
        collect_paths(text, PYTHON_LIBRARIES, out);
        return;
    };
    if let Some(dependencies) = value
        .get("project")
        .and_then(|project| project.get("dependencies"))
        .and_then(TomlValue::as_array)
    {
        for dependency in dependencies.iter().filter_map(TomlValue::as_str) {
            let name = normalize_python_name(dependency);
            if PYTHON_LIBRARIES.iter().any(|library| *library == name) {
                out.insert(name);
            }
        }
    }
    for table in ["dependencies", "dev-dependencies"] {
        if let Some(deps) = value
            .get("tool")
            .and_then(|tool| tool.get("poetry"))
            .and_then(|poetry| poetry.get(table))
            .and_then(TomlValue::as_table)
        {
            for name in deps.keys() {
                let name = normalize_python_name(name);
                if PYTHON_LIBRARIES.iter().any(|library| *library == name) {
                    out.insert(name);
                }
            }
        }
    }
    collect_paths(text, PYTHON_LIBRARIES, out);
}

fn collect_package_json(text: &str, out: &mut BTreeSet<String>) {
    let Ok(value) = serde_json::from_str::<JsonValue>(text) else {
        collect_paths(text, JS_LIBRARIES, out);
        return;
    };
    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(dependencies) = value.get(section).and_then(JsonValue::as_object) {
            for name in dependencies.keys() {
                let name = name.to_ascii_lowercase();
                if JS_LIBRARIES.iter().any(|library| *library == name) {
                    out.insert(name);
                }
            }
        }
    }
}

fn collect_package_lock(text: &str, out: &mut BTreeSet<String>) {
    let Ok(value) = serde_json::from_str::<JsonValue>(text) else {
        collect_paths(text, JS_LIBRARIES, out);
        return;
    };
    if let Some(packages) = value.get("packages").and_then(JsonValue::as_object) {
        for key in packages.keys() {
            let name = key
                .strip_prefix("node_modules/")
                .unwrap_or(key)
                .to_ascii_lowercase();
            if JS_LIBRARIES.iter().any(|library| *library == name) {
                out.insert(name);
            }
        }
    }
    if let Some(dependencies) = value.get("dependencies").and_then(JsonValue::as_object) {
        for name in dependencies.keys() {
            let name = name.to_ascii_lowercase();
            if JS_LIBRARIES.iter().any(|library| *library == name) {
                out.insert(name);
            }
        }
    }
}

fn collect_cargo(text: &str, out: &mut BTreeSet<String>) {
    let Ok(value) = text.parse::<TomlValue>() else {
        collect_paths(text, RUST_LIBRARIES, out);
        return;
    };
    let mut names = BTreeSet::new();
    collect_cargo_tables(&value, &mut names);
    for name in names {
        if RUST_LIBRARIES.iter().any(|library| *library == name) {
            out.insert(name);
        }
    }
}

fn collect_cargo_tables(value: &TomlValue, out: &mut BTreeSet<String>) {
    if let Some(table) = value.as_table() {
        for (key, child) in table {
            if key.ends_with("dependencies") {
                if let Some(dependencies) = child.as_table() {
                    for name in dependencies.keys() {
                        out.insert(name.clone());
                    }
                }
            }
            collect_cargo_tables(child, out);
        }
    }
}

fn collect_cargo_lock(text: &str, out: &mut BTreeSet<String>) {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("name = ") {
            let name = rest.trim_matches('"');
            if RUST_LIBRARIES.iter().any(|library| *library == name) {
                out.insert(name.to_string());
            }
        }
    }
}

fn collect_paths(text: &str, libraries: &[&str], out: &mut BTreeSet<String>) {
    for line in text.lines() {
        for library in libraries {
            if line.contains(library) {
                out.insert((*library).to_string());
            }
        }
    }
}

fn collect_lockfile(text: &str, libraries: &[&str], out: &mut BTreeSet<String>) {
    for line in text.lines() {
        for library in libraries {
            if line.contains(library) {
                out.insert((*library).to_string());
            }
        }
    }
}

fn normalize_python_name(spec: &str) -> String {
    let name = spec
        .split(['[', '=', '<', '>', '!', '~', ' ', ';'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .replace('_', "-");
    name
}

fn line_for(text: &str, needle: &str) -> Option<u32> {
    text.lines()
        .position(|line| {
            line.to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase())
        })
        .map(|index| index as u32 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_python_requirements() {
        let scan = scan(
            "requirements.txt",
            "cryptography==42.0\npyjwt>=2.8\nrequests==2.0\n",
        );
        assert_eq!(scan.findings.len(), 2);
        assert!(scan.findings.iter().any(|f| f.algorithm == "cryptography"));
        assert!(
            scan.findings
                .iter()
                .any(|f| f.asset_type == AssetType::Dependency)
        );
    }

    #[test]
    fn detects_package_json_sections() {
        let scan = scan(
            "package.json",
            "{\"dependencies\":{\"node-forge\":\"^1.0\"},\"devDependencies\":{\"jsonwebtoken\":\"^9.0\"}}",
        );
        assert_eq!(scan.findings.len(), 2);
    }

    #[test]
    fn detects_go_and_cargo_dependencies() {
        let go = scan(
            "go.mod",
            "module x\ngo 1.22\nrequire golang.org/x/crypto v0.20.0\n",
        );
        assert!(
            go.findings
                .iter()
                .any(|f| f.algorithm == "golang.org/x/crypto")
        );
        let cargo = scan(
            "Cargo.toml",
            "[dependencies]\nrustls = \"0.23\"\nserde = \"1\"\n",
        );
        assert_eq!(cargo.findings.len(), 1);
    }

    #[test]
    fn benign_manifest_has_no_findings() {
        let scan = scan("package.json", "{\"dependencies\":{\"express\":\"^4\"}}");
        assert!(scan.findings.is_empty());
    }
}
