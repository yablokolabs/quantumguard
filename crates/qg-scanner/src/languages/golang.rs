use crate::rules::{
    ConfigContext, DetectedAlgorithm, curve_from_text, parse_config_tokens, tls_version,
};
use crate::util::{end_line_of, evidence, finding, line_of, node_text, selected_number, walk};
use qg_core::redact::truncate_chars;
use qg_core::{AssetType, Confidence, Language, Purpose, RawFinding};
use std::collections::BTreeMap;
use tree_sitter::Tree;

const SCANNER: &str = "go";

pub fn scan(path: &str, source: &str, tree: &Tree) -> Vec<RawFinding> {
    let imports = collect_imports(tree, source);
    let mut calls = Vec::new();
    let mut selectors = Vec::new();
    walk(tree.root_node(), &mut |node| match node.kind() {
        "call_expression" => calls.push(node),
        "selector_expression" => selectors.push(node),
        _ => {}
    });

    let mut findings = Vec::new();
    for node in calls {
        let Some(function) = node.child_by_field_name("function") else {
            continue;
        };
        let raw = node_text(function, source).replace(char::is_whitespace, "");
        let first_segment = raw.split('.').next().unwrap_or("");
        if !imports.contains_key(first_segment) {
            continue;
        }
        let Some((package, function_name)) = resolve(&raw, &imports) else {
            continue;
        };
        let package_lower = package.to_ascii_lowercase();
        let function_lower = function_name.to_ascii_lowercase();
        let call_text = node_text(node, source);
        let evidence = evidence(source, node.start_position().row, node.end_position().row);
        let api = truncate_chars(&raw, 120);
        let library = Some(package.as_str());
        let line = line_of(node);
        let end_line = end_line_of(node);
        let mut emit = |detected: &DetectedAlgorithm,
                        rule_id: &str,
                        confidence: Confidence,
                        notes: Vec<String>| {
            findings.push(finding(
                SCANNER,
                rule_id,
                path,
                Language::Go,
                AssetType::Source,
                line,
                end_line,
                detected,
                library,
                &api,
                evidence.clone(),
                confidence,
                notes,
            ));
        };

        if package_lower.ends_with("crypto/rsa") {
            let mut detected = if function_lower.starts_with("generate") {
                algorithm("RSA", "RSA", Purpose::KeyGeneration)
            } else if function_lower.contains("encrypt") || function_lower.contains("decrypt") {
                algorithm("RSA", "RSA", Purpose::KeyTransport)
            } else {
                algorithm("RSA", "RSA", Purpose::Signing)
            };
            detected.key_size = selected_number(node, source);
            emit(&detected, "go.rsa", Confidence::High, Vec::new());
            continue;
        }
        if package_lower.ends_with("crypto/ecdsa") {
            let mut detected = if function_lower.starts_with("generate") {
                algorithm("ECDSA", "ECC", Purpose::KeyGeneration)
            } else {
                algorithm("ECDSA", "ECC", Purpose::Signing)
            };
            detected.curve = curve_from_text(call_text);
            emit(&detected, "go.ecdsa", Confidence::High, Vec::new());
            continue;
        }
        if package_lower.ends_with("crypto/ed25519") {
            let purpose = if function_lower.starts_with("generate") {
                Purpose::KeyGeneration
            } else {
                Purpose::Signing
            };
            emit(
                &algorithm("Ed25519", "ECC", purpose),
                "go.ed25519",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/ecdh") {
            let mut detected = match function_lower.as_str() {
                "x25519" => algorithm("X25519", "ECC", Purpose::KeyAgreement),
                "p256" => {
                    let mut found = algorithm("ECDH", "ECC", Purpose::KeyAgreement);
                    found.curve = Some("P-256");
                    found
                }
                "p384" => {
                    let mut found = algorithm("ECDH", "ECC", Purpose::KeyAgreement);
                    found.curve = Some("P-384");
                    found
                }
                "p521" => {
                    let mut found = algorithm("ECDH", "ECC", Purpose::KeyAgreement);
                    found.curve = Some("P-521");
                    found
                }
                _ => algorithm("ECDH", "ECC", Purpose::KeyAgreement),
            };
            detect_curve(&mut detected, call_text);
            emit(&detected, "go.ecdh", Confidence::High, Vec::new());
            continue;
        }
        if package_lower.ends_with("x/crypto/curve25519") {
            emit(
                &algorithm("X25519", "ECC", Purpose::KeyAgreement),
                "go.curve25519",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/aes") {
            emit(
                &algorithm("AES", "Symmetric", Purpose::Encryption),
                "go.aes",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/sha256") {
            emit(
                &algorithm("SHA-256", "Hash", Purpose::Hashing),
                "go.sha256",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/sha512") {
            emit(
                &algorithm("SHA-512", "Hash", Purpose::Hashing),
                "go.sha512",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/sha1") {
            emit(
                &algorithm("SHA-1", "Hash", Purpose::Hashing),
                "go.sha1",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/md5") {
            emit(
                &algorithm("MD5", "Hash", Purpose::Hashing),
                "go.md5",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/hmac") {
            emit(
                &algorithm("HMAC", "MAC", Purpose::Mac),
                "go.hmac",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("x/crypto/pbkdf2") {
            emit(
                &algorithm("PBKDF2", "KDF", Purpose::KeyDerivation),
                "go.pbkdf2",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if package_lower.ends_with("crypto/dsa") {
            let purpose = if function_lower.starts_with("generate") {
                Purpose::KeyGeneration
            } else {
                Purpose::Signing
            };
            emit(
                &algorithm("DSA", "DSA", purpose),
                "go.dsa",
                Confidence::High,
                Vec::new(),
            );
        }
    }

    // TLS cipher-suite constants and minimum-version constants are embedded in
    // Go source rather than parsed from a separate configuration file.
    for node in selectors {
        let raw = node_text(node, source).replace(char::is_whitespace, "");
        let first_segment = raw.split('.').next().unwrap_or("");
        if !imports.contains_key(first_segment) {
            continue;
        }
        let lowered = raw.to_ascii_lowercase();
        if !lowered.contains("tls_")
            && !lowered.contains("versiontls")
            && !lowered.contains("versionssl")
        {
            continue;
        }
        let Some((package, constant)) = resolve(&raw, &imports) else {
            continue;
        };
        if !package.to_ascii_lowercase().ends_with("crypto/tls") {
            continue;
        }
        let evidence = evidence(source, node.start_position().row, node.end_position().row);
        let line = line_of(node);
        let end_line = end_line_of(node);
        let lower_constant = constant.to_ascii_lowercase();
        if lower_constant.starts_with("versiontls") || lower_constant.starts_with("versionssl") {
            if let Some(detected) = tls_version(&constant) {
                findings.push(finding(
                    SCANNER,
                    "go.tls.version",
                    path,
                    Language::Go,
                    AssetType::Configuration,
                    line,
                    end_line,
                    &detected,
                    Some("crypto/tls"),
                    &constant,
                    evidence,
                    Confidence::High,
                    Vec::new(),
                ));
            }
            continue;
        }
        if lower_constant.starts_with("tls_") {
            for detected in parse_config_tokens(&constant, ConfigContext::Tls) {
                findings.push(finding(
                    SCANNER,
                    "go.tls.cipher",
                    path,
                    Language::Go,
                    AssetType::Configuration,
                    line,
                    end_line,
                    &detected,
                    Some("crypto/tls"),
                    &constant,
                    evidence.clone(),
                    Confidence::High,
                    Vec::new(),
                ));
            }
        }
    }

    findings
}

fn algorithm(algorithm: &'static str, family: &'static str, purpose: Purpose) -> DetectedAlgorithm {
    DetectedAlgorithm {
        algorithm,
        family,
        purpose,
        key_size: None,
        curve: None,
        parameter_set: None,
    }
}

fn detect_curve(detected: &mut DetectedAlgorithm, text: &str) {
    if let Some(curve) = curve_from_text(text) {
        detected.curve = Some(curve);
    }
}

fn collect_imports(tree: &Tree, source: &str) -> BTreeMap<String, String> {
    let mut imports = BTreeMap::new();
    walk(tree.root_node(), &mut |node| {
        if node.kind() != "import_declaration" {
            return;
        }
        for line in node_text(node, source).lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") || line == "import" {
                continue;
            }
            let Some(open) = line.find('"') else { continue };
            let Some(close) = line[open + 1..].find('"') else {
                continue;
            };
            let module = &line[open + 1..open + 1 + close];
            if module.is_empty() {
                continue;
            }
            let prefix = line[..open].trim();
            let alias = prefix
                .split_whitespace()
                .next_back()
                .filter(|word| *word != "import" && *word != "(" && *word != ")")
                .map(str::to_string)
                .unwrap_or_else(|| module.rsplit('/').next().unwrap_or(module).to_string());
            if alias == "_" || alias == "." {
                continue;
            }
            imports.insert(alias, module.to_string());
        }
    });
    imports
}

fn resolve(raw: &str, imports: &BTreeMap<String, String>) -> Option<(String, String)> {
    let (first, rest) = raw.split_once('.')?;
    let module = imports.get(first)?;
    let constant = rest.rsplit('.').next().unwrap_or(rest);
    Some((module.clone(), constant.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qg_parser::parse;

    fn scan_go(source: &str) -> Vec<RawFinding> {
        let tree = parse(Language::Go, source).unwrap();
        scan("main.go", source, &tree)
    }

    #[test]
    fn detects_standard_library_crypto() {
        let findings = scan_go(
            "package main\n\
             import (\n  \"crypto/rsa\"\n  \"crypto/ecdsa\"\n  \"crypto/elliptic\"\n  \"crypto/ed25519\"\n  \"crypto/aes\"\n  \"crypto/sha256\"\n)\n\
             func main() {\n  rsa.GenerateKey(nil, 2048)\n  ecdsa.GenerateKey(elliptic.P256(), nil)\n  ed25519.GenerateKey(nil)\n  aes.NewCipher(key)\n  sha256.New()\n}\n",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "RSA" && f.key_size == Some(2048))
        );
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "ECDSA" && f.curve.as_deref() == Some("P-256"))
        );
        assert!(findings.iter().any(|f| f.algorithm == "Ed25519"));
        assert!(findings.iter().any(|f| f.algorithm == "AES"));
        assert!(findings.iter().any(|f| f.algorithm == "SHA-256"));
    }

    #[test]
    fn detects_tls_constants() {
        let findings = scan_go(
            "package main\n\
             import \"crypto/tls\"\n\
             var config = tls.Config{\n  MinVersion: tls.VersionTLS12,\n  CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},\n}\n",
        );
        assert!(findings.iter().any(|f| f.algorithm == "TLS 1.2"));
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "AES" && f.key_size == Some(256))
        );
        assert!(findings.iter().any(|f| f.algorithm == "ECDH"));
    }

    #[test]
    fn unimported_selectors_are_ignored() {
        let findings = scan_go("package main\nfunc main() { rsa.GenerateKey(nil, 2048) }\n");
        assert!(findings.is_empty());
    }
}
