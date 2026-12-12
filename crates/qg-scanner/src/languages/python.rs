use crate::rules::{DetectedAlgorithm, curve_from_text, parse_algorithm_string};
use crate::util::{
    aes_bits_from_bytes, dynamic_algorithm, end_line_of, evidence, finding, first_string, line_of,
    node_text, property_string, property_uint, selected_number, walk,
};
use qg_core::redact::truncate_chars;
use qg_core::{AssetType, Confidence, Language, Purpose, RawFinding};
use std::collections::BTreeMap;
use tree_sitter::Tree;

const SCANNER: &str = "python";

pub fn scan(path: &str, source: &str, tree: &Tree) -> Vec<RawFinding> {
    let imports = collect_imports(tree, source);
    let mut calls = Vec::new();
    walk(tree.root_node(), &mut |node| {
        if node.kind() == "call" {
            calls.push(node);
        }
    });

    let mut findings = Vec::new();
    for node in calls {
        let Some(function) = node.child_by_field_name("function") else {
            continue;
        };
        let raw = node_text(function, source).trim();
        if raw.is_empty() {
            continue;
        }
        let first_segment = raw.split('.').next().unwrap_or("");
        if !imports.contains_key(first_segment) {
            continue;
        }
        let resolved = resolve(raw, &imports);
        let lower = resolved.to_ascii_lowercase();
        let call_text = node_text(node, source);
        let evidence = evidence(source, node.start_position().row, node.end_position().row);
        let api = truncate_chars(raw, 120);
        let library = python_library(&lower);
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
                Language::Python,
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

        if is_rsa_keygen(&lower) {
            let mut detected = algorithm("RSA", "RSA", Purpose::KeyGeneration);
            detected.key_size = property_uint(node, source, &["key_size", "bits"])
                .or_else(|| selected_number(node, source));
            let mut notes = Vec::new();
            if detected.key_size.is_none() {
                notes.push("RSA key size was not statically resolvable.".to_string());
            }
            emit(&detected, "python.rsa.keygen", Confidence::High, notes);
            continue;
        }
        if is_ec_keygen(&lower) {
            let mut detected = algorithm("EC", "ECC", Purpose::KeyGeneration);
            detected.curve = curve_from_text(call_text);
            let mut notes =
                vec!["EC key generation does not determine whether the key is used for signatures or key agreement; the purpose is unresolved.".to_string()];
            if detected.curve.is_none() {
                notes.push("EC curve was not statically resolvable.".to_string());
            }
            emit(&detected, "python.ec.keygen", Confidence::High, notes);
            continue;
        }
        if is_x25519(&lower) {
            emit(
                &algorithm("X25519", "ECC", Purpose::KeyAgreement),
                "python.x25519",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if is_ed25519(&lower) {
            emit(
                &algorithm("Ed25519", "ECC", Purpose::Signing),
                "python.ed25519",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if is_dsa(&lower) {
            let mut detected = algorithm("DSA", "DSA", Purpose::KeyGeneration);
            detected.key_size = property_uint(node, source, &["key_size", "bits"])
                .or_else(|| selected_number(node, source));
            emit(&detected, "python.dsa", Confidence::High, Vec::new());
            continue;
        }
        if is_dh(&lower) {
            let mut detected = algorithm("DH", "Finite-field", Purpose::KeyAgreement);
            detected.key_size = property_uint(node, source, &["key_size", "bits"])
                .or_else(|| selected_number(node, source));
            emit(&detected, "python.dh", Confidence::High, Vec::new());
            continue;
        }
        if is_aes(&lower) {
            let mut detected = algorithm("AES", "Symmetric", Purpose::Encryption);
            detected.key_size = aes_bits_from_bytes(node, source);
            emit(&detected, "python.aes", Confidence::High, Vec::new());
            continue;
        }
        if is_chacha(&lower) {
            emit(
                &algorithm("ChaCha20-Poly1305", "Symmetric", Purpose::Encryption),
                "python.chacha20",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if lower == "hashlib.new" || lower.ends_with(".hashlib.new") {
            if let Some(value) = first_string(node, source) {
                if let Some(mut detected) = parse_algorithm_string(&value, Some(Purpose::Hashing)) {
                    detected.purpose = Purpose::Hashing;
                    emit(
                        &detected,
                        "python.hashlib.new",
                        Confidence::High,
                        Vec::new(),
                    );
                } else {
                    emit(
                        &dynamic_algorithm(Purpose::Hashing),
                        "python.hashlib.dynamic",
                        Confidence::Low,
                        vec![format!(
                            "Dynamic hash algorithm argument was not resolved: {value}"
                        )],
                    );
                }
            } else {
                emit(
                    &dynamic_algorithm(Purpose::Hashing),
                    "python.hashlib.dynamic",
                    Confidence::Low,
                    vec![
                        "Dynamic hash algorithm argument was not statically resolvable."
                            .to_string(),
                    ],
                );
            }
            continue;
        }
        if is_hmac(&lower) {
            let mut notes = Vec::new();
            if let Some(value) = first_string(node, source) {
                notes.push(format!("HMAC hash argument: {value}."));
            }
            emit(
                &algorithm("HMAC", "MAC", Purpose::Mac),
                "python.hmac",
                Confidence::High,
                notes,
            );
            continue;
        }
        if is_pbkdf2(&lower) {
            emit(
                &algorithm("PBKDF2", "KDF", Purpose::KeyDerivation),
                "python.pbkdf2",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if is_jwt(&lower) {
            if let Some(value) = property_string(node, source, &["algorithm"]) {
                if let Some(detected) = parse_algorithm_string(&value, Some(Purpose::Signing)) {
                    emit(
                        &detected,
                        "python.jwt.algorithm",
                        Confidence::Medium,
                        Vec::new(),
                    );
                } else {
                    emit(
                        &dynamic_algorithm(Purpose::Signing),
                        "python.jwt.dynamic",
                        Confidence::Low,
                        vec![format!("Unrecognized JWT algorithm '{value}'.")],
                    );
                }
            }
            continue;
        }
        if let Some(hash) = hash_from_symbol(&lower) {
            emit(&hash, "python.hash", Confidence::High, Vec::new());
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

fn collect_imports(tree: &Tree, source: &str) -> BTreeMap<String, String> {
    let mut imports = BTreeMap::new();
    let mut nodes = Vec::new();
    walk(tree.root_node(), &mut |node| {
        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            nodes.push(node);
        }
    });
    for node in nodes {
        match node.kind() {
            "import_statement" => {
                let text = node_text(node, source);
                let body = text.trim().trim_start_matches("import").trim();
                for part in body.split(',') {
                    let mut words = part.split_whitespace();
                    let Some(module) = words.next() else { continue };
                    if module.starts_with('.') {
                        continue;
                    }
                    let alias = if words.next() == Some("as") {
                        words.next().map(str::to_string)
                    } else {
                        None
                    };
                    match alias {
                        Some(alias) => {
                            imports.insert(alias, module.to_string());
                        }
                        None => {
                            if let Some(first) = module.split('.').next() {
                                imports.insert(first.to_string(), first.to_string());
                            }
                        }
                    }
                }
            }
            "import_from_statement" => {
                let text = node_text(node, source);
                let trimmed = text.trim().trim_start_matches("from").trim();
                let Some(split_at) = trimmed.find(" import ") else {
                    continue;
                };
                let module = trimmed[..split_at].trim();
                if module.starts_with('.') || module.is_empty() {
                    continue;
                }
                let names = trimmed[split_at + " import ".len()..]
                    .trim()
                    .trim_matches(|c| c == '(' || c == ')');
                for item in names.split(',') {
                    let item = item.trim();
                    if item.is_empty() || item == "*" {
                        continue;
                    }
                    let mut words = item.split_whitespace();
                    let Some(name) = words.next() else { continue };
                    let alias = if words.next() == Some("as") {
                        words.next()
                    } else {
                        None
                    };
                    let local = alias.unwrap_or(name).to_string();
                    imports.insert(local, format!("{module}.{name}"));
                }
            }
            _ => {}
        }
    }
    imports
}

fn resolve(raw: &str, imports: &BTreeMap<String, String>) -> String {
    let first = raw.split('.').next().unwrap_or("");
    let Some(target) = imports.get(first) else {
        return raw.to_string();
    };
    if target == first {
        raw.to_string()
    } else {
        format!("{target}{}", &raw[first.len()..])
    }
}

fn python_library(lower: &str) -> Option<&'static str> {
    if lower.starts_with("hashlib.") || lower == "hashlib.new" {
        Some("hashlib")
    } else if lower.starts_with("hmac.") {
        Some("hmac")
    } else if lower.starts_with("jwt.") {
        Some("pyjwt")
    } else if lower.starts_with("crypto.") {
        Some("pycryptodome")
    } else if lower.contains("cryptography.") {
        Some("cryptography")
    } else {
        None
    }
}

fn is_rsa_keygen(lower: &str) -> bool {
    lower.ends_with(".rsa.generate_private_key") || lower.ends_with(".publickey.rsa.generate")
}

fn is_ec_keygen(lower: &str) -> bool {
    lower.ends_with(".ec.generate_private_key") || lower.ends_with(".publickey.ecc.generate")
}

fn is_x25519(lower: &str) -> bool {
    lower.ends_with(".x25519.x25519privatekey.generate")
        || lower.ends_with(".x25519privatekey.generate")
        || lower.ends_with(".x25519publickey.from_public_bytes")
}

fn is_ed25519(lower: &str) -> bool {
    lower.ends_with(".ed25519.ed25519privatekey.generate")
        || lower.ends_with(".ed25519privatekey.generate")
        || lower.ends_with(".ed25519publickey.from_public_bytes")
}

fn is_dsa(lower: &str) -> bool {
    lower.ends_with(".dsa.generate_private_key") || lower.ends_with(".publickey.dsa.generate")
}

fn is_dh(lower: &str) -> bool {
    lower.ends_with(".dh.generate_parameters") || lower.ends_with(".dh.generate_private_key")
}

fn is_aes(lower: &str) -> bool {
    lower.ends_with(".ciphers.algorithms.aes")
        || lower.ends_with(".ciphers.aead.aesgcm")
        || (lower.starts_with("crypto.") && lower.ends_with(".cipher.aes.new"))
}

fn is_chacha(lower: &str) -> bool {
    lower.contains(".ciphers.aead.chacha20poly1305")
        || (lower.starts_with("crypto.") && lower.contains(".chacha20_poly1305.new"))
}

fn is_hmac(lower: &str) -> bool {
    lower == "hmac.new"
        || lower.ends_with(".hmac.hmac")
        || (lower.starts_with("crypto.") && lower.ends_with(".hash.hmac.new"))
        || lower.ends_with(".hash.hmac")
}

fn is_pbkdf2(lower: &str) -> bool {
    lower.ends_with(".pbkdf2_hmac")
        || lower.ends_with(".kdf.pbkdf2.pbkdf2hmac")
        || lower.ends_with(".pbkdf2hmac")
        || (lower.starts_with("crypto.") && lower.ends_with(".kdf.pbkdf2"))
}

fn is_jwt(lower: &str) -> bool {
    lower == "jwt.encode"
        || lower == "jwt.decode"
        || lower.ends_with(".jwt.encode")
        || lower.ends_with(".jwt.decode")
}

fn hash_from_symbol(lower: &str) -> Option<DetectedAlgorithm> {
    let (name, family) = if lower.ends_with(".md5") || lower.ends_with(".md5.new") {
        ("MD5", "Hash")
    } else if lower.ends_with(".sha1") || lower.ends_with(".sha1.new") {
        ("SHA-1", "Hash")
    } else if lower.ends_with(".sha256") || lower.ends_with(".sha256.new") {
        ("SHA-256", "Hash")
    } else if lower.ends_with(".sha384") || lower.ends_with(".sha384.new") {
        ("SHA-384", "Hash")
    } else if lower.ends_with(".sha512") || lower.ends_with(".sha512.new") {
        ("SHA-512", "Hash")
    } else if lower.ends_with(".sha3_256") || lower.ends_with(".sha3_256.new") {
        ("SHA-3-256", "Hash")
    } else if lower.ends_with(".sha3_512") || lower.ends_with(".sha3_512.new") {
        ("SHA-3-512", "Hash")
    } else {
        return None;
    };
    Some(algorithm(name, family, Purpose::Hashing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qg_parser::parse;

    fn scan_python(source: &str) -> Vec<RawFinding> {
        let tree = parse(Language::Python, source).unwrap();
        scan("app.py", source, &tree)
    }

    #[test]
    fn detects_rsa_with_key_size_and_signature() {
        let findings = scan_python(
            "from cryptography.hazmat.primitives.asymmetric import rsa\n\
             key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        );
        let rsa = findings
            .iter()
            .find(|finding| finding.algorithm == "RSA")
            .unwrap();
        assert_eq!(rsa.key_size, Some(2048));
        assert_eq!(rsa.purpose, Purpose::KeyGeneration);
        assert_eq!(rsa.library.as_deref(), Some("cryptography"));
    }

    #[test]
    fn resolves_import_aliases_and_curves() {
        let findings = scan_python(
            "from cryptography.hazmat.primitives.asymmetric import ec as curves\n\
             key = curves.generate_private_key(curves.SECP256R1())\n",
        );
        let ec = findings
            .iter()
            .find(|finding| finding.algorithm == "EC")
            .unwrap();
        assert_eq!(ec.curve.as_deref(), Some("P-256"));
    }

    #[test]
    fn does_not_flag_unimported_or_benign_names() {
        let findings = scan_python("rsa = 1\nhashlib = object()\nvalue = hashlib.sha256(b'x')\n");
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_hashes_hmac_and_dynamic_algorithm() {
        let findings = scan_python(
            "import hashlib\nimport hmac\n\
             a = hashlib.sha256(b'x')\n\
             b = hmac.new(b'key', b'x', hashlib.sha256)\n\
             c = hashlib.new(name)\n",
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.algorithm == "SHA-256")
        );
        assert!(findings.iter().any(|finding| finding.algorithm == "HMAC"));
        let unknown = findings
            .iter()
            .find(|finding| finding.algorithm == "Unknown")
            .unwrap();
        assert_eq!(unknown.purpose, Purpose::Hashing);
        assert_eq!(unknown.confidence, Confidence::Low);
    }

    #[test]
    fn detects_jwt_algorithm_string() {
        let findings =
            scan_python("import jwt\ntoken = jwt.encode({'x': 1}, key, algorithm='RS256')\n");
        assert!(
            findings.iter().any(|finding| {
                finding.algorithm == "RSA" && finding.purpose == Purpose::Signing
            })
        );
    }
}
