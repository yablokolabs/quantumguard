use crate::rules::{DetectedAlgorithm, curve_from_text, parse_algorithm_string};
use crate::util::{
    dynamic_algorithm, end_line_of, evidence, finding, line_of, literal_strings, node_text,
    property_string, property_uint, selected_number, walk,
};
use qg_core::redact::truncate_chars;
use qg_core::{AssetType, Confidence, Language, Purpose, RawFinding};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use tree_sitter::Tree;

const SCANNER: &str = "javascript";

pub fn scan(path: &str, source: &str, tree: &Tree, language: Language) -> Vec<RawFinding> {
    let imports = collect_imports(source);
    let mut calls = Vec::new();
    walk(tree.root_node(), &mut |node| {
        if node.kind() == "call_expression" {
            calls.push(node);
        }
    });

    let mut findings = Vec::new();
    for node in calls {
        let Some(function) = node.child_by_field_name("function") else {
            continue;
        };
        let raw = node_text(function, source).replace(char::is_whitespace, "");
        if raw.is_empty() {
            continue;
        }
        let normalized = normalize_window(raw.as_str());
        let first_segment = normalized.split('.').next().unwrap_or("");
        let direct_require = normalized.starts_with("require(");
        let global_subtle = normalized.to_ascii_lowercase().starts_with("crypto.subtle");
        if !imports.contains_key(first_segment) && !direct_require && !global_subtle {
            continue;
        }
        let resolved = resolve(&normalized, &imports);
        let lower = resolved.to_ascii_lowercase();
        let call_text = node_text(node, source);
        let strings = literal_strings(node, source);
        let first = strings.first().cloned();
        let api = truncate_chars(&raw, 120);
        let evidence = evidence(source, node.start_position().row, node.end_position().row);
        let library = library_for(&lower);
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
                language,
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

        if is_generate_key(&lower) {
            let Some(first) = first else {
                emit(
                    &dynamic_algorithm(Purpose::KeyGeneration),
                    "javascript.crypto.generate_key.dynamic",
                    Confidence::Low,
                    vec!["Key type argument was not statically resolvable.".to_string()],
                );
                continue;
            };
            let kind = first.to_ascii_lowercase();
            let mut detected = match kind.as_str() {
                "rsa" => algorithm("RSA", "RSA", Purpose::KeyGeneration),
                "ec" => algorithm("EC", "ECC", Purpose::KeyGeneration),
                "ed25519" => algorithm("Ed25519", "ECC", Purpose::KeyGeneration),
                "x25519" => algorithm("X25519", "ECC", Purpose::KeyAgreement),
                "dsa" => algorithm("DSA", "DSA", Purpose::KeyGeneration),
                "dh" => algorithm("DH", "Finite-field", Purpose::KeyAgreement),
                "aes" => algorithm("AES", "Symmetric", Purpose::Encryption),
                "hmac" => algorithm("HMAC", "MAC", Purpose::Mac),
                _ => {
                    if let Some(parsed) =
                        parse_algorithm_string(&first, Some(Purpose::KeyGeneration))
                    {
                        parsed
                    } else {
                        emit(
                            &dynamic_algorithm(Purpose::KeyGeneration),
                            "javascript.crypto.generate_key.dynamic",
                            Confidence::Low,
                            vec![format!("Unrecognized key type '{first}'.")],
                        );
                        continue;
                    }
                }
            };
            detected.key_size = property_uint(node, source, &["modulusLength", "bits", "length"])
                .or_else(|| selected_number(node, source));
            detected.curve = property_string(node, source, &["namedCurve", "curve"])
                .and_then(|value| curve_from_text(&value))
                .or_else(|| curve_from_text(call_text));
            emit(
                &detected,
                "javascript.crypto.generate_key",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }

        if lower.contains(".subtle.") || lower.starts_with("crypto.subtle.") {
            let function_name = lower.rsplit('.').next().unwrap_or("");
            let purpose = subtle_purpose(function_name);
            let name = property_string(node, source, &["name"]).or_else(|| first.clone());
            let Some(name) = name else {
                emit(
                    &dynamic_algorithm(purpose),
                    "javascript.webcrypto.dynamic",
                    Confidence::Low,
                    vec!["Web Crypto algorithm name was not statically resolvable.".to_string()],
                );
                continue;
            };
            let Some(mut detected) = parse_algorithm_string(&name, Some(purpose)) else {
                emit(
                    &dynamic_algorithm(purpose),
                    "javascript.webcrypto.dynamic",
                    Confidence::Low,
                    vec![format!("Unrecognized Web Crypto algorithm '{name}'.")],
                );
                continue;
            };
            if let Some(bits) = property_uint(node, source, &["modulusLength", "length"]) {
                if matches!(bits, 128 | 192 | 256 | 512 | 1024 | 2048 | 3072 | 4096) {
                    detected.key_size = Some(bits);
                }
            }
            if let Some(curve) = property_string(node, source, &["namedCurve"]) {
                detected.curve = curve_from_text(&curve);
            }
            if detected.curve.is_none() {
                detected.curve = curve_from_text(call_text);
            }
            let mut notes = vec![format!("Web Crypto operation: {function_name}.")];
            if let Some(hash) = property_string(node, source, &["hash"]) {
                notes.push(format!("Requested hash: {hash}."));
            }
            emit(&detected, "javascript.webcrypto", Confidence::High, notes);
            continue;
        }

        if lower.contains("crypto-js") {
            let mut detected = None;
            if lower.contains("crypto-js/aes") || lower.contains("crypto-js.aes") {
                detected = Some(algorithm("AES", "Symmetric", Purpose::Encryption));
            } else if lower.contains("crypto-js/hmac")
                || lower.contains("crypto-js.hmac")
                || lower.contains("hmacsha")
            {
                detected = Some(algorithm("HMAC", "MAC", Purpose::Mac));
            } else if lower.contains("crypto-js/sha256") || lower.contains("crypto-js.sha256") {
                detected = Some(algorithm("SHA-256", "Hash", Purpose::Hashing));
            } else if lower.contains("crypto-js/sha1") || lower.contains("crypto-js.sha1") {
                detected = Some(algorithm("SHA-1", "Hash", Purpose::Hashing));
            } else if lower.contains("crypto-js/sha512") || lower.contains("crypto-js.sha512") {
                detected = Some(algorithm("SHA-512", "Hash", Purpose::Hashing));
            } else if lower.contains("crypto-js/md5") || lower.contains("crypto-js.md5") {
                detected = Some(algorithm("MD5", "Hash", Purpose::Hashing));
            } else if lower.contains("crypto-js/tripledes") || lower.contains("crypto-js.tripledes")
            {
                detected = Some(algorithm("3DES", "Symmetric", Purpose::Encryption));
            } else if lower.contains("crypto-js/rc4") || lower.contains("crypto-js.rc4") {
                detected = Some(algorithm("RC4", "Symmetric", Purpose::Encryption));
            }
            if let Some(detected) = detected {
                emit(
                    &detected,
                    "javascript.cryptojs",
                    Confidence::High,
                    Vec::new(),
                );
            }
            continue;
        }

        if lower.starts_with("node-forge.") {
            if lower.contains("pki.rsa.generatekeypair") {
                let mut detected = algorithm("RSA", "RSA", Purpose::KeyGeneration);
                detected.key_size = property_uint(node, source, &["bits", "modulusLength"])
                    .or_else(|| selected_number(node, source));
                emit(
                    &detected,
                    "javascript.node_forge.rsa",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains("pki.rsa.encrypt") || lower.contains("pki.rsa.decrypt") {
                emit(
                    &algorithm("RSA", "RSA", Purpose::KeyTransport),
                    "javascript.node_forge.rsa",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains("pki.ed25519") {
                emit(
                    &algorithm("Ed25519", "ECC", Purpose::Signing),
                    "javascript.node_forge.ed25519",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains("pki.ec.generatekeypair") {
                let mut detected = algorithm("EC", "ECC", Purpose::KeyGeneration);
                detected.curve = property_string(node, source, &["curve"])
                    .and_then(|value| curve_from_text(&value));
                emit(
                    &detected,
                    "javascript.node_forge.ec",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains("cipher.createcipher")
                || lower.contains("cipher.createdecipher")
            {
                if let Some(value) = first {
                    if let Some(detected) =
                        parse_algorithm_string(&value, Some(Purpose::Encryption))
                    {
                        emit(
                            &detected,
                            "javascript.node_forge.cipher",
                            Confidence::High,
                            Vec::new(),
                        );
                    }
                }
            } else if lower.contains("md.sha256") {
                emit(
                    &algorithm("SHA-256", "Hash", Purpose::Hashing),
                    "javascript.node_forge.hash",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains("md.md5") {
                emit(
                    &algorithm("MD5", "Hash", Purpose::Hashing),
                    "javascript.node_forge.hash",
                    Confidence::High,
                    Vec::new(),
                );
            }
            continue;
        }

        if lower.starts_with("tweetnacl.") {
            if lower.contains(".sign") {
                emit(
                    &algorithm("Ed25519", "ECC", Purpose::Signing),
                    "javascript.tweetnacl",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains(".box") || lower.contains(".scalarmult") {
                emit(
                    &algorithm("X25519", "ECC", Purpose::KeyAgreement),
                    "javascript.tweetnacl",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains(".hash") {
                emit(
                    &algorithm("SHA-512", "Hash", Purpose::Hashing),
                    "javascript.tweetnacl",
                    Confidence::High,
                    Vec::new(),
                );
            } else if lower.contains(".secretbox") {
                emit(
                    &dynamic_algorithm(Purpose::Encryption),
                    "javascript.tweetnacl.unclassified",
                    Confidence::Low,
                    vec!["XSalsa20-Poly1305 is outside the v0.1 policy database.".to_string()],
                );
            }
            continue;
        }

        if lower.contains("@noble/") {
            let mut detected = None;
            if lower.contains("@noble/hashes") {
                if lower.contains("sha256") {
                    detected = Some(algorithm("SHA-256", "Hash", Purpose::Hashing));
                } else if lower.contains("sha512") {
                    detected = Some(algorithm("SHA-512", "Hash", Purpose::Hashing));
                } else if lower.contains("sha1") {
                    detected = Some(algorithm("SHA-1", "Hash", Purpose::Hashing));
                } else if lower.contains("sha3_256") {
                    detected = Some(algorithm("SHA-3-256", "Hash", Purpose::Hashing));
                }
            } else if lower.contains("@noble/curves") {
                if lower.contains("ed25519") {
                    detected = Some(algorithm("Ed25519", "ECC", Purpose::Signing));
                } else if lower.contains("x25519") {
                    detected = Some(algorithm("X25519", "ECC", Purpose::KeyAgreement));
                } else if lower.contains("secp256k1") {
                    let mut found = algorithm("ECDSA", "ECC", Purpose::Signing);
                    found.curve = Some("secp256k1");
                    detected = Some(found);
                } else if lower.contains("p256") || lower.contains("nistp256") {
                    let mut found = algorithm("ECDSA", "ECC", Purpose::Signing);
                    found.curve = Some("P-256");
                    detected = Some(found);
                }
            } else if lower.contains("@noble/ciphers") {
                if lower.contains("aes") {
                    detected = Some(algorithm("AES", "Symmetric", Purpose::Encryption));
                } else if lower.contains("chacha") {
                    detected = Some(algorithm(
                        "ChaCha20-Poly1305",
                        "Symmetric",
                        Purpose::Encryption,
                    ));
                }
            }
            if let Some(detected) = detected {
                emit(&detected, "javascript.noble", Confidence::High, Vec::new());
            }
            continue;
        }

        if lower.starts_with("jsonwebtoken.") {
            if let Some(value) = property_string(node, source, &["algorithm", "alg"]) {
                if let Some(detected) = parse_algorithm_string(&value, Some(Purpose::Signing)) {
                    emit(
                        &detected,
                        "javascript.jwt.algorithm",
                        Confidence::Medium,
                        Vec::new(),
                    );
                }
            }
            continue;
        }

        if calls_crypto(&lower, "createhash") {
            let Some(value) = first else {
                emit(
                    &dynamic_algorithm(Purpose::Hashing),
                    "javascript.crypto.create_hash.dynamic",
                    Confidence::Low,
                    vec!["Hash algorithm argument was not statically resolvable.".to_string()],
                );
                continue;
            };
            if let Some(mut detected) = parse_algorithm_string(&value, Some(Purpose::Hashing)) {
                detected.purpose = Purpose::Hashing;
                emit(
                    &detected,
                    "javascript.crypto.create_hash",
                    Confidence::High,
                    Vec::new(),
                );
            } else {
                emit(
                    &dynamic_algorithm(Purpose::Hashing),
                    "javascript.crypto.create_hash.dynamic",
                    Confidence::Low,
                    vec![format!("Unrecognized hash algorithm '{value}'.")],
                );
            }
            continue;
        }
        if calls_crypto(&lower, "createhmac") {
            let mut notes = Vec::new();
            if let Some(value) = first {
                notes.push(format!("HMAC hash argument: {value}."));
            }
            emit(
                &algorithm("HMAC", "MAC", Purpose::Mac),
                "javascript.crypto.create_hmac",
                Confidence::High,
                notes,
            );
            continue;
        }
        if calls_crypto(&lower, "createsign") || calls_crypto(&lower, "createverify") {
            if let Some(value) = first {
                if let Some(detected) = parse_algorithm_string(&value, Some(Purpose::Signing)) {
                    emit(
                        &detected,
                        "javascript.crypto.sign",
                        Confidence::High,
                        Vec::new(),
                    );
                } else {
                    emit(
                        &dynamic_algorithm(Purpose::Signing),
                        "javascript.crypto.sign.dynamic",
                        Confidence::Low,
                        vec![format!("Unrecognized signature algorithm '{value}'.")],
                    );
                }
            }
            continue;
        }
        if calls_crypto(&lower, "createcipheriv") || calls_crypto(&lower, "createdecipheriv") {
            if let Some(value) = first {
                if let Some(detected) = parse_algorithm_string(&value, Some(Purpose::Encryption)) {
                    emit(
                        &detected,
                        "javascript.crypto.cipher",
                        Confidence::High,
                        Vec::new(),
                    );
                } else {
                    emit(
                        &dynamic_algorithm(Purpose::Encryption),
                        "javascript.crypto.cipher.dynamic",
                        Confidence::Low,
                        vec![format!("Unrecognized cipher algorithm '{value}'.")],
                    );
                }
            }
            continue;
        }
        if calls_crypto(&lower, "createecdh") {
            if let Some(value) = first {
                let mut detected = if value.to_ascii_lowercase().contains("x25519") {
                    algorithm("X25519", "ECC", Purpose::KeyAgreement)
                } else {
                    algorithm("ECDH", "ECC", Purpose::KeyAgreement)
                };
                detected.curve = curve_from_text(&value);
                emit(
                    &detected,
                    "javascript.crypto.ecdh",
                    Confidence::High,
                    Vec::new(),
                );
            }
            continue;
        }
        if calls_crypto(&lower, "hkdf")
            || calls_crypto(&lower, "hkdfs")
            || calls_crypto(&lower, "hkdfsync")
        {
            emit(
                &algorithm("HKDF", "KDF", Purpose::KeyDerivation),
                "javascript.crypto.hkdf",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if calls_crypto(&lower, "pbkdf2") || calls_crypto(&lower, "pbkdf2sync") {
            emit(
                &algorithm("PBKDF2", "KDF", Purpose::KeyDerivation),
                "javascript.crypto.pbkdf2",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if calls_crypto(&lower, "privateencrypt")
            || calls_crypto(&lower, "publicdecrypt")
            || calls_crypto(&lower, "privatedecrypt")
            || calls_crypto(&lower, "publicencrypt")
        {
            emit(
                &algorithm("RSA", "RSA", Purpose::KeyTransport),
                "javascript.crypto.rsa_encryption",
                Confidence::High,
                Vec::new(),
            );
            continue;
        }
        if calls_crypto(&lower, "sign") || calls_crypto(&lower, "verify") {
            if let Some(value) = first {
                if let Some(detected) = parse_algorithm_string(&value, Some(Purpose::Signing)) {
                    emit(
                        &detected,
                        "javascript.crypto.sign",
                        Confidence::High,
                        Vec::new(),
                    );
                }
            }
            continue;
        }
    }

    // jose exposes algorithms through chained header setters rather than a
    // single call argument. Scan alg properties when jose is imported.
    if imports.values().any(|module| module.starts_with("jose")) {
        walk(tree.root_node(), &mut |node| {
            if node.kind() != "pair" {
                return;
            }
            let Some(key) = node.child_by_field_name("key") else {
                return;
            };
            let name = node_text(key, source).trim_matches(|c| c == '"' || c == '\'');
            if name != "alg" {
                return;
            }
            let Some(value) = node.child_by_field_name("value") else {
                return;
            };
            let text = node_text(value, source).trim_matches(|c| c == '"' || c == '\'' || c == '`');
            if let Some(detected) = parse_algorithm_string(text, Some(Purpose::Signing)) {
                findings.push(finding(
                    SCANNER,
                    "javascript.jose.algorithm",
                    path,
                    language,
                    AssetType::Source,
                    line_of(node),
                    end_line_of(node),
                    &detected,
                    Some("jose"),
                    "JWT alg",
                    evidence(source, node.start_position().row, node.end_position().row),
                    Confidence::Medium,
                    Vec::new(),
                ));
            }
        });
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

fn normalize_window(raw: &str) -> String {
    raw.strip_prefix("window.")
        .or_else(|| raw.strip_prefix("globalThis."))
        .or_else(|| raw.strip_prefix("global."))
        .unwrap_or(raw)
        .to_string()
}

fn collect_imports(source: &str) -> BTreeMap<String, String> {
    fn regex() -> &'static [Regex; 4] {
        static RES: OnceLock<[Regex; 4]> = OnceLock::new();
        RES.get_or_init(|| {
            [
                Regex::new(r#"(?m)^\s*import\s+(?:\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)|([A-Za-z_$][A-Za-z0-9_$]*))\s+from\s*['"]([^'"]+)['"]"#)
                    .expect("valid import regex"),
                Regex::new(r#"(?m)^\s*import\s*\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]"#)
                    .expect("valid named import regex"),
                Regex::new(r#"(?m)(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"#)
                    .expect("valid require regex"),
                Regex::new(r#"(?m)(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"#)
                    .expect("valid named require regex"),
            ]
        })
    }

    let mut imports = BTreeMap::new();
    let [
        namespace_import,
        named_import,
        namespace_require,
        named_require,
    ] = regex();
    for captures in namespace_import.captures_iter(source) {
        let local = captures.get(1).or_else(|| captures.get(2));
        let Some(local) = local else { continue };
        let Some(module) = captures.get(3) else {
            continue;
        };
        imports.insert(
            local.as_str().to_string(),
            normalize_module(module.as_str()),
        );
    }
    for captures in named_import.captures_iter(source) {
        let (Some(names), Some(module)) = (captures.get(1), captures.get(2)) else {
            continue;
        };
        add_named(&mut imports, names.as_str(), module.as_str());
    }
    for captures in namespace_require.captures_iter(source) {
        let (Some(local), Some(module)) = (captures.get(1), captures.get(2)) else {
            continue;
        };
        imports.insert(
            local.as_str().to_string(),
            normalize_module(module.as_str()),
        );
    }
    for captures in named_require.captures_iter(source) {
        let (Some(names), Some(module)) = (captures.get(1), captures.get(2)) else {
            continue;
        };
        add_named(&mut imports, names.as_str(), module.as_str());
    }
    imports
}

fn add_named(imports: &mut BTreeMap<String, String>, names: &str, module: &str) {
    let module = normalize_module(module);
    for item in names.split(',') {
        let mut words = item.split_whitespace();
        let Some(name) = words.next() else { continue };
        if name == "type" {
            continue;
        }
        let alias = if words.next() == Some("as") {
            words.next()
        } else {
            None
        };
        let local = alias.unwrap_or(name);
        imports.insert(local.to_string(), format!("{module}.{name}"));
    }
}

fn normalize_module(module: &str) -> String {
    if module == "node:crypto" {
        "crypto".to_string()
    } else {
        module.trim().to_string()
    }
}

fn resolve(raw: &str, imports: &BTreeMap<String, String>) -> String {
    if let Some(rest) = raw.strip_prefix("require(") {
        if let Some(end) = rest.find(')') {
            let module = rest[..end]
                .trim()
                .trim_matches(|c| c == '"' || c == '\'' || c == '`');
            let tail = rest[end + 1..].trim_start_matches('.');
            let module = normalize_module(module);
            return if tail.is_empty() {
                module
            } else {
                format!("{module}.{tail}")
            };
        }
    }
    let first = raw.split('.').next().unwrap_or("");
    let Some(target) = imports.get(first) else {
        return raw.to_string();
    };
    format!("{target}{}", &raw[first.len()..])
}

fn calls_crypto(lower: &str, name: &str) -> bool {
    let suffix = format!("crypto.{name}");
    lower == suffix || lower.ends_with(&format!(".{suffix}"))
}

fn is_generate_key(lower: &str) -> bool {
    [
        "crypto.generatekeypair",
        "crypto.generatekeypairsync",
        "crypto.generatekey",
        "crypto.generatekeysync",
    ]
    .iter()
    .any(|name| lower == *name || lower.ends_with(&format!(".{name}")))
}

fn subtle_purpose(function: &str) -> Purpose {
    match function {
        "sign" | "verify" => Purpose::Signing,
        "encrypt" | "decrypt" | "wrapkey" | "unwrapkey" => Purpose::Encryption,
        "derivekey" | "derivebits" => Purpose::KeyAgreement,
        "generatekey" => Purpose::KeyGeneration,
        _ => Purpose::Unknown,
    }
}

fn library_for(lower: &str) -> Option<&'static str> {
    if lower.contains("crypto-js") {
        Some("crypto-js")
    } else if lower.contains("node-forge") {
        Some("node-forge")
    } else if lower.contains("tweetnacl") {
        Some("tweetnacl")
    } else if lower.contains("@noble/") {
        Some("@noble")
    } else if lower.starts_with("jsonwebtoken.") {
        Some("jsonwebtoken")
    } else if lower.contains("jose") {
        Some("jose")
    } else if lower.contains("webcrypto") || lower.contains("subtle") || lower.contains("crypto.") {
        Some("node:crypto")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qg_parser::parse;

    fn scan_js(source: &str) -> Vec<RawFinding> {
        let tree = parse(Language::JavaScript, source).unwrap();
        scan("app.js", source, &tree, Language::JavaScript)
    }

    #[test]
    fn detects_node_crypto_calls_and_imports() {
        let findings = scan_js(
            "const crypto = require('crypto');\n\
             crypto.createSign('RSA-SHA256');\n\
             crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n\
             crypto.createCipheriv('aes-256-gcm', key, iv);\n",
        );
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "RSA" && f.purpose == Purpose::Signing)
        );
        let rsa = findings
            .iter()
            .find(|f| f.algorithm == "RSA" && f.purpose == Purpose::KeyGeneration)
            .unwrap();
        assert_eq!(rsa.key_size, Some(2048));
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "AES" && f.key_size == Some(256))
        );
    }

    #[test]
    fn detects_webcrypto_objects() {
        let findings = scan_js(
            "const key = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, true, ['sign']);\n\
             await crypto.subtle.generateKey({name: 'AES-GCM', length: 256}, true, ['encrypt']);\n",
        );
        let ecdsa = findings.iter().find(|f| f.algorithm == "ECDSA").unwrap();
        assert_eq!(ecdsa.curve.as_deref(), Some("P-256"));
        let aes = findings.iter().find(|f| f.algorithm == "AES").unwrap();
        assert_eq!(aes.key_size, Some(256));
    }

    #[test]
    fn resolves_named_imports() {
        let findings = scan_js(
            "import { createHash, createECDH } from 'node:crypto';\n\
             createHash('sha256');\n\
             createECDH('secp256k1');\n",
        );
        assert!(findings.iter().any(|f| f.algorithm == "SHA-256"));
        assert!(
            findings
                .iter()
                .any(|f| f.algorithm == "ECDH" && f.curve.as_deref() == Some("secp256k1"))
        );
    }

    #[test]
    fn does_not_flag_an_unimported_crypto_object() {
        let findings =
            scan_js("const crypto = { createHash: () => 1 };\ncrypto.createHash('sha256');\n");
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_crypto_js_and_noble() {
        let findings = scan_js(
            "import CryptoJS from 'crypto-js';\n\
             import { sha256 } from '@noble/hashes/sha256';\n\
             CryptoJS.AES.encrypt('x', key);\n\
             sha256(new Uint8Array());\n",
        );
        assert!(findings.iter().any(|f| f.algorithm == "AES"));
        assert!(findings.iter().any(|f| f.algorithm == "SHA-256"));
    }
}
