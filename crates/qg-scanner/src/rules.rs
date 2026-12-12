use qg_core::Purpose;
use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedAlgorithm {
    pub algorithm: &'static str,
    pub family: &'static str,
    pub purpose: Purpose,
    pub key_size: Option<u32>,
    pub curve: Option<&'static str>,
    pub parameter_set: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigContext {
    Tls,
    SshKex,
    SshHostKey,
    SshCipher,
    SshMac,
    Generic,
}

fn token(algorithm: &'static str, family: &'static str, purpose: Purpose) -> DetectedAlgorithm {
    DetectedAlgorithm {
        algorithm,
        family,
        purpose,
        key_size: None,
        curve: None,
        parameter_set: None,
    }
}

fn bits_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^0-9])(1024|2048|3072|4096|8192)(?:[^0-9]|$)")
            .expect("valid RSA bit-size regex")
    })
}

fn rsa_bits(text: &str) -> Option<u32> {
    bits_regex()
        .captures(text)
        .and_then(|captures| captures.get(1))
        .and_then(|value| value.as_str().parse().ok())
}

fn aes_bits(text: &str) -> Option<u32> {
    let lower = text.to_ascii_lowercase();
    [256u32, 192, 128].into_iter().find(|size| {
        lower.contains(&format!("aes-{size}"))
            || lower.contains(&format!("aes{size}"))
            || lower.contains(&format!("aes_{size}"))
    })
}

pub fn curve_from_text(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("p-256")
        || lower.contains("secp256r1")
        || lower.contains("prime256v1")
        || lower.contains("nistp256")
        || lower.contains("nist-p256")
        || lower.contains("p256(")
        || lower.ends_with("p256")
    {
        return Some("P-256");
    }
    if lower.contains("p-384")
        || lower.contains("secp384r1")
        || lower.contains("nistp384")
        || lower.contains("nist-p384")
        || lower.contains("p384(")
        || lower.ends_with("p384")
    {
        return Some("P-384");
    }
    if lower.contains("p-521")
        || lower.contains("secp521r1")
        || lower.contains("nistp521")
        || lower.contains("nist-p521")
        || lower.contains("p521(")
        || lower.ends_with("p521")
    {
        return Some("P-521");
    }
    if lower.contains("secp256k1") {
        return Some("secp256k1");
    }
    if lower.contains("x25519") {
        return Some("X25519");
    }
    None
}

/// Parse one algorithm identifier or designator into a canonical algorithm.
/// `hint` biases ambiguous API contexts (for example createSign vs. createECDH).
pub fn parse_algorithm_string(text: &str, hint: Option<Purpose>) -> Option<DetectedAlgorithm> {
    let lower = text
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }

    let mut detected = parse_core(&lower)?;
    if let Some(hint) = hint {
        match detected.algorithm {
            "RSA" | "DSA" | "ECDSA" | "EC" | "Ed25519" | "ML-DSA" | "SLH-DSA" => {
                if matches!(
                    hint,
                    Purpose::KeyTransport | Purpose::Authentication | Purpose::KeyAgreement
                ) {
                    detected.purpose = hint;
                }
            }
            "ECDH" | "X25519" | "DH" | "ML-KEM" => {
                if hint == Purpose::KeyTransport {
                    detected.purpose = Purpose::KeyTransport;
                }
            }
            "AES" | "ChaCha20-Poly1305" | "3DES" | "DES" | "RC4" => {
                detected.purpose = Purpose::Encryption;
            }
            _ => {}
        }
    }
    Some(detected)
}

fn parse_core(lower: &str) -> Option<DetectedAlgorithm> {
    if lower.contains("x25519mlkem768")
        || (lower.contains("x25519")
            && (lower.contains("mlkem768") || lower.contains("ml-kem-768")))
    {
        let mut found = token("X25519MLKEM768", "Hybrid", Purpose::KeyAgreement);
        found.parameter_set = Some("768");
        return Some(found);
    }

    if lower.contains("ml-kem") || lower.contains("mlkem") || lower.contains("kyber") {
        let mut found = token("ML-KEM", "PQC", Purpose::KeyAgreement);
        found.parameter_set = parameter(lower, &["1024", "768", "512"]);
        return Some(found);
    }
    if lower.contains("ml-dsa") || lower.contains("mldsa") || lower.contains("dilithium") {
        let mut found = token("ML-DSA", "PQC", Purpose::Signing);
        found.parameter_set = parameter(lower, &["87", "65", "44"]);
        return Some(found);
    }
    if lower.contains("slh-dsa") || lower.contains("sphincs") {
        let mut found = token("SLH-DSA", "PQC", Purpose::Signing);
        for (needle, set) in [
            ("256f", "SHA2-256f"),
            ("256s", "SHA2-256s"),
            ("192f", "SHA2-192f"),
            ("192s", "SHA2-192s"),
            ("128f", "SHA2-128f"),
            ("128s", "SHA2-128s"),
        ] {
            if lower.contains(needle) {
                found.parameter_set = Some(set);
                break;
            }
        }
        return Some(found);
    }

    if let Some(mut jwt) = jwt_algorithm(lower) {
        if jwt.curve.is_none() {
            jwt.curve = curve_from_text(lower);
        }
        return Some(jwt);
    }

    if lower.contains("rsa-oaep") || lower.contains("rsa_oaep") {
        let mut found = token("RSA", "RSA", Purpose::KeyTransport);
        found.key_size = rsa_bits(lower);
        return Some(found);
    }
    if lower.contains("rsassa-pkcs1")
        || lower.contains("rsa-pss")
        || lower.contains("rsa_pss")
        || lower.contains("rsa-ssa")
    {
        let mut found = token("RSA", "RSA", Purpose::Signing);
        found.key_size = rsa_bits(lower);
        return Some(found);
    }

    if lower.contains("ecdsa") {
        let mut found = token("ECDSA", "ECC", Purpose::Signing);
        found.curve = curve_from_text(lower);
        return Some(found);
    }
    if lower.contains("ecdh") {
        let mut found = token("ECDH", "ECC", Purpose::KeyAgreement);
        found.curve = curve_from_text(lower);
        return Some(found);
    }
    if lower.contains("ed25519") {
        return Some(token("Ed25519", "ECC", Purpose::Signing));
    }
    if lower.contains("ed448") {
        return Some(token("Unknown", "Unknown", Purpose::Signing));
    }
    if lower.contains("x25519") {
        return Some(token("X25519", "ECC", Purpose::KeyAgreement));
    }
    if lower.contains("x448") {
        return Some(token("Unknown", "Unknown", Purpose::KeyAgreement));
    }
    if lower.contains("diffie-hellman") || has_word(lower, "dh") || lower.contains("dh-") {
        let mut found = token("DH", "Finite-field", Purpose::KeyAgreement);
        found.key_size = rsa_bits(lower);
        return Some(found);
    }
    if has_word(lower, "dsa") || lower.contains("dsa-") {
        let mut found = token("DSA", "DSA", Purpose::Signing);
        found.key_size = rsa_bits(lower);
        return Some(found);
    }
    if lower == "rsa"
        || lower.contains("rsa-")
        || lower.contains("rsa_")
        || lower.starts_with("rsa")
    {
        let mut found = token("RSA", "RSA", Purpose::Signing);
        found.key_size = rsa_bits(lower);
        return Some(found);
    }

    if lower.contains("aes-gcm")
        || lower.contains("aes-cbc")
        || lower.contains("aes-ctr")
        || lower.contains("aes-kw")
        || lower.contains("aes")
    {
        let mut found = token("AES", "Symmetric", Purpose::Encryption);
        found.key_size = aes_bits(lower);
        return Some(found);
    }
    if lower.contains("chacha20") || lower.contains("chacha") {
        return Some(token("ChaCha20-Poly1305", "Symmetric", Purpose::Encryption));
    }
    if lower.contains("3des") || lower.contains("tripledes") || lower.contains("des-cbc3") {
        return Some(token("3DES", "Symmetric", Purpose::Encryption));
    }
    if has_word(lower, "des") {
        return Some(token("DES", "Symmetric", Purpose::Encryption));
    }
    if has_word(lower, "rc4") {
        return Some(token("RC4", "Symmetric", Purpose::Encryption));
    }

    if lower.contains("pbkdf2") {
        return Some(token("PBKDF2", "KDF", Purpose::KeyDerivation));
    }
    if lower.contains("hkdf") {
        return Some(token("HKDF", "KDF", Purpose::KeyDerivation));
    }
    if lower.contains("hmac") {
        return Some(token("HMAC", "MAC", Purpose::Mac));
    }

    if lower.contains("sha3-256") || lower.contains("sha3_256") || lower.contains("sha3256") {
        return Some(token("SHA-3-256", "Hash", Purpose::Hashing));
    }
    if lower.contains("sha3-512") || lower.contains("sha3_512") || lower.contains("sha3512") {
        return Some(token("SHA-3-512", "Hash", Purpose::Hashing));
    }
    if lower.contains("sha-512") || lower.contains("sha512") {
        return Some(token("SHA-512", "Hash", Purpose::Hashing));
    }
    if lower.contains("sha-384") || lower.contains("sha384") {
        return Some(token("SHA-384", "Hash", Purpose::Hashing));
    }
    if lower.contains("sha-256") || lower.contains("sha256") {
        return Some(token("SHA-256", "Hash", Purpose::Hashing));
    }
    if lower.contains("sha-1") || lower.contains("sha1") {
        return Some(token("SHA-1", "Hash", Purpose::Hashing));
    }
    if lower.contains("md5") {
        return Some(token("MD5", "Hash", Purpose::Hashing));
    }

    if let Some(version) = tls_version(lower) {
        return Some(version);
    }

    None
}

fn jwt_algorithm(lower: &str) -> Option<DetectedAlgorithm> {
    let mut found = match lower {
        "rs256" | "rs384" | "rs512" | "ps256" | "ps384" | "ps512" => {
            token("RSA", "RSA", Purpose::Signing)
        }
        "es256" => {
            let mut found = token("ECDSA", "ECC", Purpose::Signing);
            found.curve = Some("P-256");
            found
        }
        "es384" => {
            let mut found = token("ECDSA", "ECC", Purpose::Signing);
            found.curve = Some("P-384");
            found
        }
        "es512" => {
            let mut found = token("ECDSA", "ECC", Purpose::Signing);
            found.curve = Some("P-521");
            found
        }
        "eddsa" => token("Ed25519", "ECC", Purpose::Signing),
        "hs256" | "hs384" | "hs512" => token("HMAC", "MAC", Purpose::Mac),
        _ => return None,
    };
    if lower.starts_with("rs") || lower.starts_with("ps") {
        found.key_size = None;
    }
    Some(found)
}

fn parameter(lower: &str, options: &[&'static str]) -> Option<&'static str> {
    options
        .iter()
        .find(|option| lower.contains(**option))
        .copied()
}

fn has_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == word)
}

pub fn tls_version(text: &str) -> Option<DetectedAlgorithm> {
    let lower = text.to_ascii_lowercase();
    let (name, family) = if lower.contains("sslv3")
        || lower.contains("ssl 3.0")
        || lower.contains("ssl 3")
        || lower.contains("versionssl30")
    {
        ("SSL 3.0", "Protocol")
    } else if lower.contains("tlsv1.3")
        || lower.contains("tls 1.3")
        || lower.contains("tls1.3")
        || lower.contains("tls_version_1_3")
        || lower.contains("versiontls13")
    {
        ("TLS 1.3", "Protocol")
    } else if lower.contains("tlsv1.2")
        || lower.contains("tls 1.2")
        || lower.contains("tls1.2")
        || lower.contains("tls_version_1_2")
        || lower.contains("versiontls12")
    {
        ("TLS 1.2", "Protocol")
    } else if lower.contains("tlsv1.1")
        || lower.contains("tls 1.1")
        || lower.contains("tls1.1")
        || lower.contains("tls_version_1_1")
        || lower.contains("versiontls11")
    {
        ("TLS 1.1", "Protocol")
    } else if lower.contains("tlsv1.0")
        || lower.contains("tls 1.0")
        || lower.contains("tls1.0")
        || lower.contains("tlsv1")
        || lower.contains("tls 1")
        || lower.contains("tls_version_1_0")
        || lower.contains("versiontls10")
    {
        ("TLS 1.0", "Protocol")
    } else {
        return None;
    };
    Some(token(name, family, Purpose::Encryption))
}

/// Parse a cipher suite, SSH algorithm name, or configuration directive value
/// into every cryptographic component it names.
pub fn parse_config_tokens(text: &str, context: ConfigContext) -> Vec<DetectedAlgorithm> {
    let lower = text
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_ascii_lowercase();
    if lower.is_empty() {
        return Vec::new();
    }
    let mut tokens = if looks_like_ssh(&lower) {
        ssh_tokens(&lower)
    } else {
        tls_suite_tokens(&lower)
    };
    if tokens.is_empty() {
        if let Some(single) = parse_algorithm_string(&lower, None) {
            tokens.push(single);
        }
    }
    for token in &mut tokens {
        match context {
            ConfigContext::SshHostKey => {
                if matches!(token.algorithm, "RSA" | "DSA") {
                    token.purpose = Purpose::Signing;
                }
            }
            ConfigContext::Tls
            | ConfigContext::SshKex
            | ConfigContext::SshCipher
            | ConfigContext::SshMac
            | ConfigContext::Generic => {}
        }
    }
    dedupe(tokens)
}

fn looks_like_ssh(lower: &str) -> bool {
    lower.contains("ssh-")
        || lower.contains("ecdh-sha2")
        || lower.contains("curve25519")
        || lower.contains("diffie-hellman")
        || lower.contains("@openssh.com")
        || lower.contains("hmac-sha2")
}

fn ssh_tokens(lower: &str) -> Vec<DetectedAlgorithm> {
    let mut tokens = Vec::new();
    if lower.contains("curve25519") {
        tokens.push(token("X25519", "ECC", Purpose::KeyAgreement));
    } else if lower.contains("ecdh-sha2") {
        let mut found = token("ECDH", "ECC", Purpose::KeyAgreement);
        found.curve = curve_from_text(lower);
        tokens.push(found);
    } else if lower.contains("diffie-hellman") {
        tokens.push(token("DH", "Finite-field", Purpose::KeyAgreement));
    }
    if lower.contains("ssh-ed25519") || lower.contains("sk-ssh-ed25519") {
        tokens.push(token("Ed25519", "ECC", Purpose::Signing));
    } else if lower.contains("ecdsa-sha2") || lower.contains("sk-ecdsa-sha2") {
        let mut found = token("ECDSA", "ECC", Purpose::Signing);
        found.curve = curve_from_text(lower);
        tokens.push(found);
    } else if lower.contains("ssh-rsa") || lower.contains("rsa-sha2") {
        tokens.push(token("RSA", "RSA", Purpose::Signing));
    } else if lower.contains("ssh-dss") {
        tokens.push(token("DSA", "DSA", Purpose::Signing));
    }

    if let Some(bits) = aes_bits(lower) {
        let mut found = token("AES", "Symmetric", Purpose::Encryption);
        found.key_size = Some(bits);
        tokens.push(found);
    } else if lower.contains("chacha20-poly1305") {
        tokens.push(token("ChaCha20-Poly1305", "Symmetric", Purpose::Encryption));
    } else if lower.contains("3des") {
        tokens.push(token("3DES", "Symmetric", Purpose::Encryption));
    } else if lower.contains("des-cbc") {
        tokens.push(token("DES", "Symmetric", Purpose::Encryption));
    }
    if lower.contains("hmac") {
        tokens.push(token("HMAC", "MAC", Purpose::Mac));
    }
    if lower.contains("sha512") {
        tokens.push(token("SHA-512", "Hash", Purpose::Hashing));
    } else if lower.contains("sha384") {
        tokens.push(token("SHA-384", "Hash", Purpose::Hashing));
    } else if lower.contains("sha256") {
        tokens.push(token("SHA-256", "Hash", Purpose::Hashing));
    } else if lower.contains("sha1") {
        tokens.push(token("SHA-1", "Hash", Purpose::Hashing));
    }
    if lower.contains("3des") {
        tokens.push(token("3DES", "Symmetric", Purpose::Encryption));
    }
    tokens
}

fn tls_suite_tokens(lower: &str) -> Vec<DetectedAlgorithm> {
    let mut tokens = Vec::new();
    if lower.contains("ecdhe") || lower.contains("ecc") {
        let mut found = token("ECDH", "ECC", Purpose::KeyAgreement);
        found.curve = curve_from_text(lower);
        tokens.push(found);
    } else if lower.contains("dhe") || lower.contains("_dh_") || lower.contains("-dh-") {
        tokens.push(token("DH", "Finite-field", Purpose::KeyAgreement));
    }
    if lower.contains("ecdsa") {
        let mut found = token("ECDSA", "ECC", Purpose::Authentication);
        found.curve = curve_from_text(lower);
        tokens.push(found);
    }
    if lower.contains("rsa") {
        tokens.push(token("RSA", "RSA", Purpose::Authentication));
    }
    if let Some(bits) = aes_bits(lower) {
        let mut found = token("AES", "Symmetric", Purpose::Encryption);
        found.key_size = Some(bits);
        tokens.push(found);
    } else if lower.contains("chacha20") {
        tokens.push(token("ChaCha20-Poly1305", "Symmetric", Purpose::Encryption));
    } else if lower.contains("3des") {
        tokens.push(token("3DES", "Symmetric", Purpose::Encryption));
    } else if has_word(lower, "des") {
        tokens.push(token("DES", "Symmetric", Purpose::Encryption));
    }
    if lower.contains("rc4") {
        tokens.push(token("RC4", "Symmetric", Purpose::Encryption));
    }
    if lower.contains("sha384") {
        tokens.push(token("SHA-384", "Hash", Purpose::Hashing));
    } else if lower.contains("sha256") {
        tokens.push(token("SHA-256", "Hash", Purpose::Hashing));
    } else if lower.contains("sha512") {
        tokens.push(token("SHA-512", "Hash", Purpose::Hashing));
    } else if lower.contains("sha1") {
        tokens.push(token("SHA-1", "Hash", Purpose::Hashing));
    } else if lower.contains("md5") {
        tokens.push(token("MD5", "Hash", Purpose::Hashing));
    }
    if let Some(version) = tls_version(lower) {
        tokens.push(version);
    }
    tokens
}

pub fn dedupe(tokens: Vec<DetectedAlgorithm>) -> Vec<DetectedAlgorithm> {
    let mut out = Vec::new();
    for token in tokens {
        if !out.iter().any(|existing: &DetectedAlgorithm| {
            existing.algorithm == token.algorithm
                && existing.purpose == token.purpose
                && existing.key_size == token.key_size
                && existing.curve == token.curve
                && existing.parameter_set == token.parameter_set
        }) {
            out.push(token);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_algorithms() {
        assert_eq!(
            parse_algorithm_string("RSA-2048", None).unwrap().key_size,
            Some(2048)
        );
        assert_eq!(
            parse_algorithm_string("aes-256-gcm", None)
                .unwrap()
                .algorithm,
            "AES"
        );
        assert_eq!(
            parse_algorithm_string("AES-128-GCM", None)
                .unwrap()
                .key_size,
            Some(128)
        );
        assert_eq!(parse_algorithm_string("secp256r1", None), None);
        assert_eq!(
            parse_algorithm_string("ML-KEM-768", None)
                .unwrap()
                .parameter_set,
            Some("768")
        );
        assert_eq!(
            parse_algorithm_string("ES256", None).unwrap().curve,
            Some("P-256")
        );
        assert_eq!(
            parse_algorithm_string("TLSv1.2", None).unwrap().algorithm,
            "TLS 1.2"
        );
    }

    #[test]
    fn preserves_purpose_for_rsa_oaep() {
        let found = parse_algorithm_string("RSA-OAEP", None).unwrap();
        assert_eq!(found.purpose, Purpose::KeyTransport);
    }

    #[test]
    fn parses_tls_suite_components() {
        let tokens = parse_config_tokens("ECDHE-RSA-AES256-GCM-SHA384", ConfigContext::Tls);
        assert!(tokens.iter().any(|t| t.algorithm == "ECDH"));
        assert!(tokens.iter().any(|t| t.algorithm == "RSA"));
        assert!(
            tokens
                .iter()
                .any(|t| t.algorithm == "AES" && t.key_size == Some(256))
        );
        assert!(tokens.iter().any(|t| t.algorithm == "SHA-384"));
        assert!(!tokens.iter().any(|t| t.algorithm == "SHA-256"));
    }

    #[test]
    fn parses_ssh_names() {
        let tokens = parse_config_tokens("curve25519-sha256", ConfigContext::SshKex);
        assert!(tokens.iter().any(|t| t.algorithm == "X25519"));
        assert!(tokens.iter().any(|t| t.algorithm == "SHA-256"));
        let host = parse_config_tokens("ssh-ed25519", ConfigContext::SshHostKey);
        assert_eq!(host[0].algorithm, "Ed25519");
    }

    #[test]
    fn aes_sizes_are_not_confused() {
        assert_eq!(
            parse_algorithm_string("AES-128", None).unwrap().key_size,
            Some(128)
        );
        assert_eq!(
            parse_algorithm_string("AES-256", None).unwrap().key_size,
            Some(256)
        );
    }
}
