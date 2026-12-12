use regex::Regex;
use std::sync::OnceLock;

fn private_key_block() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid private key regex")
    })
}

fn bearer_token() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}").expect("valid bearer regex")
    })
}

fn jwt_token() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
            .expect("valid jwt regex")
    })
}

fn secret_assignment() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key)\b(\s*[:=]\s*)(["']?)([^"'\s,;]{4,})"#,
        )
        .expect("valid secret assignment regex")
    })
}

fn base64_blob() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9+/]{40,}={0,2}\b").expect("valid base64 regex"))
}

fn hex_blob() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[a-fA-F0-9]{40,}\b").expect("valid hex regex"))
}

/// Conservative, deterministic redaction for evidence strings and warnings.
/// Algorithm identifiers and parameter sizes are preserved.
pub fn redact(text: &str) -> String {
    let mut out = private_key_block()
        .replace_all(text, "[REDACTED PRIVATE KEY]")
        .into_owned();
    out = jwt_token().replace_all(&out, "[REDACTED JWT]").into_owned();
    out = bearer_token()
        .replace_all(&out, "Bearer [REDACTED]")
        .into_owned();
    out = secret_assignment()
        .replace_all(&out, "${1}${2}${3}[REDACTED]")
        .into_owned();
    out = base64_blob()
        .replace_all(&out, "[REDACTED BLOB]")
        .into_owned();
    out = hex_blob().replace_all(&out, "[REDACTED BLOB]").into_owned();
    out
}

/// Normalize a code excerpt for report evidence: one line, control characters
/// removed, redacted, and length capped.
pub fn redact_evidence(text: &str) -> String {
    let first_line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim();
    let cleaned: String = first_line
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let redacted = redact(&collapsed);
    truncate_chars(&redacted, 240)
}

pub fn contains_private_key(text: &str) -> bool {
    text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----")
}

pub fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_assignments_but_keeps_algorithms() {
        let out = redact_evidence("api_key = \"sk-live-123456789\"  # AES-256-GCM");
        assert!(!out.contains("sk-live"));
        assert!(out.contains("AES-256-GCM"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn preserves_key_sizes_and_hashes() {
        let out = redact_evidence("rsa.generate_private_key(key_size=2048) # SHA-256");
        assert_eq!(out, "rsa.generate_private_key(key_size=2048) # SHA-256");
    }

    #[test]
    fn redacts_private_key_material() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----";
        let out = redact(pem);
        assert_eq!(out, "[REDACTED PRIVATE KEY]");
        assert!(contains_private_key(pem));
        assert!(!contains_private_key("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn redacts_tokens_and_long_blobs() {
        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLWhlcmU";
        assert!(!redact(jwt).contains("eyJhbGci"));
        let blob = "A".repeat(64);
        assert!(redact(&blob).contains("REDACTED"));
    }

    #[test]
    fn truncation_is_bounded() {
        assert_eq!(truncate_chars("abcdef", 10), "abcdef");
        assert_eq!(truncate_chars("abcdef", 5), "ab...");
    }
}
