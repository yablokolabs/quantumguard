use super::AssetScan;
use crate::rules::{ConfigContext, DetectedAlgorithm, parse_config_tokens, tls_version};
use crate::util::{evidence, finding};
use qg_core::redact::{redact_evidence, truncate_chars};
use qg_core::{AssetType, Confidence, Language};
use std::collections::BTreeSet;
use std::path::Path;

const SCANNER: &str = "configurations";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectiveKind {
    SshKex,
    SshHostKey,
    SshCipher,
    SshMac,
    TlsVersion,
    TlsCipher,
}

pub fn scan(path: &str, text: &str) -> AssetScan {
    let mut scan = AssetScan::default();
    let library = config_library(path);
    let ssh_config = library == "openssh";
    let mut pending: Option<(DirectiveKind, ConfigContext, String)> = None;
    for (index, raw_line) in text.lines().enumerate() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(value) = line.strip_prefix('-') {
            if let Some((kind, context, directive)) = pending.clone() {
                process_value(
                    path,
                    index as u32 + 1,
                    &evidence(line, 0, 0),
                    &directive,
                    kind,
                    context,
                    library,
                    value.trim().trim_start_matches('-').trim(),
                    &mut scan,
                );
            }
            continue;
        }
        let Some((directive, value)) = parse_directive(line) else {
            continue;
        };
        let Some((kind, context)) = classify_directive(&directive, ssh_config) else {
            pending = None;
            continue;
        };
        if split_tokens(&value).is_empty() {
            pending = Some((kind, context, directive));
            continue;
        }
        pending = None;
        process_value(
            path,
            index as u32 + 1,
            &evidence(line, 0, 0),
            &directive,
            kind,
            context,
            library,
            &value,
            &mut scan,
        );
    }
    scan
}

#[allow(clippy::too_many_arguments)]
fn process_value(
    path: &str,
    line_number: u32,
    evidence: &str,
    directive: &str,
    kind: DirectiveKind,
    context: ConfigContext,
    library: &'static str,
    value: &str,
    scan: &mut AssetScan,
) {
    let tokens = split_tokens(value);
    let mut seen: BTreeSet<(String, String, u32, String)> = BTreeSet::new();

    if kind == DirectiveKind::TlsVersion {
        for token in tokens {
            let Some(detected) = tls_version_value(&token) else {
                continue;
            };
            if seen.insert((
                detected.algorithm.to_string(),
                detected.purpose.to_string(),
                detected.key_size.unwrap_or(0),
                String::new(),
            )) {
                emit(
                    path,
                    line_number,
                    evidence,
                    directive,
                    kind,
                    library,
                    detected,
                    scan,
                );
            }
        }
        return;
    }

    for token in tokens {
        for detected in parse_config_tokens(&token, context) {
            let signature = (
                detected.algorithm.to_string(),
                detected.purpose.to_string(),
                detected.key_size.unwrap_or(0),
                detected.curve.map(str::to_string).unwrap_or_default(),
            );
            if seen.insert(signature) {
                emit(
                    path,
                    line_number,
                    evidence,
                    directive,
                    kind,
                    library,
                    detected,
                    scan,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit(
    path: &str,
    line: u32,
    evidence: &str,
    directive: &str,
    kind: DirectiveKind,
    library: &'static str,
    detected: DetectedAlgorithm,
    scan: &mut AssetScan,
) {
    let (rule, api, notes) = match kind {
        DirectiveKind::SshKex => (
            "config.ssh.kex",
            "SSH KexAlgorithms",
            vec!["SSH key-exchange directive.".to_string()],
        ),
        DirectiveKind::SshHostKey => (
            "config.ssh.host_key",
            "SSH HostKeyAlgorithms",
            vec!["SSH host-key algorithm directive.".to_string()],
        ),
        DirectiveKind::SshCipher => (
            "config.ssh.cipher",
            "SSH Ciphers",
            vec!["SSH symmetric cipher directive.".to_string()],
        ),
        DirectiveKind::SshMac => (
            "config.ssh.mac",
            "SSH MACs",
            vec!["SSH message-authentication directive.".to_string()],
        ),
        DirectiveKind::TlsVersion => (
            "config.tls.version",
            "TLS protocol version",
            vec!["TLS protocol-version directive.".to_string()],
        ),
        DirectiveKind::TlsCipher => (
            "config.tls.cipher",
            "TLS cipher suite",
            vec!["TLS cipher-suite directive.".to_string()],
        ),
    };
    scan.findings.push(finding(
        SCANNER,
        rule,
        path,
        Language::Configuration,
        AssetType::Configuration,
        line,
        line,
        &detected,
        Some(library),
        &truncate_chars(&format!("{api}: {directive}"), 120),
        redact_evidence(evidence),
        Confidence::High,
        notes,
    ));
}

fn classify_directive(directive: &str, ssh_config: bool) -> Option<(DirectiveKind, ConfigContext)> {
    let lower = directive
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    let value = match lower.as_str() {
        "kexalgorithms" => (DirectiveKind::SshKex, ConfigContext::SshKex),
        "hostkeyalgorithms" | "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
            (DirectiveKind::SshHostKey, ConfigContext::SshHostKey)
        }
        "ciphers" if ssh_config => (DirectiveKind::SshCipher, ConfigContext::SshCipher),
        "ciphers" => (DirectiveKind::TlsCipher, ConfigContext::Tls),
        "macs" => (DirectiveKind::SshMac, ConfigContext::SshMac),
        "ssl_protocols" | "ssl_protocol" | "sslprotocol" | "tls_protocols" | "min_version"
        | "tls_min_version" | "min_tls_version" | "tlsversion" => {
            (DirectiveKind::TlsVersion, ConfigContext::Tls)
        }
        "ssl_ciphers" | "sslciphersuite" | "ssl_cipher" | "cipher_suites" | "ciphersuites"
        | "tls_ciphers" | "cipher_suite" | "cipher" => {
            (DirectiveKind::TlsCipher, ConfigContext::Tls)
        }
        _ => return None,
    };
    Some(value)
}

fn parse_directive(line: &str) -> Option<(String, String)> {
    let line = line.trim().trim_end_matches(';').trim();
    let mut parts = line.splitn(2, char::is_whitespace);
    let first = parts.next()?.trim();
    if let Some(rest) = parts.next() {
        let key = first.trim_end_matches(':').trim();
        let value = rest.trim().trim_start_matches('=').trim();
        if !key.is_empty() && !value.is_empty() {
            return Some((key.to_string(), value.to_string()));
        }
    }
    if let Some((key, value)) = line.split_once(':') {
        return Some((
            key.trim().trim_matches('"').to_string(),
            value.trim().to_string(),
        ));
    }
    if let Some((key, value)) = line.split_once('=') {
        return Some((key.trim().to_string(), value.trim().to_string()));
    }
    None
}

fn split_tokens(value: &str) -> Vec<String> {
    value
        .split(|c: char| {
            c.is_whitespace() || matches!(c, ',' | ':' | ';' | '"' | '\'' | '[' | ']' | '{' | '}')
        })
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(|token| token.trim_start_matches(['+', '^']).to_string())
        .filter(|token| !token.is_empty() && !token.starts_with('-'))
        .collect()
}

fn tls_version_value(token: &str) -> Option<DetectedAlgorithm> {
    let trimmed = token.trim_matches(|c| c == '"' || c == '\'');
    let bare = trimmed.to_ascii_lowercase();
    let token = match bare.as_str() {
        "1.0" => "TLSv1.0",
        "1.1" => "TLSv1.1",
        "1.2" => "TLSv1.2",
        "1.3" => "TLSv1.3",
        "3.0" => "SSLv3",
        _ => trimmed,
    };
    tls_version(token)
}

fn strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or(line)
}

fn config_library(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let name = Path::new(&lower)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if name.contains("ssh") {
        "openssh"
    } else if name.contains("nginx") {
        "nginx"
    } else if name.contains("apache") || name.contains("httpd") {
        "apache"
    } else {
        "configuration"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qg_core::Purpose;

    #[test]
    fn parses_nginx_tls_configuration() {
        let scan = scan(
            "nginx.conf",
            "ssl_protocols TLSv1.2 TLSv1.3;\n\
             ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:TLS_AES_128_GCM_SHA256;\n",
        );
        assert!(scan.findings.iter().any(|f| f.algorithm == "TLS 1.2"));
        assert!(scan.findings.iter().any(|f| f.algorithm == "TLS 1.3"));
        assert!(scan.findings.iter().any(|f| f.algorithm == "ECDH"));
        assert!(scan.findings.iter().any(|f| f.algorithm == "RSA"));
        assert!(
            scan.findings
                .iter()
                .any(|f| f.algorithm == "AES" && f.key_size == Some(256))
        );
        assert!(scan.findings.iter().any(|f| f.algorithm == "SHA-384"));
    }

    #[test]
    fn parses_ssh_configuration() {
        let scan = scan(
            "sshd_config",
            "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n\
             HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n\
             Ciphers aes256-gcm@openssh.com\n\
             MACs hmac-sha2-256\n",
        );
        assert!(scan.findings.iter().any(|f| f.algorithm == "X25519"));
        assert!(scan.findings.iter().any(|f| f.algorithm == "ECDH"));
        assert!(scan.findings.iter().any(|f| f.algorithm == "Ed25519"));
        assert!(
            scan.findings
                .iter()
                .any(|f| f.algorithm == "RSA" && f.purpose == Purpose::Signing)
        );
        assert!(
            scan.findings
                .iter()
                .any(|f| f.algorithm == "AES" && f.key_size == Some(256))
        );
        assert!(scan.findings.iter().any(|f| f.algorithm == "HMAC"));
    }

    #[test]
    fn parses_yaml_and_bare_versions() {
        let scan = scan(
            "tls.yaml",
            "min_version: \"1.3\"\ncipher_suites:\n  - TLS_AES_256_GCM_SHA384\n",
        );
        assert!(scan.findings.iter().any(|f| f.algorithm == "TLS 1.3"));
        assert!(scan.findings.iter().any(|f| f.algorithm == "AES"));
    }

    #[test]
    fn benign_configuration_is_ignored() {
        let scan = scan("app.yaml", "name: app\nport: 8080\n");
        assert!(scan.findings.is_empty());
        assert!(scan.complete);
    }
}
