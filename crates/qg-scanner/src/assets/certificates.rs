use super::AssetScan;
use crate::rules::DetectedAlgorithm;
use crate::util::{dynamic_algorithm, finding};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use qg_core::redact::redact_evidence;
use qg_core::{AssetType, Confidence, Language, Purpose, RawFinding};
use std::path::Path;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::RSAPublicKey;
use x509_parser::x509::SubjectPublicKeyInfo;

const SCANNER: &str = "certificates";
const RULE_VERSION: &str = "1";

pub fn scan(path: &str, bytes: &[u8]) -> AssetScan {
    let mut scan = AssetScan::default();
    let extension = Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let text = std::str::from_utf8(bytes).ok();

    if let Some(text) = text {
        if text.contains("PRIVATE KEY-----") {
            scan.warnings
                .push("private key material was detected and skipped".to_string());
            scan.complete = false;
        }
        if extension == "pub" || text.trim_start().starts_with("ssh-") || text.contains("\nssh-") {
            scan_ssh(path, text, &mut scan);
            if !scan.findings.is_empty() {
                return scan;
            }
        }

        let certificates = pem_blocks(text, "CERTIFICATE");
        for (line, der) in certificates {
            match X509Certificate::from_der(&der) {
                Ok((_, certificate)) => add_certificate(path, line, &certificate, &mut scan),
                Err(_) => {
                    scan.complete = false;
                    scan.warnings
                        .push("could not parse a PEM certificate block".to_string());
                }
            }
        }

        for (line, der) in pem_blocks(text, "PUBLIC KEY") {
            add_spki(path, line, &der, &mut scan);
        }
        for (line, der) in pem_blocks(text, "RSA PUBLIC KEY") {
            match RSAPublicKey::from_der(&der) {
                Ok((_, key)) => {
                    let mut detected = algorithm("RSA", "RSA", Purpose::Authentication);
                    let bits = key.key_size();
                    if bits > 0 {
                        detected.key_size = Some(bits as u32);
                    }
                    push_certificate_finding(
                        path,
                        line,
                        &mut scan,
                        detected,
                        "certificates.rsa_public_key",
                        "RSA public key",
                        "PEM RSA public key",
                        Vec::new(),
                    );
                }
                Err(_) => {
                    scan.complete = false;
                    scan.warnings
                        .push("could not parse an RSA public key".to_string());
                }
            }
        }

        if !scan.findings.is_empty() {
            return scan;
        }
        if text.contains("PRIVATE KEY-----") {
            return scan;
        }
    }

    if matches!(extension.as_str(), "der" | "cer") {
        if let Ok((_, certificate)) = X509Certificate::from_der(bytes) {
            add_certificate(path, 1, &certificate, &mut scan);
            return scan;
        }
        if add_spki(path, 1, bytes, &mut scan) {
            return scan;
        }
        if let Ok((_, key)) = RSAPublicKey::from_der(bytes) {
            let mut detected = algorithm("RSA", "RSA", Purpose::Authentication);
            let bits = key.key_size();
            if bits > 0 {
                detected.key_size = Some(bits as u32);
            }
            push_certificate_finding(
                path,
                1,
                &mut scan,
                detected,
                "certificates.rsa_public_key",
                "RSA public key",
                "DER RSA public key",
                Vec::new(),
            );
            return scan;
        }
    }

    if scan.findings.is_empty() {
        scan.complete = false;
        scan.warnings.push(
            "file has a certificate-like extension but no supported key material".to_string(),
        );
    }
    scan
}

fn add_certificate(path: &str, line: u32, certificate: &X509Certificate<'_>, scan: &mut AssetScan) {
    let public_oid = certificate.public_key().algorithm.algorithm.to_id_string();
    let signature_oid = certificate.signature_algorithm.algorithm.to_id_string();
    let signature = signature_name(&signature_oid);
    let parsed_key = certificate.public_key().parsed().ok();
    let key_bits = parsed_key.as_ref().map(|key| key.key_size()).unwrap_or(0);
    let curve_oid = certificate
        .public_key()
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.as_oid().ok())
        .map(|oid| oid.to_id_string());
    let curve = curve_oid
        .as_deref()
        .and_then(curve_from_oid)
        .or_else(|| curve_from_bits(key_bits));

    let mut detected = public_key_algorithm(&public_oid, curve);
    if detected.algorithm == "Unknown" {
        if let Some((sig, _)) = signature {
            detected = signature_algorithm(sig);
        }
    }
    if matches!(detected.algorithm, "RSA" | "DSA") && key_bits > 0 {
        detected.key_size = Some(key_bits as u32);
    }

    let subject = redact_evidence(&certificate.subject().to_string());
    let issuer = redact_evidence(&certificate.issuer().to_string());
    let signature_desc = signature
        .map(|(name, _)| name)
        .unwrap_or(signature_oid.as_str());
    let mut notes = vec![format!(
        "X.509 certificate subject='{subject}' issuer='{issuer}' signature={signature_desc} public-key-oid={public_oid}."
    )];
    if let Some((_, Some(hash))) = signature {
        notes.push(format!("Certificate signature digest: {hash}."));
        if matches!(hash, "SHA-1" | "MD5") {
            notes.push(
                "The certificate signature uses a classically weak digest; this is independent of quantum migration."
                    .to_string(),
            );
        }
    }
    if detected.algorithm == "Unknown" {
        scan.complete = false;
        scan.warnings.push(format!(
            "unsupported X.509 public-key algorithm OID {public_oid}"
        ));
    }

    let evidence = format!("certificate subject='{subject}' signature={signature_desc}");
    push_certificate_finding(
        path,
        line,
        scan,
        detected,
        "certificates.x509",
        "X.509 certificate",
        &evidence,
        notes,
    );

    if let Some((_, Some(hash))) = signature {
        let detected_hash = algorithm(hash, "Hash", Purpose::Hashing);
        push_certificate_finding(
            path,
            line,
            scan,
            detected_hash,
            "certificates.signature_hash",
            "X.509 signature digest",
            &evidence,
            vec![format!(
                "Digest used by certificate signature {signature_desc}."
            )],
        );
    }
}

fn add_spki(path: &str, line: u32, der: &[u8], scan: &mut AssetScan) -> bool {
    let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(der) else {
        return false;
    };
    let oid = spki.algorithm.algorithm.to_id_string();
    let key_bits = spki.parsed().ok().map(|key| key.key_size()).unwrap_or(0);
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.as_oid().ok())
        .map(|oid| oid.to_id_string());
    let curve = curve_oid
        .as_deref()
        .and_then(curve_from_oid)
        .or_else(|| curve_from_bits(key_bits));
    let mut detected = public_key_algorithm(&oid, curve);
    if matches!(detected.algorithm, "RSA" | "DSA") && key_bits > 0 {
        detected.key_size = Some(key_bits as u32);
    }
    if detected.algorithm == "Unknown" {
        scan.complete = false;
        scan.warnings
            .push(format!("unsupported public-key algorithm OID {oid}"));
    }
    push_certificate_finding(
        path,
        line,
        scan,
        detected,
        "certificates.public_key",
        "PEM public key",
        "PEM SubjectPublicKeyInfo",
        vec![format!("SubjectPublicKeyInfo algorithm OID {oid}.")],
    );
    true
}

#[allow(clippy::too_many_arguments)]
fn push_certificate_finding(
    path: &str,
    line: u32,
    scan: &mut AssetScan,
    detected: DetectedAlgorithm,
    rule: &str,
    api: &str,
    evidence: &str,
    notes: Vec<String>,
) {
    let asset_type = if rule.contains("public_key") {
        AssetType::PublicKey
    } else {
        AssetType::Certificate
    };
    let asset_type = if rule == "certificates.ssh_public_key" {
        AssetType::PublicKey
    } else {
        asset_type
    };
    let finding = finding(
        SCANNER,
        rule,
        path,
        Language::Certificate,
        asset_type,
        line,
        line,
        &detected,
        Some("x509"),
        api,
        redact_evidence(evidence),
        Confidence::High,
        notes,
    );
    let mut finding = finding;
    finding.rule_version = RULE_VERSION.to_string();
    scan.findings.push(finding);
}

fn scan_ssh(path: &str, text: &str, scan: &mut AssetScan) {
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key_type) = parts.next() else {
            continue;
        };
        let kind = key_type.to_ascii_lowercase();
        if !(kind.starts_with("ssh-")
            || kind.starts_with("ecdsa-sha2-")
            || kind.starts_with("sk-ssh-")
            || kind.starts_with("sk-ecdsa-"))
        {
            continue;
        }
        if !matches!(
            kind.as_str(),
            "ssh-rsa"
                | "ssh-ed25519"
                | "ssh-dss"
                | "ecdsa-sha2-nistp256"
                | "ecdsa-sha2-nistp384"
                | "ecdsa-sha2-nistp521"
                | "sk-ssh-ed25519@openssh.com"
                | "sk-ecdsa-sha2-nistp256@openssh.com"
        ) && !kind.contains("-cert-v01@openssh.com")
        {
            continue;
        }

        let mut detected = if kind.contains("rsa") {
            algorithm("RSA", "RSA", Purpose::Authentication)
        } else if kind.contains("ed25519") {
            algorithm("Ed25519", "ECC", Purpose::Authentication)
        } else if kind.contains("ecdsa") {
            let mut found = algorithm("ECDSA", "ECC", Purpose::Authentication);
            found.curve = if kind.contains("nistp384") {
                Some("P-384")
            } else if kind.contains("nistp521") {
                Some("P-521")
            } else {
                Some("P-256")
            };
            found
        } else if kind.contains("dss") {
            algorithm("DSA", "DSA", Purpose::Authentication)
        } else {
            dynamic_algorithm(Purpose::Authentication)
        };

        if let Some(encoded) = parts.next() {
            if let Ok(blob) = BASE64.decode(encoded) {
                if kind.contains("rsa") {
                    if let Some(bits) = ssh_rsa_bits(&blob) {
                        detected.key_size = Some(bits);
                    }
                }
            } else {
                scan.warnings.push(format!(
                    "could not decode SSH public key on line {}",
                    index + 1
                ));
            }
        }
        push_certificate_finding(
            path,
            index as u32 + 1,
            scan,
            detected,
            "certificates.ssh_public_key",
            "SSH public key",
            &format!("SSH public key type={key_type}"),
            Vec::new(),
        );
    }
}

fn ssh_rsa_bits(blob: &[u8]) -> Option<u32> {
    let mut position = 0usize;
    let _kind = ssh_string(blob, &mut position)?;
    let _exponent = ssh_string(blob, &mut position)?;
    let modulus = ssh_string(blob, &mut position)?;
    if modulus.is_empty() {
        return None;
    }
    let bytes = if modulus[0] == 0 {
        modulus.len().saturating_sub(1)
    } else {
        modulus.len()
    };
    Some((bytes * 8) as u32)
}

fn ssh_string<'a>(blob: &'a [u8], position: &mut usize) -> Option<&'a [u8]> {
    if *position + 4 > blob.len() {
        return None;
    }
    let length = u32::from_be_bytes(blob[*position..*position + 4].try_into().ok()?) as usize;
    *position += 4;
    if *position + length > blob.len() {
        return None;
    }
    let value = &blob[*position..*position + length];
    *position += length;
    Some(value)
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

fn public_key_algorithm(oid: &str, curve: Option<&'static str>) -> DetectedAlgorithm {
    let mut detected = match oid {
        "1.2.840.113549.1.1.1" => algorithm("RSA", "RSA", Purpose::Authentication),
        "1.2.840.10045.2.1" => algorithm("ECDSA", "ECC", Purpose::Authentication),
        "1.2.840.10040.4.1" => algorithm("DSA", "DSA", Purpose::Authentication),
        "1.3.101.112" => algorithm("Ed25519", "ECC", Purpose::Authentication),
        "1.3.101.110" => algorithm("X25519", "ECC", Purpose::Authentication),
        "2.16.840.1.101.3.4.3.17" => {
            let mut found = algorithm("ML-DSA", "PQC", Purpose::Authentication);
            found.parameter_set = Some("44");
            found
        }
        "2.16.840.1.101.3.4.3.18" => {
            let mut found = algorithm("ML-DSA", "PQC", Purpose::Authentication);
            found.parameter_set = Some("65");
            found
        }
        "2.16.840.1.101.3.4.3.19" => {
            let mut found = algorithm("ML-DSA", "PQC", Purpose::Authentication);
            found.parameter_set = Some("87");
            found
        }
        _ => dynamic_algorithm(Purpose::Authentication),
    };
    if detected.algorithm == "ECDSA" {
        detected.curve = curve;
    }
    detected
}

fn signature_algorithm(name: &str) -> DetectedAlgorithm {
    let lower = name.to_ascii_lowercase();
    if lower.contains("rsa") {
        algorithm("RSA", "RSA", Purpose::Authentication)
    } else if lower.contains("ecdsa") {
        algorithm("ECDSA", "ECC", Purpose::Authentication)
    } else if lower.contains("ed25519") {
        algorithm("Ed25519", "ECC", Purpose::Authentication)
    } else if lower.contains("ml-dsa") {
        algorithm("ML-DSA", "PQC", Purpose::Authentication)
    } else if lower.contains("dsa") {
        algorithm("DSA", "DSA", Purpose::Authentication)
    } else {
        dynamic_algorithm(Purpose::Authentication)
    }
}

fn signature_name(oid: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match oid {
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption", Some("MD5")),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", Some("SHA-1")),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption", Some("SHA-256")),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption", Some("SHA-384")),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption", Some("SHA-512")),
        "1.2.840.113549.1.1.10" => ("rsassaPss", None),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", Some("SHA-1")),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256", Some("SHA-256")),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384", Some("SHA-384")),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512", Some("SHA-512")),
        "1.2.840.10040.4.3" => ("dsa-with-SHA1", Some("SHA-1")),
        "2.16.840.1.101.3.4.3.2" => ("dsa-with-SHA256", Some("SHA-256")),
        "1.3.101.112" => ("Ed25519", None),
        "1.3.101.113" => ("Ed448", None),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", None),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", None),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", None),
        _ => return None,
    })
}

fn curve_from_oid(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.10045.3.1.7" => Some("P-256"),
        "1.3.132.0.34" => Some("P-384"),
        "1.3.132.0.35" => Some("P-521"),
        "1.3.132.0.10" => Some("secp256k1"),
        "1.3.101.110" => Some("X25519"),
        _ => None,
    }
}

fn curve_from_bits(bits: usize) -> Option<&'static str> {
    match bits {
        256 => Some("P-256"),
        384 => Some("P-384"),
        521 => Some("P-521"),
        _ => None,
    }
}

fn pem_blocks(text: &str, label: &str) -> Vec<(u32, Vec<u8>)> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut offset = 0usize;
    while let Some(start) = text[offset..].find(&begin) {
        let start = offset + start;
        let content_start = start + begin.len();
        let Some(end_offset) = text[content_start..].find(&end) else {
            break;
        };
        let content_end = content_start + end_offset;
        let encoded: String = text[content_start..content_end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let line = text[..start].bytes().filter(|byte| *byte == b'\n').count() as u32 + 1;
        if let Ok(der) = BASE64.decode(encoded) {
            blocks.push((line, der));
        }
        offset = content_end + end.len();
    }
    blocks
}

/// Keep the function available for future certificate-chain reporting.
#[allow(dead_code)]
fn raw_unknown_finding(path: &str, line: u32, oid: &str) -> RawFinding {
    finding(
        SCANNER,
        "certificates.unknown",
        path,
        Language::Certificate,
        AssetType::Certificate,
        line,
        line,
        &dynamic_algorithm(Purpose::Authentication),
        Some("x509"),
        "unknown certificate algorithm",
        format!("unsupported algorithm OID {oid}"),
        Confidence::Low,
        Vec::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate_pem() -> &'static str {
        include_str!("../../../../fixtures/certificates/rsa.crt")
    }

    #[test]
    fn parses_pem_certificate_and_hash() {
        let scan = scan(
            "fixtures/certificates/rsa.crt",
            certificate_pem().as_bytes(),
        );
        assert!(scan.complete);
        assert!(scan.findings.iter().any(|f| f.algorithm == "RSA"));
        assert!(scan.findings.iter().any(|f| f.algorithm == "SHA-256"));
        let rsa = scan.findings.iter().find(|f| f.algorithm == "RSA").unwrap();
        assert_eq!(rsa.key_size, Some(2048));
    }

    #[test]
    fn malformed_certificate_does_not_panic() {
        let scan = scan(
            "bad.crt",
            b"-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n",
        );
        assert!(!scan.complete);
        assert!(scan.findings.is_empty());
    }

    #[test]
    fn private_key_material_is_never_reported() {
        let scan = scan(
            "bundle.pem",
            b"-----BEGIN PRIVATE KEY-----\nMIIEsecret\n-----END PRIVATE KEY-----\n",
        );
        assert!(!scan.complete);
        assert!(scan.findings.is_empty());
        assert!(!scan.warnings.join(" ").contains("MIIEsecret"));
    }
}
