use qg_core::{
    AssetType, Confidence, Finding, InventoryEntry, Priority, Purpose, QuantumStatus, RawFinding,
    Readiness, Summary, stable_id,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use qg_core::util::percentile_label;

const EMBEDDED_POLICY: &str = include_str!("../../../rules/policies/algorithms.toml");

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy database is invalid: {0}")]
    Parse(String),
    #[error("policy database has an invalid rule: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub algorithm: String,
    pub family: String,
    pub quantum: QuantumStatus,
    pub classical: String,
    pub summary: String,
    #[serde(default)]
    pub minimum_secure_key_size: Option<u32>,
    #[serde(default)]
    pub standards: Vec<String>,
    #[serde(default)]
    pub migrations: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: String,
    #[serde(rename = "rule")]
    rules: Vec<Rule>,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub version: String,
    rules: Vec<Rule>,
    index: BTreeMap<String, usize>,
}

impl Policy {
    pub fn embedded() -> Result<Self, PolicyError> {
        Self::from_toml(EMBEDDED_POLICY)
    }

    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let file: PolicyFile =
            toml::from_str(text).map_err(|err| PolicyError::Parse(err.to_string()))?;
        if file.version.trim().is_empty() {
            return Err(PolicyError::Invalid(
                "version must not be empty".to_string(),
            ));
        }
        let mut index = BTreeMap::new();
        for (position, rule) in file.rules.iter().enumerate() {
            if rule.algorithm.trim().is_empty() || rule.family.trim().is_empty() {
                return Err(PolicyError::Invalid(format!(
                    "rule {} must have an algorithm and family",
                    position + 1
                )));
            }
            if index.insert(rule.algorithm.clone(), position).is_some() {
                return Err(PolicyError::Invalid(format!(
                    "duplicate algorithm '{}'",
                    rule.algorithm
                )));
            }
            if rule.summary.trim().is_empty() {
                return Err(PolicyError::Invalid(format!(
                    "rule '{}' must have a summary",
                    rule.algorithm
                )));
            }
            for (purpose, candidates) in &rule.migrations {
                if candidates.is_empty() {
                    return Err(PolicyError::Invalid(format!(
                        "rule '{}' has an empty migration list for '{purpose}'",
                        rule.algorithm
                    )));
                }
            }
        }
        if file.rules.is_empty() {
            return Err(PolicyError::Invalid("policy has no rules".to_string()));
        }
        Ok(Self {
            version: file.version,
            rules: file.rules,
            index,
        })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn rule_for(&self, algorithm: &str) -> Option<&Rule> {
        self.index
            .get(algorithm)
            .and_then(|index| self.rules.get(*index))
    }

    pub fn evaluate(&self, raw: &RawFinding) -> Finding {
        if raw.asset_type == AssetType::Dependency {
            return dependency_finding(raw);
        }

        let rule = self.rule_for(&raw.algorithm);
        let mut quantum = rule
            .map(|rule| rule.quantum)
            .unwrap_or(QuantumStatus::Unknown);
        let family = rule
            .map(|rule| rule.family.clone())
            .unwrap_or_else(|| raw.algorithm_family.clone());
        let mut standards = rule.map(|rule| rule.standards.clone()).unwrap_or_default();
        let mut classical = rule
            .map(|rule| rule.classical.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let mut summary = rule.map(|rule| rule.summary.clone()).unwrap_or_else(|| {
            "Algorithm is not covered by the v0.1 policy database. No classification or migration recommendation is inferred."
                .to_string()
        });
        let mut migrations = rule
            .map(|rule| migrations_for(rule, raw.purpose))
            .unwrap_or_default();

        let minimum = rule.and_then(|rule| rule.minimum_secure_key_size);
        let weak_parameters = match (raw.algorithm.as_str(), raw.key_size, minimum) {
            ("RSA" | "DSA" | "DH", Some(bits), Some(minimum)) => bits < minimum,
            _ => matches!(
                raw.curve.as_deref(),
                Some("P-192" | "secp192r1" | "prime192v1")
            ),
        };

        if weak_parameters {
            if let Some(bits) = raw.key_size {
                classical = format!(
                    "weak-parameters: {bits} bits is below the v0.1 recommended minimum{}; this is a present-day concern.",
                    minimum
                        .map(|min| format!(" of {min} bits"))
                        .unwrap_or_default()
                );
            } else if let Some(curve) = &raw.curve {
                classical = format!(
                    "weak-parameters: curve {curve} is below current classical guidance; this is a present-day concern."
                );
            }
        }

        if raw.algorithm == "AES" {
            match raw.key_size {
                Some(128) => {
                    quantum = QuantumStatus::Review;
                    classical =
                        "AES-128 provides a reduced margin against Grover's algorithm; review data lifetime and required strength."
                            .to_string();
                    migrations = vec!["AES-256-GCM".to_string()];
                }
                Some(192) => {
                    quantum = QuantumStatus::Review;
                    classical =
                        "AES-192 provides a moderate margin against Grover's algorithm; review data lifetime and required strength."
                            .to_string();
                    migrations = vec!["AES-256-GCM".to_string()];
                }
                Some(256) => {
                    quantum = QuantumStatus::Review;
                    classical =
                        "AES-256 retains a comfortable symmetric margin against known quantum speedups and is generally suitable."
                            .to_string();
                    migrations = Vec::new();
                }
                _ => {
                    quantum = QuantumStatus::Review;
                    classical =
                        "AES key length was not statically resolved; review the actual key length and data lifetime."
                            .to_string();
                    migrations = Vec::new();
                }
            }
        }

        // A migration candidate is only meaningful for a classified purpose.
        if matches!(raw.purpose, Purpose::KeyGeneration | Purpose::Unknown)
            && quantum == QuantumStatus::Vulnerable
        {
            summary.push_str(
                " The repository does not establish whether the key is used for signatures or key establishment; candidates therefore include both families.",
            );
        }
        if quantum == QuantumStatus::Vulnerable {
            summary.push_str(
                " Quantum vulnerability is a future-risk assessment, not evidence of a present-day break unless weak parameters are also reported.",
            );
        }

        let mut explanation_parts = vec![summary];
        if let Some(library) = &raw.library {
            explanation_parts.push(format!("Library: {library}."));
        }
        if let Some(api) = &raw.api {
            explanation_parts.push(format!("API: {api}."));
        }
        explanation_parts.extend(raw.notes.iter().cloned());
        if weak_parameters {
            explanation_parts.push(
                "Weak parameters are reported as a classical finding independent of quantum migration priority."
                    .to_string(),
            );
        }

        standards.sort();
        standards.dedup();
        let migration_priority = priority(
            quantum,
            weak_parameters,
            raw.confidence,
            raw.purpose,
            raw.key_size,
        );

        Finding {
            id: stable_id(
                &raw.rule_id,
                &raw.path,
                raw.start_line,
                &raw.algorithm,
                raw.purpose,
                raw.asset_type,
            ),
            rule_id: raw.rule_id.clone(),
            rule_version: raw.rule_version.clone(),
            scanner_id: raw.scanner_id.clone(),
            scanner_version: raw.scanner_version.clone(),
            asset_type: raw.asset_type,
            path: raw.path.clone(),
            start_line: raw.start_line,
            end_line: raw.end_line,
            language: raw.language,
            algorithm: raw.algorithm.clone(),
            algorithm_family: family,
            purpose: raw.purpose,
            key_size: raw.key_size,
            curve: raw.curve.clone(),
            parameter_set: raw.parameter_set.clone(),
            library: raw.library.clone(),
            api: raw.api.clone(),
            evidence: raw.evidence.clone(),
            confidence: raw.confidence,
            classical_assessment: classical,
            quantum_assessment: quantum,
            migration_priority,
            explanation: explanation_parts.join(" "),
            migration_candidates: migrations,
            standards,
        }
    }

    pub fn summarize(&self, findings: &[Finding]) -> Summary {
        let mut summary = Summary::empty();
        summary.total_assets = findings.len();
        let mut by_priority = BTreeMap::new();
        let mut by_confidence = BTreeMap::new();
        for finding in findings {
            match finding.quantum_assessment {
                QuantumStatus::Vulnerable => summary.quantum_vulnerable += 1,
                QuantumStatus::Pqc => summary.standardized_pqc += 1,
                QuantumStatus::Hybrid => summary.hybrid += 1,
                QuantumStatus::Review => summary.requires_review += 1,
                QuantumStatus::ClassicallyWeak => summary.classically_weak += 1,
                QuantumStatus::Unknown => summary.unknown += 1,
            }
            if !finding.migration_candidates.is_empty()
                && finding.quantum_assessment != QuantumStatus::Pqc
            {
                summary.migration_candidates += 1;
            }
            *by_priority
                .entry(finding.migration_priority.to_string())
                .or_insert(0) += 1;
            *by_confidence
                .entry(finding.confidence.to_string())
                .or_insert(0) += 1;
        }
        summary.by_priority = by_priority;
        summary.by_confidence = by_confidence;
        summary.readiness = self.readiness(findings);
        summary
    }

    pub fn readiness(&self, findings: &[Finding]) -> Readiness {
        let asymmetric: Vec<&Finding> = findings
            .iter()
            .filter(|finding| {
                finding.asset_type != AssetType::Dependency
                    && finding.purpose.is_public_key_purpose()
                    && matches!(
                        finding.quantum_assessment,
                        QuantumStatus::Vulnerable | QuantumStatus::Pqc | QuantumStatus::Hybrid
                    )
            })
            .collect();
        let vulnerable = asymmetric
            .iter()
            .filter(|finding| finding.quantum_assessment == QuantumStatus::Vulnerable)
            .count();
        let pqc = asymmetric
            .iter()
            .filter(|finding| finding.quantum_assessment == QuantumStatus::Pqc)
            .count();
        let hybrid = asymmetric
            .iter()
            .filter(|finding| finding.quantum_assessment == QuantumStatus::Hybrid)
            .count();
        let known = vulnerable + pqc + hybrid;
        let ambiguous = findings
            .iter()
            .filter(|finding| {
                finding.asset_type != AssetType::Dependency
                    && finding.purpose.is_public_key_purpose()
                    && finding.quantum_assessment == QuantumStatus::Unknown
            })
            .count();

        if known < 3 {
            return Readiness::insufficient(format!(
                "Insufficient data: {known} classified asymmetric asset(s) found; at least 3 are required for a score. {ambiguous} ambiguous public-key asset(s) were excluded."
            ));
        }

        let score = ((pqc as f64 + 0.5 * hybrid as f64) / known as f64 * 100.0).round() as u8;
        Readiness {
            score: Some(score),
            status: percentile_label(score).to_string(),
            formula: qg_core::readiness_formula(),
            basis: format!(
                "{known} classified asymmetric assets: {vulnerable} vulnerable, {pqc} standardized PQC, {hybrid} hybrid; {ambiguous} ambiguous public-key assets excluded."
            ),
        }
    }

    pub fn inventory(&self, findings: &[Finding]) -> Vec<InventoryEntry> {
        let mut entries: BTreeMap<String, InventoryEntry> = BTreeMap::new();
        for finding in findings {
            let display_name = finding.display_algorithm();
            let entry = entries
                .entry(display_name.clone())
                .or_insert_with(|| InventoryEntry {
                    algorithm: finding.algorithm.clone(),
                    display_name,
                    family: finding.algorithm_family.clone(),
                    count: 0,
                    purposes: Vec::new(),
                    quantum_assessment: finding.quantum_assessment,
                    highest_priority: finding.migration_priority,
                    key_sizes: Vec::new(),
                    curves: Vec::new(),
                    parameter_sets: Vec::new(),
                });
            entry.count += 1;
            entry.purposes.push(finding.purpose);
            entry.highest_priority = entry.highest_priority.max(finding.migration_priority);
            if let Some(size) = finding.key_size {
                entry.key_sizes.push(size);
            }
            if let Some(curve) = &finding.curve {
                entry.curves.push(curve.clone());
            }
            if let Some(set) = &finding.parameter_set {
                entry.parameter_sets.push(set.clone());
            }
        }
        let mut entries: Vec<InventoryEntry> = entries.into_values().collect();
        for entry in &mut entries {
            entry.purposes.sort();
            entry.purposes.dedup();
            entry.key_sizes.sort_unstable();
            entry.key_sizes.dedup();
            entry.curves.sort();
            entry.curves.dedup();
            entry.parameter_sets.sort();
            entry.parameter_sets.dedup();
        }
        entries.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        entries
    }
}

fn dependency_finding(raw: &RawFinding) -> Finding {
    let summary = raw
        .notes
        .first()
        .cloned()
        .unwrap_or_else(|| "Cryptographic dependency detected in a manifest.".to_string());
    Finding {
        id: stable_id(
            &raw.rule_id,
            &raw.path,
            raw.start_line,
            &raw.algorithm,
            raw.purpose,
            raw.asset_type,
        ),
        rule_id: raw.rule_id.clone(),
        rule_version: raw.rule_version.clone(),
        scanner_id: raw.scanner_id.clone(),
        scanner_version: raw.scanner_version.clone(),
        asset_type: raw.asset_type,
        path: raw.path.clone(),
        start_line: raw.start_line,
        end_line: raw.end_line,
        language: raw.language,
        algorithm: raw.algorithm.clone(),
        algorithm_family: "Cryptographic library".to_string(),
        purpose: Purpose::Unknown,
        key_size: None,
        curve: None,
        parameter_set: None,
        library: raw.library.clone(),
        api: None,
        evidence: raw.evidence.clone(),
        confidence: Confidence::Low,
        classical_assessment:
            "unknown: dependency presence does not prove that a specific algorithm is used"
                .to_string(),
        quantum_assessment: QuantumStatus::Unknown,
        migration_priority: Priority::Low,
        explanation: format!(
            "{summary} Dependency presence is evidence of a possible cryptographic capability, not proof of algorithm use. No algorithm was inferred and no migration was recommended."
        ),
        migration_candidates: Vec::new(),
        standards: Vec::new(),
    }
}

fn migrations_for(rule: &Rule, purpose: Purpose) -> Vec<String> {
    rule.migrations
        .get(purpose.migration_key())
        .or_else(|| rule.migrations.get("unknown"))
        .cloned()
        .unwrap_or_default()
}

fn priority(
    quantum: QuantumStatus,
    weak_parameters: bool,
    confidence: Confidence,
    purpose: Purpose,
    key_size: Option<u32>,
) -> Priority {
    if weak_parameters && quantum != QuantumStatus::Pqc {
        return Priority::Critical;
    }
    let base = match quantum {
        QuantumStatus::Vulnerable => match confidence {
            Confidence::High => Priority::High,
            Confidence::Medium | Confidence::Low => Priority::Medium,
        },
        QuantumStatus::ClassicallyWeak => {
            if matches!(
                purpose,
                Purpose::Signing
                    | Purpose::Hashing
                    | Purpose::KeyAgreement
                    | Purpose::Encryption
                    | Purpose::Authentication
            ) {
                Priority::Critical
            } else {
                Priority::High
            }
        }
        QuantumStatus::Hybrid => Priority::Low,
        QuantumStatus::Review => {
            if key_size == Some(128) {
                Priority::Medium
            } else {
                Priority::Low
            }
        }
        QuantumStatus::Pqc => Priority::None,
        QuantumStatus::Unknown => Priority::Low,
    };
    match confidence {
        Confidence::Low => base.min(Priority::Medium),
        Confidence::Medium => base.min(Priority::High),
        Confidence::High => base,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qg_core::{Language, RawFinding};

    fn policy() -> Policy {
        Policy::embedded().unwrap()
    }

    fn raw(algorithm: &str, purpose: Purpose, key_size: Option<u32>) -> RawFinding {
        RawFinding {
            rule_id: format!("test.{algorithm}"),
            rule_version: "1".to_string(),
            scanner_id: "test".to_string(),
            scanner_version: "0.1.0".to_string(),
            asset_type: AssetType::Source,
            path: "app.py".to_string(),
            start_line: 10,
            end_line: 10,
            language: Language::Python,
            algorithm: algorithm.to_string(),
            algorithm_family: "test".to_string(),
            purpose,
            key_size,
            curve: None,
            parameter_set: None,
            library: None,
            api: None,
            evidence: "test evidence".to_string(),
            confidence: Confidence::High,
            notes: Vec::new(),
        }
    }

    #[test]
    fn embedded_policy_loads_and_is_unique() {
        let policy = policy();
        assert!(policy.rules().len() >= 25);
        assert_eq!(policy.version, "2026.12.1");
    }

    #[test]
    fn rsa_signing_and_transport_migrations_preserve_purpose() {
        let policy = policy();
        let signing = policy.evaluate(&raw("RSA", Purpose::Signing, Some(2048)));
        assert_eq!(signing.quantum_assessment, QuantumStatus::Vulnerable);
        assert_eq!(signing.migration_priority, Priority::High);
        assert!(
            signing
                .migration_candidates
                .iter()
                .any(|c| c == "ML-DSA-65")
        );
        assert!(
            !signing
                .migration_candidates
                .iter()
                .any(|c| c == "ML-KEM-768")
        );

        let transport = policy.evaluate(&raw("RSA", Purpose::KeyTransport, Some(2048)));
        assert!(
            transport
                .migration_candidates
                .iter()
                .any(|c| c == "ML-KEM-768")
        );
        assert!(
            !transport
                .migration_candidates
                .iter()
                .any(|c| c == "ML-DSA-65")
        );
    }

    #[test]
    fn weak_rsa_parameters_are_a_present_day_critical() {
        let finding = policy().evaluate(&raw("RSA", Purpose::Signing, Some(1024)));
        assert_eq!(finding.migration_priority, Priority::Critical);
        assert!(finding.classical_assessment.contains("present-day"));
    }

    #[test]
    fn aes_review_depends_on_key_size() {
        let policy = policy();
        let aes128 = policy.evaluate(&raw("AES", Purpose::Encryption, Some(128)));
        assert_eq!(aes128.quantum_assessment, QuantumStatus::Review);
        assert_eq!(aes128.migration_priority, Priority::Medium);
        assert_eq!(aes128.migration_candidates, vec!["AES-256-GCM".to_string()]);

        let aes256 = policy.evaluate(&raw("AES", Purpose::Encryption, Some(256)));
        assert_eq!(aes256.quantum_assessment, QuantumStatus::Review);
        assert!(aes256.migration_candidates.is_empty());
        assert_eq!(aes256.migration_priority, Priority::Low);
    }

    #[test]
    fn pqc_assets_have_no_migration_requirement() {
        let finding = policy().evaluate(&raw("ML-KEM", Purpose::KeyAgreement, None));
        assert_eq!(finding.quantum_assessment, QuantumStatus::Pqc);
        assert_eq!(finding.migration_priority, Priority::None);
        assert!(finding.migration_candidates.is_empty());
    }

    #[test]
    fn unknown_algorithm_is_not_guessed() {
        let mut input = raw("MysteryCipher", Purpose::Encryption, None);
        input.algorithm_family = "unknown".to_string();
        let finding = policy().evaluate(&input);
        assert_eq!(finding.quantum_assessment, QuantumStatus::Unknown);
        assert_eq!(finding.migration_priority, Priority::Low);
        assert!(finding.migration_candidates.is_empty());
        assert!(finding.explanation.contains("not covered"));
    }

    #[test]
    fn dependencies_do_not_claim_algorithm_use() {
        let mut input = raw("cryptography", Purpose::Unknown, None);
        input.asset_type = AssetType::Dependency;
        input.notes = vec!["Dependency 'cryptography' detected in requirements.txt.".to_string()];
        let finding = policy().evaluate(&input);
        assert_eq!(finding.quantum_assessment, QuantumStatus::Unknown);
        assert!(finding.migration_candidates.is_empty());
        assert!(finding.explanation.contains("not proof"));
    }

    #[test]
    fn readiness_requires_enough_evidence() {
        let policy = policy();
        let two = vec![
            policy.evaluate(&raw("RSA", Purpose::Signing, Some(2048))),
            policy.evaluate(&raw("ECDH", Purpose::KeyAgreement, None)),
        ];
        let readiness = policy.readiness(&two);
        assert_eq!(readiness.score, None);
        assert_eq!(readiness.status, "insufficient-data");

        let three = vec![
            policy.evaluate(&raw("RSA", Purpose::Signing, Some(2048))),
            policy.evaluate(&raw("ECDH", Purpose::KeyAgreement, None)),
            policy.evaluate(&raw("ML-KEM", Purpose::KeyAgreement, None)),
        ];
        let readiness = policy.readiness(&three);
        assert_eq!(readiness.score, Some(33));
        assert_eq!(readiness.status, "developing");
    }

    #[test]
    fn inventory_merges_identical_parameters() {
        let policy = policy();
        let findings = vec![
            policy.evaluate(&raw("RSA", Purpose::Signing, Some(2048))),
            policy.evaluate(&raw("RSA", Purpose::KeyTransport, Some(2048))),
            policy.evaluate(&raw("ML-KEM", Purpose::KeyAgreement, None)),
        ];
        let inventory = policy.inventory(&findings);
        let rsa = inventory
            .iter()
            .find(|entry| entry.display_name == "RSA-2048")
            .unwrap();
        assert_eq!(rsa.count, 2);
        assert_eq!(rsa.purposes.len(), 2);
        assert!(inventory.iter().any(|entry| entry.display_name == "ML-KEM"));
    }

    #[test]
    fn invalid_policy_is_rejected() {
        assert!(Policy::from_toml("version = \"1\"\n").is_err());
        assert!(Policy::from_toml("version = \"1\"\n[[rule]]\nalgorithm = \"X\"\nfamily = \"X\"\nquantum = \"nonsense\"\nclassical = \"x\"\nsummary = \"x\"\n").is_err());
    }
}
