use crate::util::now_iso8601;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

pub const SCHEMA_VERSION: &str = "quantumguard.scan/v1";
pub const TOOL_NAME: &str = "quantumguard";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    JavaScript,
    TypeScript,
    Go,
    Certificate,
    Configuration,
    Dependency,
    Unknown,
}

impl Default for Language {
    fn default() -> Self {
        Self::Unknown
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Go => "go",
            Self::Certificate => "certificate",
            Self::Configuration => "configuration",
            Self::Dependency => "dependency",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssetType {
    Source,
    Certificate,
    PublicKey,
    Configuration,
    Dependency,
}

impl fmt::Display for AssetType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Source => "source",
            Self::Certificate => "certificate",
            Self::PublicKey => "public-key",
            Self::Configuration => "configuration",
            Self::Dependency => "dependency",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    KeyAgreement,
    KeyTransport,
    Signing,
    Encryption,
    Hashing,
    KeyDerivation,
    Mac,
    KeyGeneration,
    Authentication,
    Randomness,
    Unknown,
}

impl Default for Purpose {
    fn default() -> Self {
        Self::Unknown
    }
}

impl Purpose {
    pub fn migration_key(self) -> &'static str {
        match self {
            Self::KeyAgreement => "key-agreement",
            Self::KeyTransport => "key-transport",
            Self::Signing => "signing",
            Self::Encryption => "encryption",
            Self::Hashing => "hashing",
            Self::KeyDerivation => "key-derivation",
            Self::Mac => "mac",
            Self::KeyGeneration => "key-generation",
            Self::Authentication => "authentication",
            Self::Randomness => "randomness",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_public_key_purpose(self) -> bool {
        matches!(
            self,
            Self::KeyAgreement
                | Self::KeyTransport
                | Self::Signing
                | Self::Authentication
                | Self::KeyGeneration
        )
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::KeyAgreement => "key agreement",
            Self::KeyTransport => "key transport",
            Self::Signing => "signing",
            Self::Encryption => "encryption",
            Self::Hashing => "hashing",
            Self::KeyDerivation => "key derivation",
            Self::Mac => "message authentication",
            Self::KeyGeneration => "key generation",
            Self::Authentication => "authentication",
            Self::Randomness => "randomness",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumStatus {
    Vulnerable,
    Pqc,
    Hybrid,
    Review,
    ClassicallyWeak,
    Unknown,
}

impl fmt::Display for QuantumStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Vulnerable => "quantum-vulnerable",
            Self::Pqc => "post-quantum",
            Self::Hybrid => "hybrid",
            Self::Review => "review",
            Self::ClassicallyWeak => "classically-weak",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Default for Priority {
    fn default() -> Self {
        Self::None
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(s)
    }
}

impl FromStr for Priority {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Ok(Self::None),
            "low" => Ok(Self::Low),
            "medium" | "moderate" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(format!(
                "unknown priority '{other}' (expected none, low, medium, high or critical)"
            )),
        }
    }
}

/// A deterministic, repository-relative finding.
///
/// Fingerprints are derived only from stable detection data. Runtime metadata
/// such as timestamps and durations lives on the enclosing report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub rule_version: String,
    pub scanner_id: String,
    pub scanner_version: String,
    pub asset_type: AssetType,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub language: Language,
    pub algorithm: String,
    pub algorithm_family: String,
    pub purpose: Purpose,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_set: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    pub evidence: String,
    pub confidence: Confidence,
    pub classical_assessment: String,
    pub quantum_assessment: QuantumStatus,
    pub migration_priority: Priority,
    pub explanation: String,
    pub migration_candidates: Vec<String>,
    pub standards: Vec<String>,
}

impl Finding {
    pub fn display_algorithm(&self) -> String {
        if let Some(curve) = &self.curve {
            if !self.algorithm.eq_ignore_ascii_case(curve) {
                return format!("{} ({curve})", self.algorithm);
            }
        }
        if let Some(set) = &self.parameter_set {
            return format!("{}-{set}", self.algorithm);
        }
        if let Some(size) = self.key_size {
            return format!("{}-{size}", self.algorithm);
        }
        self.algorithm.clone()
    }
}

/// Scanner output before deterministic policy evaluation.
#[derive(Debug, Clone)]
pub struct RawFinding {
    pub rule_id: String,
    pub rule_version: String,
    pub scanner_id: String,
    pub scanner_version: String,
    pub asset_type: AssetType,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub language: Language,
    pub algorithm: String,
    pub algorithm_family: String,
    pub purpose: Purpose,
    pub key_size: Option<u32>,
    pub curve: Option<String>,
    pub parameter_set: Option<String>,
    pub library: Option<String>,
    pub api: Option<String>,
    pub evidence: String,
    pub confidence: Confidence,
    pub notes: Vec<String>,
}

/// Stable finding fingerprint. The ingredient list is part of the schema
/// contract: changing it invalidates stored fingerprints.
pub fn stable_id(
    rule_id: &str,
    path: &str,
    start_line: u32,
    algorithm: &str,
    purpose: Purpose,
    asset_type: AssetType,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update([0]);
    hasher.update(path.as_bytes());
    hasher.update([0]);
    hasher.update(start_line.to_le_bytes());
    hasher.update([0]);
    hasher.update(algorithm.as_bytes());
    hasher.update([0]);
    hasher.update(purpose.migration_key().as_bytes());
    hasher.update([0]);
    hasher.update(asset_type.to_string().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(20);
    for byte in &digest[..10] {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanWarning {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

impl ScanWarning {
    pub fn new(path: Option<String>, message: impl Into<String>) -> Self {
        Self {
            path,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ScanStats {
    pub files_discovered: usize,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
    #[serde(default)]
    pub skipped: BTreeMap<String, usize>,
    #[serde(default)]
    pub warnings: Vec<ScanWarning>,
    pub complete: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Readiness {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
    pub status: String,
    pub formula: String,
    pub basis: String,
}

impl Readiness {
    pub fn insufficient(basis: impl Into<String>) -> Self {
        Self {
            score: None,
            status: "insufficient-data".to_string(),
            formula: readiness_formula(),
            basis: basis.into(),
        }
    }
}

pub fn readiness_formula() -> String {
    "score = round(100 * (PQC + 0.5 * hybrid) / (vulnerable + PQC + hybrid)); \
     asymmetric findings only; unknown and review-only assets excluded; \
     at least 3 classified asymmetric assets are required."
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Summary {
    pub total_assets: usize,
    pub quantum_vulnerable: usize,
    pub standardized_pqc: usize,
    pub hybrid: usize,
    pub requires_review: usize,
    pub classically_weak: usize,
    pub unknown: usize,
    pub migration_candidates: usize,
    #[serde(default)]
    pub by_priority: BTreeMap<String, usize>,
    #[serde(default)]
    pub by_confidence: BTreeMap<String, usize>,
    pub readiness: Readiness,
}

impl Summary {
    pub fn empty() -> Self {
        Self {
            total_assets: 0,
            quantum_vulnerable: 0,
            standardized_pqc: 0,
            hybrid: 0,
            requires_review: 0,
            classically_weak: 0,
            unknown: 0,
            migration_candidates: 0,
            by_priority: BTreeMap::new(),
            by_confidence: BTreeMap::new(),
            readiness: Readiness::insufficient("No cryptographic assets were discovered."),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryEntry {
    pub algorithm: String,
    pub display_name: String,
    pub family: String,
    pub count: usize,
    pub purposes: Vec<Purpose>,
    pub quantum_assessment: QuantumStatus,
    pub highest_priority: Priority,
    #[serde(default)]
    pub key_sizes: Vec<u32>,
    #[serde(default)]
    pub curves: Vec<String>,
    #[serde(default)]
    pub parameter_sets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
    pub policy_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_at: String,
    pub target: String,
    pub findings: Vec<Finding>,
    pub inventory: Vec<InventoryEntry>,
    pub summary: Summary,
    pub stats: ScanStats,
}

impl ScanReport {
    pub fn new(
        target: impl Into<String>,
        policy_version: impl Into<String>,
        findings: Vec<Finding>,
        inventory: Vec<InventoryEntry>,
        summary: Summary,
        stats: ScanStats,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            tool: ToolInfo {
                name: TOOL_NAME.to_string(),
                version: TOOL_VERSION.to_string(),
                policy_version: policy_version.into(),
            },
            generated_at: now_iso8601(),
            target: target.into(),
            findings,
            inventory,
            summary,
            stats,
        }
    }

    /// Basic validation used before AI advice and by tests. Full JSON Schema
    /// validation is available in `schemas/`.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported scan schema '{}', expected '{SCHEMA_VERSION}'",
                self.schema_version
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        for finding in &self.findings {
            if finding.id.is_empty() {
                return Err("finding with empty id".to_string());
            }
            if !ids.insert(finding.id.as_str()) {
                return Err(format!("duplicate finding id '{}'", finding.id));
            }
            if finding.path.starts_with('/') || finding.path.split('/').any(|part| part == "..") {
                return Err(format!(
                    "finding path is not repository-relative: {}",
                    finding.path
                ));
            }
        }
        Ok(())
    }
}

/// Path used in human-readable lock-free output.
pub fn display_target(root: &std::path::Path) -> String {
    root.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| ".".to_string())
}

pub fn config_path_candidate(root: &std::path::Path) -> PathBuf {
    root.join("quantumguard.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_location_sensitive() {
        let a = stable_id(
            "python.rsa",
            "app.py",
            10,
            "RSA",
            Purpose::Signing,
            AssetType::Source,
        );
        let b = stable_id(
            "python.rsa",
            "app.py",
            10,
            "RSA",
            Purpose::Signing,
            AssetType::Source,
        );
        let c = stable_id(
            "python.rsa",
            "app.py",
            11,
            "RSA",
            Purpose::Signing,
            AssetType::Source,
        );
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 20);
    }

    #[test]
    fn priority_parsing() {
        assert_eq!("HIGH".parse::<Priority>().unwrap(), Priority::High);
        assert!("urgent".parse::<Priority>().is_err());
    }

    #[test]
    fn display_algorithm_uses_parameters() {
        let mut f = Finding {
            id: "x".into(),
            rule_id: "r".into(),
            rule_version: "1".into(),
            scanner_id: "s".into(),
            scanner_version: "1".into(),
            asset_type: AssetType::Source,
            path: "a.py".into(),
            start_line: 1,
            end_line: 1,
            language: Language::Python,
            algorithm: "RSA".into(),
            algorithm_family: "RSA".into(),
            purpose: Purpose::Signing,
            key_size: Some(2048),
            curve: None,
            parameter_set: None,
            library: None,
            api: None,
            evidence: "x".into(),
            confidence: Confidence::High,
            classical_assessment: "x".into(),
            quantum_assessment: QuantumStatus::Vulnerable,
            migration_priority: Priority::High,
            explanation: "x".into(),
            migration_candidates: vec![],
            standards: vec![],
        };
        assert_eq!(f.display_algorithm(), "RSA-2048");
        f.key_size = None;
        f.parameter_set = Some("768".into());
        f.algorithm = "ML-KEM".into();
        assert_eq!(f.display_algorithm(), "ML-KEM-768");
    }
}
