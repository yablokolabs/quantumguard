use minijinja::value::Serde;
use minijinja::{AutoEscape, Environment, context};
use qg_core::{AssetType, Finding, Priority, Purpose, ScanReport};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::str::FromStr;

const TEMPLATE: &str = include_str!("../templates/report.html.j2");
const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const CBOM_SCHEMA: &str = "https://cyclonedx.org/schema/bom-1.6.schema.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Terminal,
    Json,
    Sarif,
    Cbom,
    Html,
}

impl ReportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Terminal => "txt",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Cbom => "json",
            Self::Html => "html",
        }
    }
}

impl FromStr for ReportFormat {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "terminal" | "text" | "table" => Ok(Self::Terminal),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "cbom" | "cyclonedx" => Ok(Self::Cbom),
            "html" => Ok(Self::Html),
            other => Err(format!(
                "unknown format '{other}' (expected terminal, json, sarif, cbom or html)"
            )),
        }
    }
}

impl std::fmt::Display for ReportFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Terminal => "terminal",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Cbom => "cbom",
            Self::Html => "html",
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("could not serialize report: {0}")]
    Json(#[from] serde_json::Error),
    #[error("could not render HTML report: {0}")]
    Template(String),
    #[error("could not write report to {}: {source}", path.display())]
    Write {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
}

pub fn render(report: &ScanReport, format: ReportFormat) -> Result<String, ReportError> {
    match format {
        ReportFormat::Terminal => Ok(terminal(report)),
        ReportFormat::Json => Ok(format!("{}\n", serde_json::to_string_pretty(report)?)),
        ReportFormat::Sarif => sarif(report),
        ReportFormat::Cbom => cbom(report),
        ReportFormat::Html => html(report),
    }
}

pub fn write(report: &ScanReport, format: ReportFormat, path: &Path) -> Result<(), ReportError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| ReportError::Write {
                path: path.to_path_buf(),
                source,
            })?;
        }
    }
    let output = render(report, format)?;
    std::fs::write(path, output).map_err(|source| ReportError::Write {
        path: path.to_path_buf(),
        source,
    })
}

pub fn write_stdout(report: &ScanReport, format: ReportFormat) -> Result<(), ReportError> {
    print!("{}", render(report, format)?);
    Ok(())
}

pub fn terminal(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "QuantumGuard {} — cryptographic inventory",
        report.tool.version
    );
    let _ = writeln!(out, "Target:       {}", report.target);
    let _ = writeln!(out, "Policy:       {}", report.tool.policy_version);
    let _ = writeln!(
        out,
        "Files:        {} scanned / {} discovered ({} skipped)",
        report.stats.files_scanned, report.stats.files_discovered, report.stats.files_skipped
    );
    let _ = writeln!(out, "Bytes:        {}", report.stats.bytes_scanned);
    let _ = writeln!(out, "Duration:     {} ms", report.stats.duration_ms);
    if report.stats.complete {
        let _ = writeln!(out, "Coverage:     complete");
    } else {
        let _ = writeln!(
            out,
            "Coverage:     PARTIAL — some files could not be fully analyzed"
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "SUMMARY");
    let _ = writeln!(
        out,
        "  Assets:                 {}",
        report.summary.total_assets
    );
    let _ = writeln!(
        out,
        "  Quantum-vulnerable:     {}",
        report.summary.quantum_vulnerable
    );
    let _ = writeln!(
        out,
        "  Standardized PQC:       {}",
        report.summary.standardized_pqc
    );
    let _ = writeln!(out, "  Hybrid:                 {}", report.summary.hybrid);
    let _ = writeln!(
        out,
        "  Requires review:        {}",
        report.summary.requires_review
    );
    let _ = writeln!(
        out,
        "  Classically weak:       {}",
        report.summary.classically_weak
    );
    let _ = writeln!(out, "  Unknown/unresolved:     {}", report.summary.unknown);
    let _ = writeln!(
        out,
        "  Migration candidates:   {}",
        report.summary.migration_candidates
    );
    match report.summary.readiness.score {
        Some(score) => {
            let _ = writeln!(
                out,
                "  Readiness:              {score}/100 ({})",
                report.summary.readiness.status
            );
            let _ = writeln!(
                out,
                "  Readiness basis:        {}",
                report.summary.readiness.basis
            );
        }
        None => {
            let _ = writeln!(out, "  Readiness:              insufficient data");
            let _ = writeln!(
                out,
                "  Readiness basis:        {}",
                report.summary.readiness.basis
            );
        }
    }
    let _ = writeln!(out);

    if report.inventory.is_empty() {
        let _ = writeln!(out, "No cryptographic assets were discovered.");
    } else {
        let _ = writeln!(out, "INVENTORY");
        let rows: Vec<Vec<String>> = report
            .inventory
            .iter()
            .map(|item| {
                vec![
                    item.display_name.clone(),
                    item.family.clone(),
                    item.count.to_string(),
                    item.quantum_assessment.to_string(),
                    item.highest_priority.to_string(),
                ]
            })
            .collect();
        out.push_str(&table(
            &["ALGORITHM", "FAMILY", "COUNT", "ASSESSMENT", "PRIORITY"],
            &rows,
        ));
    }
    let _ = writeln!(out);

    let mut findings: Vec<&Finding> = report.findings.iter().collect();
    findings.sort_by(|a, b| {
        b.migration_priority
            .cmp(&a.migration_priority)
            .then(a.path.cmp(&b.path))
            .then(a.start_line.cmp(&b.start_line))
            .then(a.algorithm.cmp(&b.algorithm))
    });
    let _ = writeln!(out, "FINDINGS ({})", findings.len());
    if findings.is_empty() {
        let _ = writeln!(out, "No cryptographic findings.");
    } else {
        let rows: Vec<Vec<String>> = findings
            .iter()
            .take(200)
            .map(|finding| {
                vec![
                    finding.migration_priority.to_string(),
                    finding.display_algorithm(),
                    format!("{}:{}", finding.path, finding.start_line),
                    finding.purpose.to_string(),
                    finding.confidence.to_string(),
                ]
            })
            .collect();
        out.push_str(&table(
            &["PRIORITY", "ALGORITHM", "LOCATION", "PURPOSE", "CONFIDENCE"],
            &rows,
        ));
        if findings.len() > 200 {
            let _ = writeln!(
                out,
                "… {} additional findings omitted from terminal output",
                findings.len() - 200
            );
        }
    }
    let _ = writeln!(out);

    let migrations: Vec<&Finding> = findings
        .iter()
        .copied()
        .filter(|finding| !finding.migration_candidates.is_empty())
        .collect();
    let _ = writeln!(out, "MIGRATION CANDIDATES ({})", migrations.len());
    if migrations.is_empty() {
        let _ = writeln!(out, "No migration candidates.");
    } else {
        let rows: Vec<Vec<String>> = migrations
            .iter()
            .take(50)
            .map(|finding| {
                vec![
                    finding.migration_priority.to_string(),
                    finding.display_algorithm(),
                    format!("{}:{}", finding.path, finding.start_line),
                    finding.purpose.to_string(),
                    finding.migration_candidates.join(", "),
                ]
            })
            .collect();
        out.push_str(&table(
            &["PRIORITY", "ALGORITHM", "LOCATION", "PURPOSE", "CANDIDATES"],
            &rows,
        ));
        if migrations.len() > 50 {
            let _ = writeln!(
                out,
                "… {} additional migration candidates omitted",
                migrations.len() - 50
            );
        }
    }
    let _ = writeln!(out);

    if !report.stats.skipped.is_empty() {
        let _ = writeln!(out, "SKIPPED");
        for (reason, count) in &report.stats.skipped {
            let _ = writeln!(out, "  {reason}: {count}");
        }
        let _ = writeln!(out);
    }
    if !report.stats.warnings.is_empty() {
        let _ = writeln!(out, "WARNINGS");
        for warning in report.stats.warnings.iter().take(20) {
            match &warning.path {
                Some(path) => {
                    let _ = writeln!(out, "  {path}: {}", warning.message);
                }
                None => {
                    let _ = writeln!(out, "  {}", warning.message);
                }
            }
        }
        if report.stats.warnings.len() > 20 {
            let _ = writeln!(
                out,
                "  … {} additional warnings omitted",
                report.stats.warnings.len() - 20
            );
        }
        let _ = writeln!(out);
    }
    let _ = writeln!(
        out,
        "Scanning was performed locally. No source code was transmitted and no telemetry was collected."
    );
    let _ = writeln!(
        out,
        "Readiness is an inventory metric, not a probability of surviving an attack or a compliance certification."
    );
    out
}

fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    for (index, header) in headers.iter().enumerate() {
        let _ = write!(out, "{header:<width$}  ", width = widths[index]);
    }
    out.push('\n');
    for width in &widths {
        let _ = write!(out, "{:-<1$}  ", "", *width);
    }
    out.push('\n');
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            let _ = write!(out, "{cell:<width$}  ", width = widths[index]);
        }
        out.push('\n');
    }
    out
}

fn sarif(report: &ScanReport) -> Result<String, ReportError> {
    let mut rule_index: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rules: Vec<Value> = Vec::new();
    for finding in &report.findings {
        if !rule_index.contains_key(finding.rule_id.as_str()) {
            let index = rules.len();
            rule_index.insert(finding.rule_id.as_str(), index);
            rules.push(json!({
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {
                    "text": format!("{} {} ({})", finding.algorithm, finding.purpose, finding.quantum_assessment)
                },
                "fullDescription": { "text": finding.explanation },
                "properties": {
                    "tags": ["cryptography", "post-quantum"],
                    "algorithm": finding.algorithm,
                    "quantumAssessment": finding.quantum_assessment.to_string(),
                    "standards": finding.standards,
                }
            }));
        }
    }

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| {
            let index = rule_index
                .get(finding.rule_id.as_str())
                .copied()
                .unwrap_or(0);
            let mut properties = Map::new();
            properties.insert("algorithm".into(), json!(finding.algorithm));
            properties.insert("purpose".into(), json!(finding.purpose.to_string()));
            properties.insert("assetType".into(), json!(finding.asset_type.to_string()));
            properties.insert(
                "quantumAssessment".into(),
                json!(finding.quantum_assessment.to_string()),
            );
            properties.insert(
                "migrationPriority".into(),
                json!(finding.migration_priority.to_string()),
            );
            properties.insert("confidence".into(), json!(finding.confidence.to_string()));
            properties.insert(
                "classicalAssessment".into(),
                json!(finding.classical_assessment),
            );
            properties.insert(
                "migrationCandidates".into(),
                json!(finding.migration_candidates),
            );
            properties.insert("standards".into(), json!(finding.standards));
            if let Some(key_size) = finding.key_size {
                properties.insert("keySize".into(), json!(key_size));
            }
            if let Some(curve) = &finding.curve {
                properties.insert("curve".into(), json!(curve));
            }
            if let Some(parameter_set) = &finding.parameter_set {
                properties.insert("parameterSet".into(), json!(parameter_set));
            }
            if let Some(library) = &finding.library {
                properties.insert("library".into(), json!(library));
            }
            json!({
                "ruleId": finding.rule_id,
                "ruleIndex": index,
                "level": sarif_level(finding.migration_priority),
                "message": { "text": finding.explanation },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": encode_uri(&finding.path) },
                        "region": {
                            "startLine": finding.start_line,
                            "endLine": finding.end_line.max(finding.start_line)
                        }
                    }
                }],
                "partialFingerprints": {
                    "quantumguardFinding/v1": finding.id
                },
                "properties": properties
            })
        })
        .collect();

    let mut notifications = Vec::new();
    for warning in report.stats.warnings.iter().take(50) {
        notifications.push(json!({
            "level": "warning",
            "message": {
                "text": warning.message,
            }
        }));
    }
    if !report.stats.complete {
        notifications.push(json!({
            "level": "warning",
            "message": {
                "text": "QuantumGuard scan coverage is incomplete; see report statistics."
            }
        }));
    }
    let invocation = json!({
        "executionSuccessful": true,
        "toolExecutionNotifications": notifications,
    });
    let document = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "QuantumGuard",
                    "version": report.tool.version,
                    "informationUri": "https://github.com/yablokolabs/quantumguard",
                    "rules": rules,
                }
            },
            "invocations": [invocation],
            "results": results,
            "properties": {
                "target": report.target,
                "policyVersion": report.tool.policy_version,
                "complete": report.stats.complete,
                "readiness": report.summary.readiness,
            }
        }]
    });
    Ok(format!("{}\n", serde_json::to_string_pretty(&document)?))
}

fn sarif_level(priority: Priority) -> &'static str {
    match priority {
        Priority::Critical => "error",
        Priority::High => "warning",
        Priority::Medium | Priority::Low => "note",
        Priority::None => "none",
    }
}

fn cbom(report: &ScanReport) -> Result<String, ReportError> {
    let components: Vec<Value> = report
        .findings
        .iter()
        .filter(|finding| finding.asset_type != AssetType::Dependency)
        .map(|finding| {
            let is_protocol = matches!(finding.algorithm.as_str(), "TLS 1.0" | "TLS 1.1" | "TLS 1.2" | "TLS 1.3" | "SSL 3.0");
            let crypto = if is_protocol {
                let version = finding
                    .algorithm
                    .split_once(' ')
                    .map(|(_, version)| version)
                    .unwrap_or("");
                json!({
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": version,
                    }
                })
            } else {
                let mut algorithm = Map::new();
                algorithm.insert("primitive".into(), json!(primitive(finding)));
                if let Some(parameter_set) = &finding.parameter_set {
                    algorithm.insert("parameterSetIdentifier".into(), json!(parameter_set));
                } else if let Some(key_size) = finding.key_size {
                    algorithm.insert("parameterSetIdentifier".into(), json!(key_size.to_string()));
                }
                if let Some(curve) = &finding.curve {
                    algorithm.insert("curve".into(), json!(curve));
                }
                algorithm.insert("executionEnvironment".into(), json!("software-plain-ram"));
                algorithm.insert("implementationPlatform".into(), json!("generic"));
                algorithm.insert("certificationLevel".into(), json!(["none"]));
                algorithm.insert("cryptoFunctions".into(), json!(crypto_functions(finding.purpose)));
                json!({
                    "assetType": "algorithm",
                    "algorithmProperties": algorithm,
                })
            };
            json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("urn:quantumguard:{}", finding.id),
                "name": finding.display_algorithm(),
                "description": truncate(&finding.explanation, 500),
                "cryptoProperties": crypto,
                "evidence": {
                    "occurrences": [{
                        "location": finding.path,
                        "line": finding.start_line,
                    }]
                },
                "properties": [
                    { "name": "quantumguard:quantum-assessment", "value": finding.quantum_assessment.to_string() },
                    { "name": "quantumguard:migration-priority", "value": finding.migration_priority.to_string() },
                    { "name": "quantumguard:confidence", "value": finding.confidence.to_string() },
                    { "name": "quantumguard:purpose", "value": finding.purpose.to_string() },
                ]
            })
        })
        .collect();

    let document = json!({
        "$schema": CBOM_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "quantumguard",
                    "version": report.tool.version,
                }]
            },
            "component": {
                "type": "application",
                "name": report.target,
            }
        },
        "components": components,
        "properties": [
            { "name": "quantumguard:policy-version", "value": report.tool.policy_version },
            { "name": "quantumguard:complete", "value": report.stats.complete.to_string() },
            { "name": "quantumguard:readiness-score", "value": report.summary.readiness.score.map(|score| score.to_string()).unwrap_or_else(|| "insufficient-data".to_string()) },
        ]
    });
    Ok(format!("{}\n", serde_json::to_string_pretty(&document)?))
}

fn primitive(finding: &Finding) -> &'static str {
    match finding.algorithm.as_str() {
        "RSA" => match finding.purpose {
            Purpose::Signing | Purpose::Authentication => "signature",
            _ => "pke",
        },
        "ECDSA" | "Ed25519" | "DSA" | "ML-DSA" | "SLH-DSA" => "signature",
        "ECDH" | "X25519" | "DH" => "key-agree",
        "ML-KEM" => "kem",
        "X25519MLKEM768" => "combiner",
        "AES" | "3DES" | "DES" => "block-cipher",
        "RC4" => "stream-cipher",
        "ChaCha20-Poly1305" => "ae",
        "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512" | "SHA-3-256" | "SHA-3-512" | "MD5" => "hash",
        "HMAC" => "mac",
        "PBKDF2" | "HKDF" => "kdf",
        "EC" => "other",
        _ => "unknown",
    }
}

fn crypto_functions(purpose: Purpose) -> Vec<&'static str> {
    match purpose {
        Purpose::Signing | Purpose::Authentication => vec!["sign", "verify"],
        Purpose::KeyTransport | Purpose::Encryption | Purpose::KeyGeneration => {
            vec!["generate", "encrypt", "decrypt"]
        }
        Purpose::KeyAgreement => vec!["keyderive"],
        Purpose::Hashing => vec!["digest"],
        Purpose::Mac => vec!["tag"],
        Purpose::KeyDerivation => vec!["keyderive"],
        Purpose::Randomness => vec!["generate"],
        Purpose::Unknown => vec!["unknown"],
    }
}

fn encode_uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut output: String = text.chars().take(max.saturating_sub(3)).collect();
        output.push_str("...");
        output
    }
}

fn html(report: &ScanReport) -> Result<String, ReportError> {
    let mut env = Environment::new();
    env.set_auto_escape_callback(|_| AutoEscape::Html);
    env.add_template("report", TEMPLATE)
        .map_err(|error| ReportError::Template(error.to_string()))?;
    let template = env
        .get_template("report")
        .map_err(|error| ReportError::Template(error.to_string()))?;
    let readiness_display = report
        .summary
        .readiness
        .score
        .map(|score| format!("{score}/100"))
        .unwrap_or_else(|| "Insufficient data".to_string());
    let report_value: minijinja::Value = Serde(report).into();
    let skipped_rows: Vec<minijinja::Value> = report
        .stats
        .skipped
        .iter()
        .map(|(reason, count)| {
            minijinja::Value::from_pairs([
                ("reason", minijinja::Value::from(reason.clone())),
                ("count", minijinja::Value::from(*count)),
            ])
        })
        .collect();
    template
        .render(context! {
            report => report_value,
            readiness_display => readiness_display,
            has_readiness_score => report.summary.readiness.score.is_some(),
            skipped_rows => skipped_rows,
        })
        .map_err(|error| ReportError::Template(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qg_core::{
        Confidence, InventoryEntry, Language, QuantumStatus, Readiness, ScanStats, Summary,
        ToolInfo,
    };

    fn sample_finding(evidence: &str) -> Finding {
        Finding {
            id: "0123456789abcdef0123".into(),
            rule_id: "python.test".into(),
            rule_version: "1".into(),
            scanner_id: "python".into(),
            scanner_version: "0.1.0".into(),
            asset_type: AssetType::Source,
            path: "src/app.py".into(),
            start_line: 12,
            end_line: 12,
            language: Language::Python,
            algorithm: "RSA".into(),
            algorithm_family: "RSA".into(),
            purpose: Purpose::Signing,
            key_size: Some(2048),
            curve: None,
            parameter_set: None,
            library: Some("cryptography".into()),
            api: Some("rsa.generate_private_key".into()),
            evidence: evidence.into(),
            confidence: Confidence::High,
            classical_assessment: "not known to be practically breakable today".into(),
            quantum_assessment: QuantumStatus::Vulnerable,
            migration_priority: Priority::High,
            explanation: "RSA is quantum-vulnerable. Use ML-DSA for signatures.".into(),
            migration_candidates: vec!["ML-DSA-65".into()],
            standards: vec!["NIST FIPS 204".into()],
        }
    }

    fn sample_report(evidence: &str) -> ScanReport {
        let finding = sample_finding(evidence);
        let mut summary = Summary::empty();
        summary.total_assets = 1;
        summary.quantum_vulnerable = 1;
        summary.migration_candidates = 1;
        summary.by_priority.insert("high".into(), 1);
        summary.by_confidence.insert("high".into(), 1);
        summary.readiness = Readiness::insufficient("one classified asset; at least 3 required");
        let inventory = vec![InventoryEntry {
            algorithm: "RSA".into(),
            display_name: "RSA-2048".into(),
            family: "RSA".into(),
            count: 1,
            purposes: vec![Purpose::Signing],
            quantum_assessment: QuantumStatus::Vulnerable,
            highest_priority: Priority::High,
            key_sizes: vec![2048],
            curves: Vec::new(),
            parameter_sets: Vec::new(),
        }];
        let mut stats = ScanStats {
            files_discovered: 3,
            files_scanned: 2,
            files_skipped: 1,
            complete: false,
            ..Default::default()
        };
        stats.skipped.insert("unsupported".into(), 1);
        stats.warnings.push(qg_core::ScanWarning::new(
            Some("src/app.py".into()),
            "syntax errors; findings may be incomplete",
        ));
        ScanReport {
            schema_version: qg_core::SCHEMA_VERSION.into(),
            tool: ToolInfo {
                name: "quantumguard".into(),
                version: "0.1.0".into(),
                policy_version: "test".into(),
            },
            generated_at: "2026-01-01T00:00:00Z".into(),
            target: "fixture".into(),
            findings: vec![finding],
            inventory,
            summary,
            stats,
        }
    }

    #[test]
    fn json_round_trips() {
        let report = sample_report("rsa.generate_private_key(key_size=2048)");
        let text = render(&report, ReportFormat::Json).unwrap();
        let parsed: ScanReport = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.findings[0].id, report.findings[0].id);
    }

    #[test]
    fn terminal_marks_partial_scans() {
        let text = terminal(&sample_report("rsa.generate_private_key"));
        assert!(text.contains("PARTIAL"));
        assert!(text.contains("RSA-2048"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn sarif_has_required_shape() {
        let text = render(&sample_report("x"), ReportFormat::Sarif).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["runs"][0]["tool"]["driver"]["name"], "QuantumGuard");
        assert_eq!(value["runs"][0]["results"][0]["ruleId"], "python.test");
        assert_eq!(
            value["runs"][0]["results"][0]["partialFingerprints"]["quantumguardFinding/v1"],
            "0123456789abcdef0123"
        );
    }

    #[test]
    fn cbom_uses_cryptographic_assets() {
        let text = render(&sample_report("x"), ReportFormat::Cbom).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["bomFormat"], "CycloneDX");
        assert_eq!(value["specVersion"], "1.6");
        assert_eq!(value["components"][0]["type"], "cryptographic-asset");
        assert_eq!(
            value["components"][0]["cryptoProperties"]["assetType"],
            "algorithm"
        );
        assert_eq!(
            value["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"],
            "signature"
        );
    }

    #[test]
    fn html_escapes_untrusted_data_and_is_offline() {
        let report = sample_report("<script>alert(1)</script>");
        let html = render(&report, ReportFormat::Html).unwrap();
        assert!(html.contains("&lt;script&gt;alert(1)"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("https://cdn."));
        assert!(html.contains("src&#x2f;app.py"));
        assert!(html.contains("Insufficient data"));
    }
}
