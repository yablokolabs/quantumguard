pub mod assets;
pub mod languages;
pub mod rules;
pub mod util;

use qg_core::util::looks_binary;
use qg_core::{Language, RawFinding, ScanWarning};
use qg_parser::{detect_language, parse_path, tree_has_errors};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTarget {
    pub absolute: PathBuf,
    pub relative: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct ScannerOptions {
    pub max_file_size_kb: u64,
    pub threads: usize,
}

impl Default for ScannerOptions {
    fn default() -> Self {
        Self {
            max_file_size_kb: 10_240,
            threads: 0,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ScanOutput {
    pub findings: Vec<RawFinding>,
    pub warnings: Vec<ScanWarning>,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub parse_failures: usize,
    pub complete: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ScannerError {
    #[error("could not create scanner thread pool: {0}")]
    ThreadPool(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssetClass {
    Source(Language),
    Certificate,
    PrivateKey,
    Configuration,
    Manifest,
    Unsupported,
}

#[derive(Debug, Default)]
struct FileScan {
    findings: Vec<RawFinding>,
    warnings: Vec<String>,
    scanned: bool,
    bytes: u64,
    parse_failure: bool,
    complete: bool,
}

impl FileScan {
    fn ok() -> Self {
        Self {
            complete: true,
            ..Default::default()
        }
    }

    fn incomplete() -> Self {
        Self {
            complete: false,
            ..Default::default()
        }
    }
}

pub fn scan_files(
    targets: &[ScanTarget],
    options: &ScannerOptions,
) -> Result<ScanOutput, ScannerError> {
    let max_bytes = options.max_file_size_kb.saturating_mul(1024);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(options.threads)
        .build()
        .map_err(|err| ScannerError::ThreadPool(err.to_string()))?;

    let results: Vec<FileScan> = pool.install(|| {
        targets
            .par_iter()
            .map(|target| scan_one(target, max_bytes))
            .collect()
    });

    let mut output = ScanOutput {
        complete: true,
        ..Default::default()
    };
    for mut file in results {
        output.findings.append(&mut file.findings);
        output.files_scanned += usize::from(file.scanned);
        output.bytes_scanned += file.bytes;
        output.parse_failures += usize::from(file.parse_failure);
        output.complete &= file.complete;
        for warning in file.warnings {
            output.warnings.push(ScanWarning::new(None, warning));
        }
    }

    dedupe_findings(&mut output.findings);
    output.findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.start_line.cmp(&b.start_line))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.algorithm.cmp(&b.algorithm))
            .then(a.purpose.cmp(&b.purpose))
    });
    output
        .warnings
        .sort_by(|a, b| a.path.cmp(&b.path).then(a.message.cmp(&b.message)));
    output
        .warnings
        .dedup_by(|a, b| a.path == b.path && a.message == b.message);
    if output.warnings.len() > 2_000 {
        output.warnings.truncate(2_000);
        output.warnings.push(ScanWarning::new(
            Some("<many>".to_string()),
            "additional scan warnings were suppressed; coverage is incomplete".to_string(),
        ));
        output.complete = false;
    }
    Ok(output)
}

fn scan_one(target: &ScanTarget, max_bytes: u64) -> FileScan {
    let class = classify(target);
    let mut scan = match class {
        AssetClass::Unsupported => return FileScan::ok(),
        AssetClass::PrivateKey => {
            let mut result = FileScan::incomplete();
            result.warnings.push(format!(
                "{}: private key material is never read or reported",
                target.relative
            ));
            return result;
        }
        _ => FileScan::ok(),
    };

    let bytes = match read_capped(&target.absolute, max_bytes) {
        Ok(ReadResult::Bytes(bytes)) => bytes,
        Ok(ReadResult::TooLarge) => {
            let mut result = FileScan::incomplete();
            result.warnings.push(format!(
                "{}: file changed during scanning or exceeds the size limit",
                target.relative
            ));
            return result;
        }
        Err(err) => {
            let mut result = FileScan::incomplete();
            result
                .warnings
                .push(format!("{}: could not read file: {err}", target.relative));
            return result;
        }
    };
    scan.bytes = bytes.len() as u64;

    match class {
        AssetClass::Source(language) => scan_source(&mut scan, target, language, &bytes),
        AssetClass::Certificate => {
            let asset = assets::certificates::scan(&target.relative, &bytes);
            finish_asset(&mut scan, target, asset);
        }
        AssetClass::Configuration => {
            let Some(text) = decode_text(&mut scan, target, &bytes) else {
                return scan;
            };
            let asset = assets::configurations::scan(&target.relative, &text);
            finish_asset(&mut scan, target, asset);
        }
        AssetClass::Manifest => {
            let Some(text) = decode_text(&mut scan, target, &bytes) else {
                return scan;
            };
            let asset = assets::dependencies::scan(&target.relative, &text);
            finish_asset(&mut scan, target, asset);
        }
        AssetClass::PrivateKey | AssetClass::Unsupported => {}
    }
    scan
}

fn scan_source(scan: &mut FileScan, target: &ScanTarget, language: Language, bytes: &[u8]) {
    if looks_binary(bytes) {
        return;
    }
    let Some(text) = decode_text(scan, target, bytes) else {
        return;
    };
    scan.scanned = true;
    match parse_path(Path::new(&target.relative), &text) {
        Ok(tree) => {
            if tree_has_errors(&tree) {
                scan.parse_failure = true;
                scan.complete = false;
                scan.warnings.push(format!(
                    "{}: source contains syntax errors; findings from this file may be incomplete",
                    target.relative
                ));
            }
            let mut findings = languages::scan(language, &target.relative, &text, &tree);
            scan.findings.append(&mut findings);
        }
        Err(err) => {
            scan.complete = false;
            scan.warnings.push(format!(
                "{}: could not parse source: {err}",
                target.relative
            ));
        }
    }
}

fn decode_text(scan: &mut FileScan, target: &ScanTarget, bytes: &[u8]) -> Option<String> {
    if looks_binary(bytes) {
        return None;
    }
    match String::from_utf8(bytes.to_vec()) {
        Ok(text) => {
            scan.scanned = true;
            Some(text)
        }
        Err(_) => {
            scan.complete = false;
            scan.warnings.push(format!(
                "{}: file is not valid UTF-8 and was skipped",
                target.relative
            ));
            None
        }
    }
}

fn finish_asset(scan: &mut FileScan, target: &ScanTarget, asset: assets::AssetScan) {
    scan.scanned = true;
    scan.complete &= asset.complete;
    scan.findings.extend(asset.findings);
    for warning in asset.warnings {
        scan.warnings
            .push(format!("{}: {warning}", target.relative));
    }
}

enum ReadResult {
    Bytes(Vec<u8>),
    TooLarge,
}

fn read_capped(path: &Path, max_bytes: u64) -> std::io::Result<ReadResult> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    if size > max_bytes {
        return Ok(ReadResult::TooLarge);
    }
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut bytes = Vec::with_capacity(size.min(max_bytes) as usize);
    reader.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Ok(ReadResult::TooLarge);
    }
    Ok(ReadResult::Bytes(bytes))
}

fn classify(target: &ScanTarget) -> AssetClass {
    if let Some(language) = detect_language(Path::new(&target.relative)) {
        return AssetClass::Source(language);
    }

    let name = Path::new(&target.relative)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let extension = Path::new(&target.relative)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if name == "requirements.txt" || (name.starts_with("requirements") && name.ends_with(".txt")) {
        return AssetClass::Manifest;
    }
    if matches!(
        name.as_str(),
        "pyproject.toml"
            | "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "go.mod"
            | "go.sum"
            | "cargo.toml"
            | "cargo.lock"
    ) {
        return AssetClass::Manifest;
    }

    if matches!(extension.as_str(), "pem" | "crt" | "cer" | "der" | "pub") {
        return AssetClass::Certificate;
    }
    if matches!(extension.as_str(), "key" | "p12" | "pfx" | "jks") {
        return AssetClass::PrivateKey;
    }

    if matches!(
        name.as_str(),
        "sshd_config" | "ssh_config" | "nginx.conf" | "httpd.conf" | "apache2.conf"
    ) {
        return AssetClass::Configuration;
    }

    if matches!(
        extension.as_str(),
        "conf" | "cnf" | "ini" | "yaml" | "yml" | "toml" | "json"
    ) {
        return AssetClass::Configuration;
    }

    AssetClass::Unsupported
}

fn dedupe_findings(findings: &mut Vec<RawFinding>) {
    let mut map: BTreeMap<(String, u32, String, String, String, String), RawFinding> =
        BTreeMap::new();
    for finding in findings.drain(..) {
        let key = (
            finding.path.clone(),
            finding.start_line,
            finding.rule_id.clone(),
            finding.algorithm.clone(),
            finding.purpose.migration_key().to_string(),
            finding.asset_type.to_string(),
        );
        match map.get_mut(&key) {
            Some(existing) => {
                if finding.confidence > existing.confidence {
                    let mut replacement = finding;
                    for note in existing.notes.drain(..) {
                        if !replacement.notes.contains(&note) {
                            replacement.notes.push(note);
                        }
                    }
                    *existing = replacement;
                } else {
                    for note in finding.notes {
                        if !existing.notes.contains(&note) {
                            existing.notes.push(note);
                        }
                    }
                }
            }
            None => {
                map.insert(key, finding);
            }
        }
    }
    *findings = map.into_values().collect();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_assets() {
        let target = |path: &str| ScanTarget {
            absolute: PathBuf::from(path),
            relative: path.to_string(),
            size: 0,
        };
        assert!(matches!(
            classify(&target("src/app.py")),
            AssetClass::Source(Language::Python)
        ));
        assert_eq!(classify(&target("cert.pem")), AssetClass::Certificate);
        assert_eq!(classify(&target("requirements.txt")), AssetClass::Manifest);
        assert_eq!(classify(&target("nginx.conf")), AssetClass::Configuration);
        assert_eq!(classify(&target("private.key")), AssetClass::PrivateKey);
        assert_eq!(classify(&target("README.md")), AssetClass::Unsupported);
    }
}
