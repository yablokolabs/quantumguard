use qg_core::redact::redact_evidence;
use qg_core::{AssetType, Confidence, Language, Purpose, RawFinding, TOOL_VERSION};
use tree_sitter::Node;

use crate::rules::DetectedAlgorithm;

pub fn walk<'tree>(node: Node<'tree>, visit: &mut impl FnMut(Node<'tree>)) {
    visit(node);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(child, visit);
    }
}

pub fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

pub fn unquote(raw: &str) -> Option<String> {
    let mut text = raw.trim();
    if text.is_empty() {
        return None;
    }
    while text.len() > 1 {
        let first = text.as_bytes()[0] as char;
        if matches!(first, 'b' | 'B' | 'r' | 'R' | 'f' | 'F' | 'u' | 'U') {
            let next = text.as_bytes()[1] as char;
            if matches!(next, '"' | '\'' | '`') {
                text = &text[1..];
                continue;
            }
        }
        break;
    }
    let first = text.chars().next()?;
    let last = text.chars().last()?;
    if text.len() < 2 {
        return None;
    }
    if (first == '"' || first == '\'' || first == '`') && last == first {
        return Some(text[first.len_utf8()..text.len() - last.len_utf8()].to_string());
    }
    Some(text.to_string())
}

pub fn literal_strings(node: Node<'_>, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    walk(node, &mut |candidate| {
        let kind = candidate.kind();
        if kind.contains("string") && !kind.contains("string_content") {
            if let Some(value) = unquote(node_text(candidate, source)) {
                if !value.is_empty() {
                    out.push(value);
                }
            }
        }
    });
    let mut unique = Vec::new();
    for value in out {
        if !unique.contains(&value) {
            unique.push(value);
        }
    }
    unique
}

pub fn literal_integers(node: Node<'_>, source: &str) -> Vec<u32> {
    let mut out = Vec::new();
    walk(node, &mut |candidate| {
        let kind = candidate.kind();
        if matches!(kind, "integer" | "int_literal" | "number" | "float") {
            let raw = node_text(candidate, source).replace('_', "");
            if let Ok(value) = raw
                .trim_end_matches(|c: char| c.is_ascii_alphabetic())
                .parse::<u32>()
            {
                out.push(value);
            }
        }
    });
    out
}

pub fn first_string(node: Node<'_>, source: &str) -> Option<String> {
    literal_strings(node, source).into_iter().next()
}

pub fn property_text(node: Node<'_>, source: &str, names: &[&str]) -> Option<String> {
    let mut found = None;
    walk(node, &mut |candidate| {
        if found.is_some() {
            return;
        }
        let (name_node, value_node) = match candidate.kind() {
            "pair" => (
                candidate.child_by_field_name("key"),
                candidate.child_by_field_name("value"),
            ),
            "keyword_argument" => (
                candidate.child_by_field_name("name"),
                candidate.child_by_field_name("value"),
            ),
            _ => return,
        };
        let (Some(name_node), Some(value_node)) = (name_node, value_node) else {
            return;
        };
        let key = unquote(node_text(name_node, source)).unwrap_or_default();
        if names.iter().any(|name| name.eq_ignore_ascii_case(&key)) {
            found = Some(node_text(value_node, source).to_string());
        }
    });
    found
}

pub fn property_string(node: Node<'_>, source: &str, names: &[&str]) -> Option<String> {
    let raw = property_text(node, source, names)?;
    let strings = literal_strings(node, source);
    if let Some(value) = strings.iter().find(|value| raw.contains(value.as_str())) {
        return Some(value.clone());
    }
    unquote(&raw)
}

pub fn property_uint(node: Node<'_>, source: &str, names: &[&str]) -> Option<u32> {
    let raw = property_text(node, source, names)?;
    let normalized = raw.replace('_', "");
    normalized
        .trim()
        .trim_end_matches(|c: char| c.is_ascii_alphabetic())
        .parse::<u32>()
        .ok()
}

pub fn evidence(source: &str, start_row: usize, end_row: usize) -> String {
    let lines: Vec<&str> = source
        .lines()
        .skip(start_row)
        .take((end_row.saturating_sub(start_row) + 1).min(3))
        .collect();
    if lines.is_empty() {
        return "[no evidence]".to_string();
    }
    let joined = lines.join(" ");
    if joined.contains("PRIVATE KEY") {
        return "[redacted private key material]".to_string();
    }
    redact_evidence(&joined)
}

pub fn selected_number(node: Node<'_>, source: &str) -> Option<u32> {
    literal_integers(node, source)
        .into_iter()
        .filter(|value| (512..=16_384).contains(value) && *value != 65_537 && value % 8 == 0)
        .max()
}

pub fn aes_bits_from_bytes(node: Node<'_>, source: &str) -> Option<u32> {
    let mut result = None;
    walk(node, &mut |candidate| {
        if result.is_some() || !candidate.kind().contains("string") {
            return;
        }
        let raw = node_text(candidate, source).trim();
        if !(raw.starts_with("b\"")
            || raw.starts_with("b'")
            || raw.starts_with("B\"")
            || raw.starts_with("B'"))
        {
            return;
        }
        let Some(value) = unquote(raw) else {
            return;
        };
        let bytes = value.len();
        if matches!(bytes, 16 | 24 | 32) {
            result = Some(bytes as u32 * 8);
        }
    });
    result
}

#[allow(clippy::too_many_arguments)]
pub fn finding(
    scanner_id: &str,
    rule_id: &str,
    path: &str,
    language: Language,
    asset_type: AssetType,
    start_line: u32,
    end_line: u32,
    detected: &DetectedAlgorithm,
    library: Option<&str>,
    api: &str,
    evidence: String,
    confidence: Confidence,
    notes: Vec<String>,
) -> RawFinding {
    RawFinding {
        rule_id: rule_id.to_string(),
        rule_version: "1".to_string(),
        scanner_id: scanner_id.to_string(),
        scanner_version: TOOL_VERSION.to_string(),
        asset_type,
        path: path.to_string(),
        start_line,
        end_line,
        language,
        algorithm: detected.algorithm.to_string(),
        algorithm_family: detected.family.to_string(),
        purpose: detected.purpose,
        key_size: detected.key_size,
        curve: detected.curve.map(str::to_string),
        parameter_set: detected.parameter_set.map(str::to_string),
        library: library.map(str::to_string),
        api: Some(api.to_string()),
        evidence,
        confidence,
        notes,
    }
}

pub fn dynamic_algorithm(purpose: Purpose) -> DetectedAlgorithm {
    DetectedAlgorithm {
        algorithm: "Unknown",
        family: "Unknown",
        purpose,
        key_size: None,
        curve: None,
        parameter_set: None,
    }
}

pub fn line_of(node: Node<'_>) -> u32 {
    node.start_position().row as u32 + 1
}

pub fn end_line_of(node: Node<'_>) -> u32 {
    node.end_position().row as u32 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquotes_literals() {
        assert_eq!(unquote("\"sha256\"").unwrap(), "sha256");
        assert_eq!(unquote("b'0123456789abcdef'").unwrap(), "0123456789abcdef");
        assert_eq!(unquote("`rsa`").unwrap(), "rsa");
    }

    #[test]
    fn evidence_is_redacted_and_bounded() {
        let source = "api_key = \"super-secret-token\"\nhashlib.sha256(x)\n";
        assert!(evidence(source, 0, 0).contains("REDACTED"));
        assert!(!evidence(source, 1, 1).contains("REDACTED"));
    }
}
