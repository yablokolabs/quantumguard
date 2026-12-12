use qg_core::Language;
use std::path::Path;
use tree_sitter::{Parser, Tree};

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("unsupported language for parsing: {0}")]
    Unsupported(Language),
    #[error("tree-sitter rejected the language grammar")]
    LanguageRejected,
    #[error("tree-sitter could not parse the source")]
    ParseFailed,
}

pub fn detect_language(path: &Path) -> Option<Language> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    match extension.as_str() {
        "py" | "pyi" => Some(Language::Python),
        "js" | "mjs" | "cjs" | "jsx" => Some(Language::JavaScript),
        "ts" | "tsx" | "mts" | "cts" => Some(Language::TypeScript),
        "go" => Some(Language::Go),
        _ => None,
    }
}

pub fn parse_path(path: &Path, source: &str) -> Result<Tree, ParseError> {
    let language = detect_language(path).ok_or(ParseError::Unsupported(Language::Unknown))?;
    let grammar = grammar_for(path, language);
    let mut parser = Parser::new();
    parser
        .set_language(&grammar)
        .map_err(|_| ParseError::LanguageRejected)?;
    parser.parse(source, None).ok_or(ParseError::ParseFailed)
}

pub fn parse(language: Language, source: &str) -> Result<Tree, ParseError> {
    let grammar: tree_sitter::Language = match language {
        Language::Python => tree_sitter_python::LANGUAGE.into(),
        Language::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Language::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Language::Go => tree_sitter_go::LANGUAGE.into(),
        other => return Err(ParseError::Unsupported(other)),
    };
    let mut parser = Parser::new();
    parser
        .set_language(&grammar)
        .map_err(|_| ParseError::LanguageRejected)?;
    parser.parse(source, None).ok_or(ParseError::ParseFailed)
}

fn grammar_for(path: &Path, language: Language) -> tree_sitter::Language {
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match (language, extension.as_str()) {
        (Language::TypeScript, "tsx") => tree_sitter_typescript::LANGUAGE_TSX.into(),
        (Language::TypeScript, _) => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        (Language::JavaScript, _) => tree_sitter_javascript::LANGUAGE.into(),
        (Language::Python, _) => tree_sitter_python::LANGUAGE.into(),
        (Language::Go, _) => tree_sitter_go::LANGUAGE.into(),
        _ => tree_sitter_javascript::LANGUAGE.into(),
    }
}

pub fn tree_has_errors(tree: &Tree) -> bool {
    tree.root_node().has_error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn detects_supported_languages() {
        assert_eq!(
            detect_language(&PathBuf::from("a.py")),
            Some(Language::Python)
        );
        assert_eq!(
            detect_language(&PathBuf::from("a.tsx")),
            Some(Language::TypeScript)
        );
        assert_eq!(detect_language(&PathBuf::from("a.go")), Some(Language::Go));
        assert_eq!(detect_language(&PathBuf::from("a.rs")), None);
    }

    #[test]
    fn parses_each_language() {
        assert!(parse(Language::Python, "import hashlib\nhashlib.sha256(b'x')\n").is_ok());
        assert!(
            parse(
                Language::JavaScript,
                "require('crypto').createHash('sha256')\n"
            )
            .is_ok()
        );
        assert!(parse(Language::TypeScript, "const x: number = 1\n").is_ok());
        assert!(parse(Language::Go, "package main\nfunc main() {}\n").is_ok());
    }

    #[test]
    fn parses_tsx_and_reports_syntax_errors() {
        let tree = parse_path(Path::new("x.tsx"), "const x = <div />;\n").unwrap();
        assert!(!tree_has_errors(&tree));
        let tree = parse(Language::Python, "def broken(:\n").unwrap();
        assert!(tree_has_errors(&tree));
    }
}
