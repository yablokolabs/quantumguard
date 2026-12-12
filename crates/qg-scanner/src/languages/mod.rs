mod golang;
mod javascript;
mod python;

use qg_core::{Language, RawFinding};
use tree_sitter::Tree;

pub fn scan(language: Language, path: &str, source: &str, tree: &Tree) -> Vec<RawFinding> {
    match language {
        Language::Python => python::scan(path, source, tree),
        Language::JavaScript | Language::TypeScript => {
            javascript::scan(path, source, tree, language)
        }
        Language::Go => golang::scan(path, source, tree),
        _ => Vec::new(),
    }
}
