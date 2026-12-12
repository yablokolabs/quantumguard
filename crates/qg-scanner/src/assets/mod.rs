pub mod certificates;
pub mod configurations;
pub mod dependencies;

#[derive(Debug, Clone)]
pub struct AssetScan {
    pub findings: Vec<qg_core::RawFinding>,
    pub warnings: Vec<String>,
    pub complete: bool,
}

impl Default for AssetScan {
    fn default() -> Self {
        Self {
            findings: Vec::new(),
            warnings: Vec::new(),
            complete: true,
        }
    }
}
