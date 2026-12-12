use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use qg_core::util::path_to_slash;
use qg_core::{ScanConfig, ScanWarning};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const HARD_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "vendor",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".gradle",
    "coverage",
];

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("scan root is not a readable directory: {}", .0.display())]
    InvalidRoot(PathBuf),
    #[error("invalid include pattern '{pattern}': {message}")]
    InvalidInclude { pattern: String, message: String },
    #[error("invalid exclude pattern '{pattern}': {message}")]
    InvalidExclude { pattern: String, message: String },
}

#[derive(Debug, Clone)]
pub struct DiscoveryOptions {
    pub root: PathBuf,
    pub respect_gitignore: bool,
    pub max_file_size_kb: u64,
    pub max_files: usize,
    pub timeout_seconds: u64,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl DiscoveryOptions {
    pub fn from_config(root: PathBuf, config: &ScanConfig) -> Self {
        Self {
            root,
            respect_gitignore: config.respect_gitignore,
            max_file_size_kb: config.max_file_size_kb,
            max_files: config.max_files,
            timeout_seconds: config.timeout_seconds,
            include: config.include.clone(),
            exclude: config.exclude.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFile {
    pub absolute: PathBuf,
    pub relative: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct DiscoveryOutcome {
    pub files: Vec<DiscoveredFile>,
    pub skipped: BTreeMap<String, usize>,
    pub warnings: Vec<ScanWarning>,
    pub complete: bool,
    pub files_discovered: usize,
    pub elapsed_ms: u64,
}

impl DiscoveryOutcome {
    fn bump(skipped: &mut BTreeMap<String, usize>, reason: &str) {
        *skipped.entry(reason.to_string()).or_insert(0) += 1;
    }
}

pub fn discover(options: &DiscoveryOptions) -> Result<DiscoveryOutcome, DiscoveryError> {
    let started = Instant::now();
    let root = std::fs::canonicalize(&options.root)
        .ok()
        .filter(|path| path.is_dir())
        .ok_or_else(|| DiscoveryError::InvalidRoot(options.root.clone()))?;
    if options.max_files == 0 {
        return Err(DiscoveryError::InvalidRoot(options.root.clone()));
    }

    let include_set = build_globset(&options.include, true)?;
    let exclude_set = build_globset(&options.exclude, false)?;

    let mut builder = WalkBuilder::new(&root);
    builder
        .hidden(false)
        .follow_links(false)
        .parents(false)
        .git_global(false)
        .git_ignore(options.respect_gitignore)
        .git_exclude(options.respect_gitignore)
        .ignore(options.respect_gitignore)
        .require_git(false);

    let filter_root = root.clone();
    let filter_excludes = exclude_set.clone();
    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        if HARD_EXCLUDED_DIRS.iter().any(|excluded| *excluded == name) {
            return false;
        }
        match entry.path().strip_prefix(&filter_root) {
            Ok(relative) => !filter_excludes.is_match(path_to_slash(relative)),
            Err(_) => false,
        }
    });

    let deadline = Duration::from_secs(options.timeout_seconds);
    let max_size = options.max_file_size_kb.saturating_mul(1024);
    let mut files = Vec::new();
    let mut skipped = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut suppressed_warnings = 0usize;
    let mut complete = true;
    let mut timed_out = false;
    let mut limit_hit = false;

    for result in builder.build() {
        if started.elapsed() >= deadline {
            timed_out = true;
            complete = false;
            DiscoveryOutcome::bump(&mut skipped, "timeout");
            break;
        }
        if files.len() >= options.max_files {
            limit_hit = true;
            complete = false;
            DiscoveryOutcome::bump(&mut skipped, "max_files_limit");
            break;
        }

        let entry = match result {
            Ok(entry) => entry,
            Err(err) => {
                complete = false;
                DiscoveryOutcome::bump(&mut skipped, "unreadable");
                if warnings.len() < 1_000 {
                    warnings.push(ScanWarning::new(
                        None,
                        format!("filesystem walk error: {err}"),
                    ));
                } else {
                    suppressed_warnings += 1;
                }
                continue;
            }
        };

        if entry.depth() == 0 {
            continue;
        }

        let relative = match entry.path().strip_prefix(&root) {
            Ok(relative) => path_to_slash(relative),
            Err(_) => {
                complete = false;
                DiscoveryOutcome::bump(&mut skipped, "outside_root");
                if warnings.len() < 1_000 {
                    warnings.push(ScanWarning::new(None, "skipped path outside the scan root"));
                } else {
                    suppressed_warnings += 1;
                }
                continue;
            }
        };
        if relative.is_empty() || relative.split('/').any(|part| part == "..") {
            complete = false;
            DiscoveryOutcome::bump(&mut skipped, "outside_root");
            continue;
        }

        let Some(file_type) = entry.file_type() else {
            DiscoveryOutcome::bump(&mut skipped, "unreadable");
            complete = false;
            continue;
        };
        if file_type.is_dir() {
            continue;
        }
        if file_type.is_symlink() {
            DiscoveryOutcome::bump(&mut skipped, "symlink");
            continue;
        }
        if !file_type.is_file() {
            DiscoveryOutcome::bump(&mut skipped, "unsupported_file_type");
            continue;
        }
        if !include_set.is_empty() && !include_set.is_match(&relative) {
            DiscoveryOutcome::bump(&mut skipped, "not_included");
            continue;
        }

        let canonical = match entry.path().canonicalize() {
            Ok(path) => path,
            Err(err) => {
                complete = false;
                DiscoveryOutcome::bump(&mut skipped, "unreadable");
                if warnings.len() < 1_000 {
                    warnings.push(ScanWarning::new(
                        Some(relative.clone()),
                        format!("could not resolve file: {err}"),
                    ));
                } else {
                    suppressed_warnings += 1;
                }
                continue;
            }
        };
        if !canonical.starts_with(&root) {
            complete = false;
            DiscoveryOutcome::bump(&mut skipped, "outside_root");
            if warnings.len() < 1_000 {
                warnings.push(ScanWarning::new(
                    Some(relative),
                    "skipped file resolving outside the authorized scan root".to_string(),
                ));
            } else {
                suppressed_warnings += 1;
            }
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(err) => {
                complete = false;
                DiscoveryOutcome::bump(&mut skipped, "unreadable");
                if warnings.len() < 1_000 {
                    warnings.push(ScanWarning::new(
                        Some(relative.clone()),
                        format!("could not read metadata: {err}"),
                    ));
                } else {
                    suppressed_warnings += 1;
                }
                continue;
            }
        };
        if metadata.len() > max_size {
            complete = false;
            DiscoveryOutcome::bump(&mut skipped, "too_large");
            if warnings.len() < 1_000 {
                warnings.push(ScanWarning::new(
                    Some(relative),
                    format!(
                        "file is {} bytes, above the {} byte limit; coverage is incomplete",
                        metadata.len(),
                        max_size
                    ),
                ));
            } else {
                suppressed_warnings += 1;
            }
            continue;
        }

        files.push(DiscoveredFile {
            absolute: canonical,
            relative,
            size: metadata.len(),
        });
    }

    if timed_out && warnings.len() < 1_000 {
        warnings.push(ScanWarning::new(
            None,
            format!(
                "scan timeout of {} seconds reached; coverage is incomplete",
                options.timeout_seconds
            ),
        ));
    }
    if limit_hit && warnings.len() < 1_000 {
        warnings.push(ScanWarning::new(
            None,
            format!(
                "file limit of {} reached; coverage is incomplete",
                options.max_files
            ),
        ));
    }
    if suppressed_warnings > 0 {
        warnings.push(ScanWarning::new(
            None,
            format!("{suppressed_warnings} additional filesystem warnings suppressed"),
        ));
    }

    files.sort_by(|a, b| a.relative.cmp(&b.relative));
    let files_discovered = files.len() + skipped.values().sum::<usize>();

    Ok(DiscoveryOutcome {
        files,
        skipped,
        warnings,
        complete,
        files_discovered,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn build_globset(patterns: &[String], include: bool) -> Result<GlobSet, DiscoveryError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            continue;
        }
        for variant in glob_variants(trimmed) {
            let glob = Glob::new(&variant).map_err(|err| match include {
                true => DiscoveryError::InvalidInclude {
                    pattern: pattern.clone(),
                    message: err.to_string(),
                },
                false => DiscoveryError::InvalidExclude {
                    pattern: pattern.clone(),
                    message: err.to_string(),
                },
            })?;
            builder.add(glob);
        }
    }
    builder.build().map_err(|err| match include {
        true => DiscoveryError::InvalidInclude {
            pattern: patterns.join(", "),
            message: err.to_string(),
        },
        false => DiscoveryError::InvalidExclude {
            pattern: patterns.join(", "),
            message: err.to_string(),
        },
    })
}

fn glob_variants(pattern: &str) -> Vec<String> {
    let normalized = pattern.trim_start_matches("./").to_string();
    let mut variants = vec![normalized.clone()];
    if !normalized.contains('/') {
        variants.push(format!("**/{normalized}"));
        variants.push(format!("**/{normalized}/**"));
    }
    if normalized.ends_with('/') {
        let base = normalized.trim_end_matches('/');
        variants.push(format!("{base}/**"));
        variants.push(format!("**/{base}/**"));
    }
    variants
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    fn options(root: &Path) -> DiscoveryOptions {
        DiscoveryOptions {
            root: root.to_path_buf(),
            respect_gitignore: true,
            max_file_size_kb: 10,
            max_files: 100,
            timeout_seconds: 30,
            include: Vec::new(),
            exclude: Vec::new(),
        }
    }

    #[test]
    fn respects_gitignore_and_orders_results() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".gitignore"), "ignored.py\n").unwrap();
        fs::write(dir.path().join("b.py"), "x = 1\n").unwrap();
        fs::write(dir.path().join("a.py"), "x = 1\n").unwrap();
        fs::write(dir.path().join("ignored.py"), "x = 1\n").unwrap();
        fs::create_dir(dir.path().join("node_modules")).unwrap();
        fs::write(dir.path().join("node_modules/dep.js"), "x = 1\n").unwrap();

        let out = discover(&options(dir.path())).unwrap();
        let names: Vec<_> = out
            .files
            .iter()
            .map(|file| file.relative.as_str())
            .collect();
        assert_eq!(names, vec![".gitignore", "a.py", "b.py"]);
        assert!(out.complete);
    }

    #[test]
    fn include_and_exclude_patterns_apply() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/app.py"), "x = 1\n").unwrap();
        fs::write(dir.path().join("src/skip.py"), "x = 1\n").unwrap();
        fs::write(dir.path().join("README.md"), "x\n").unwrap();
        let mut opts = options(dir.path());
        opts.include = vec!["src/**".to_string()];
        opts.exclude = vec!["**/skip.py".to_string()];
        let out = discover(&opts).unwrap();
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].relative, "src/app.py");
        assert_eq!(out.skipped.get("not_included"), Some(&1));
    }

    #[test]
    fn large_files_are_skipped_and_marked_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("big.py"), "x".repeat(20_000)).unwrap();
        let out = discover(&options(dir.path())).unwrap();
        assert!(out.files.is_empty());
        assert!(!out.complete);
        assert_eq!(out.skipped.get("too_large"), Some(&1));
    }

    #[test]
    fn max_files_is_enforced() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a.py", "b.py", "c.py"] {
            fs::write(dir.path().join(name), "x = 1\n").unwrap();
        }
        let mut opts = options(dir.path());
        opts.max_files = 2;
        let out = discover(&opts).unwrap();
        assert_eq!(out.files.len(), 2);
        assert!(!out.complete);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.py"), "x = 1\n").unwrap();
        let root = tempfile::tempdir().unwrap();
        symlink(
            outside.path().join("secret.py"),
            root.path().join("link.py"),
        )
        .unwrap();
        fs::write(root.path().join("real.py"), "x = 1\n").unwrap();
        let out = discover(&options(root.path())).unwrap();
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].relative, "real.py");
        assert_eq!(out.skipped.get("symlink"), Some(&1));
    }

    #[test]
    fn invalid_root_is_rejected() {
        let err = discover(&options(Path::new("/definitely/not/here"))).unwrap_err();
        assert!(matches!(err, DiscoveryError::InvalidRoot(_)));
    }
}
