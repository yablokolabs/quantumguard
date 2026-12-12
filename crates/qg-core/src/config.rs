use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::models::Priority;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuration file not found: {}", .0.display())]
    NotFound(PathBuf),
    #[error("could not read configuration file {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid configuration: {0}")]
    Parse(String),
    #[error("invalid environment variable {name}: {value}")]
    Env { name: String, value: String },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub scan: ScanConfig,
    pub ai: AiConfig,
    pub privacy: PrivacyConfig,
    pub policy: PolicyConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ScanConfig {
    pub respect_gitignore: bool,
    pub follow_symlinks: bool,
    pub max_file_size_kb: u64,
    pub max_files: usize,
    pub timeout_seconds: u64,
    pub threads: usize,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            respect_gitignore: true,
            follow_symlinks: false,
            max_file_size_kb: 10_240,
            max_files: 200_000,
            timeout_seconds: 300,
            threads: 0,
            include: Vec::new(),
            exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct AiConfig {
    pub enabled: bool,
    pub provider: String,
    pub model: String,
    pub api_key_env: Option<String>,
    pub base_url: Option<String>,
    pub timeout_seconds: u64,
    pub max_output_tokens: u32,
    pub max_requests: u32,
    pub max_retries: u32,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "openai-compatible".to_string(),
            model: String::new(),
            api_key_env: None,
            base_url: None,
            timeout_seconds: 60,
            max_output_tokens: 4096,
            max_requests: 20,
            max_retries: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct PrivacyConfig {
    pub telemetry: bool,
    pub allow_source_code: bool,
    pub redact_secrets: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            telemetry: false,
            allow_source_code: false,
            redact_secrets: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyConfig {
    pub fail_on: Priority,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            fail_on: Priority::None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub fail_on: Option<Priority>,
    pub no_gitignore: Option<bool>,
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub max_file_size_kb: Option<u64>,
    pub max_files: Option<usize>,
    pub timeout_seconds: Option<u64>,
    pub threads: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub source: Option<PathBuf>,
}

impl LoadedConfig {
    pub fn resolve(
        root: &Path,
        explicit: Option<&Path>,
        overrides: &CliOverrides,
    ) -> Result<Self, ConfigError> {
        let mut loaded = Self::load(root, explicit)?;
        loaded.config.apply_env()?;
        loaded.config.apply_cli(overrides);
        loaded.config.validate()?;
        Ok(loaded)
    }

    pub fn load(root: &Path, explicit: Option<&Path>) -> Result<Self, ConfigError> {
        let path = match explicit {
            Some(path) => {
                if !path.is_file() {
                    return Err(ConfigError::NotFound(path.to_path_buf()));
                }
                Some(path.to_path_buf())
            }
            None => {
                let candidate = crate::models::config_path_candidate(root);
                candidate.is_file().then_some(candidate)
            }
        };

        if let Some(path) = path {
            let text = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
                path: path.clone(),
                source,
            })?;
            let config =
                toml::from_str(&text).map_err(|err| ConfigError::Parse(err.to_string()))?;
            Ok(Self {
                config,
                source: Some(path),
            })
        } else {
            Ok(Self {
                config: Config::default(),
                source: None,
            })
        }
    }
}

impl Config {
    pub fn apply_env(&mut self) -> Result<(), ConfigError> {
        self.apply_env_with(|name| std::env::var(name).ok())
    }

    /// Testable environment application. Values are never logged.
    pub fn apply_env_with<F>(&mut self, get: F) -> Result<(), ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        fn value(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
            get(name).filter(|v| !v.trim().is_empty())
        }

        fn parse_env<T: std::str::FromStr>(
            get: &impl Fn(&str) -> Option<String>,
            name: &str,
        ) -> Result<Option<T>, ConfigError> {
            let Some(raw) = value(get, name) else {
                return Ok(None);
            };
            raw.trim()
                .parse::<T>()
                .map(Some)
                .map_err(|_| ConfigError::Env {
                    name: name.to_string(),
                    value: raw,
                })
        }

        fn parse_bool_env(
            get: &impl Fn(&str) -> Option<String>,
            name: &str,
        ) -> Result<Option<bool>, ConfigError> {
            let Some(raw) = value(get, name) else {
                return Ok(None);
            };
            match raw.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Ok(Some(true)),
                "0" | "false" | "no" | "off" => Ok(Some(false)),
                _ => Err(ConfigError::Env {
                    name: name.to_string(),
                    value: raw,
                }),
            }
        }

        if let Some(v) = parse_bool_env(&get, "QG_RESPECT_GITIGNORE")? {
            self.scan.respect_gitignore = v;
        }
        if let Some(v) = parse_env::<u64>(&get, "QG_MAX_FILE_SIZE_KB")? {
            self.scan.max_file_size_kb = v;
        }
        if let Some(v) = parse_env::<usize>(&get, "QG_MAX_FILES")? {
            self.scan.max_files = v;
        }
        if let Some(v) = parse_env::<u64>(&get, "QG_TIMEOUT_SECONDS")? {
            self.scan.timeout_seconds = v;
        }
        if let Some(v) = parse_env::<usize>(&get, "QG_THREADS")? {
            self.scan.threads = v;
        }
        if let Some(v) = parse_env::<Priority>(&get, "QG_FAIL_ON")? {
            self.policy.fail_on = v;
        }
        if let Some(v) = parse_bool_env(&get, "QG_AI_ENABLED")? {
            self.ai.enabled = v;
        }
        if let Some(v) = value(&get, "QG_AI_PROVIDER") {
            self.ai.provider = v;
        }
        if let Some(v) = value(&get, "QG_AI_MODEL") {
            self.ai.model = v;
        }
        if let Some(v) = value(&get, "QG_AI_API_KEY_ENV") {
            self.ai.api_key_env = Some(v);
        }
        if let Some(v) = value(&get, "QG_AI_BASE_URL") {
            self.ai.base_url = Some(v);
        }
        if let Some(v) = parse_env::<u64>(&get, "QG_AI_TIMEOUT_SECONDS")? {
            self.ai.timeout_seconds = v;
        }
        if let Some(v) = parse_env::<u32>(&get, "QG_AI_MAX_OUTPUT_TOKENS")? {
            self.ai.max_output_tokens = v;
        }
        if let Some(v) = parse_env::<u32>(&get, "QG_AI_MAX_REQUESTS")? {
            self.ai.max_requests = v;
        }
        if let Some(v) = parse_env::<u32>(&get, "QG_AI_MAX_RETRIES")? {
            self.ai.max_retries = v;
        }
        if let Some(v) = parse_bool_env(&get, "QG_ALLOW_SOURCE_CODE")? {
            self.privacy.allow_source_code = v;
        }
        if let Some(v) = parse_bool_env(&get, "QG_TELEMETRY")? {
            self.privacy.telemetry = v;
        }
        if let Some(v) = parse_bool_env(&get, "QG_REDACT_SECRETS")? {
            self.privacy.redact_secrets = v;
        }
        Ok(())
    }

    pub fn apply_cli(&mut self, overrides: &CliOverrides) {
        if let Some(fail_on) = overrides.fail_on {
            self.policy.fail_on = fail_on;
        }
        if let Some(no_gitignore) = overrides.no_gitignore {
            self.scan.respect_gitignore = !no_gitignore;
        }
        if let Some(max) = overrides.max_file_size_kb {
            self.scan.max_file_size_kb = max;
        }
        if let Some(max) = overrides.max_files {
            self.scan.max_files = max;
        }
        if let Some(timeout) = overrides.timeout_seconds {
            self.scan.timeout_seconds = timeout;
        }
        if let Some(threads) = overrides.threads {
            self.scan.threads = threads;
        }
        self.scan.exclude.extend(overrides.exclude.iter().cloned());
        self.scan.include.extend(overrides.include.iter().cloned());
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.scan.follow_symlinks {
            return Err(ConfigError::Invalid(
                "scan.follow_symlinks=true is not supported; symlinks are never followed"
                    .to_string(),
            ));
        }
        if self.scan.max_file_size_kb == 0 || self.scan.max_file_size_kb > 102_400 {
            return Err(ConfigError::Invalid(
                "scan.max_file_size_kb must be between 1 and 102400".to_string(),
            ));
        }
        if self.scan.max_files == 0 {
            return Err(ConfigError::Invalid(
                "scan.max_files must be greater than zero".to_string(),
            ));
        }
        if self.scan.timeout_seconds == 0 {
            return Err(ConfigError::Invalid(
                "scan.timeout_seconds must be greater than zero".to_string(),
            ));
        }
        if self.scan.threads > 1024 {
            return Err(ConfigError::Invalid(
                "scan.threads must be zero (auto) or at most 1024".to_string(),
            ));
        }
        if self.privacy.telemetry {
            return Err(ConfigError::Invalid(
                "privacy.telemetry must remain false; QuantumGuard has no telemetry".to_string(),
            ));
        }
        if !self.privacy.redact_secrets {
            return Err(ConfigError::Invalid(
                "privacy.redact_secrets must remain true in v0.1".to_string(),
            ));
        }
        if self.ai.provider.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "ai.provider must not be empty".to_string(),
            ));
        }
        if self.ai.timeout_seconds == 0 || self.ai.timeout_seconds > 600 {
            return Err(ConfigError::Invalid(
                "ai.timeout_seconds must be between 1 and 600".to_string(),
            ));
        }
        if self.ai.max_output_tokens < 128 || self.ai.max_output_tokens > 200_000 {
            return Err(ConfigError::Invalid(
                "ai.max_output_tokens must be between 128 and 200000".to_string(),
            ));
        }
        if self.ai.max_requests == 0 || self.ai.max_requests > 1_000 {
            return Err(ConfigError::Invalid(
                "ai.max_requests must be between 1 and 1000".to_string(),
            ));
        }
        if self.ai.max_retries > 5 {
            return Err(ConfigError::Invalid(
                "ai.max_retries must be at most 5".to_string(),
            ));
        }
        if let Some(env_name) = &self.ai.api_key_env {
            let valid = !env_name.is_empty()
                && env_name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            if !valid {
                return Err(ConfigError::Invalid(
                    "ai.api_key_env must be an uppercase environment variable name".to_string(),
                ));
            }
        }
        Ok(())
    }
}

pub const DEFAULT_CONFIG_TOML: &str = r#"# QuantumGuard configuration.
# Configuration precedence: CLI flags > environment variables > this file > defaults.

[scan]
threads = 0                 # 0 = automatic
respect_gitignore = true
follow_symlinks = false     # not supported in v0.1; symlinks are never followed
max_file_size_kb = 10240
max_files = 200000
timeout_seconds = 300
include = []
exclude = []

[ai]
enabled = false
provider = "openai-compatible"
model = ""
# api_key_env = "OPENAI_API_KEY"
# base_url = "https://api.openai.com/v1"
timeout_seconds = 60
max_output_tokens = 4096
max_requests = 20
max_retries = 1

[privacy]
telemetry = false
allow_source_code = false
redact_secrets = true

[policy]
fail_on = "none"            # none | low | medium | high | critical
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn default_template_is_valid() {
        let config: Config = toml::from_str(DEFAULT_CONFIG_TOML).unwrap();
        config.validate().unwrap();
        assert!(!config.ai.enabled);
        assert!(!config.privacy.telemetry);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = toml::from_str::<Config>("[scan]\nmagic = true\n").unwrap_err();
        assert!(err.to_string().contains("magic"));
    }

    #[test]
    fn precedence_is_cli_then_env_then_file() {
        let mut config: Config =
            toml::from_str("[policy]\nfail_on = \"low\"\n[scan]\nthreads = 2\n").unwrap();
        config
            .apply_env_with(env(&[("QG_FAIL_ON", "high"), ("QG_THREADS", "4")]))
            .unwrap();
        assert_eq!(config.policy.fail_on, Priority::High);
        assert_eq!(config.scan.threads, 4);
        config.apply_cli(&CliOverrides {
            fail_on: Some(Priority::Critical),
            threads: Some(8),
            ..Default::default()
        });
        assert_eq!(config.policy.fail_on, Priority::Critical);
        assert_eq!(config.scan.threads, 8);
        config.validate().unwrap();
    }

    #[test]
    fn unsafe_privacy_settings_are_rejected() {
        let mut config = Config::default();
        config.privacy.telemetry = true;
        assert!(config.validate().is_err());
        let mut config = Config::default();
        config.privacy.redact_secrets = false;
        assert!(config.validate().is_err());
        let mut config = Config::default();
        config.scan.follow_symlinks = true;
        assert!(config.validate().is_err());
    }

    #[test]
    fn invalid_env_value_is_rejected() {
        let mut config = Config::default();
        let err = config
            .apply_env_with(env(&[("QG_MAX_FILES", "many")]))
            .unwrap_err();
        assert!(matches!(err, ConfigError::Env { .. }));
    }

    #[test]
    fn missing_explicit_config_is_an_error() {
        let root = std::env::temp_dir();
        let err = LoadedConfig::load(
            &root,
            Some(Path::new("/definitely/missing/quantumguard.toml")),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::NotFound(_)));
    }
}
