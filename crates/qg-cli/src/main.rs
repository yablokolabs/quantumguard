use clap::{Args, Parser, Subcommand, ValueEnum};
use qg_core::config::DEFAULT_CONFIG_TOML;
use qg_core::{
    CliOverrides, Config, LoadedConfig, Priority, ScanReport, ScanStats, ScanWarning,
    display_target,
};
use qg_discovery::{DiscoveryOptions, discover};
use qg_policy::Policy;
use qg_report::{ReportFormat, render, write, write_stdout};
use qg_scanner::{ScanTarget, ScannerOptions, scan_files};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Config(#[from] qg_core::ConfigError),
    #[error(transparent)]
    Discovery(#[from] qg_discovery::DiscoveryError),
    #[error(transparent)]
    Scanner(#[from] qg_scanner::ScannerError),
    #[error(transparent)]
    Policy(#[from] qg_policy::PolicyError),
    #[error(transparent)]
    Report(#[from] qg_report::ReportError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[cfg(feature = "ai")]
    #[error(transparent)]
    Ai(#[from] qg_ai::AiError),
}

#[derive(Debug, Parser)]
#[command(
    name = "quantumguard",
    version,
    about = "Discover cryptographic assets. Understand quantum risk. Plan your migration.",
    long_about = "QuantumGuard is a local-first cryptographic discovery and post-quantum migration toolkit. Scanning is deterministic, does not execute repository code, and needs no account, database, telemetry or network connection. AI advice is optional.",
    arg_required_else_help = true
)]
struct Cli {
    /// Explicit quantumguard.toml configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a repository for cryptographic assets.
    Scan(ScanArgs),
    /// Request optional AI migration advice for a saved JSON scan report.
    Advise(AdviseArgs),
    /// List supported AI provider configurations.
    Providers {
        #[command(subcommand)]
        command: ProvidersCommand,
    },
    /// List the deterministic policy database.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Create or inspect configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Check configuration, policy and optional AI availability without scanning.
    Doctor,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Repository or directory to scan.
    #[arg(value_name = "PATH")]
    path: PathBuf,

    /// Report format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    format: OutputFormat,

    /// Write the report to this file instead of stdout.
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Exit with code 1 when a finding meets or exceeds this migration priority.
    #[arg(long, value_name = "PRIORITY")]
    fail_on: Option<Priority>,

    /// Do not apply .gitignore-style exclusions.
    #[arg(long)]
    no_gitignore: bool,

    /// Additional include glob (repeatable).
    #[arg(long = "include", value_name = "GLOB")]
    include: Vec<String>,

    /// Additional exclude glob (repeatable).
    #[arg(long = "exclude", value_name = "GLOB")]
    exclude: Vec<String>,

    /// Maximum file size in KiB.
    #[arg(long, value_name = "KIB")]
    max_file_size_kb: Option<u64>,

    /// Maximum number of files to discover.
    #[arg(long, value_name = "COUNT")]
    max_files: Option<usize>,

    /// Whole-scan timeout in seconds.
    #[arg(long, value_name = "SECONDS")]
    timeout: Option<u64>,

    /// Scanner worker threads; 0 uses the Rayon default.
    #[arg(long, value_name = "COUNT")]
    threads: Option<usize>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Terminal,
    Json,
    Sarif,
    Cbom,
    Html,
}

impl From<OutputFormat> for ReportFormat {
    fn from(value: OutputFormat) -> Self {
        match value {
            OutputFormat::Terminal => Self::Terminal,
            OutputFormat::Json => Self::Json,
            OutputFormat::Sarif => Self::Sarif,
            OutputFormat::Cbom => Self::Cbom,
            OutputFormat::Html => Self::Html,
        }
    }
}

#[derive(Debug, Args)]
struct AdviseArgs {
    /// Saved JSON scan report.
    #[arg(value_name = "SCAN_JSON")]
    input: PathBuf,

    /// Provider ID, for example openai, anthropic, gemini or ollama.
    #[arg(long, value_name = "PROVIDER")]
    provider: Option<String>,

    /// Model identifier. There is no hardcoded default model.
    #[arg(long, value_name = "MODEL")]
    model: Option<String>,

    /// Optional provider base URL, including the API version segment when required.
    #[arg(long, value_name = "URL")]
    base_url: Option<String>,

    /// Environment variable containing the API key. The key value is never printed.
    #[arg(long, value_name = "ENV")]
    api_key_env: Option<String>,

    /// Request timeout in seconds.
    #[arg(long, value_name = "SECONDS")]
    timeout: Option<u64>,

    /// Maximum output tokens.
    #[arg(long, value_name = "TOKENS")]
    max_output_tokens: Option<u32>,

    /// Maximum retries for retryable provider failures.
    #[arg(long, value_name = "COUNT")]
    max_retries: Option<u32>,

    /// Write advice JSON to this file instead of stdout.
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum ProvidersCommand {
    /// List provider IDs, defaults and credential variable names.
    List(FormatArgs),
}

#[derive(Debug, Subcommand)]
enum RulesCommand {
    /// List the embedded versioned policy rules.
    List(FormatArgs),
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Write a documented configuration template.
    Init(ConfigInitArgs),
}

#[derive(Debug, Args)]
struct FormatArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = TextFormat::Table)]
    format: TextFormat,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TextFormat {
    Table,
    Json,
}

#[derive(Debug, Args)]
struct ConfigInitArgs {
    /// Destination path.
    #[arg(short, long, value_name = "PATH", default_value = "quantumguard.toml")]
    output: PathBuf,

    /// Replace an existing file.
    #[arg(long)]
    force: bool,
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!("quantumguard: {error}");
            std::process::ExitCode::from(2)
        }
    }
}

fn run() -> Result<u8, CliError> {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(args, cli.config.as_deref()),
        Command::Advise(args) => run_advise(args, cli.config.as_deref()),
        Command::Providers {
            command: ProvidersCommand::List(args),
        } => run_providers(args),
        Command::Rules {
            command: RulesCommand::List(args),
        } => run_rules(args),
        Command::Config {
            command: ConfigCommand::Init(args),
        } => run_config_init(args),
        Command::Doctor => run_doctor(cli.config.as_deref()),
    }
}

fn run_scan(args: ScanArgs, config_path: Option<&Path>) -> Result<u8, CliError> {
    let root = std::fs::canonicalize(&args.path).map_err(|error| {
        CliError::Invalid(format!(
            "cannot access scan path {}: {error}",
            args.path.display()
        ))
    })?;
    if !root.is_dir() {
        return Err(CliError::Invalid(format!(
            "scan path is not a directory: {}",
            args.path.display()
        )));
    }

    let overrides = CliOverrides {
        fail_on: args.fail_on,
        no_gitignore: args.no_gitignore.then_some(true),
        exclude: args.exclude,
        include: args.include,
        max_file_size_kb: args.max_file_size_kb,
        max_files: args.max_files,
        timeout_seconds: args.timeout,
        threads: args.threads,
    };
    let loaded = LoadedConfig::resolve(&root, config_path, &overrides)?;
    let policy = Policy::embedded()?;

    let started = Instant::now();
    let discovery = discover(&DiscoveryOptions::from_config(
        root.clone(),
        &loaded.config.scan,
    ))?;
    let targets: Vec<ScanTarget> = discovery
        .files
        .iter()
        .map(|file| ScanTarget {
            absolute: file.absolute.clone(),
            relative: file.relative.clone(),
            size: file.size,
        })
        .collect();
    let scanner = scan_files(
        &targets,
        &ScannerOptions {
            max_file_size_kb: loaded.config.scan.max_file_size_kb,
            threads: loaded.config.scan.threads,
        },
    )?;

    let mut findings: Vec<_> = scanner
        .findings
        .iter()
        .map(|raw| policy.evaluate(raw))
        .collect();
    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.start_line.cmp(&b.start_line))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.algorithm.cmp(&b.algorithm))
    });
    let inventory = policy.inventory(&findings);
    let summary = policy.summarize(&findings);

    let mut warnings: Vec<ScanWarning> = discovery.warnings;
    warnings.extend(scanner.warnings);
    warnings.sort_by(|a, b| a.path.cmp(&b.path).then(a.message.cmp(&b.message)));
    warnings.dedup_by(|a, b| a.path == b.path && a.message == b.message);

    let not_analyzed = discovery.files.len().saturating_sub(scanner.files_scanned);
    let mut skipped = discovery.skipped;
    if not_analyzed > 0 {
        *skipped.entry("not_analyzed".to_string()).or_insert(0) += not_analyzed;
    }
    let mut stats = ScanStats {
        files_discovered: discovery.files_discovered,
        files_scanned: scanner.files_scanned,
        files_skipped: skipped.values().sum(),
        bytes_scanned: scanner.bytes_scanned,
        skipped,
        warnings,
        complete: discovery.complete && scanner.complete,
        duration_ms: started.elapsed().as_millis() as u64,
    };
    stats
        .warnings
        .sort_by(|a, b| a.path.cmp(&b.path).then(a.message.cmp(&b.message)));
    stats
        .warnings
        .dedup_by(|a, b| a.path == b.path && a.message == b.message);

    let report = ScanReport::new(
        display_target(&root),
        policy.version.clone(),
        findings,
        inventory,
        summary,
        stats,
    );
    report.validate().map_err(|error| {
        CliError::Invalid(format!("generated report failed validation: {error}"))
    })?;

    let format: ReportFormat = args.format.into();
    if let Some(path) = &args.output {
        write(&report, format, path)?;
        eprintln!("wrote {format} report to {}", path.display());
    } else {
        write_stdout(&report, format)?;
    }

    if !report.stats.complete {
        eprintln!(
            "quantumguard: warning: scan coverage is incomplete ({} file(s) skipped or unreadable)",
            report.stats.files_skipped
        );
    }
    if !report.stats.warnings.is_empty() {
        eprintln!(
            "quantumguard: {} scan warning(s); see report statistics for details",
            report.stats.warnings.len()
        );
    }

    let threshold = loaded.config.policy.fail_on;
    if threshold != Priority::None
        && report
            .findings
            .iter()
            .any(|finding| finding.migration_priority >= threshold)
    {
        eprintln!("quantumguard: policy threshold '{threshold}' exceeded by at least one finding");
        return Ok(1);
    }
    Ok(0)
}

#[cfg(feature = "ai")]
fn run_advise(args: AdviseArgs, config_path: Option<&Path>) -> Result<u8, CliError> {
    let cwd = std::env::current_dir()?;
    let loaded = LoadedConfig::resolve(&cwd, config_path, &CliOverrides::default())?;
    if !loaded.config.ai.enabled {
        return Err(CliError::Invalid(
            "AI advice is disabled. Set [ai] enabled = true in quantumguard.toml to opt in to sending normalized findings to a provider."
                .to_string(),
        ));
    }
    let provider_name = args
        .provider
        .clone()
        .unwrap_or_else(|| loaded.config.ai.provider.clone());
    let model = args
        .model
        .clone()
        .unwrap_or_else(|| loaded.config.ai.model.clone());
    if model.trim().is_empty() {
        return Err(CliError::Invalid(
            "no model selected; pass --model or set ai.model".to_string(),
        ));
    }
    let env_name = args
        .api_key_env
        .clone()
        .or_else(|| loaded.config.ai.api_key_env.clone())
        .or_else(|| qg_ai::api_key_env_for(&provider_name).map(str::to_string));
    let api_key = env_name
        .as_deref()
        .and_then(|name| std::env::var(name).ok())
        .filter(|value| !value.trim().is_empty());
    let provider_config = qg_ai::ProviderConfig {
        provider: provider_name.clone(),
        model: model.clone(),
        api_key,
        base_url: args
            .base_url
            .clone()
            .or_else(|| loaded.config.ai.base_url.clone()),
        timeout_seconds: args.timeout.unwrap_or(loaded.config.ai.timeout_seconds),
        max_output_tokens: args
            .max_output_tokens
            .unwrap_or(loaded.config.ai.max_output_tokens),
        max_retries: args.max_retries.unwrap_or(loaded.config.ai.max_retries),
        max_requests: loaded.config.ai.max_requests,
    };
    let provider = qg_ai::build_provider(&provider_config)?;
    let text = std::fs::read_to_string(&args.input).map_err(|error| {
        CliError::Invalid(format!(
            "cannot read scan report {}: {error}",
            args.input.display()
        ))
    })?;
    let report: ScanReport = serde_json::from_str(&text)
        .map_err(|error| CliError::Invalid(format!("invalid scan report JSON: {error}")))?;
    report
        .validate()
        .map_err(|error| CliError::Invalid(format!("invalid scan report: {error}")))?;

    eprintln!(
        "quantumguard: sending normalized findings to provider '{}' model '{}'; no source tree or credentials are transmitted",
        provider_name, model
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| CliError::Invalid(format!("could not start AI runtime: {error}")))?;
    let advice = runtime.block_on(qg_ai::advise(&report, provider.as_ref()))?;
    let output = serde_json::to_string_pretty(&advice)?;
    if let Some(path) = &args.output {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, format!("{output}\n"))?;
        eprintln!("wrote AI advice to {}", path.display());
    } else {
        println!("{output}");
    }
    Ok(0)
}

#[cfg(not(feature = "ai"))]
fn run_advise(_args: AdviseArgs, _config_path: Option<&Path>) -> Result<u8, CliError> {
    Err(CliError::Invalid(
        "this QuantumGuard build was compiled without AI support; rebuild with --features ai"
            .to_string(),
    ))
}

fn run_providers(args: FormatArgs) -> Result<u8, CliError> {
    #[cfg(feature = "ai")]
    {
        let providers = qg_ai::provider_catalog();
        if matches!(args.format, TextFormat::Json) {
            println!("{}", serde_json::to_string_pretty(&providers)?);
        } else {
            println!(
                "{:<16} {:<24} {:<10} {:<24} BASE URL",
                "ID", "NAME", "LOCAL", "API KEY ENV"
            );
            for provider in providers {
                println!(
                    "{:<16} {:<24} {:<10} {:<24} {}",
                    provider.id,
                    provider.display_name,
                    provider.local,
                    provider.api_key_env.unwrap_or("-"),
                    provider.default_base_url.unwrap_or("required")
                );
            }
        }
    }
    #[cfg(not(feature = "ai"))]
    {
        let names = [
            "openai",
            "anthropic",
            "gemini",
            "deepseek",
            "openrouter",
            "ollama",
            "vllm",
            "custom",
        ];
        if matches!(args.format, TextFormat::Json) {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "compiled_with_ai": false,
                    "providers": names,
                    "note": "This build has no AI networking support. Rebuild with --features ai to use advice."
                }))?
            );
        } else {
            println!(
                "AI support is not compiled into this build. Rebuild with --features ai to use advice."
            );
            for name in names {
                println!("{name}");
            }
        }
    }
    Ok(0)
}

fn run_rules(args: FormatArgs) -> Result<u8, CliError> {
    let policy = Policy::embedded()?;
    if matches!(args.format, TextFormat::Json) {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "version": policy.version,
                "rules": policy.rules(),
            }))?
        );
    } else {
        println!("Policy {}", policy.version);
        println!(
            "{:<18} {:<18} {:<22} MIGRATIONS",
            "ALGORITHM", "FAMILY", "QUANTUM"
        );
        for rule in policy.rules() {
            let migrations = rule
                .migrations
                .iter()
                .map(|(purpose, candidates)| format!("{purpose}: {}", candidates.join(", ")))
                .collect::<Vec<_>>()
                .join("; ");
            println!(
                "{:<18} {:<18} {:<22} {}",
                rule.algorithm,
                rule.family,
                rule.quantum.to_string(),
                if migrations.is_empty() {
                    "-".to_string()
                } else {
                    migrations
                }
            );
        }
    }
    Ok(0)
}

fn run_config_init(args: ConfigInitArgs) -> Result<u8, CliError> {
    if args.output.exists() && !args.force {
        return Err(CliError::Invalid(format!(
            "{} already exists; pass --force to replace it",
            args.output.display()
        )));
    }
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&args.output, DEFAULT_CONFIG_TOML)?;
    println!("wrote configuration to {}", args.output.display());
    Ok(0)
}

fn run_doctor(config_path: Option<&Path>) -> Result<u8, CliError> {
    let cwd = std::env::current_dir()?;
    let loaded = LoadedConfig::resolve(&cwd, config_path, &CliOverrides::default())?;
    let policy = Policy::embedded()?;
    println!("QuantumGuard doctor");
    println!("version:          {}", env!("CARGO_PKG_VERSION"));
    println!(
        "config source:    {}",
        loaded
            .source
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "built-in defaults".to_string())
    );
    println!("config valid:     yes");
    println!(
        "policy:           {} ({} rules)",
        policy.version,
        policy.rules().len()
    );
    println!("telemetry:        {}", loaded.config.privacy.telemetry);
    println!(
        "source sharing:   {}",
        loaded.config.privacy.allow_source_code
    );
    println!("secret redaction: {}", loaded.config.privacy.redact_secrets);
    println!(
        "AI compiled:      {}",
        if cfg!(feature = "ai") { "yes" } else { "no" }
    );
    println!("AI enabled:       {}", loaded.config.ai.enabled);
    let provider = loaded.config.ai.provider.trim();
    println!("AI provider:      {provider}");
    println!(
        "AI model set:     {}",
        if loaded.config.ai.model.trim().is_empty() {
            "no"
        } else {
            "yes"
        }
    );
    if let Some(env_name) = &loaded.config.ai.api_key_env {
        println!(
            "credential env:   {env_name} ({})",
            if std::env::var(env_name)
                .ok()
                .filter(|value| !value.is_empty())
                .is_some()
            {
                "set; value not displayed"
            } else {
                "not set"
            }
        );
    } else {
        println!("credential env:   provider default (value never displayed)");
    }
    if loaded.config.scan.follow_symlinks {
        println!("symlinks:         ERROR: enabled");
        return Ok(2);
    }
    println!("symlinks:         not followed");
    Ok(0)
}

#[allow(dead_code)]
fn format_preview(report: &ScanReport, format: ReportFormat) -> Result<String, CliError> {
    Ok(render(report, format)?)
}

#[allow(dead_code)]
fn default_config() -> Config {
    Config::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_format_maps_to_report_format() {
        assert_eq!(ReportFormat::from(OutputFormat::Json), ReportFormat::Json);
        assert_eq!(ReportFormat::from(OutputFormat::Cbom), ReportFormat::Cbom);
    }

    #[test]
    fn config_defaults_are_secure() {
        let config = default_config();
        assert!(!config.ai.enabled);
        assert!(!config.privacy.telemetry);
        assert!(!config.privacy.allow_source_code);
    }
}
