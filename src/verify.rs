//! `redacted verify`: install and config health checks, one line each.

use std::path::Path;

use crate::cli::Format;
use crate::config::{self, Config, EngineConfig};
use crate::{init, integration, plugin, settings};
use redacted_core::scrub::Scrubber;

#[derive(Clone, Copy, PartialEq)]
enum CheckStatus {
    Pass,
    Fail,
    Skip,
    Warn,
    Info,
}

impl CheckStatus {
    fn label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skip => "SKIP",
            CheckStatus::Warn => "WARN",
            CheckStatus::Info => "INFO",
        }
    }
}

struct Check {
    name: &'static str,
    status: CheckStatus,
    detail: String,
}

impl Check {
    /// `impl Into<String>` takes a `&str` or a `String`, so callers skip `.to_string()`.
    fn new(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> Check {
        Check {
            name,
            status,
            detail: detail.into(),
        }
    }
}

/// `redacted verify`: prints one line per check and fails if any check failed.
pub fn run(format: Format) -> Result<(), String> {
    let home_dir = config::home_dir();
    // as_deref() turns `Option<PathBuf>` into the borrowed `Option<&Path>`.
    let home_dir = home_dir.as_deref();
    let cwd = std::env::current_dir().ok();
    let cwd = cwd.as_deref();
    let loaded = config::load(home_dir, cwd)
        .and_then(|config| Ok((config, config::load_engine(home_dir, cwd)?)));
    // A file that does not parse fails its own check; the rest still report, on defaults.
    let (config, engine_config, config_files) = match loaded {
        Ok((config, engine_config)) => {
            let check = check_config_files(home_dir, cwd, &config, &engine_config);
            (config, engine_config, check)
        }
        Err(e) => {
            let detail = format!("{e}; other checks use built-in defaults");
            let check = Check::new("config files", CheckStatus::Fail, detail);
            (Config::default(), EngineConfig::default(), check)
        }
    };
    let mut checks = vec![check_binary()];
    checks.extend(check_registration(format, home_dir, cwd));
    checks.push(config_files);
    checks.push(check_patterns(&config, &engine_config));
    checks.push(check_test_scrub());
    checks.extend(check_learned(cwd, &config));

    for check in &checks {
        let label = check.status.label();
        if check.detail.is_empty() {
            println!("  [{label}] {}", check.name);
        } else {
            println!("  [{label}] {} - {}", check.name, check.detail);
        }
    }
    let count = |status| checks.iter().filter(|check| check.status == status).count();
    let (passed, failed) = (count(CheckStatus::Pass), count(CheckStatus::Fail));
    println!("\n{passed} passed, {failed} failed");
    if failed > 0 {
        return Err(format!("Error: {failed} check(s) failed"));
    }
    Ok(())
}

fn check_binary() -> Check {
    match std::env::current_exe() {
        Ok(p) => Check::new("binary", CheckStatus::Pass, p.display().to_string()),
        Err(_) => Check::new("binary", CheckStatus::Fail, "not found, reinstall redacted"),
    }
}

/// Check both scopes using the same paths that init and uninstall use.
fn check_registration(format: Format, home_dir: Option<&Path>, cwd: Option<&Path>) -> Vec<Check> {
    let (global_label, local_label, registered) = if format.uses_plugin() {
        ("global plugin", "local plugin", "plugin registered")
    } else {
        ("global hook", "local hook", "hook registered")
    };
    let init_command = if format == Format::Claude {
        "redacted init".to_owned()
    } else {
        format!("redacted init --format {}", format.name())
    };
    let check = |dir: Option<&Path>, local, label| {
        let result = dir
            .map(|dir| init::hook_path(format, local, dir))
            .ok_or_else(|| "cannot determine config directory".to_owned())
            .and_then(|path| check_installation(&path, format).map(|()| path));
        match result {
            Ok(path) => Check::new(label, CheckStatus::Pass, path.display().to_string()),
            Err(e) => Check::new(
                label,
                CheckStatus::Fail,
                format!("{e}; run: {init_command}"),
            ),
        }
    };
    one_scope_is_enough(
        check(home_dir, false, global_label),
        check(cwd, true, local_label),
        Check::new(
            registered,
            CheckStatus::Fail,
            format!("run: {init_command}"),
        ),
    )
}

/// One registration is enough; the missing other is a skip, not a failure.
/// `missing` is added when neither scope passed.
fn one_scope_is_enough(mut global: Check, mut local: Check, missing: Check) -> Vec<Check> {
    if global.status == CheckStatus::Pass && local.status == CheckStatus::Fail {
        local.status = CheckStatus::Skip;
    }
    if local.status == CheckStatus::Pass && global.status == CheckStatus::Fail {
        global.status = CheckStatus::Skip;
    }
    let is_registered = global.status == CheckStatus::Pass || local.status == CheckStatus::Pass;
    let mut out = vec![global, local];
    if !is_registered {
        out.push(missing);
    }
    out
}

fn check_installation(path: &Path, format: Format) -> Result<(), String> {
    if format.uses_plugin() {
        plugin::verify(path, format)
    } else {
        check_settings_file(path, format)
    }
}

fn check_settings_file(path: &Path, format: Format) -> Result<(), String> {
    let shown = path.display();
    let settings = settings::read(path)?.ok_or_else(|| format!("file not found: {shown}"))?;
    if format == Format::Copilot && settings["version"].as_u64() != Some(1) {
        return Err(format!("unsupported hook version in {shown}"));
    }
    if settings["disableAllHooks"].as_bool() == Some(true)
        || (format == Format::Gemini && settings["hooksConfig"]["enabled"].as_bool() == Some(false))
    {
        return Err(format!("hooks disabled in {shown}"));
    }
    for &(event, name) in integration::events(format) {
        let binaries = settings::registered_binaries(&settings, format, event, name);
        if binaries.is_empty() {
            return Err(format!("no redacted {name} hook in {shown}"));
        }
        for bin in binaries {
            if !bin.is_file() {
                return Err(format!("hook references missing binary {}", bin.display()));
            }
        }
    }
    Ok(())
}

fn check_config_files(
    home_dir: Option<&Path>,
    cwd: Option<&Path>,
    config: &Config,
    engine_config: &EngineConfig,
) -> Check {
    let files = [
        ("global config", home_dir.map(config::global_config_path)),
        ("project config", cwd.map(|c| c.join(".redacted.yaml"))),
        (
            "global engine",
            home_dir.map(|h| h.join(".config/redacted/engine.yml")),
        ),
        (
            "project engine",
            cwd.map(|c| c.join(".redacted.engine.yml")),
        ),
    ];
    // A path is None without a HOME or working directory, which counts as not found.
    let sources: Vec<&str> = files
        .iter()
        .filter(|(_, path)| path.as_deref().is_some_and(Path::exists))
        .map(|(label, _)| *label)
        .collect();
    if sources.is_empty() {
        return Check::new(
            "config files",
            CheckStatus::Pass,
            "none found (using built-in defaults)",
        );
    }
    let mut detail = format!("{} loaded", sources.join(", "));
    let extras: Vec<String> = [
        (config.disabled_patterns.len(), "whitelisted"),
        (config.allowed_keys.len(), "allowed vars"),
        (engine_config.patterns.len(), "custom patterns"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{n} {what}"))
    .collect();
    if !extras.is_empty() {
        detail += &format!(" ({})", extras.join(", "));
    }
    Check::new("config files", CheckStatus::Pass, detail)
}

// Includes user patterns: a bad one now withholds every hook output, so say so here.
fn check_patterns(config: &Config, engine_config: &EngineConfig) -> Check {
    match compile_patterns(config, engine_config) {
        Ok(()) => Check::new("patterns load", CheckStatus::Pass, "all patterns compiled"),
        Err(e) => Check::new("patterns load", CheckStatus::Fail, e),
    }
}

/// The `patterns load` check without the report line; `redacted config` runs it after an edit.
pub fn compile_patterns(config: &Config, engine_config: &EngineConfig) -> Result<(), String> {
    Scrubber::new(config, engine_config)
        .map(|_| ())
        .map_err(|e| format!("failed to compile patterns: {e}"))
}

fn check_learned(cwd: Option<&Path>, config: &Config) -> Vec<Check> {
    let heuristic = if config.heuristic.enabled {
        "enabled"
    } else {
        "disabled"
    };
    let detail = format!(
        "config version {}, {} learned, heuristic {heuristic}",
        config.version.max(1),
        config.learned.len()
    );
    let mut out = vec![Check::new("learned secrets", CheckStatus::Pass, detail)];
    if config::is_vendor_only(config) {
        out.push(Check::new(
            "protection",
            CheckStatus::Warn,
            config::VENDOR_ONLY_NOTICE,
        ));
    }
    out.extend(check_learned_shapes(config));
    let project_learned = cwd.map_or(0, config::project_learned_count);
    if project_learned > 0 {
        let entries = if project_learned == 1 {
            "entry"
        } else {
            "entries"
        };
        out.push(Check::new("project learned", CheckStatus::Warn, format!(
            ".redacted.yaml has {project_learned} learned {entries}, ignored: learned secrets belong in ~/.config/redacted/config.yaml"
        )));
    }
    out
}

/// List stored shapes so users can review which prefixes the config retains.
fn check_learned_shapes(config: &Config) -> Option<Check> {
    let shaped: Vec<&str> = config
        .learned
        .iter()
        .filter(|learned| learned.shape.is_some())
        .map(|learned| learned.name.as_str())
        .collect();
    if shaped.is_empty() {
        return None;
    }
    Some(Check::new(
        "learned shapes",
        CheckStatus::Info,
        format!(
            "{}: each shape stores a prefix in plain text. Remove the shape: field in ~/.config/redacted/config.yaml to use exact-hash matching only",
            shaped.join(", ")
        ),
    ))
}

fn check_test_scrub() -> Check {
    let result = Scrubber::new(&Config::default(), &EngineConfig::default())
        .map(|s| s.scrub("DATABASE_URL=postgres://user:Xk7Pq9mW2vB8@host:5432/db"));
    match result {
        Ok(r) if r.has_redactions() && r.text.contains("[REDACTED") => Check::new(
            "test scrub",
            CheckStatus::Pass,
            format!("caught {} secret(s) in test input", r.count),
        ),
        _ => Check::new(
            "test scrub",
            CheckStatus::Fail,
            "scrubber did not detect a database URL, patterns may be broken",
        ),
    }
}
