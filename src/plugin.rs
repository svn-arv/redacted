//! Install and identify the native TypeScript plugins embedded in the binary.

use std::fs;
use std::io;
use std::path::Path;

use serde_json::Value;

use crate::cli::Format;

const BIN_PREFIX: &str = "const bin = process.env.REDACTED_BIN || ";
pub const OPENCODE_MARKER: &str = "// redacted: OpenCode plugin";
pub const OPENCODE_SOURCE: &str = include_str!("../plugins/opencode/redacted.ts");

fn source(format: Format) -> (&'static str, &'static str) {
    match format {
        Format::Opencode => (OPENCODE_SOURCE, OPENCODE_MARKER),
        Format::Amp => (
            include_str!("../plugins/amp/redacted.ts"),
            "// redacted: Amp plugin",
        ),
        _ => unreachable!("this format uses JSON hook settings"),
    }
}

fn read(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
}

pub fn install(path: &Path, bin: &str, format: Format) -> Result<(), String> {
    let (shipped, marker) = source(format);
    if read(path)?.is_some_and(|text| !text.starts_with(marker)) {
        return Err(format!("{} belongs to another plugin", path.display()));
    }
    let pinned = format!("{BIN_PREFIX}{}", Value::from(bin));
    let contents = shipped.replace(&format!(r#"{BIN_PREFIX}"redacted""#), &pinned);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    fs::write(path, contents).map_err(|e| format!("writing {}: {e}", path.display()))
}

pub fn verify(path: &Path, format: Format) -> Result<(), String> {
    let Some(data) = read(path)? else {
        return Err(format!("file not found: {}", path.display()));
    };
    let (_, marker) = source(format);
    if !data.starts_with(marker) {
        return Err(format!("{} is not the redacted plugin", path.display()));
    }
    let events: &[&str] = if format == Format::Opencode {
        &["chat.message", "tool.execute.before", "tool.execute.after"]
    } else {
        &["tool.call", "tool.result"]
    };
    if events
        .iter()
        .any(|event| !data.contains(&format!("\"{event}\"")))
    {
        return Err("plugin is missing a redacted hook; reinstall to update it".into());
    }
    let bin = data
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(BIN_PREFIX))
        .and_then(|literal| serde_json::from_str::<String>(literal).ok())
        .ok_or("plugin is missing its redacted command")?;
    let effective_bin = std::env::var_os("REDACTED_BIN").filter(|value| !value.is_empty());
    let effective_bin = effective_bin.as_deref().unwrap_or_else(|| bin.as_ref());
    let binary = Path::new(effective_bin);
    if binary_exists(binary) {
        Ok(())
    } else {
        Err(format!(
            "plugin references missing binary {}",
            binary.display()
        ))
    }
}

fn binary_exists(binary: &Path) -> bool {
    binary.is_file()
        || (binary.components().count() == 1
            && std::env::var_os("PATH").is_some_and(|paths| {
                std::env::split_paths(&paths).any(|dir| {
                    dir.join(binary).is_file()
                        || (cfg!(windows) && dir.join(binary).with_extension("exe").is_file())
                })
            }))
}

pub fn remove(path: &Path, format: Format) -> Result<bool, String> {
    if !is_registered(path, format)? {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("removing {}: {e}", path.display())),
    }
}

pub fn is_registered(path: &Path, format: Format) -> Result<bool, String> {
    Ok(read(path)?.is_some_and(|text| text.starts_with(source(format).1)))
}
