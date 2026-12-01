//! Read and edit native CLI hook configurations without dropping other settings.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::cli::Format;
use crate::integration::{self, HookEvent};
use crate::pre_hook::shell_quote;

pub fn read(path: &Path) -> Result<Option<Value>, String> {
    let shown = path.display();
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("reading {shown}: {e}")),
    };
    let settings = serde_json::from_slice(&data).map_err(|e| format!("parsing {shown}: {e}"))?;
    Ok(Some(settings))
}

fn write(path: &Path, settings: &Value) -> Result<(), String> {
    let out =
        serde_json::to_string_pretty(settings).map_err(|e| format!("marshal settings: {e}"))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create config directory: {e}"))?;
    }
    fs::write(path, out).map_err(|e| format!("writing {}: {e}", path.display()))
}

pub fn install_hook(path: &Path, bin: &str, format: Format) -> Result<(), String> {
    let mut settings = read(path)?.unwrap_or_else(|| {
        if format == Format::Copilot {
            json!({"version": 1})
        } else {
            json!({})
        }
    });
    let root = settings
        .as_object_mut()
        .ok_or_else(|| format!("parsing {}: not an object", path.display()))?;
    if format == Format::Copilot && root.entry("version").or_insert(json!(1)) != &json!(1) {
        return Err(format!("unsupported hook version in {}", path.display()));
    }
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| format!("hooks in {} is not an object", path.display()))?;
    for &(event, name) in integration::events(format) {
        let entries = hooks
            .entry(name)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("{name} in {} is not a list", path.display()))?;
        remove_entries(entries, format, event);
        entries.push(new_entry(bin, format, event));
    }
    write(path, &settings)
}

/// Ok(false) when there is nothing to remove, including a missing file.
pub fn remove_hook(path: &Path, format: Format) -> Result<bool, String> {
    let Some(mut settings) = read(path)? else {
        return Ok(false);
    };
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    let mut removed = false;
    for &(event, name) in integration::events(format) {
        let Some(entries) = hooks.get_mut(name).and_then(Value::as_array_mut) else {
            continue;
        };
        if remove_entries(entries, format, event) {
            removed = true;
            if entries.is_empty() {
                hooks.remove(name);
            }
        }
    }
    if removed {
        if hooks.is_empty() {
            settings
                .as_object_mut()
                .expect("hooks requires an object")
                .remove("hooks");
        }
        write(path, &settings)?;
    }
    Ok(removed)
}

fn new_entry(bin: &str, format: Format, event: HookEvent) -> Value {
    let args = command_args(format, event);
    let shell_bin = if bin
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"/._-:".contains(&c))
    {
        bin.to_owned()
    } else {
        shell_quote(bin)
    };
    let command = if cfg!(windows) && format == Format::Gemini {
        powershell_command(bin, &args)
    } else {
        format!("{shell_bin}{args}")
    };
    if format == Format::Copilot {
        return json!({
            "type": "command", "bash": command,
            "powershell": powershell_command(bin, &args)
        });
    }
    let mut handler = json!({"type": "command", "command": command});
    if format == Format::Codex {
        handler["commandWindows"] = powershell_command(bin, &args).into();
    }
    json!({"hooks": [handler]})
}

fn powershell_command(bin: &str, args: &str) -> String {
    format!("& '{}'{}", bin.replace('\'', "''"), args)
}

fn command_args(format: Format, event: HookEvent) -> String {
    format!(
        " scrub --format {} --event {}",
        format.name(),
        event.option()
    )
}

fn remove_entries(entries: &mut Vec<Value>, format: Format, event: HookEvent) -> bool {
    let mut removed = false;
    entries.retain_mut(|entry| {
        if format == Format::Copilot {
            let ours = hook_binary(entry, format, event).is_some();
            removed |= ours;
            return !ours;
        }
        let Some(handlers) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = handlers.len();
        handlers.retain(|handler| hook_binary(handler, format, event).is_none());
        if before == handlers.len() {
            return true;
        }
        removed = true;
        !handlers.is_empty()
    });
    removed
}

pub fn hook_entries<'a>(settings: &'a Value, event: &str) -> &'a [Value] {
    settings["hooks"][event]
        .as_array()
        .map_or(&[], Vec::as_slice)
}

/// Return the pinned executable for our hook, with its shell quoting removed.
fn hook_binary(handler: &Value, format: Format, event: HookEvent) -> Option<PathBuf> {
    if handler["type"].as_str() != Some("command") {
        return None;
    }
    let key = match (format, cfg!(windows)) {
        (Format::Copilot, true) => "powershell",
        (Format::Copilot, false) => "bash",
        (Format::Codex, true) => "commandWindows",
        _ => "command",
    };
    let command = handler[key]
        .as_str()
        .or_else(|| handler["command"].as_str())?;
    let args = command_args(format, event);
    let bin = command.strip_suffix(&args).or_else(|| {
        (format == Format::Claude && event != HookEvent::Prompt)
            .then(|| command.strip_suffix(" scrub"))
            .flatten()
    })?;
    let path = if let Some(quoted) = bin.strip_prefix("& '").and_then(|s| s.strip_suffix('\'')) {
        quoted.replace("''", "'")
    } else if let Some(quoted) = bin.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        quoted.replace(r"'\''", "'")
    } else {
        bin.to_owned()
    };
    let path = PathBuf::from(path);
    // Older Claude commands didn't encode the format or event. Match their binary name.
    if (format == Format::Claude && !command.contains(" --event "))
        && !matches!(path.file_name()?.to_str()?, "redacted" | "redacted.exe")
    {
        return None;
    }
    Some(path)
}

pub fn registered_binaries(
    settings: &Value,
    format: Format,
    event: HookEvent,
    name: &str,
) -> Vec<PathBuf> {
    hook_entries(settings, name)
        .iter()
        .filter(|entry| matches!(entry["matcher"].as_str(), None | Some("" | "*" | ".*")))
        .flat_map(|entry| handlers(entry, format))
        .filter_map(|handler| hook_binary(handler, format, event))
        .collect()
}

pub fn is_registered(path: &Path, format: Format) -> bool {
    let Some(settings) = read(path).ok().flatten() else {
        return false;
    };
    integration::events(format).iter().any(|&(event, name)| {
        hook_entries(&settings, name)
            .iter()
            .flat_map(|entry| handlers(entry, format))
            .any(|handler| hook_binary(handler, format, event).is_some())
    })
}

fn handlers(entry: &Value, format: Format) -> &[Value] {
    if format == Format::Copilot {
        std::slice::from_ref(entry)
    } else {
        entry["hooks"].as_array().map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests;
