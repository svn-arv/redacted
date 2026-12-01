//! `redacted scrub --format opencode`: OpenCode's `tool.execute.after` hook
//! (issue #48), and the plugin file that sends it each tool's output.
//!
//! The plugin writes `{tool, output}` to stdin and
//! swaps the printed value in for `output`, which is what the model reads.

use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};

use serde_json::Value;

use crate::config::{Config, ConfigError, EngineConfig};
use crate::hook::{self, WITHHELD};
use redacted_core::scrub::{ScrubResult, Scrubber};

/// The bytes to print and the per-pattern hit counts to record.
type OpenCodeResult = (Vec<u8>, BTreeMap<String, usize>);

/// Always prints a JSON value for the plugin to swap in: `output` scrubbed, or
/// withheld when the config, the payload or the scrubber fails.
pub fn respond(data: &[u8], loaded: Result<(Config, EngineConfig), ConfigError>) -> OpenCodeResult {
    // A config that does not parse withholds before it can pass a tool through.
    let (config, engine_config) = match loaded {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("{error}");
            return withheld_output();
        }
    };
    let Ok(scrubber) = Scrubber::new(&config, &engine_config) else {
        return withheld_output();
    };
    let skips_non_bash = config.ignore_internal_tools;
    // AssertUnwindSafe vouches that nothing a panic may leave half-written is used afterwards.
    let scrubbed = panic::catch_unwind(AssertUnwindSafe(|| {
        scrub_output(data, skips_non_bash, &|text| scrubber.scrub(text))
    }));
    match scrubbed {
        Ok(Ok(result)) => result,
        _ => withheld_output(),
    }
}

/// `output` with every string leaf and object key scrubbed. `bash` is OpenCode's
/// shell tool, the only one `ignore_internal_tools` keeps scrubbing.
fn scrub_output(
    data: &[u8],
    skips_non_bash: bool,
    scrub: &dyn Fn(&str) -> ScrubResult,
) -> Result<OpenCodeResult, String> {
    let payload: Value =
        serde_json::from_slice(data).map_err(|e| format!("parse opencode payload: {e}"))?;
    let output = match payload.get("output") {
        None | Some(Value::Null) => return Err("parse opencode payload: no output".into()),
        Some(output) => output,
    };
    let is_named_non_bash_tool =
        matches!(payload.get("tool"), Some(Value::String(tool)) if tool != "bash");
    if skips_non_bash && is_named_non_bash_tool {
        return Ok((hook::encode(output)?, BTreeMap::new()));
    }
    let (scrubbed, counts) = hook::scrub_json_with_counts(output, scrub);
    Ok((hook::encode(&scrubbed)?, counts))
}

fn withheld_output() -> OpenCodeResult {
    // Object keys can contain secrets too. Return a fixed message on failure.
    let notice = hook::encode(&WITHHELD).expect("a string always serializes");
    (notice, BTreeMap::new())
}

#[cfg(test)]
mod tests;
