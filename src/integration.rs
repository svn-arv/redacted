//! Secret checks for lifecycle hooks and the wire formats of the CLI adapters.

use std::io::{self, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;

use clap::ValueEnum;
use serde_json::{Value, json};

use crate::cli::{Format, record_stats};
use crate::{config, hook, pre_hook};
use redacted_core::scrub::Scrubber;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum HookEvent {
    Prompt,
    BeforeTool,
    AfterTool,
}

impl HookEvent {
    pub fn option(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::BeforeTool => "before-tool",
            Self::AfterTool => "after-tool",
        }
    }
}

use HookEvent::{AfterTool, BeforeTool, Prompt};

/// Events registered in a host's JSON configuration.
pub fn events(format: Format) -> &'static [(HookEvent, &'static str)] {
    match format {
        Format::Claude | Format::Codex => &[
            (Prompt, "UserPromptSubmit"),
            (BeforeTool, "PreToolUse"),
            (AfterTool, "PostToolUse"),
        ],
        Format::Gemini => &[
            (Prompt, "BeforeAgent"),
            (BeforeTool, "BeforeTool"),
            (AfterTool, "AfterTool"),
        ],
        Format::Copilot => &[(BeforeTool, "preToolUse"), (AfterTool, "postToolUse")],
        Format::Opencode | Format::Amp => &[],
    }
}

pub fn run(format: Format, event: HookEvent, cwd: Option<&Path>) -> Result<(), String> {
    if matches!((format, event), (Format::Amp | Format::Copilot, Prompt)) {
        return Err("scrub: this format does not support blocking prompts".into());
    }
    let mut data = Vec::new();
    let payload = if io::stdin().read_to_end(&mut data).is_ok() {
        serde_json::from_slice(&data).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    write_response(format, event, &payload, cwd)
}

pub fn write_response(
    format: Format,
    event: HookEvent,
    payload: &Value,
    cwd: Option<&Path>,
) -> Result<(), String> {
    let response = panic::catch_unwind(AssertUnwindSafe(|| respond(format, event, payload, cwd)));
    let bytes = match response {
        Ok(Ok(bytes)) => bytes,
        _ => {
            let error = match event {
                AfterTool => replace_output(format, hook::WITHHELD.into()),
                _ => block_input(
                    format,
                    event,
                    "[redacted] Could not check for secrets. Run redacted verify.",
                ),
            };
            hook::encode(&error)?
        }
    };
    io::stdout()
        .write_all(&bytes)
        .map_err(|e| format!("scrub: write stdout: {e}"))
}

fn respond(
    format: Format,
    event: HookEvent,
    payload: &Value,
    cwd: Option<&Path>,
) -> Result<Vec<u8>, String> {
    let tool = tool_name(format, payload);
    let input = content(format, event, payload).ok_or("invalid hook payload")?;
    let cwd = cwd.or_else(|| {
        payload["cwd"]
            .as_str()
            .filter(|dir| !dir.is_empty())
            .map(Path::new)
    });
    let home = config::home_dir();
    let config = config::load(home.as_deref(), cwd)?;
    let engine = config::load_engine(home.as_deref(), cwd)?;
    let scrubber = Scrubber::new(&config, &engine)?;
    if event == AfterTool
        && config.ignore_internal_tools
        && tool.is_some_and(|name| !is_shell(format, name))
    {
        return Ok(no_change(format));
    }

    let (scrubbed, counts) = hook::scrub_json_with_counts(&input, &|text| scrubber.scrub(text));
    if counts.is_empty() {
        if format == Format::Claude && event == BeforeTool && tool == Some("Monitor") {
            return Ok(pre_hook::respond(payload, std::env::current_exe()));
        }
        return Ok(no_change(format));
    }

    record_stats(tool.unwrap_or("prompt"), &counts);
    hook::encode(&match event {
        Prompt => block_input(
            format,
            event,
            "[redacted] Prompt blocked because it contains a secret. Remove the secret and submit again.",
        ),
        BeforeTool => block_input(
            format,
            event,
            "[redacted] Tool call blocked because its arguments contain a secret.",
        ),
        AfterTool => replace_output(format, scrubbed),
    })
}

fn content(format: Format, event: HookEvent, payload: &Value) -> Option<Value> {
    match (format, event) {
        (_, Prompt) => payload.get("prompt")?.as_str().map(Value::from),
        (Format::Copilot, BeforeTool) => match payload.get("toolArgs")? {
            Value::String(args) => serde_json::from_str(args).ok(),
            args => Some(args.clone()),
        },
        (_, BeforeTool) => payload.get("tool_input").cloned(),
        (Format::Gemini, AfterTool) => payload.get("tool_response")?.get("llmContent").cloned(),
        (Format::Copilot, AfterTool) => payload
            .get("toolResult")?
            .get("textResultForLlm")?
            .as_str()
            .map(Value::from),
        (_, AfterTool) => payload.get("tool_response").cloned(),
    }
}

fn tool_name(format: Format, payload: &Value) -> Option<&str> {
    payload[if format == Format::Copilot {
        "toolName"
    } else {
        "tool_name"
    }]
    .as_str()
}

fn is_shell(format: Format, name: &str) -> bool {
    match format {
        Format::Claude | Format::Codex => name == "Bash",
        Format::Gemini => name == "run_shell_command",
        Format::Copilot => matches!(name, "bash" | "powershell"),
        Format::Amp => matches!(name, "shell_command" | "Bash"),
        Format::Opencode => name == "bash",
    }
}

fn no_change(format: Format) -> Vec<u8> {
    match format {
        Format::Opencode | Format::Amp => b"{}\n".to_vec(),
        _ => Vec::new(),
    }
}

fn block_input(format: Format, event: HookEvent, reason: &str) -> Value {
    match (format, event) {
        (Format::Claude | Format::Codex, BeforeTool) => json!({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason
        }}),
        (Format::Claude | Format::Codex, _) => json!({"decision": "block", "reason": reason}),
        (Format::Gemini, _) => json!({"decision": "deny", "reason": reason}),
        (Format::Copilot, _) => {
            json!({"permissionDecision": "deny", "permissionDecisionReason": reason})
        }
        (Format::Opencode | Format::Amp, _) => json!({"reason": reason}),
    }
}

fn replace_output(format: Format, output: Value) -> Value {
    // Amp's plugin swaps the scrubbed fields back into the original result.
    if format == Format::Amp {
        return match output {
            Value::Object(_) => json!({"result": output}),
            _ => json!({"reason": hook::WITHHELD}),
        };
    }
    let text = match output {
        Value::String(text) => text,
        structured => structured.to_string(),
    };
    match format {
        Format::Gemini => json!({"decision": "deny", "reason": text}),
        Format::Codex => json!({"decision": "block", "reason": text}),
        Format::Copilot => {
            json!({"modifiedResult": {"resultType": "success", "textResultForLlm": text}})
        }
        _ => unreachable!("this format has a separate post-tool handler"),
    }
}
