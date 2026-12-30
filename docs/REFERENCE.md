# redacted reference

Everything about installing, configuring and running `redacted`. The [README](../README.md) is the short version.

- [Install](#install)
- [Setup: `redacted init`](#setup-redacted-init)
- [What it detects](#what-it-detects)
- [Configuration](#configuration)
- [Network proxy](#network-proxy)
- [Verify](#verify)
- [Stats](#stats)
- [Uninstall](#uninstall)
- [Upgrading from 0.7](#upgrading-from-07)
- [Other tools](#other-tools)
- [Known limitations](#known-limitations)
- [Development](#development)

## Install

### curl (recommended)

```bash
curl -sSL https://raw.githubusercontent.com/svn-arv/redacted/main/install.sh | sh
redacted init
```

### Homebrew

```bash
brew tap svn-arv/tap
brew install redacted
redacted init
```

### Cargo

```bash
cargo install redacted-cli
redacted init
```

### Pre-built binaries

Download from [GitHub Releases](https://github.com/svn-arv/redacted/releases) for Linux and macOS (amd64/arm64) and Windows (amd64).

## Setup: `redacted init`

```bash
redacted init                      # choose terminal agents and learn from .env*
redacted init --local              # install the selected hooks for this project
redacted init --env .env.production
redacted init --format codex       # set up Codex directly
```

| Flag | Effect |
| --- | --- |
| *(none)* | Pick one or more terminal agents and install their hooks for all projects. |
| `--local` | Install the selected hooks for this project. Learned entries still go to the global config. |
| `--env PATH` | Learn from this file and skip the `.env*` search. |
| `--format FORMAT` | Skip agent selection and set up one CLI. [Supported formats](#other-tools) |

What `init` does, in order:

1. Requires an interactive terminal. Without one it exits 1 with `init needs an interactive terminal`.
2. Opens a multi-select for terminal agents unless you pass `--format`. Existing Redacted registrations in the chosen scope start checked. On a fresh setup, Claude Code starts checked. Use Space to toggle an agent and Enter to continue.
3. Picks the env file: `--env PATH`, or the `.env*` files in the current directory.
   - Names containing `example`, `sample` or `template` are skipped.
   - One file is used directly. Several open a picker.
   - If no env file is found, installs the selected hooks.
4. Reads `KEY=value` lines. Handles `export` and quotes. Commented-out assignments are offered too, since they leak like live ones; prose comments are skipped. Skips empty values.
5. Shows a multi-select, `Secrets to learn:`. Each row shows the key, the last 4 characters (values of 12+ characters only) and whether the value is already learned.
   - Pre-ticked: values with at least 2 of {lowercase, uppercase, digit, other}. So `development` and `3000` start unticked.
   - On a re-run, rows already in the global config start ticked: `learned` (same key and value), `learned as <name>` (same value under another key) or `new value, kept as <name>_2` (same key, new value). Unticking one never removes the stored entry.
   - Not learnable, shown with the reason: under 8 characters (`too short`) or containing whitespace (`cannot match (contains spaces)`).
6. Offers `Also catch rotated keys for:` for new values with eligible prefixes. Each row shows the prefix it would store in plain text. Leave the rows unchecked for exact-hash matching.
   - To add rotated-key matching for an eligible value you already learned, save a copy of its `learned` entry, remove that entry from `~/.config/redacted/config.yaml`, and rerun `redacted init --env PATH` with the file containing the value. Select the value in both pickers and confirm the write. Restore the saved entry if you cancel or the write fails.
7. Prints the merged `~/.config/redacted/config.yaml` and asks `Write it?` (default No).
   - No: exits 1 with `init: nothing written`.
   - Yes: writes the file with mode 0600, sets `version: 2`, merges `learned` entries by name and keeps every other key.
8. Registers the selected integrations with the absolute path of the running binary. Claude Code gets `UserPromptSubmit`, `PreToolUse`, and `PostToolUse`. Rerun `init` to add or upgrade hooks. To remove a registration, run `redacted uninstall --format FORMAT`.
9. Prints a notice when only vendor signatures are active (no learned entries, heuristic off).

Safe to run again.

## What it detects

Three tiers run in this order on the same text. Each tier sees the markers the previous one wrote, so a span is never redacted twice.

| Tier | Source | Default | Marker |
| --- | --- | --- | --- |
| 1. Vendor signatures | built-in rules from `redacted-core`, then your `engine.yml` `patterns` | on | `[REDACTED:<name> ...abcd]`; keyed patterns write `KEY= [REDACTED ...abcd]` |
| 2. Learned secrets | `learned` in `~/.config/redacted/config.yaml` | on once `init` writes entries | `[REDACTED:<name> ...abcd]`, no hint for values under 12 characters |
| 3. Entropy heuristic | `heuristic` in `~/.config/redacted/config.yaml` | off | `KEY= [REDACTED ...abcd]` |

The 0.7 keyword tier (`env_secret`, `yaml_secret`) is removed. Learned secrets replace it.

Recall by placement and precision on the clean corpus: see [docs/BENCHMARK.md](BENCHMARK.md).

### Vendor signatures

The `name` column is what `whitelist` takes. Keyed patterns match `KEY=value` or `KEY: value` and keep the key in the output.

| `name` | Matches |
| --- | --- |
| `aws_access_key` | `AKIA` or `ASIA` + 16 uppercase letters or digits |
| `aws_secret_key` | `aws_secret_access_key=` + 40 characters (keyed) |
| `github_fine_grained` | `github_pat_...` |
| `github_token` | `ghp_`, `ghs_`, `ghu_` |
| `github_oauth` | `gho_` |
| `github_refresh` | `ghr_` |
| `stripe_live` | `sk_live_`, `pk_live_`, `rk_live_` |
| `stripe_test` | `sk_test_`, `pk_test_`, `rk_test_` |
| `stripe_webhook_secret` | `whsec_` |
| `twilio_api_key` | `SK` + 32 hex |
| `twilio_account_sid` | `AC` + 32 hex |
| `digitalocean_token` | `dop_v1_` + 64 hex |
| `digitalocean_spaces` | `SPACES_ACCESS_KEY=`, `SPACES_SECRET_KEY=` (keyed) |
| `sentry_dsn` | `https://<32 hex>@<host>.ingest.sentry.io/<id>` |
| `sentry_user_token` | `sntryu_` |
| `slack_token` | `xoxa-`, `xoxb-`, `xoxe-`, `xoxp-`, `xoxr-`, `xoxs-` |
| `slack_webhook` | `https://hooks.slack.com/services/...` |
| `sendgrid_key` | `SG.<22+>.<22+>` |
| `hubspot_key` | `pat-<region>-<uuid>` |
| `anthropic_key` | `sk-ant-` |
| `openai_key` | `sk-proj-`, `sk-svcacct-`, `sk-admin-` |
| `openai_classic_key` | `sk-` + exactly 48 letters or digits |
| `google_api_key` | `AIza` + 35 characters |
| `google_api_key_v2` | `AQ.` + 40+ characters |
| `huggingface_token` | `hf_` |
| `groq_key` | `gsk_` |
| `openrouter_key` | `sk-or-v1-` |
| `xai_key` | `xai-` |
| `perplexity_key` | `pplx-` |
| `tavily_key` | `tvly-`, `tvly-dev-` |
| `langsmith_key` | `lsv2_pt_`, `lsv2_sk_` |
| `circleci_token` | `CCIPAT_` |
| `rubygems_key` | `rubygems_` |
| `newrelic_key` | `NRAK-` |
| `gitlab_pat` | `glpat-` |
| `npm_token` | `npm_` + 36 characters |
| `pypi_token` | `pypi-` |
| `private_key` | PEM block from `-----BEGIN ... PRIVATE KEY-----` to its END line |
| `private_key_truncated` | PEM block cut off before its END line |
| `gcp_sa_private_key` | `private_key` field of service-account JSON whose value starts with `-----BEGIN` (keyed) |
| `gcp_sa_key_id` | `"private_key_id": "<hex>"` (keyed) |
| `jwt` | `eyJ...` with three base64url segments |
| `auth_header` | `Authorization:` or `Proxy-Authorization:` + `Bearer`, `Basic` or `Token` + value (keyed) |
| `database_url` | `postgres://`, `postgresql://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`, `amqp://`, `amqps://` |
| `credentialed_url` | `scheme://user:pass@host` for any other scheme (for example `postgis://`) |
| `password_assignment` | a key ending in `password` or `passwd`, then `=` or `:`, then a value of 8+ characters (keyed). Covers `DB_PASSWORD=`, `db.password=`, `password: `, `"password": ` and libpq `password=` |

Built-in `allow_values` leave these alone: Anthropic transcript ids (`toolu_`, `msg_`, `req_`), placeholder URL passwords (`pass`, `password`, `USER:PASSWORD`, `<password>`), `org/repo#123` refs, version strings, credential-free localhost database URLs, and filler password values (`********`, `your-password-here`, lowercase `password` followed by digits).

### Learned secrets

- `init` stores, per value: `name` (the env key, lowercased), `sha256` of the value, `len` in bytes and an optional `shape` when you opt in to rotated-key matching.
- A URL value with a password, such as `DATABASE_URL=postgres://admin:pw@host/db`, adds a second row, `database_url_password`. It holds the password alone, percent-decoded, so a log that prints only the password is caught too.
- Two values under one name are both kept. The newcomer gets the first free numeric suffix (`db_password_2`, `db_password_3`), and the redaction label shows which one matched. A value already learned is never added twice, whatever its key. `init` never removes an entry.
- A `shape` is derived when the value has a literal prefix of 3+ characters ending in `_` or `-` within its first 12 characters, and the rest holds only letters, digits, `_` and `-`.
- The shape is the prefix, the rest's character set and a length band of plus or minus 4, for example `\bsk_live_[a-zA-Z0-9]{20,28}\b`. It also catches a rotated key with the same prefix.
- Matching runs shapes first, then exact hashes. Existing shapes still apply. `redacted verify` lists entries containing a shape. Remove its `shape:` line to keep exact-hash matching only.
- Exact candidates: whole tokens, the part after each `=` or `:`, with trailing punctuation and one pair of quotes removed. A candidate is hashed only when its byte length equals some learned `len`.
- Learned entries are read from the global config only. `learned` in a project `.redacted.yaml` is ignored, and `verify` warns about it.

### Entropy heuristic (opt-in)

Off by default. With `heuristic.enabled: true` in the global config, a `KEY=value`, `KEY: value` or `KEY => value` is redacted when the value passes every threshold:

| Key | Default | Check |
| --- | --- | --- |
| `min_length` | 16 | value has at least this many characters |
| `max_length` | 128 | value has at most this many characters |
| `min_char_classes` | 3 | value has at least this many of {lowercase, uppercase, digit} |
| `min_entropy` | 3.5 | Shannon entropy of the value, in bits per character, is at least this |

- Each absent threshold takes its default. An explicit value is used as written, so an explicit 0 means 0, not the default.
- Read from the global config only.
- Skipped even when the thresholds pass:
  - keys that name an id: `id`, `uuid`, `*_id`, `*-id`, `*Id`, `*_uuid`, `*Uuid`
  - values inside a URL, values followed by `(` or `[`, and values equal to the key
  - values shaped like identifiers or code (`spaces.secret_key`, `Foo::Bar`)
  - lowercase words of 12 characters or fewer, and percent-encoded text that decodes to spaces
- A hex value of 24+ characters under a key ending in `_KEY` or `-KEY` is redacted even though hex has only 2 character classes.

### PII (opt-in)

Each PII toggle is off by default and is read from the global config:

```yaml
pii:
  email: true
  phone: true
```

The shared engine supports `email`, `phone`, `credit_card`, `iban`,
`us_ssn`, `passport`, `nik` (including labeled family card numbers),
`npwp`, `bpjs`, `bank_account`, `address`, and `person_name`.
`whitelist` disables patterns by name. To keep a specific email address
visible, add it to `allow_values` in `engine.yml`, for example
`'^jane@acme\.dev$'`. See the shared engine's PII reference for formats
and matching rules. [PII reference](https://github.com/rmaw22/redacted-core/blob/fcbc0d3000ee15b3670effe4ed2d6cb0fa6da522/docs/REFERENCE.md#pii-opt-in)

## Configuration

Two kinds of file. Each has a global copy and a project copy.

| File | Global | Project | Keys |
| --- | --- | --- | --- |
| config.yaml | `~/.config/redacted/config.yaml` | `.redacted.yaml` | `version`, `learned`, `heuristic`, `pii`, `whitelist`, `allow`, `ignore_internal_tools`, `override` |
| engine.yml | `~/.config/redacted/engine.yml` | `.redacted.engine.yml` | `patterns`, `allow_values`, `override` |

- The project file is read from the hook payload's `cwd`. Raw-text mode has no `cwd` and reads the global files only.
- A project file adds to the global one: lists are concatenated, `ignore_internal_tools` is on if either file sets it.
- `override: true` in a project file drops the global file. `version`, `learned`, `heuristic` and `pii` still come from the global file.
- A missing file is skipped. A file that does not parse withholds every hook output. The notice names the file; the parse error goes to stderr only, because it can quote the file. Raw-text and stream modes exit 1 with it.

Full examples: [config.example.yaml](../config.example.yaml), [engine.example.yml](../engine.example.yml).

`redacted config` prints `~/.config/redacted/config.yaml` as written. `redacted config --edit` opens it in `$VISUAL`, `$EDITOR` or `vi`, creating it with mode 0600 when missing. After the editor exits, a file that no longer parses or a pattern that no longer compiles is reported, with exit 1.

### config.yaml

```yaml
version: 2
learned: # written by `redacted init`, global file only
  - name: db_password
    sha256: <hex>
    len: 12
heuristic:
  enabled: true # thresholds use the defaults above
whitelist: # turn off built-in patterns by name
  - jwt
allow: # skip keyed matches that contain these names
  - SPACES_SECRET_KEY
ignore_internal_tools: false
```

| Key | Effect |
| --- | --- |
| `version` | `2` once `init` has run. A global file without it is a 0.7 config (see Upgrading from 0.7). |
| `learned` | List of `{name, sha256, len, shape}`. Global file only. |
| `heuristic` | `enabled` plus the four thresholds above. Global file only. |
| `pii` | Toggles for the opt-in personal-data patterns above. Global file only. |
| `whitelist` | Vendor or `engine.yml` pattern names to turn off. No effect on learned names or the heuristic (`secret_value`). |
| `allow` | Skips a vendor or heuristic match whose text contains one of these names (case-insensitive). Only keyed matches contain the key, so value-only patterns and learned secrets ignore this list. |
| `ignore_internal_tools` | Scrub results from shell tools only. Prompt and tool-input checks still run. |
| `override` | Project file only, see above. |

### engine.yml

```yaml
patterns: # run after the built-in patterns
  - name: acme_key
    regex: 'acme_[A-Za-z0-9]{32,}'
allow_values: # a match whose value fits one of these is kept
  - '^svc_[A-Za-z0-9]+$'
```

- `patterns` use Go RE2 syntax, as in 0.7. They are value-only: the whole match is replaced.
- `allow_values` is checked against the value of a keyed match, or the whole match of a value-only pattern. It does not apply to learned secrets.
- A pattern that fails to compile withholds every hook output. `redacted verify` reports it.
- `keywords`, `heuristic` and `value_safe_char` from a 0.7 `engine.yml` are ignored.

## Network proxy

`redacted proxy` runs a local HTTP/1.1 reverse proxy (no root CA certificate required) that inspects outbound LLM API request bodies before forwarding them over HTTPS. `redacted wrap` starts that proxy on an ephemeral loopback port (`127.0.0.1:0`), injects provider base URL env vars into the child process, shuts down on exit, and propagates the child exit code.

```bash
redacted wrap -- claude
redacted wrap --mode tokenize -- claude
redacted wrap --mode block --upstream http://127.0.0.1:9000 -- my-agent

redacted proxy
redacted proxy --listen 127.0.0.1:8787 --mode tokenize --cwd /path/to/repo
```

### Flags

| Command | Flag | Default | Effect |
| --- | --- | --- | --- |
| `proxy` | `--listen ADDR` | `127.0.0.1:8787` | Address and port to bind. Warns on stderr if non-loopback. |
| `proxy`, `wrap` | `--mode MODE` | `redact` | Action on match: `redact`, `block`, or `tokenize`. |
| `proxy`, `wrap` | `--cwd DIR` | current directory | Project directory for `.redacted.yaml` and `.redacted.engine.yml`. |
| `proxy`, `wrap` | `--upstream URL` | *(provider routes)* | Send all routes to one custom `http://` or `https://` origin (no query or fragment). |

### Modes

| Mode | Outbound request | Response |
| --- | --- | --- |
| `redact` | Replaces matching secrets with `[REDACTED:...]` markers in JSON strings/keys and text bodies. | Streamed straight back without buffering. |
| `block` | Rejects the request locally with HTTP `400` naming only pattern names and counts. Never calls upstream. | Local JSON error body. |
| `tokenize` | Replaces each unique secret with a session token (`__REDACTED_<PATTERN>_<N>__`) in memory. | Restores known tokens in JSON bodies, `text/*` streams, and SSE text deltas. |

Token vault details for `--mode tokenize`:

- The bidirectional token map lives in process memory only and is cleared when the proxy exits.
- Existing vault tokens echoed back in later turns stay unchanged and are not counted again.
- Outgoing requests strip `Accept-Encoding` so upstream responses arrive uncompressed; rehydrated responses strip `Content-Length`.
- Streaming SSE rehydration restores Anthropic `delta.text`, OpenAI Chat `choices[0].delta.content`, OpenAI Responses `delta`, and Gemini `candidates[0].content.parts[0].text`. Tool-call `partial_json` and `function.arguments` fragments are left untouched to avoid corrupting embedded JSON.

### Routes and injected env vars

| Route | Upstream origin | Env var set by `wrap` (default routes) |
| --- | --- | --- |
| *(all)* | *(proxy root)* | `REDACTED_PROXY_URL` |
| `/anthropic` | `https://api.anthropic.com` | `ANTHROPIC_BASE_URL=<proxy>/anthropic` |
| `/openai` | `https://api.openai.com` | `OPENAI_BASE_URL=<proxy>/openai/v1` |
| `/gemini` | `https://generativelanguage.googleapis.com` | `GOOGLE_GEMINI_BASE_URL=<proxy>/gemini`, `GEMINI_API_BASE_URL=<proxy>/gemini` |
| `/openrouter` | `https://openrouter.ai` | `OPENROUTER_BASE_URL=<proxy>/openrouter/api/v1` |

When `--upstream` is set, every env var above points to the bare proxy root URL (`http://<addr>`).

### Transport and fail-closed behavior

- Auth headers (`authorization`, `x-api-key`, `x-goog-api-key`, and others) and query strings pass through untouched.
- Hop-by-hop headers, `host`, and `content-length` are stripped. Gzip request bodies are decompressed before scanning and `content-encoding` is stripped when forwarded.
- Non-empty bodies are rejected locally (never forwarded) if `Content-Type` is missing or unsupported (only JSON, `+json`, `text/*`, and `application/x-www-form-urlencoded` are inspected), `Content-Encoding` is anything other than `identity` or `gzip`, JSON or gzip is malformed, the body exceeds 64 MiB, or the scrubber panics.
- Hits are logged to stderr (pattern names and counts only) and recorded in `stats.jsonl` under `proxy:<provider>` (for example `proxy:anthropic`).

## Verify

```bash
redacted verify
```

Prints one line per check and exits 1 when any check fails. Pass `--format` for the agent you want to verify. Claude Code is the default for `verify`.

| Check | Result |
| --- | --- |
| `binary` | Path of the running binary. |
| `global hook`, `local hook` | Checks the required events and their executable path in each scope. One valid scope is enough. |
| `global plugin`, `local plugin` | Checks the native plugin file, expected events, and configured binary. |
| `hook registered`, `plugin registered` | FAIL when neither scope has a complete registration. Rerun `init` for the selected CLI. |
| `config files` | Which of the four files exist. FAIL with the parse error when one does not parse. |
| `patterns load` | FAIL when a pattern or learned shape does not compile. |
| `test scrub` | FAIL when the built-in patterns miss a sample database URL. |
| `learned secrets` | Config version, number of learned entries, heuristic on or off. |
| `protection` | WARN when only vendor signatures are active. |
| `learned shapes` | INFO listing entries whose shapes store prefixes in plain text. |
| `project learned` | WARN when `.redacted.yaml` holds `learned` entries, which are ignored. |

## Stats

```bash
redacted stats
```

```
Redactions: 1 across 1 hook runs

By pattern:
  aws_access_key         1
```

- Each hook run with a hit appends one line to `~/.config/redacted/stats.jsonl`: `{"t":"<UTC time>","tool":"<tool_name>","by":{"<pattern>":<count>}}`.
- Prompt hits use `prompt` as the tool name and proxy hits use `proxy:<provider>` (for example `proxy:anthropic`). The log contains pattern names and counts, with no matched values. The file is created with mode 0600.
- `REDACTED_STATS_FILE` overrides the path.
- Raw-text mode records nothing.

## Uninstall

```bash
redacted uninstall           # both settings files
redacted uninstall --local   # .claude/settings.local.json only
```

- Pass the same `--format` as during installation. Uninstall removes redacted’s hook commands or plugin file.
- It keeps other hook commands, the binary, and `~/.config/redacted/config.yaml`.

## Upgrading from 0.7

1. Update the binary: run `install.sh` again or `brew upgrade redacted`.
2. Run `redacted verify`. If `global hook` says the hook's binary does not exist, `redacted init` registers the current one.
3. A global config without `version` is a v1 config. It has no `learned` entries, so only vendor signatures run.
4. While the config is v1, the first redaction in each session puts this line above the block `reason` (not in `updatedToolOutput`):
   ```
   [redacted] config is v1: run `redacted init` to learn your secrets.
   ```
5. Run `redacted init` to learn your secrets. It writes `version: 2` and keeps your other keys.

- The entropy heuristic now lives in `config.yaml` and stays off until `heuristic.enabled: true`.
- A 0.7 `engine.yml` still loads. Its `keywords`, `heuristic` thresholds and `value_safe_char` are ignored.

## Other tools

`redacted scrub` has two modes, picked from stdin:

| Mode | Input | Output | Exit |
| --- | --- | --- | --- |
| Hook (JSON) | a JSON object | block envelope on a hit, nothing otherwise | 0 once stdin is read |
| Raw text | anything else | scrubbed text on stdout, `[redacted] N secret(s) scrubbed` on stderr | 0, or 1 when a pattern does not compile |

- The JSON mode is Claude Code's PostToolUse contract. Other tools speak other contracts.
- Raw-text mode is the portable path: pipe text in, read scrubbed text out.
- Raw-text mode reads global config only, records no stats and ignores `ignore_internal_tools`.
- Text that is itself a JSON object is read as a hook payload. Without a `tool_response` field nothing is printed, even when it holds a secret. Wrap such text first, for example `{"tool_response":"<text>"}`, and read `hookSpecificOutput.updatedToolOutput`.

```bash
printf 'key AKIAEXAMPLEKEYID0001\n' | redacted scrub
# key [REDACTED:aws_access_key ...0001]
# stderr: [redacted] 1 secret(s) scrubbed
```

Run `redacted init` to pick terminal agents, or pass `--format FORMAT` to select one directly. Add `--local` for the project path shown below. The same format also works with `verify` and `uninstall`.

| CLI | Format | Blocks secret-bearing prompts | Blocks tool calls with secrets in their arguments | Redacts tool results |
| --- | --- | --- | --- | --- |
| Claude Code | `claude` | Yes | Yes | Yes |
| OpenCode 1.x | `opencode` | Yes | Yes | Yes |
| Codex CLI | `codex` | Yes | Yes | Yes |
| Gemini CLI | `gemini` | Yes | Yes | Yes |
| GitHub Copilot CLI | `copilot` | Host does not honor prompt hook responses | Yes | Successful results |
| Amp | `amp` | Host exposes an append-only prompt hook | Tools that run on the plugin's executor | Tools that run on the plugin's executor |

Prompt and pre-tool checks block on a match and explain the block without revealing the matched text. Remove the secret and resubmit the prompt. Clean tool calls follow the host's normal execution flow. Each hook scans the text provided by the host under the existing global and project detection policy. `ignore_internal_tools` applies to tool results and leaves the input checks active.

| Format | User install | Project install |
| --- | --- | --- |
| `claude` | `~/.claude/settings.json` | `.claude/settings.local.json` |
| `opencode` | `~/.config/opencode/plugins/redacted.ts` | `.opencode/plugins/redacted.ts` |
| `codex` | `~/.codex/hooks.json` | `.codex/hooks.json` |
| `gemini` | `~/.gemini/settings.json` | `.gemini/settings.json` |
| `copilot` | `~/.copilot/hooks/redacted.json` | `.github/hooks/redacted.json` |
| `amp` | `~/.config/amp/plugins/redacted.ts` | `.amp/plugins/redacted.ts` |

OpenCode and Amp use `XDG_CONFIG_HOME` when set. Codex and Copilot honor `CODEX_HOME` and `COPILOT_HOME`. Gemini stores the user settings under `.gemini/` inside `GEMINI_CLI_HOME` when set.

- **Codex CLI** requires reviewing and trusting newly installed hooks in `/hooks`. **Gemini CLI** and **Copilot CLI** apply their own workspace trust rules. Restart the CLI to load the registration. [Codex hooks](https://developers.openai.com/codex/hooks) · [Gemini hooks](https://geminicli.com/docs/hooks/) · [Copilot hooks](https://docs.github.com/en/copilot/reference/hooks-reference)
- **OpenCode 1.x** and **Amp** load the installed TypeScript plugin. `REDACTED_BIN` can override the executable, which `init` pins to an absolute path. Amp can reload plugins with `plugins: reload`. OpenCode 1.x may display a generic error when a prompt is blocked. The redacted reason is in the server log. OpenCode 2 uses a different plugin API. [OpenCode plugin migration](https://opencode.ai/docs/build/plugins/migrate-v1/) · [Amp plugins](https://ampcode.com/docs/customize/plugins)
- Codex and Gemini use their result-blocking response to replace matching tool output with scrubbed text. Structured model-facing results become JSON text on a match.
- Hook coverage depends on the CLI. Attachments, some tool paths, other hooks and local transcripts can still contain original text. Some hosts continue normally if a hook is disabled, fails to start or times out.

### Streaming

`redacted scrub --stream [--cwd DIR]` scrubs stdin line by line and prints each line as soon as it is complete, so `tail -f app.log | redacted scrub --stream` stays live.

- It never switches to hook mode: a line that is a JSON object is scrubbed as text.
- `--cwd DIR` also reads the project config in `DIR`, as hook mode does with the payload's `cwd`. Without it, global config only.
- A line containing `-----BEGIN` is held until a line containing `-----END`, so a PEM key is redacted as one block. With no END line, the block is released once 64 lines are held.
- If the scrubber fails on a line, `[redacted] line withheld` replaces it and the stream goes on.
- No stats are recorded and nothing is printed on stderr.
- Claude Code's Monitor tool is the reason: its events skip PostToolUse, so the filter must run inside the monitored command ([#58](https://github.com/svn-arv/redacted/issues/58)).

### Background commands (Monitor)

Claude Code’s PreToolUse hook screens Monitor arguments, then wraps a clean Monitor command in the streaming filter.

```
bash -c '<command>' 2>&1 | '<redacted binary>' scrub --stream --cwd '<project dir>'
```

The command is passed to `bash -c` as one quoted word, so nothing in it can close the wrapper and run outside the filter.

- Each output line reaches the model only after the stream filter, line by line.
- `2>&1` is deliberate: Monitor turns only stdout into events, but stderr lands in an output file the model can read.
- Other `tool_input` fields (`description`, `timeout_ms`) are kept. Every allowed Monitor command is wrapped; with both a global and a local hook it is filtered twice, which is harmless.
- A WebSocket monitor (`ws`) is denied: its frames never pass through a shell.
- A Monitor call the hook cannot rewrite is denied, never run unfiltered.
- The hook never approves the call. Claude Code applies the rewrite and then runs its usual permission check on the new command, so a permission rule written for the bare command may now prompt.
- Bash `run_in_background` is not covered.
- Run `redacted init` again to upgrade registrations from older releases.

## Known limitations

- Learned secrets match as whole tokens. One embedded mid-token, such as in a URL path, passes unless a vendor pattern catches it.
- A learned shape also matches a non-secret with the same prefix and similar length. Check the prefix `init` shows before opting in.
- With the heuristic on, a high-entropy identifier that mixes case and digits (some tool or request ids) may be redacted. The 4-character hint makes these easy to spot.
- Pattern matching uses a single-pass Aho-Corasick prefilter before running regexes. Multi-megabyte output with many learned secrets still adds latency per call.
- Commands typed at the Claude Code prompt with `!` are not tool calls. Their output reaches the model unscrubbed unless routed through `redacted wrap` or `redacted proxy`.
- `redacted proxy` is a local HTTP/1.1 reverse proxy driven by base URL env vars rather than transparent HTTPS interception; clients that ignore those env vars bypass it.
- In `--mode tokenize`, streaming SSE rehydration rewrites text deltas only. Tool-call `partial_json` and `function.arguments` fragments are left untouched to avoid corrupting embedded JSON.

## Development

```bash
git clone https://github.com/svn-arv/redacted.git
cd redacted
cargo build --release
cargo test
```

- How the code fits together: [docs/ARCHITECTURE.md](ARCHITECTURE.md).
- Checks, tests and adding a detection rule: [CONTRIBUTING.md](../CONTRIBUTING.md).
