// Smoke test: runs the real plugin under Bun, as OpenCode does, against the debug binary.
// From the repo root: cargo build && bun plugins/opencode/smoke.mjs
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { Redacted } from "./redacted.ts"

const root = resolve(import.meta.dir, "../..")
// A throwaway HOME, so the user's config and stats stay out of the run.
const home = mkdtempSync(join(tmpdir(), "redacted-smoke-"))
process.env.HOME = home
process.env.REDACTED_STATS_FILE = join(home, "stats.jsonl")
const hooks = await Redacted({ directory: home })
const afterTool = hooks["tool.execute.after"]

// Built at runtime so no secret-shaped literal sits in the source.
const key = "AKIA" + "Q7".repeat(8)
const call = { tool: "bash", sessionID: "ses_smoke", callID: "call_1", args: { command: "env" } }
let failures = 0
function check(passed, what) {
  console.log(`${passed ? "ok  " : "FAIL"} ${what}`)
  if (!passed) failures += 1
}

process.env.REDACTED_BIN = join(root, "target/debug/redacted")
const beforeTool = hooks["tool.execute.before"]
const prompt = hooks["chat.message"]
await beforeTool(call, { args: call.args })
await prompt({}, { parts: [{ type: "text", text: "a clean prompt" }] })
for (const [label, run] of [
  ["tool call", () => beforeTool(call, { args: { command: `echo ${key}` } })],
  ["prompt", () => prompt({}, { parts: [{ type: "text", text: `a prompt with ${key}` }] })],
]) {
  const blocked = await run().then(() => false, (error) =>
    error.message.includes("blocked") && !error.message.includes(key))
  check(blocked, `the ${label} is blocked without leaking the secret`)
}

const builtIn = { title: "env", output: `k ${key}`, metadata: { exit: 0 } }
await afterTool(call, builtIn)
check(builtIn.output === "k [REDACTED:aws_access_key ...Q7Q7]", "the secret in a built-in tool's output is scrubbed")
check(builtIn.title === "env" && builtIn.metadata.exit === 0, "the other keys of the output survive")

const mcp = { content: [{ type: "text", text: `a ${key}` }], isError: false }
await afterTool({ ...call, tool: "github_get_file" }, mcp)
check(!JSON.stringify(mcp).includes(key) && mcp.isError === false, "a raw MCP result is scrubbed in place")

const config = join(home, ".config", "redacted")
mkdirSync(config, { recursive: true })
writeFileSync(join(config, "config.yaml"), "learned: [\n")
const failed = await afterTool(call, { [key]: key }).then(() => false, (error) =>
  error.message.includes("withheld") && !error.message.includes(key))
check(failed, "a broken config withholds both keys and values")

// No binary at all must fail the tool call, never show the raw output.
process.env.REDACTED_BIN = join(home, "no-such-binary")
const unscrubbed = { title: "env", output: `k ${key}`, metadata: {} }
const threw = await afterTool(call, unscrubbed).then(() => false, () => true)
check(threw, "a missing binary throws, so OpenCode fails the tool call")

if (failures > 0) process.exit(1)
