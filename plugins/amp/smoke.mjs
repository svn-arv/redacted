// Run with Node 24+ after cargo build. The host event callbacks run against the real binary.
import assert from "node:assert/strict"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import redacted from "./redacted.ts"

const home = mkdtempSync(join(tmpdir(), "redacted-amp-"))
try {
  process.env.HOME = home
  process.env.REDACTED_STATS_FILE = join(home, "stats.jsonl")
  process.env.REDACTED_BIN = fileURLToPath(new URL("../../target/debug/redacted", import.meta.url))
  const hooks = new Map()
  redacted({
    on: (name, handler) => hooks.set(name, handler),
    system: { workspaceRoot: null },
  })

  const tool = "shell_command"
  const key = "AKIA" + "Q7".repeat(8)
  const before = hooks.get("tool.call")
  const after = hooks.get("tool.result")
  assert.deepEqual(await before({ tool, input: { command: "true" } }), { action: "allow" })
  const denied = await before({ tool, input: { command: `echo ${key}` } })
  assert.equal(denied.action, "reject-and-continue")
  assert.ok(!denied.message.includes(key))
  const scrubbed = await after({ tool, status: "error", error: key, output: ["keep"] })
  assert.deepEqual(scrubbed, { status: "error", error: "[REDACTED:aws_access_key ...Q7Q7]", output: ["keep"] })
  assert.equal(await after({ tool, status: "done", output: "clean" }), undefined)

  process.env.REDACTED_BIN = join(home, "missing")
  assert.equal((await before({ tool, input: {} })).action, "reject-and-continue")
  const withheld = await after({ tool, status: "done", output: key })
  assert.equal(withheld.status, "error")
  assert.ok(!JSON.stringify(withheld).includes(key))
  console.log("Amp plugin smoke passed")
} finally {
  rmSync(home, { force: true, recursive: true })
}
