// redacted: Amp plugin (https://github.com/svn-arv/redacted)
import { execFile } from "node:child_process"
import type { PluginAPI, ToolResultResult } from "@ampcode/plugin"

const withheld = "[redacted] Could not check for secrets. Run redacted verify."

type ScrubReply = { reason?: string; result?: { output?: unknown; error?: string } }

export default function redacted(amp: PluginAPI) {
  const cwd = amp.system.workspaceRoot
    ? amp.helpers.filePathFromURI(amp.system.workspaceRoot)
    : undefined

  async function scrub(event: "before-tool" | "after-tool", payload: object): Promise<ScrubReply> {
    const bin = process.env.REDACTED_BIN || "redacted"
    const args = ["scrub", "--format", "amp", "--event", event]
    if (cwd) args.push("--cwd", cwd)
    try {
      const input = JSON.stringify(payload)
      const stdout = await new Promise<string>((resolve, reject) => {
        const child = execFile(bin, args, { maxBuffer: 16 * 1024 * 1024 }, (error, stdout) => {
          if (error) reject(error)
          else resolve(stdout)
        })
        child.stdin?.on("error", reject)
        child.stdin?.end(input)
      })
      const reply = JSON.parse(stdout)
      if (reply && typeof reply === "object" && !Array.isArray(reply)) {
        if (Object.keys(reply).length === 0) return {}
        if (typeof reply.reason === "string" && reply.reason) return { reason: reply.reason }
        if (event === "after-tool" && reply.result && typeof reply.result === "object") {
          const { output, error } = reply.result
          if (error === undefined || typeof error === "string") return { result: { output, error } }
        }
      }
    } catch {
      // Keep subprocess and parse errors out of hook responses.
    }
    return { reason: withheld }
  }

  amp.on("tool.call", async (event) => {
    const { reason } = await scrub("before-tool", {
      tool_name: event.tool,
      tool_input: event.input,
    })
    if (reason) return { action: "reject-and-continue", message: reason }
    return { action: "allow" }
  })

  amp.on("tool.result", async (event): Promise<ToolResultResult> => {
    const { result, reason } = await scrub("after-tool", {
      tool_name: event.tool,
      tool_response: { output: event.output, error: event.error },
    })
    if (reason) return { status: "error", error: reason }
    if (result) return event.status === "done"
      ? { status: "done", output: result.output }
      : { status: event.status, ...result }
  })
}
