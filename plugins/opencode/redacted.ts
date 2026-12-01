// redacted: OpenCode plugin that scrubs secrets from tool output (https://github.com/svn-arv/redacted)
import type { Plugin } from "@opencode-ai/plugin"

export const Redacted: Plugin = async ({ directory }) => {
  async function scrub(event: string, payload: object): Promise<unknown> {
    const bin = process.env.REDACTED_BIN || "redacted"
    const unavailable = "redacted: could not check for secrets"
    try {
      const child = Bun.spawn([bin, "scrub", "--format", "opencode", "--event", event, "--cwd", directory], {
        env: process.env,
        stdin: new Blob([JSON.stringify(payload)]),
        stdout: "pipe",
        stderr: "ignore",
      })
      const [exitCode, stdout] = await Promise.all([child.exited, new Response(child.stdout).text()])
      if (exitCode !== 0) throw new Error(unavailable)
      return JSON.parse(stdout)
    } catch {
      throw new Error(unavailable)
    }
  }

  async function guard(event: string, payload: object) {
    const reply = await scrub(event, payload)
    if (!reply || typeof reply !== "object" || Array.isArray(reply)) {
      throw new Error("redacted: invalid guard response")
    }
    if ("reason" in reply) {
      throw new Error(typeof reply.reason === "string" ? reply.reason : "redacted: input withheld")
    }
    if (Object.keys(reply).length > 0) throw new Error("redacted: invalid guard response")
  }

  return {
    "chat.message": async (_input, output) => {
      const prompt = output.parts.flatMap((part) => part.type === "text" ? [part.text] : []).join("\n")
      await guard("prompt", { prompt })
    },
    "tool.execute.before": async (input, output) => {
      await guard("before-tool", { tool_name: input.tool, tool_input: output.args })
    },
    "tool.execute.after": async (input, output) => {
      const scrubbed = await scrub("after-tool", { tool: input.tool, output })
      if (!scrubbed || typeof scrubbed !== "object" || Array.isArray(scrubbed)) {
        throw new Error("redacted: tool output withheld")
      }
      // OpenCode keeps its reference to output.
      for (const key of Object.keys(output)) {
        delete (output as Record<string, unknown>)[key]
      }
      for (const [key, value] of Object.entries(scrubbed)) {
        Object.defineProperty(output, key, { value, enumerable: true, configurable: true, writable: true })
      }
    },
  }
}
