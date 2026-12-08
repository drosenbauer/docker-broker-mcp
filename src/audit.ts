import { appendFileSync } from "node:fs";

/**
 * Append-only JSON-lines audit trail. Every line goes to the console sink
 * (stdout in HTTP mode, stderr in stdio mode, so it never corrupts the MCP
 * stream) and, when configured, to a file on a host-mounted path the agent
 * can't write to.
 */
export class Audit {
  constructor(
    private readonly sink: (line: string) => void,
    private readonly filePath?: string,
  ) {}

  log(event: string, fields: Record<string, unknown> = {}) {
    const line = JSON.stringify({ ts: new Date().toISOString(), event, ...fields });
    this.sink(line);
    if (this.filePath) {
      try {
        appendFileSync(this.filePath, line + "\n", { mode: 0o600 });
      } catch (e) {
        this.sink(JSON.stringify({ ts: new Date().toISOString(), event: "audit_file_error", error: (e as Error).message }));
      }
    }
  }
}

/** Strip values the agent supplied that could carry secrets; keep their shape. */
export function redactArgs(args: unknown): unknown {
  if (Array.isArray(args)) return args.map(redactArgs);
  if (args && typeof args === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(args)) {
      if (k === "env" && v && typeof v === "object") out.env_keys = Object.keys(v);
      else if (k === "args" && Array.isArray(v)) out.arg_count = v.length;
      else if (k === "content" && typeof v === "string") out.content_bytes = Buffer.byteLength(v);
      else out[k] = redactArgs(v);
    }
    return out;
  }
  if (typeof args === "string" && args.length > 200) return args.slice(0, 200) + "…";
  return args;
}
