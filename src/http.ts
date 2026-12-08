import { createHash, timingSafeEqual } from "node:crypto";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { Audit } from "./audit.ts";
import { createMcpServer, type ToolContext } from "./server.ts";
import { UploadError } from "./uploads.ts";

export const MIN_TOKEN_LENGTH = 32;
const MAX_BODY = 1024 * 1024;

export interface HttpOptions {
  hostname: string;
  port: number;
  token: string;
  /** Host header values (without port) accepted; anything else is refused to block DNS rebinding. */
  allowedHosts: string[];
  /** Origin header values accepted. Non-browser MCP clients send none; requests with any other Origin are refused. */
  allowedOrigins: string[];
}

function digest(s: string) {
  return createHash("sha256").update(s).digest();
}

function jsonRpcError(status: number, message: string, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", error: { code: -32001, message }, id: null }), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function json(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body) + "\n", {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

export function hostnameOf(hostHeader: string | null) {
  if (!hostHeader) return "";
  const h = hostHeader.trim().toLowerCase();
  if (h.startsWith("[")) return h.slice(1, h.indexOf("]"));
  return h.replace(/:\d+$/, "");
}

export function startHttpServer(ctx: ToolContext & { audit: Audit }, opts: HttpOptions) {
  if (opts.token.length < MIN_TOKEN_LENGTH) throw new Error(`token must be at least ${MIN_TOKEN_LENGTH} characters`);
  const tokenDigest = digest(opts.token);
  const allowedHosts = new Set(opts.allowedHosts.map((h) => h.toLowerCase()));
  const allowedOrigins = new Set(opts.allowedOrigins);

  const authorized = (req: Request) => {
    const m = /^Bearer\s+(\S+)\s*$/i.exec(req.headers.get("authorization") ?? "");
    if (!m) return false;
    // Compare fixed-length digests so the comparison time doesn't depend on the token.
    return timingSafeEqual(digest(m[1]!), tokenDigest);
  };

  const uploadMax = ctx.uploads.limits.maxBytes;

  const handleUpload = async (req: Request, remote: string | undefined) => {
    if (req.method !== "POST") return json(405, { error: "POST the file's bytes as the request body." }, { allow: "POST" });
    if (!ctx.limiter.take()) {
      ctx.audit.log("upload_denied", { reason: "rate_limited", remote });
      return json(429, { error: "Rate limit reached for this broker. Wait a minute before calling it again." });
    }
    const declared = Number(req.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > uploadMax)
      return json(413, { error: `File is ${declared} bytes; the limit per upload is ${uploadMax}.` });
    try {
      const up = ctx.uploads.put(new Uint8Array(await req.arrayBuffer()));
      ctx.audit.log("upload", { file_id: up.id, bytes: up.data.length, sha256: up.sha256, remote });
      return json(201, {
        file_id: up.id,
        bytes: up.data.length,
        sha256: up.sha256,
        expires_at: new Date(up.expiresAt).toISOString(),
        next: `Pass {"file_id": "${up.id}", "name": "<file name>"} in a start_containers files entry. Each upload can be used by one start_containers call.`,
      });
    } catch (e) {
      if (e instanceof UploadError) {
        ctx.audit.log("upload_denied", { reason: e.message, remote });
        return json(e.status, { error: e.message });
      }
      throw e;
    }
  };

  return Bun.serve({
    hostname: opts.hostname,
    port: opts.port,
    // Uploads may be larger than MCP messages; the MCP transport enforces its own 1 MiB cap.
    maxRequestBodySize: Math.max(MAX_BODY, uploadMax) + 64 * 1024,
    idleTimeout: 30,
    async fetch(req, server) {
      const url = new URL(req.url);
      const remote = server.requestIP(req)?.address;

      const host = hostnameOf(req.headers.get("host"));
      if (!allowedHosts.has(host)) {
        ctx.audit.log("http_denied", { reason: "host", host: host.slice(0, 100), remote });
        return jsonRpcError(403, "Forbidden host");
      }
      const origin = req.headers.get("origin");
      if (origin !== null && !allowedOrigins.has(origin)) {
        ctx.audit.log("http_denied", { reason: "origin", origin: origin.slice(0, 200), remote });
        return jsonRpcError(403, "Forbidden origin");
      }

      if (url.pathname === "/healthz" && req.method === "GET") return new Response("ok\n");
      if (url.pathname !== "/mcp" && url.pathname !== "/files") return new Response("Not found\n", { status: 404 });

      if (!authorized(req)) {
        ctx.audit.log("http_denied", { reason: "auth", path: url.pathname, remote });
        return jsonRpcError(401, "Unauthorized", { "www-authenticate": 'Bearer realm="docker-broker-mcp"' });
      }

      if (url.pathname === "/files") return handleUpload(req, remote);

      // Image pulls can outlast the idle timeout; authenticated MCP requests get no timeout.
      server.timeout(req, 0);

      const mcp = createMcpServer(ctx, { remote });
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
        maxRequestBodySize: MAX_BODY,
      });
      await mcp.connect(transport);
      try {
        return await transport.handleRequest(req);
      } finally {
        void mcp.close();
      }
    },
  });
}
