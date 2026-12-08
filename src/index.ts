#!/usr/bin/env bun
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Audit } from "./audit.ts";
import { Broker } from "./broker.ts";
import { ConfigError, loadConfig } from "./config.ts";
import { DockerClient } from "./docker.ts";
import { assertPrivateListener } from "./exposure.ts";
import { UploadStore } from "./uploads.ts";
import { MIN_TOKEN_LENGTH, startHttpServer } from "./http.ts";
import { createMcpServer, RateLimiter } from "./server.ts";

const HELP = `docker-broker-mcp: start allowlisted containers for AI agents over MCP

Usage:
  docker-broker-mcp [--config PATH]           Streamable HTTP on BROKER_HOST:BROKER_PORT (default)
  docker-broker-mcp [--config PATH] --stdio   stdio transport, for harnesses that spawn the server

Environment:
  BROKER_CONFIG           Config file (default /etc/docker-broker/config.yaml)
  BROKER_TOKEN            Bearer token clients must send (HTTP mode, >= ${MIN_TOKEN_LENGTH} chars)
  BROKER_TOKEN_FILE       Read the token from this file instead
  BROKER_HOST             Bind address (default 127.0.0.1). Anything else is refused unless the
                          broker runs in a container with no published ports, on internal networks only
  BROKER_PORT             Port (default 8765)
  BROKER_ALLOWED_HOSTS    Comma list of accepted Host header names (default localhost,127.0.0.1,docker-broker)
  BROKER_ALLOWED_ORIGINS  Comma list of accepted Origin values (default none)
  BROKER_INSTANCE         Label for this broker's resources (default random)
  BROKER_AGENT_CONTAINER  Container to attach to every POC network
  BROKER_AUDIT_LOG        Also append the audit trail to this file
  BROKER_PROXY_IMAGE      Image for per-POC egress proxies (default docker-broker-mcp)
  BROKER_PUBLIC_URL       Base URL agents use to reach this server, shown in upload instructions
  DOCKER_SOCKET           Engine socket (default /var/run/docker.sock)
  DOCKER_API_VERSION      Engine API version (default 1.44)
`;

function list(v: string | undefined, dflt: string[]) {
  if (v === undefined) return dflt;
  return v
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function readToken(): string | undefined {
  const file = process.env.BROKER_TOKEN_FILE;
  const token = file ? readFileSync(file, "utf8").trim() : process.env.BROKER_TOKEN?.trim();
  // Keep the secret out of anything that later inspects or forwards the environment.
  delete process.env.BROKER_TOKEN;
  return token || undefined;
}

async function main() {
  const { values } = parseArgs({
    options: {
      config: { type: "string" },
      stdio: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  if (values.help) {
    process.stdout.write(HELP);
    return;
  }
  const stdio = values.stdio!;

  // In stdio mode stdout carries the MCP stream, so the audit trail goes to stderr.
  const audit = new Audit(
    stdio ? (l) => process.stderr.write(l + "\n") : (l) => process.stdout.write(l + "\n"),
    process.env.BROKER_AUDIT_LOG || undefined,
  );

  const configPath = values.config ?? process.env.BROKER_CONFIG ?? "/etc/docker-broker/config.yaml";
  const cfg = await loadConfig(configPath);

  // Check HTTP settings before touching Docker, so a bad token fails without sweeping or pulling anything.
  const token = stdio ? undefined : readToken();
  if (!stdio && (!token || token.length < MIN_TOKEN_LENGTH)) {
    throw new ConfigError(
      `HTTP mode needs BROKER_TOKEN or BROKER_TOKEN_FILE with at least ${MIN_TOKEN_LENGTH} characters ` +
        "(for example: openssl rand -hex 32).",
    );
  }

  const instance = process.env.BROKER_INSTANCE || randomBytes(4).toString("hex");
  const agentContainer = process.env.BROKER_AGENT_CONTAINER || undefined;
  const docker = new DockerClient(process.env.DOCKER_SOCKET || undefined, process.env.DOCKER_API_VERSION || undefined);
  await docker.ping();
  const hostname = process.env.BROKER_HOST || "127.0.0.1";
  // Before sweeping or pulling anything: refuse to serve the Docker socket on a reachable address.
  if (!stdio) await assertPrivateListener(docker, hostname);

  const uploads = new UploadStore({
    maxBytes: cfg.limits.upload_max_bytes,
    storeMaxBytes: cfg.limits.upload_store_max_bytes,
    maxPending: cfg.limits.max_pending_uploads,
    ttlMs: cfg.limits.upload_ttl_minutes * 60_000,
  });
  const broker = new Broker(cfg, docker, {
    uploads,
    instance,
    agentContainer,
    proxyImage: process.env.BROKER_PROXY_IMAGE || "docker-broker-mcp",
    onEvent: (event, fields) => audit.log(event, fields),
  });

  // Start clean: anything labeled with this instance is left over from a previous run.
  const swept = await broker.allStop();
  audit.log("startup", {
    instance,
    config: configPath,
    templates: Object.keys(cfg.templates),
    agent_container: agentContainer ?? null,
    transport: stdio ? "stdio" : "http",
    swept_containers: swept.containers_removed,
    swept_networks: swept.networks_removed,
  });
  if (cfg.images.prepull) void broker.prepull();

  const ctx = {
    broker,
    audit,
    uploads,
    limiter: new RateLimiter(cfg.limits.tool_calls_per_minute),
    // stdio has no upload endpoint; agents there pass files inline.
    publicUrl: stdio ? undefined : process.env.BROKER_PUBLIC_URL || undefined,
  };

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    audit.log("shutdown", { signal });
    try {
      const r = await broker.allStop();
      audit.log("shutdown_cleanup", { containers_removed: r.containers_removed, networks_removed: r.networks_removed });
    } finally {
      process.exit(0);
    }
  };
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));

  if (stdio) {
    const server = createMcpServer(ctx, { transport: "stdio" });
    const transport = new StdioServerTransport();
    transport.onclose = () => void shutdown("transport closed");
    // The SDK's stdio transport doesn't watch for EOF, so its onclose never fires when the parent closes stdin.
    process.stdin.once("end", () => void shutdown("stdin closed"));
    process.stdin.once("close", () => void shutdown("stdin closed"));
    await server.connect(transport);
    return;
  }

  const port = Number(process.env.BROKER_PORT ?? 8765);
  const http = startHttpServer(ctx, {
    hostname,
    port,
    token: token!,
    allowedHosts: list(process.env.BROKER_ALLOWED_HOSTS, ["localhost", "127.0.0.1", "docker-broker"]),
    allowedOrigins: list(process.env.BROKER_ALLOWED_ORIGINS, []),
  });
  audit.log("listening", { url: `http://${hostname}:${http.port}/mcp` });
}

main().catch((e) => {
  process.stderr.write(`docker-broker-mcp: ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(1);
});
