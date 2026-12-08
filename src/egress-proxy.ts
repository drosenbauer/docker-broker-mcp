#!/usr/bin/env bun
/**
 * Per-POC egress proxy.
 *
 * Runs in its own container on three networks:
 * - an internal access network, the only place it listens (as "egress-proxy").
 *   Its other members are the POC's internet-enabled containers, which get
 *   HTTP(S)_PROXY pointing here. The agent is never on it, and connections
 *   from outside its subnet are dropped, so the agent can't use the proxy;
 * - the POC's internal network, to resolve and reach siblings by name;
 * - an egress network with a route out (the default route).
 *
 * It forwards HTTP (absolute-form requests) and HTTPS (CONNECT tunnels) to
 * public IPv4 addresses on allowed ports only. Every destination is resolved
 * here, checked, and then connected to by IP, so a hostname can't be pointed
 * at a private or host address between the check and the connection.
 * Destinations inside the POC's own subnet are allowed (those containers are
 * directly reachable anyway), except the gateway and the proxy itself.
 */
import { lookup } from "node:dns/promises";
import { isIP, connect, createServer, type Socket } from "node:net";
import { readFileSync } from "node:fs";
import { networkInterfaces } from "node:os";

const MAX_HEAD = 16 * 1024;
const MAX_CONNECTIONS = 256;
const IDLE_MS = 5 * 60_000;
const CONNECT_TIMEOUT_MS = 10_000;

// ---- IPv4 policy (exported for tests) -------------------------------------

export function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;
}

export interface Cidr {
  base: number;
  bits: number;
}

export function parseCidr(cidr: string): Cidr {
  const [ip, bits] = cidr.split("/");
  const b = Number(bits);
  const mask = b === 0 ? 0 : (~0 << (32 - b)) >>> 0;
  return { base: (ipv4ToInt(ip!) & mask) >>> 0, bits: b };
}

export function inCidr(ip: number, c: Cidr): boolean {
  const mask = c.bits === 0 ? 0 : (~0 << (32 - c.bits)) >>> 0;
  return ((ip & mask) >>> 0) === c.base;
}

/** Private, loopback, link-local, shared, documentation, benchmarking, multicast and reserved ranges. */
const BLOCKED = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
].map(parseCidr);

export interface LocalNet {
  cidr: Cidr;
  self: number;
}

// ---- IPv6 policy -----------------------------------------------------------
// Docker networks here are IPv4-only, so the proxy never forwards to IPv6.
// It still classifies IPv6 addresses so internal ones are named as such, and
// so the blocklist is in place if IPv6 forwarding is ever added.

/** Parse an IPv6 address (with optional embedded IPv4 tail) to a 128-bit integer; null if invalid. */
export function ipv6ToBigInt(ip: string): bigint | null {
  let s = ip.toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (s.includes("%")) return null; // zone IDs only appear on link-local addresses
  if (isIP(s) !== 6) return null;
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const n = ipv4ToInt(v4[1]!);
    s = s.slice(0, -v4[1]!.length) + `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const [head, tail] = s.split("::") as [string, string | undefined];
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  if (groups.length !== 8) return null;
  return groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g, 16)), 0n);
}

function v6Cidr(prefix: string, bits: number) {
  return { base: ipv6ToBigInt(prefix)!, bits };
}

function inV6(n: bigint, c: { base: bigint; bits: number }) {
  const shift = BigInt(128 - c.bits);
  return n >> shift === c.base >> shift;
}

const BLOCKED_V6 = [
  v6Cidr("::", 128), // unspecified
  v6Cidr("::1", 128), // loopback
  v6Cidr("::ffff:0:0", 96), // IPv4-mapped
  v6Cidr("::", 96), // IPv4-compatible (deprecated)
  v6Cidr("64:ff9b::", 96), // NAT64
  v6Cidr("64:ff9b:1::", 48), // local-use NAT64
  v6Cidr("100::", 64), // discard
  v6Cidr("2001::", 32), // Teredo
  v6Cidr("2001:10::", 28), // ORCHID
  v6Cidr("2001:20::", 28), // ORCHIDv2
  v6Cidr("2001:db8::", 32), // documentation
  v6Cidr("2002::", 16), // 6to4 (embeds IPv4)
  v6Cidr("3fff::", 20), // documentation
  v6Cidr("5f00::", 16), // SRv6 SIDs
  v6Cidr("fc00::", 7), // unique local
  v6Cidr("fe80::", 10), // link-local
  v6Cidr("fec0::", 10), // site-local (deprecated)
  v6Cidr("ff00::", 8), // multicast
];

/** True for IPv6 addresses that are internal, reserved, or embed an IPv4 address. */
export function isInternalIPv6(ip: string): boolean {
  const n = ipv6ToBigInt(ip);
  if (n === null) return true; // unparseable: treat as internal
  return BLOCKED_V6.some((c) => inV6(n, c));
}

/** True if `ip` is on one of the proxy's own internal networks (the POC or access network). */
export function isLocal(ip: string, ...nets: (LocalNet | undefined)[]) {
  return isIP(ip) === 4 && nets.some((n) => n && inCidr(ipv4ToInt(ip), n.cidr));
}

/**
 * Returns null if the address is allowed, else the reason it isn't. `nets` are the proxy's own
 * internal networks: siblings there are allowed, since an internet-enabled container's name
 * resolves on both the POC and the access network.
 */
export function destinationProblem(ip: string, ...nets: (LocalNet | undefined)[]): string | null {
  const bare = ip.startsWith("[") && ip.endsWith("]") ? ip.slice(1, -1) : ip;
  if (isIP(bare) === 6 || bare.includes(":")) {
    return isInternalIPv6(bare)
      ? "private, reserved or IPv4-embedding IPv6 address"
      : "IPv6 address (the egress network is IPv4-only)";
  }
  if (isIP(ip) !== 4) return "unrecognized address";
  const n = ipv4ToInt(ip);
  const local = nets.find((l) => l && inCidr(n, l.cidr));
  if (local) {
    const first = local.cidr.base;
    const last = (local.cidr.base | (~0 >>> local.cidr.bits)) >>> 0;
    // first + 1 is where a gateway would be if the engine ignored inhibit_ipv4; never forward there.
    if (n === first || n === first + 1 || n === last || n === local.self) return "reserved address on the POC network";
    return null;
  }
  if (BLOCKED.some((c) => inCidr(n, c))) return "private or reserved address";
  return null;
}

/**
 * Only containers on the access network may use the proxy. The socket is bound to the
 * access address, but Linux accepts packets for any local address on any interface, so
 * check the source too: a spoofed in-subnet source can't complete the handshake, since
 * replies go to the access network.
 */
export function clientProblem(ip: string | undefined, access: LocalNet): string | null {
  const bare = ip?.startsWith("::ffff:") ? ip.slice(7) : ip;
  if (!bare || isIP(bare) !== 4) return "client isn't on the proxy's access network";
  const n = ipv4ToInt(bare);
  if (!inCidr(n, access.cidr) || n === access.self) return "client isn't on the proxy's access network";
  return null;
}

/** Interface holding the default route, from /proc/net/route text. */
export function defaultRouteIface(routeTable: string): string | undefined {
  for (const line of routeTable.split("\n").slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f[1] === "00000000" && f[7] === "00000000") return f[0];
  }
  return undefined;
}

// ---- request parsing (exported for tests) ---------------------------------

export interface ParsedRequest {
  method: string;
  host: string;
  port: number;
  /** For plain HTTP: the request head rewritten to origin-form with Connection: close. */
  forwardHead?: string;
}

export function parseRequest(head: string): ParsedRequest | { error: number; message: string } {
  const lines = head.split("\r\n");
  const parts = lines[0]!.split(" ");
  if (parts.length !== 3 || !/^HTTP\/1\.[01]$/.test(parts[2]!)) return { error: 400, message: "malformed request line" };
  const [method, target, version] = parts as [string, string, string];
  if (!/^[A-Z]{1,16}$/.test(method)) return { error: 400, message: "malformed method" };

  if (method === "CONNECT") {
    // Bracketed IPv6 literals are parsed so the address policy can refuse them with a clear reason.
    const m = /^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9.-]{1,253}):(\d{1,5})$/.exec(target);
    if (!m) return { error: 400, message: "CONNECT target must be host:port" };
    return { method, host: m[1]!.toLowerCase(), port: Number(m[2]) };
  }

  let url: URL;
  try {
    url = new URL(target);
  } catch {
    return { error: 400, message: "requests must use an absolute http:// URL" };
  }
  if (url.protocol !== "http:") return { error: 400, message: "only http:// URLs can be forwarded; use CONNECT for https" };
  if (url.username || url.password) return { error: 400, message: "credentials in URLs aren't forwarded" };
  const host = url.hostname.toLowerCase();
  const port = url.port ? Number(url.port) : 80;

  const drop = new Set(["proxy-connection", "connection", "keep-alive", "proxy-authorization", "te", "upgrade"]);
  const headers = lines.slice(1).filter((l) => l && !drop.has(l.slice(0, l.indexOf(":")).trim().toLowerCase()));
  if (!headers.some((l) => /^host\s*:/i.test(l))) headers.unshift(`Host: ${url.host}`);
  const forwardHead = [`${method} ${url.pathname}${url.search} ${version}`, ...headers, "Connection: close", "", ""].join("\r\n");
  return { method, host, port, forwardHead };
}

// ---- server ----------------------------------------------------------------

function log(fields: Record<string, unknown>) {
  process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), ...fields }) + "\n");
}

function reply(sock: Socket, status: number, message: string) {
  const reason = { 400: "Bad Request", 403: "Forbidden", 431: "Request Header Fields Too Large", 502: "Bad Gateway", 503: "Service Unavailable" }[
    status
  ];
  const body = `egress-proxy: ${message}\n`;
  sock.end(
    `HTTP/1.1 ${status} ${reason ?? "Error"}\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
  );
}

/**
 * Work out which interface is which: the access network is where `bindName` resolves to one of
 * our own addresses, the egress network holds the default route, and the POC network is the other.
 */
async function findNets(bindName: string): Promise<{ address: string; access: LocalNet; local: LocalNet }> {
  for (let i = 0; i < 40; i++) {
    try {
      const answers = new Set((await lookup(bindName, { all: true, family: 4 })).map((a) => a.address));
      const own = Object.entries(networkInterfaces()).flatMap(([name, addrs]) =>
        (addrs ?? []).filter((a) => a.family === "IPv4" && !a.internal && a.cidr).map((a) => ({ name, ...a })),
      );
      const listen = own.find((a) => answers.has(a.address));
      const dflt = defaultRouteIface(readFileSync("/proc/net/route", "utf8"));
      const poc = own.filter((a) => a.name !== listen?.name && a.name !== dflt);
      if (listen && dflt && poc.length === 1) {
        return {
          address: listen.address,
          access: { cidr: parseCidr(listen.cidr!), self: ipv4ToInt(listen.address) },
          local: { cidr: parseCidr(poc[0]!.cidr!), self: ipv4ToInt(poc[0]!.address) },
        };
      }
    } catch {}
    await Bun.sleep(250);
  }
  throw new Error(`can't identify the access, POC and egress networks (looked up ${bindName})`);
}

export interface ProxyOptions {
  /** Address to listen on: the proxy's address on the access network. */
  address: string;
  port: number;
  allowedPorts: Set<number>;
  /** The access network. Clients from anywhere else are dropped. */
  access: LocalNet;
  /** The POC network, whose members are reachable on any port. */
  local: LocalNet;
}

/** Start the proxy. Resolves once it's listening. */
export function serveProxy({ address, port, allowedPorts, access, local }: ProxyOptions) {
  let active = 0;

  const handle = async (client: Socket, head: string, rest: Buffer) => {
    const req = parseRequest(head);
    if ("error" in req) {
      log({ decision: "deny", reason: req.message });
      return reply(client, req.error, req.message);
    }
    const dest = `${req.host}:${req.port}`;
    let addresses: string[];
    const literal = req.host.startsWith("[") ? req.host.slice(1, -1) : req.host;
    if (isIP(literal) || literal.includes(":")) addresses = [literal];
    else {
      try {
        // A records only: the egress network is IPv4-only, and AAAA answers are never used.
        addresses = (await lookup(req.host, { all: true, family: 4 })).map((a) => a.address);
      } catch {
        log({ decision: "deny", dest, reason: "dns" });
        return reply(client, 502, `can't resolve ${req.host} to an IPv4 address`);
      }
    }
    if (addresses.length === 0) return reply(client, 502, `can't resolve ${req.host} to an IPv4 address`);
    // Refuse if any answer is off-limits, so mixed DNS answers can't be used to reach internal addresses.
    for (const ip of addresses) {
      const problem = destinationProblem(ip, local, access);
      if (problem) {
        log({ decision: "deny", dest, ip, reason: problem });
        return reply(client, 403, `${req.host} resolves to a ${problem}`);
      }
    }
    const ip = addresses[0]!;
    // Siblings on the POC network are reachable directly anyway, so any port is fine there.
    // Internet destinations are limited to the allowed ports.
    if (!isLocal(ip, local, access) && !allowedPorts.has(req.port)) {
      log({ decision: "deny", dest, ip, reason: "port" });
      return reply(client, 403, `port ${req.port} isn't allowed for internet destinations (allowed: ${[...allowedPorts].join(", ")})`);
    }

    // The client may have hung up during the DNS lookup; don't open a connection nobody will use.
    if (client.destroyed) return;
    const upstream = connect({ host: ip, port: req.port });
    let connected = false;
    upstream.setTimeout(CONNECT_TIMEOUT_MS, () => upstream.destroy(new Error("connect timeout")));
    upstream.on("error", (e) => {
      log({ decision: "error", dest, ip, error: e.message, connected });
      // Before the connection is up, the client is still waiting for a status line. After that,
      // bytes are already flowing (a TLS tunnel or a response), so an HTTP error would corrupt them.
      if (!connected && !client.destroyed) reply(client, 502, `can't connect to ${dest}`);
      else client.destroy();
    });
    upstream.once("connect", () => {
      connected = true;
      upstream.setTimeout(IDLE_MS, () => upstream.destroy());
      log({ decision: "allow", method: req.method, dest, ip });
      if (req.method === "CONNECT") {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      } else {
        upstream.write(req.forwardHead!);
      }
      if (rest.length) upstream.write(rest);
      client.pipe(upstream);
      upstream.pipe(client);
      client.resume();
    });
    client.once("close", () => upstream.destroy());
    upstream.once("close", () => client.destroy());
  };

  const server = createServer((client) => {
    const refused = clientProblem(client.remoteAddress, access);
    if (refused) {
      log({ decision: "deny", client: client.remoteAddress, reason: refused });
      client.destroy();
      return;
    }
    if (active >= MAX_CONNECTIONS) return reply(client, 503, "too many connections");
    active++;
    client.once("close", () => active--);
    client.on("error", () => {});
    client.setTimeout(IDLE_MS, () => client.destroy());
    let buf = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf("\r\n\r\n");
      // Enforce the cap whether or not the terminator has arrived: one chunk can hold a large head and its end.
      if (end > MAX_HEAD || (end === -1 && buf.length > MAX_HEAD)) {
        client.off("data", onData);
        log({ decision: "deny", reason: "request head too large" });
        return reply(client, 431, "request head too large");
      }
      if (end === -1) return;
      client.off("data", onData);
      client.pause();
      void handle(client, buf.subarray(0, end).toString("latin1"), buf.subarray(end + 4)).catch((e) => {
        log({ decision: "error", error: (e as Error).message });
        if (!client.destroyed) reply(client, 502, "proxy error");
      });
    };
    client.on("data", onData);
  });

  // Listen only on the access network address: not on the POC network (where the agent is) or the egress side.
  return new Promise<ReturnType<typeof createServer>>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, address, () => {
      log({ event: "listening", address, port, allowed_ports: [...allowedPorts] });
      resolve(server);
    });
  });
}

async function main() {
  const { address, access, local } = await findNets(process.env.PROXY_BIND_NAME ?? "egress-proxy");
  await serveProxy({
    address,
    access,
    local,
    port: Number(process.env.PROXY_PORT ?? 3128),
    allowedPorts: new Set((process.env.PROXY_ALLOWED_PORTS ?? "80,443").split(",").map((p) => Number(p.trim()))),
  });
}

if (import.meta.main) {
  main().catch((e) => {
    process.stderr.write(`egress-proxy: ${(e as Error).message}\n`);
    process.exit(1);
  });
}
