import { describe, expect, test } from "bun:test";
import {
  clientProblem,
  defaultRouteIface,
  destinationProblem,
  ipv4ToInt,
  ipv6ToBigInt,
  isInternalIPv6,
  isLocal,
  parseCidr,
  parseRequest,
  serveProxy,
  type LocalNet,
} from "../src/egress-proxy.ts";

const local = { cidr: parseCidr("192.168.97.0/24"), self: ipv4ToInt("192.168.97.3") };

describe("IPv4 policy", () => {
  test("allows public addresses", () => {
    for (const ip of ["1.1.1.1", "8.8.8.8", "93.184.215.14", "151.101.1.69"]) expect(destinationProblem(ip, local)).toBeNull();
  });

  test("blocks private, loopback, link-local, CGNAT, multicast and reserved", () => {
    for (const ip of [
      "0.0.0.0",
      "0.250.250.254", // OrbStack host.docker.internal
      "10.1.2.3",
      "100.64.0.1",
      "127.0.0.1",
      "169.254.169.254", // cloud metadata
      "172.17.0.1",
      "172.31.255.255",
      "192.168.65.254", // Docker Desktop host
      "192.0.2.1",
      "198.18.0.1",
      "224.0.0.1",
      "255.255.255.255",
    ]) {
      expect(destinationProblem(ip, local)).not.toBeNull();
    }
  });

  test("allows the POC's own subnet except network, gateway, broadcast and itself", () => {
    expect(destinationProblem("192.168.97.2", local)).toBeNull();
    expect(destinationProblem("192.168.97.200", local)).toBeNull();
    for (const ip of ["192.168.97.0", "192.168.97.1", "192.168.97.255", "192.168.97.3"]) {
      expect(destinationProblem(ip, local)).not.toBeNull();
    }
    // Other private subnets stay blocked.
    expect(destinationProblem("192.168.98.2", local)).not.toBeNull();
    expect(isLocal("192.168.97.2", local)).toBe(true);
    expect(isLocal("192.168.98.2", local)).toBe(false);
    expect(isLocal("::ffff:192.168.97.2", local)).toBe(false);
  });
});

describe("IPv6 policy", () => {
  test("parses IPv6 forms", () => {
    expect(ipv6ToBigInt("::1")).toBe(1n);
    expect(ipv6ToBigInt("[::1]")).toBe(1n);
    expect(ipv6ToBigInt("::ffff:127.0.0.1")).toBe(0xffff7f000001n);
    expect(ipv6ToBigInt("2001:db8::1")).toBe((0x20010db8n << 96n) + 1n);
    expect(ipv6ToBigInt("fe80::1%eth0")).toBeNull();
    expect(ipv6ToBigInt("not-an-ip")).toBeNull();
  });

  test("classifies internal and IPv4-embedding ranges as internal", () => {
    for (const ip of [
      "::",
      "::1",
      "::ffff:127.0.0.1",
      "::ffff:10.0.0.1",
      "::ffff:7f00:1",
      "::127.0.0.1",
      "64:ff9b::a00:1",
      "64:ff9b:1::1",
      "100::1",
      "2001::1",
      "2001:db8::1",
      "2002:7f00:1::1",
      "fc00::1",
      "fd12:3456:789a::1",
      "fe80::1",
      "febf::1",
      "fec0::1",
      "ff02::1",
      "fe80::1%eth0",
    ]) {
      expect(isInternalIPv6(ip)).toBe(true);
    }
    expect(isInternalIPv6("2606:4700:4700::1111")).toBe(false);
  });

  test("every IPv6 destination is refused, internal ones with a specific reason", () => {
    expect(destinationProblem("::1", local)).toContain("private, reserved");
    expect(destinationProblem("[fd00::1]", local)).toContain("private, reserved");
    expect(destinationProblem("::ffff:192.168.97.2", local)).toContain("private, reserved");
    expect(destinationProblem("2606:4700:4700::1111", local)).toContain("IPv4-only");
  });
});

describe("request parsing", () => {
  test("CONNECT host:port, including bracketed IPv6 so policy can refuse it", () => {
    expect(parseRequest("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443")).toMatchObject({
      method: "CONNECT",
      host: "example.com",
      port: 443,
    });
    expect(parseRequest("CONNECT [::1]:443 HTTP/1.1")).toMatchObject({ host: "[::1]", port: 443 });
    expect(parseRequest("CONNECT example.com HTTP/1.1")).toHaveProperty("error", 400);
    expect(parseRequest("CONNECT a b:443 HTTP/1.1")).toHaveProperty("error", 400);
  });

  test("plain HTTP is rewritten to origin-form with Connection: close", () => {
    const r = parseRequest(
      "GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: x\r\nAccept: */*",
    );
    expect(r).toMatchObject({ host: "example.com", port: 80 });
    const head = (r as { forwardHead: string }).forwardHead;
    expect(head.startsWith("GET /a?b=1 HTTP/1.1\r\n")).toBe(true);
    expect(head).toContain("Connection: close");
    expect(head.toLowerCase()).not.toContain("proxy-");
  });

  test("IPv6 URL hosts reach the policy instead of being forwarded", () => {
    expect(parseRequest("GET http://[::1]:8080/ HTTP/1.1")).toMatchObject({ host: "[::1]", port: 8080 });
  });

  test("normalizes numeric IPv4 shorthand in URLs so policy sees the real address", () => {
    const r = parseRequest("GET http://2130706433/ HTTP/1.1") as { host: string };
    expect(r.host).toBe("127.0.0.1");
    expect(destinationProblem(r.host, local)).not.toBeNull();
  });

  test("refuses https URLs, credentials and malformed requests", () => {
    expect(parseRequest("GET https://example.com/ HTTP/1.1")).toHaveProperty("error", 400);
    expect(parseRequest("GET http://u:p@example.com/ HTTP/1.1")).toHaveProperty("error", 400);
    expect(parseRequest("GET /relative HTTP/1.1")).toHaveProperty("error", 400);
    expect(parseRequest("GET http://example.com/ HTTP/2")).toHaveProperty("error", 400);
  });
});

describe("who may use the proxy", () => {
  const access = { cidr: parseCidr("192.168.98.0/24"), self: ipv4ToInt("192.168.98.2") };

  test("siblings on the access network are destinations too, but not the proxy itself", () => {
    expect(destinationProblem("192.168.98.7", local, access)).toBeNull();
    expect(destinationProblem("192.168.98.2", local, access)).not.toBeNull();
    expect(destinationProblem("192.168.98.7", local)).not.toBeNull();
    expect(isLocal("192.168.98.7", local, access)).toBe(true);
  });

  test("only clients on the access network, other than the proxy itself", () => {
    expect(clientProblem("192.168.98.3", access)).toBeNull();
    expect(clientProblem("::ffff:192.168.98.3", access)).toBeNull();
    // The agent sits on the POC network, never the access network.
    expect(clientProblem("192.168.97.5", access)).not.toBeNull();
    expect(clientProblem("192.168.98.2", access)).not.toBeNull();
    expect(clientProblem("127.0.0.1", access)).not.toBeNull();
    expect(clientProblem("fd00::1", access)).not.toBeNull();
    expect(clientProblem(undefined, access)).not.toBeNull();
  });

  test("finds the default-route interface in /proc/net/route", () => {
    const table = [
      "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
      "eth0\t0062A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
      "eth2\t00000000\t0163A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0",
      "eth2\t0063A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
    ].join("\n");
    expect(defaultRouteIface(table)).toBe("eth2");
    expect(defaultRouteIface(table.split("\n").filter((l) => !l.includes("\t00000000\t0163")).join("\n"))).toBeUndefined();
  });
});

describe("proxy server", () => {
  const loopback = (self: string): LocalNet => ({ cidr: parseCidr("127.0.0.0/8"), self: ipv4ToInt(self) });

  async function startProxy(access: LocalNet = loopback("127.255.255.254")) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    const server = await serveProxy({
      address: "127.0.0.1",
      port,
      allowedPorts: new Set([80, 443]),
      access,
      local: loopback("127.0.0.1"),
    });
    return { port, stop: () => server.close() };
  }

  test("drops connections from outside the access network without answering", async () => {
    const proxy = await startProxy({ cidr: parseCidr("10.9.0.0/24"), self: ipv4ToInt("10.9.0.2") });
    try {
      expect(await exchange(proxy.port, "CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n")).toBe("");
    } finally {
      proxy.stop();
    }
  });

  /** Send raw bytes and collect everything the proxy sends back until it closes. */
  function exchange(port: number, data: string | Uint8Array, onOpen?: (s: { write(d: string): void }) => void) {
    return new Promise<string>((resolve, reject) => {
      let got = "";
      Bun.connect({
        hostname: "127.0.0.1",
        port,
        socket: {
          open(s) {
            s.write(data);
            onOpen?.(s);
          },
          data(_s, chunk) {
            got += new TextDecoder().decode(chunk);
          },
          close() {
            resolve(got);
          },
          error(_s, e) {
            reject(e);
          },
        },
      }).catch(reject);
    });
  }

  test("refuses a request head over 16 KB even when it arrives with its terminator", async () => {
    const proxy = await startProxy();
    try {
      const head = `GET http://example.com/ HTTP/1.1\r\nX-Pad: ${"a".repeat(20 * 1024)}\r\n\r\n`;
      expect(await exchange(proxy.port, head)).toStartWith("HTTP/1.1 431");
    } finally {
      proxy.stop();
    }
  });

  // Needs a second loopback address, which Linux has and macOS doesn't by default.
  const canBind2 = (() => {
    try {
      Bun.listen({ hostname: "127.0.0.2", port: 0, socket: { data() {} } }).stop(true);
      return true;
    } catch {
      return false;
    }
  })();

  test.skipIf(!canBind2)("an upstream reset after CONNECT closes the tunnel without writing an HTTP error into it", async () => {
    const upstream = Bun.listen({
      hostname: "127.0.0.2",
      port: 0,
      socket: {
        open(s) {
          s.write("server-bytes");
          setTimeout(() => s.terminate(), 50);
        },
        data() {},
      },
    });
    const proxy = await startProxy();
    try {
      const got = await exchange(proxy.port, `CONNECT 127.0.0.2:${upstream.port} HTTP/1.1\r\nHost: x\r\n\r\n`);
      expect(got).toStartWith("HTTP/1.1 200 Connection Established\r\n\r\nserver-bytes");
      expect(got).not.toContain("502");
    } finally {
      proxy.stop();
      upstream.stop(true);
    }
  });
});
