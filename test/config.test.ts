import { describe, expect, test } from "bun:test";
import { ConfigError, parseConfig, parseImageRef } from "../src/config.ts";

const DIGEST = "sha256:" + "b".repeat(64);
const base = (template: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  templates: { t: { image: `alpine@${DIGEST}`, ...template } },
  ...extra,
});

describe("config validation", () => {
  test("loads the example config", async () => {
    const { loadConfig } = await import("../src/config.ts");
    const cfg = await loadConfig(new URL("../config.example.yaml", import.meta.url).pathname);
    expect(Object.keys(cfg.templates)).toEqual(["postgres", "redis", "nginx"]);
  });

  test("requires digests by default", () => {
    expect(() => parseConfig({ templates: { t: { image: "alpine:3" } } })).toThrow(/pinned by digest/);
    expect(() => parseConfig({ images: { require_digest: false }, templates: { t: { image: "alpine:3" } } })).not.toThrow();
  });

  test("refuses dangerous capabilities", () => {
    for (const cap of ["SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "ALL"]) {
      expect(() => parseConfig(base({ cap_add: [cap] }))).toThrow(ConfigError);
    }
  });

  test("refuses unknown keys such as privileged or volumes", () => {
    expect(() => parseConfig(base({ privileged: true }))).toThrow(ConfigError);
    expect(() => parseConfig(base({ volumes: ["/:/host"] }))).toThrow(ConfigError);
    expect(() => parseConfig(base({}, { surprise: 1 }))).toThrow(ConfigError);
  });

  test("template limits can't exceed global caps", () => {
    expect(() => parseConfig(base({ memory_mb: 999999 }))).toThrow(/max_memory_mb/);
    expect(() => parseConfig(base({ cpus: 64 }))).toThrow(/max_cpus/);
  });

  test("internet defaults to off per template", () => {
    expect(parseConfig(base({})).templates.t!.internet).toBe(false);
    expect(parseConfig(base({ internet: true })).templates.t!.internet).toBe(true);
    expect(() => parseConfig(base({ internet: "yes" }))).toThrow(ConfigError);
  });

  test("the old network-wide internet switch is rejected", () => {
    expect(() => parseConfig(base({}, { networks: { allow_internet: true } }))).toThrow(ConfigError);
  });

  test("needs at least one template", () => {
    expect(() => parseConfig({ templates: {} })).toThrow(ConfigError);
  });
});

describe("image refs", () => {
  test("parses common forms", () => {
    expect(parseImageRef("redis")?.canonical).toBe("redis:latest");
    expect(parseImageRef("redis:7-alpine")?.canonical).toBe("redis:7-alpine");
    expect(parseImageRef(`redis:7@${DIGEST}`)?.canonical).toBe(`redis@${DIGEST}`);
    expect(parseImageRef(`localhost:5000/team/app:1.2@${DIGEST}`)?.canonical).toBe(`localhost:5000/team/app@${DIGEST}`);
  });

  test("rejects junk", () => {
    expect(parseImageRef("redis@sha256:short")).toBeNull();
    expect(parseImageRef("redis; rm -rf /")).toBeNull();
    expect(parseImageRef("")).toBeNull();
  });
});
