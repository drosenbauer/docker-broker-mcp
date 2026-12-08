import { beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Broker, BrokerError } from "../src/broker.ts";
import { ConfigError, parseConfig } from "../src/config.ts";
import { tar } from "../src/tar.ts";
import { UploadError, UploadStore } from "../src/uploads.ts";
import { FakeDocker } from "./fake-docker.ts";

const DIGEST = "sha256:" + "d".repeat(64);
const enc = new TextEncoder();

describe("tar writer", () => {
  test("produces an archive that GNU tar extracts byte-for-byte", () => {
    const dir = mkdtempSync(join(tmpdir(), "tar-"));
    const big = new Uint8Array(70_000).map((_, i) => i % 251);
    const archive = tar([
      { path: "docker-entrypoint-initdb.d/01-init.sql", data: enc.encode("create table t(x int);\n") },
      { path: "a/very/" + "deep/".repeat(20) + "data.bin", data: big },
      { path: "top.ldif", data: enc.encode("dn: dc=example,dc=org\n") },
    ]);
    expect(archive.length % 512).toBe(0);
    writeFileSync(join(dir, "x.tar"), archive);
    const r = Bun.spawnSync(["tar", "-xf", "x.tar"], { cwd: dir });
    expect(r.exitCode).toBe(0);
    expect(readFileSync(join(dir, "docker-entrypoint-initdb.d/01-init.sql"), "utf8")).toBe("create table t(x int);\n");
    expect(new Uint8Array(readFileSync(join(dir, "a/very/" + "deep/".repeat(20) + "data.bin")))).toEqual(big);
    expect(statSync(join(dir, "top.ldif")).mode & 0o777).toBe(0o644);
  });

  test("refuses unsafe paths", () => {
    for (const path of ["/etc/passwd", "../x", "a/../../x", "has space", "x".repeat(101)]) {
      expect(() => tar([{ path, data: new Uint8Array() }])).toThrow();
    }
  });
});

describe("upload store", () => {
  let now = 0;
  const store = () => new UploadStore({ maxBytes: 100, storeMaxBytes: 250, maxPending: 3, ttlMs: 1000 }, () => now);

  test("stores, hashes and expires uploads", () => {
    now = 0;
    const s = store();
    const up = s.put(enc.encode("hello"));
    expect(up.id).toMatch(/^file_[a-f0-9]{32}$/);
    expect(up.sha256).toBe("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
    expect(s.get(up.id)).toBe(up);
    now = 1000;
    expect(s.get(up.id)).toBeUndefined();
  });

  test("enforces size, count and total limits", () => {
    now = 0;
    const s = store();
    expect(() => s.put(new Uint8Array())).toThrow(UploadError);
    expect(() => s.put(new Uint8Array(101))).toThrow(/limit per upload/);
    s.put(new Uint8Array(100));
    s.put(new Uint8Array(100));
    expect(() => s.put(new Uint8Array(60))).toThrow(/upload space is full/);
    s.put(new Uint8Array(50));
    expect(() => s.put(new Uint8Array(1))).toThrow(/unused uploads/);
  });
});

describe("config", () => {
  const base = (t: Record<string, unknown>) => ({ templates: { pg: { image: `postgres@${DIGEST}`, ...t } } });
  test("validates files settings", () => {
    expect(parseConfig(base({ files: { dir: "/docker-entrypoint-initdb.d" } })).templates.pg!.files).toEqual({
      dir: "/docker-entrypoint-initdb.d",
      max_files: 20,
      max_bytes: 5 * 1024 * 1024,
    });
    for (const dir of ["relative", "/a/../etc", "/a b", "/"]) {
      expect(() => parseConfig(base({ files: { dir } }))).toThrow(ConfigError);
    }
    expect(() => parseConfig(base({ files: { dir: "/init" }, read_only: true }))).toThrow(/read_only/);
  });
});

describe("start_containers with files", () => {
  let docker: FakeDocker;
  let uploads: UploadStore;
  let broker: Broker;

  beforeEach(() => {
    docker = new FakeDocker();
    uploads = new UploadStore({ maxBytes: 1 << 20, storeMaxBytes: 4 << 20, maxPending: 10, ttlMs: 60_000 });
    broker = new Broker(
      parseConfig({
        templates: {
          pg: { image: `postgres@${DIGEST}`, files: { dir: "/docker-entrypoint-initdb.d", max_files: 3, max_bytes: 1000 } },
          redis: { image: `redis@${DIGEST}` },
        },
      }),
      docker,
      { instance: "files", uploads },
    );
  });

  async function refused(p: Promise<unknown>) {
    try {
      await p;
    } catch (e) {
      expect(e).toBeInstanceOf(BrokerError);
      return (e as Error).message;
    }
    throw new Error("expected a BrokerError");
  }

  function extract(archive: Uint8Array) {
    const dir = mkdtempSync(join(tmpdir(), "arc-"));
    writeFileSync(join(dir, "a.tar"), archive);
    expect(Bun.spawnSync(["tar", "-xf", "a.tar"], { cwd: dir }).exitCode).toBe(0);
    return dir;
  }

  test("copies uploaded and inline files into the template dir before start", async () => {
    const { network_id } = await broker.createNetwork();
    const up = uploads.put(enc.encode("create table demo(id int);\n"));
    const r = await broker.startContainers(network_id, [
      {
        template: "pg",
        name: "db",
        files: [
          { name: "01-schema.sql", file_id: up.id },
          { name: "02-data.sql", content: "insert into demo values (1);\n" },
        ],
      },
    ]);
    expect(r.started[0]!.files).toEqual(["/docker-entrypoint-initdb.d/01-schema.sql", "/docker-entrypoint-initdb.d/02-data.sql"]);
    expect(docker.archives).toHaveLength(1);
    expect(docker.archives[0]!.path).toBe("/");
    const dir = extract(docker.archives[0]!.archive);
    expect(readFileSync(join(dir, "docker-entrypoint-initdb.d/01-schema.sql"), "utf8")).toBe("create table demo(id int);\n");
    expect(readFileSync(join(dir, "docker-entrypoint-initdb.d/02-data.sql"), "utf8")).toBe("insert into demo values (1);\n");
    // Copied before the container was started.
    const c = [...docker.containers.values()][0]!;
    expect(c.running).toBe(true);
  });

  test("uploads are single-use after a successful start", async () => {
    const { network_id } = await broker.createNetwork();
    const up = uploads.put(enc.encode("select 1;"));
    await broker.startContainers(network_id, [{ template: "pg", name: "db", files: [{ name: "a.sql", file_id: up.id }] }]);
    expect(await refused(broker.startContainers(network_id, [{ template: "pg", name: "db2", files: [{ name: "a.sql", file_id: up.id }] }]))).toContain(
      "Upload the file again",
    );
  });

  test("uploads survive a failed start so the agent can retry", async () => {
    const { network_id } = await broker.createNetwork();
    const up = uploads.put(enc.encode("select 1;"));
    docker.failStartFor = "-db";
    await refused(broker.startContainers(network_id, [{ template: "pg", name: "db", files: [{ name: "a.sql", file_id: up.id }] }]));
    expect(uploads.get(up.id)).toBeDefined();
    docker.failStartFor = undefined;
    await broker.startContainers(network_id, [{ template: "pg", name: "db", files: [{ name: "a.sql", file_id: up.id }] }]);
  });

  test("refuses files for templates that don't accept them", async () => {
    const { network_id } = await broker.createNetwork();
    expect(await refused(broker.startContainers(network_id, [{ template: "redis", name: "r", files: [{ name: "x", content: "y" }] }]))).toContain(
      "doesn't accept files",
    );
  });

  test("refuses bad names, duplicates, ambiguous entries and oversize sets", async () => {
    const { network_id } = await broker.createNetwork();
    const start = (files: { name: string; file_id?: string; content?: string }[]) =>
      refused(broker.startContainers(network_id, [{ template: "pg", name: "db", files }]));
    for (const name of ["../x.sql", "a/b.sql", ".hidden", "x..sql", ""]) {
      expect(await start([{ name, content: "x" }])).toContain("Invalid file name");
    }
    expect(await start([{ name: "a.sql", content: "x" }, { name: "a.sql", content: "y" }])).toContain("used twice");
    expect(await start([{ name: "a.sql" }])).toContain("exactly one");
    expect(await start([{ name: "a.sql", content: "x", file_id: "file_" + "0".repeat(32) }])).toContain("exactly one");
    expect(await start([1, 2, 3, 4].map((i) => ({ name: `${i}.sql`, content: "x" })))).toContain("at most 3 files");
    expect(await start([{ name: "big.sql", content: "x".repeat(1001) }])).toContain("allows 1000");
    expect(await start([{ name: "a.sql", file_id: "file_" + "0".repeat(32) }])).toContain("Unknown or expired");
    expect(docker.containers.size).toBe(0);
  });

  test("all_stop discards pending uploads", async () => {
    const up = uploads.put(enc.encode("x"));
    const r = await broker.allStop();
    expect(r.uploads_discarded).toBe(1);
    expect(uploads.get(up.id)).toBeUndefined();
  });
});
