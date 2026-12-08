import { beforeEach, describe, expect, test } from "bun:test";
import { Broker, BrokerError, MSG, tailBytes } from "../src/broker.ts";
import { parseConfig, type BrokerConfig } from "../src/config.ts";
import { FakeDocker } from "./fake-docker.ts";

const DIGEST = "sha256:" + "a".repeat(64);

function config(overrides: Record<string, unknown> = {}): BrokerConfig {
  return parseConfig({
    limits: { max_active_networks: 2, max_containers_per_network: 3, max_containers_total: 4 },
    templates: {
      pg: {
        image: `postgres:17@${DIGEST}`,
        env: { POSTGRES_PASSWORD: "poc" },
        allow_env: ["POSTGRES_DB"],
        ports: [5432],
        cap_add: ["CHOWN", "SETUID", "SETGID"],
        memory_mb: 512,
      },
      redis: { image: `redis:7@${DIGEST}`, allow_args: true, ports: [6379] },
      fetcher: { image: `alpine:3@${DIGEST}`, internet: true },
    },
    ...overrides,
  });
}

let docker: FakeDocker;
let broker: Broker;

beforeEach(() => {
  docker = new FakeDocker();
  docker.images.add("proxy-img");
  broker = new Broker(config(), docker, { instance: "test", agentContainer: "agent", proxyImage: "proxy-img" });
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

describe("network IDs", () => {
  test("are random 128-bit values", async () => {
    const a = await broker.createNetwork();
    const b = await broker.createNetwork();
    expect(a.network_id).toMatch(/^net_[a-f0-9]{32}$/);
    expect(a.network_id).not.toBe(b.network_id);
  });

  test("starting without a network_id is refused with instructions", async () => {
    const msg = await refused(broker.startContainers(undefined, [{ template: "pg", name: "db" }]));
    expect(msg).toBe(MSG.noNetwork);
    expect(msg).toContain("create_network");
    expect(docker.containers.size).toBe(0);
  });

  test("a made-up network_id is refused", async () => {
    const msg = await refused(broker.startContainers("net_" + "0".repeat(32), [{ template: "pg", name: "db" }]));
    expect(msg).toBe(MSG.unknownNetwork);
    expect(await refused(broker.startContainers("../../etc", [{ template: "pg", name: "db" }]))).toBe(MSG.unknownNetwork);
  });

  test("POC networks are internal and the agent is attached", async () => {
    await broker.createNetwork();
    const [net] = [...docker.networks.values()];
    expect(net!.internal).toBe(true);
    expect(net!.members.has("agent")).toBe(true);
  });

  test("the agent can't ask for an internet-facing network", async () => {
    // Extra keys are ignored; the POC network is internal regardless.
    await broker.createNetwork({ internet: true } as never);
    expect([...docker.networks.values()].every((n) => n.internal)).toBe(true);
  });

  test("network limit is enforced", async () => {
    await broker.createNetwork();
    await broker.createNetwork();
    expect(await refused(broker.createNetwork())).toContain("Network limit");
  });
});

describe("start_containers", () => {
  test("starts several containers on one network with aliases", async () => {
    const { network_id } = await broker.createNetwork();
    const r = await broker.startContainers(network_id, [
      { template: "pg", name: "db", env: { POSTGRES_DB: "app" } },
      { template: "redis", name: "cache" },
    ]);
    expect(r.started.map((s) => s.hostname)).toEqual(["db", "cache"]);
    expect(r.started.map((s) => s.addresses)).toEqual([["db:5432"], ["cache:6379"]]);
    expect(r.next).toContain("from your shell to db:5432, cache:6379");
    expect(r.next).toContain("retry for up to a minute");
    // next comes first so a truncated output line still shows it.
    expect(Object.keys(r)[0]).toBe("next");
    expect([...docker.containers.values()].every((c) => c.running)).toBe(true);
  });

  test("applies the hardening to every container", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [{ template: "pg", name: "db" }]);
    const [c] = [...docker.containers.values()];
    const hc = c!.body.HostConfig;
    expect(hc.Privileged).toBe(false);
    expect(hc.CapDrop).toEqual(["ALL"]);
    expect(hc.CapAdd).toEqual(["CHOWN", "SETUID", "SETGID"]);
    expect(hc.SecurityOpt).toEqual(["no-new-privileges:true"]);
    expect(hc.PortBindings).toEqual({});
    expect(hc.PublishAllPorts).toBe(false);
    expect(hc.Binds).toBeUndefined();
    expect(hc.Mounts).toBeUndefined();
    expect(hc.Memory).toBe(512 * 1024 * 1024);
    expect(hc.NetworkMode).toStartWith("dbm-test-");
    expect(c!.body.Image).toBe(`postgres@${DIGEST}`);
    expect(c!.body.Env).toContain("POSTGRES_PASSWORD=poc");
  });

  test("refuses env keys the template doesn't allow", async () => {
    const { network_id } = await broker.createNetwork();
    const msg = await refused(
      broker.startContainers(network_id, [{ template: "pg", name: "db", env: { POSTGRES_PASSWORD: "x" } }]),
    );
    expect(msg).toContain("POSTGRES_DB");
    expect(await refused(broker.startContainers(network_id, [{ template: "pg", name: "db", env: { LD_PRELOAD: "/x" } }]))).toContain(
      "doesn't allow",
    );
  });

  test("refuses args unless the template accepts them", async () => {
    const { network_id } = await broker.createNetwork();
    expect(await refused(broker.startContainers(network_id, [{ template: "pg", name: "db", args: ["sh"] }]))).toContain(
      "doesn't accept args",
    );
    await broker.startContainers(network_id, [{ template: "redis", name: "cache", args: ["redis-server", "--save", ""] }]);
  });

  test("refuses unknown templates and bad or duplicate names", async () => {
    const { network_id } = await broker.createNetwork();
    expect(await refused(broker.startContainers(network_id, [{ template: "ubuntu", name: "x" }]))).toContain("list_templates");
    expect(await refused(broker.startContainers(network_id, [{ template: "pg", name: "Bad_Name" }]))).toContain("Invalid container name");
    expect(
      await refused(
        broker.startContainers(network_id, [
          { template: "pg", name: "db" },
          { template: "redis", name: "db" },
        ]),
      ),
    ).toContain("already used");
  });

  test("enforces per-network and total container limits", async () => {
    const a = await broker.createNetwork();
    const b = await broker.createNetwork();
    const four = ["a", "b", "c", "d"].map((name) => ({ template: "redis", name }));
    expect(await refused(broker.startContainers(a.network_id, four))).toContain("limit");
    await broker.startContainers(a.network_id, four.slice(0, 3));
    expect(await refused(broker.startContainers(b.network_id, four.slice(0, 2)))).toContain("broker-wide limit");
  });

  test("rolls back the call's containers when one fails", async () => {
    const { network_id } = await broker.createNetwork();
    docker.failStartFor = "-two";
    const msg = await refused(
      broker.startContainers(network_id, [
        { template: "redis", name: "one" },
        { template: "redis", name: "two" },
      ]),
    );
    expect(msg).toContain("were removed");
    expect(docker.containers.size).toBe(0);
  });

  test("template names that are Object.prototype members are unknown", async () => {
    const { network_id } = await broker.createNetwork();
    for (const template of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
      expect(await refused(broker.startContainers(network_id, [{ template, name: "x" }]))).toContain("Unknown template");
    }
    expect(docker.calls.some((c) => c.startsWith("pull"))).toBe(false);
  });

  test("pulls an image again if it was removed from the host", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [{ template: "redis", name: "a" }]);
    docker.images.delete(`redis@${DIGEST}`);
    await broker.startContainers(network_id, [{ template: "redis", name: "b" }]);
    expect(docker.calls.filter((c) => c.startsWith("pull"))).toHaveLength(2);
  });

  test("pulls a missing image once", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [
      { template: "redis", name: "a" },
      { template: "redis", name: "b" },
    ]);
    expect(docker.calls.filter((c) => c.startsWith("pull"))).toEqual([`pull redis@${DIGEST}`]);
  });
});

describe("per-template internet access", () => {
  const egressNets = () => [...docker.networks.values()].filter((n) => n.labels["io.docker-broker-mcp.role"] === "egress");
  const accessNets = () => [...docker.networks.values()].filter((n) => n.labels["io.docker-broker-mcp.role"] === "proxy-access");

  test("templates default to no internet and get no egress network", async () => {
    const { network_id } = await broker.createNetwork();
    const r = await broker.startContainers(network_id, [{ template: "redis", name: "cache" }]);
    expect(r.started[0]!.internet).toBe(false);
    expect(egressNets()).toHaveLength(0);
    expect(broker.listTemplates().find((t) => t.template === "redis")!.internet).toBe(false);
  });

  const byName = (n: string) => [...docker.containers.values()].find((c) => c.name.endsWith(`-${n}`))!;
  const proxies = () => [...docker.containers.values()].filter((c) => c.body.Labels?.["io.docker-broker-mcp.role"] === "proxy");

  test("only the proxy joins the egress network; internet containers get proxy env", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [
      { template: "fetcher", name: "a" },
      { template: "fetcher", name: "b" },
      { template: "redis", name: "cache" },
    ]);
    const egress = egressNets();
    expect(egress).toHaveLength(1);
    expect(egress[0]!.internal).toBe(false);
    expect(egress[0]!.labels["io.docker-broker-mcp.network-id"]).toBe(network_id);

    expect(proxies()).toHaveLength(1);
    const proxy = proxies()[0]!;
    expect([...egress[0]!.members]).toEqual([proxy.id]);
    expect(proxy.running).toBe(true);
    expect(proxy.body.Image).toBe("proxy-img");
    expect(proxy.body.Entrypoint).toEqual(["bun", "src/egress-proxy.ts"]);
    expect(proxy.body.HostConfig.ReadonlyRootfs).toBe(true);
    expect(proxy.body.HostConfig.CapDrop).toEqual(["ALL"]);
    expect(proxy.body.Env).toContain("PROXY_ALLOWED_PORTS=80,443");

    expect(byName("a").body.Env).toContain("HTTPS_PROXY=http://egress-proxy:3128");
    expect(byName("a").body.HostConfig.NetworkMode).toBe(byName("cache").body.HostConfig.NetworkMode);
    expect(byName("cache").body.Env!.some((e) => e.includes("PROXY"))).toBe(false);
  });

  test("the proxy listens on an access network the agent never joins", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [
      { template: "fetcher", name: "a" },
      { template: "redis", name: "cache" },
    ]);
    const proxy = proxies()[0]!;
    const poc = [...docker.networks.values()].find((n) => n.labels["io.docker-broker-mcp.role"] === "poc")!;
    const access = accessNets();
    expect(access).toHaveLength(1);
    expect(access[0]!.internal).toBe(true);
    // Members: the proxy and the internet-enabled container. Not the agent, not other templates.
    expect([...access[0]!.members].sort()).toEqual([proxy.id, byName("a").id].sort());
    // The alias the clients use exists only on the access network.
    expect(proxy.body.HostConfig.NetworkMode).toBe(access[0]!.name);
    // A hostname would become a DNS name on the POC network as well.
    expect(proxy.body.Hostname).toBeUndefined();
    expect(proxy.body.NetworkingConfig).toEqual({ EndpointsConfig: { [access[0]!.name]: { Aliases: ["egress-proxy"] } } });
    expect(poc.members.has(proxy.id)).toBe(true);
    expect(docker.aliases.has(`${poc.id} ${proxy.id}`)).toBe(false);
    expect(poc.members.has("agent")).toBe(true);
  });

  test("every container gets IP forwarding turned off", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [
      { template: "fetcher", name: "a" },
      { template: "redis", name: "cache" },
    ]);
    for (const c of docker.containers.values()) expect(c.body.HostConfig.Sysctls).toEqual({ "net.ipv4.ip_forward": "0" });
  });

  test("separate POCs get separate proxies and egress networks", async () => {
    const a = await broker.createNetwork();
    const b = await broker.createNetwork();
    await broker.startContainers(a.network_id, [{ template: "fetcher", name: "x" }]);
    await broker.startContainers(b.network_id, [{ template: "fetcher", name: "x" }]);
    expect(egressNets()).toHaveLength(2);
    expect(proxies()).toHaveLength(2);
  });

  test("a dead proxy is replaced on the next internet start", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [{ template: "fetcher", name: "a" }]);
    const first = proxies()[0]!;
    first.running = false;
    await broker.startContainers(network_id, [{ template: "fetcher", name: "b" }]);
    expect(proxies()).toHaveLength(1);
    expect(proxies()[0]!.id).not.toBe(first.id);
    expect(proxies()[0]!.running).toBe(true);
    expect(egressNets()).toHaveLength(1);
    // The access network is kept, so "a" reaches the new proxy without being reconnected.
    expect(accessNets()).toHaveLength(1);
    expect(accessNets()[0]!.members.has(byName("a").id)).toBe(true);
    expect(accessNets()[0]!.members.has(proxies()[0]!.id)).toBe(true);
  });

  test("a running proxy is reused", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [{ template: "fetcher", name: "a" }]);
    const first = proxies()[0]!.id;
    await broker.startContainers(network_id, [{ template: "fetcher", name: "b" }]);
    expect(proxies().map((p) => p.id)).toEqual([first]);
  });

  test("egress-proxy is a reserved name", async () => {
    const { network_id } = await broker.createNetwork();
    expect(await refused(broker.startContainers(network_id, [{ template: "redis", name: "egress-proxy" }]))).toContain("reserved");
  });

  test("a missing proxy image refuses internet templates and leaves nothing behind", async () => {
    const noProxy = new Broker(config(), docker, { instance: "np" });
    const { network_id } = await noProxy.createNetwork();
    expect(await refused(noProxy.startContainers(network_id, [{ template: "fetcher", name: "x" }]))).toContain("egress proxy image");
    expect(egressNets()).toHaveLength(0);
    expect(accessNets()).toHaveLength(0);
    expect(docker.containers.size).toBe(0);
  });

  test("teardown_network and all_stop remove proxies and egress networks", async () => {
    const a = await broker.createNetwork();
    const b = await broker.createNetwork();
    await broker.startContainers(a.network_id, [{ template: "fetcher", name: "x" }]);
    await broker.startContainers(b.network_id, [{ template: "fetcher", name: "x" }]);
    await broker.teardownNetwork(a.network_id);
    expect(egressNets()).toHaveLength(1);
    expect(accessNets()).toHaveLength(1);
    expect(proxies()).toHaveLength(1);
    await broker.allStop();
    expect(docker.networks.size).toBe(0);
    expect(docker.containers.size).toBe(0);
  });
});

describe("all_stop", () => {
  test("removes everything and retires every network ID", async () => {
    const a = await broker.createNetwork();
    const b = await broker.createNetwork();
    await broker.startContainers(a.network_id, [{ template: "redis", name: "x" }]);
    await broker.startContainers(b.network_id, [{ template: "redis", name: "y" }]);

    const r = await broker.allStop();
    expect(r.retired_network_ids.sort()).toEqual([a.network_id, b.network_id].sort());
    expect(docker.containers.size).toBe(0);
    expect(docker.networks.size).toBe(0);

    for (const id of [a.network_id, b.network_id]) {
      expect(await refused(broker.startContainers(id, [{ template: "redis", name: "z" }]))).toBe(MSG.retiredNetwork(id));
    }
    // New networks still work after all_stop, with new IDs.
    const c = await broker.createNetwork();
    expect([a.network_id, b.network_id]).not.toContain(c.network_id);
  });

  test("also removes labeled resources the broker lost track of", async () => {
    await docker.createNetwork("orphan", true, { "io.docker-broker-mcp.instance": "test" });
    await docker.createNetwork("someone-else", true, { "io.docker-broker-mcp.instance": "other" });
    await broker.allStop();
    expect([...docker.networks.values()].map((n) => n.name)).toEqual(["someone-else"]);
  });

  test("isn't blocked by a slow start, and the start cleans up after itself", async () => {
    const { network_id } = await broker.createNetwork();
    let release!: () => void;
    docker.pullGate = new Promise((r) => (release = r));
    const pending = broker.startContainers(network_id, [{ template: "redis", name: "slow" }]);
    await Bun.sleep(5);
    await broker.allStop(); // must return while the pull is still blocked
    release();
    expect(await refused(pending)).toBe(MSG.retiredNetwork(network_id));
    expect(docker.containers.size).toBe(0);
  });

  test("teardown_network retires just that ID", async () => {
    const a = await broker.createNetwork();
    const b = await broker.createNetwork();
    await broker.startContainers(a.network_id, [{ template: "redis", name: "x" }]);
    const r = await broker.teardownNetwork(a.network_id);
    expect(r.removed_containers).toEqual(["x"]);
    expect(await refused(broker.startContainers(a.network_id, [{ template: "redis", name: "x" }]))).toBe(
      MSG.retiredNetwork(a.network_id),
    );
    await broker.startContainers(b.network_id, [{ template: "redis", name: "x" }]);
  });
});

describe("logs and stop", () => {
  test("get_logs and stop_container work by name", async () => {
    const { network_id } = await broker.createNetwork();
    await broker.startContainers(network_id, [{ template: "redis", name: "cache" }]);
    expect((await broker.getLogs(network_id, "cache", 99999)).lines_requested).toBe(500);
    await broker.stopContainer(network_id, "cache");
    expect(docker.containers.size).toBe(0);
    expect(await refused(broker.getLogs(network_id, "cache"))).toContain("No container");
  });
});

describe("tailBytes", () => {
  test("keeps short text as is", () => {
    expect(tailBytes("héllo", 100)).toEqual({ text: "héllo", truncated: false });
  });

  test("cuts by bytes and never starts mid-character", () => {
    // "é" is 2 bytes; a 3-byte cap lands inside the first "é" of the kept tail.
    const r = tailBytes("aéé", 3);
    expect(r.truncated).toBe(true);
    expect(r.text).toBe("é");
    expect(new TextEncoder().encode(tailBytes("€".repeat(100), 64).text).length).toBeLessThanOrEqual(64);
    expect(tailBytes("€".repeat(100), 64).text).not.toContain("\uFFFD");
  });
});
