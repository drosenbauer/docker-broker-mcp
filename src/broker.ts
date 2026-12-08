import { createHash, randomBytes } from "node:crypto";
import { parseImageRef, type BrokerConfig, type Template } from "./config.ts";
import { DockerError, type ContainerCreateBody, type DockerApi } from "./docker.ts";
import { tar } from "./tar.ts";
import type { UploadStore } from "./uploads.ts";

export const LABEL = {
  managed: "io.docker-broker-mcp.managed",
  instance: "io.docker-broker-mcp.instance",
  networkId: "io.docker-broker-mcp.network-id",
  name: "io.docker-broker-mcp.name",
  template: "io.docker-broker-mcp.template",
  role: "io.docker-broker-mcp.role",
} as const;

/** An error whose message is written for the agent: what went wrong and what to do next. */
export class BrokerError extends Error {}

export const NETWORK_ID_RE = /^net_[a-f0-9]{32}$/;
export const CONTAINER_NAME_RE = /^[a-z][a-z0-9-]{0,30}$/;
export const INSTANCE_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$/;
export const PROXY_NAME = "egress-proxy";
export const PROXY_PORT = 3128;
const PROXY_URL = `http://${PROXY_NAME}:${PROXY_PORT}`;

export const MSG = {
  noNetwork:
    "start_containers needs a network_id. Call create_network first, then pass the network_id it returns. " +
    "Every container has to join a broker-created network so each POC stays isolated from the others.",
  unknownNetwork:
    "Unknown network_id. Only IDs returned by create_network from this broker are valid. " +
    "Call create_network to get one.",
  agentAttached:
    "Your own environment (where your shell runs) is now attached to this network. " +
    "Once containers start, connect to them from your shell by name, e.g. db:5432.",
  // Kept short and returned first: harnesses truncate long tool-output lines, and this must survive.
  reachFromAgent: (addrs: string) =>
    `Connect from your shell to ${addrs} (the names resolve for you too). ` +
    "Services take a few seconds to accept connections, and a database may restart once while running init files: " +
    "retry for up to a minute, and check get_logs, before deciding one is unreachable.",
  reachEachOther: (addrs: string) =>
    `Containers on this network reach each other at ${addrs}. ` +
    "Services take a few seconds to accept connections: retry before deciding one is unreachable.",
  retiredNetwork: (id: string) =>
    `network_id ${id} was shut down (by all_stop or teardown_network) and can't be reused. ` +
    "Call create_network to get a new one.",
};

// Input limits, shared with the tool schemas in server.ts.
export const MAX_ENV_VALUE = 4096;
export const MAX_ARGS = 32;
export const MAX_ARG_LEN = 1024;
export const MAX_LOG_BYTES = 64 * 1024;

const LOG_CONFIG = { Type: "json-file", Config: { "max-size": "10m", "max-file": "1" } };

/**
 * HostConfig settings every container the broker creates gets, template or
 * egress proxy alike. Callers add limits, capabilities and filesystem options.
 */
function hardenedHostConfig(networkName: string) {
  return {
    NetworkMode: networkName,
    Privileged: false,
    CapDrop: ["ALL"],
    SecurityOpt: ["no-new-privileges:true"],
    PublishAllPorts: false,
    PortBindings: {},
    RestartPolicy: { Name: "no" },
    IpcMode: "private",
    LogConfig: LOG_CONFIG,
    // Docker copies the host's ip_forward=1 into every container. A container on two networks
    // (the egress proxy, an internet-enabled container) would then route packets between them
    // for anyone on either network who can add a route, e.g. an agent with NET_ADMIN.
    Sysctls: { "net.ipv4.ip_forward": "0" },
  };
}

/** Docker name of a POC's proxy access network. */
function accessNetName(net: Pick<NetworkRecord, "dockerName">) {
  return `${net.dockerName}-access`;
}

/** Keep the last `max` bytes of UTF-8 text without starting mid-character. */
export function tailBytes(text: string, max: number): { text: string; truncated: boolean } {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length <= max) return { text, truncated: false };
  let start = bytes.length - max;
  while (start < bytes.length && (bytes[start]! & 0xc0) === 0x80) start++;
  return { text: new TextDecoder().decode(bytes.subarray(start)), truncated: true };
}

export interface FileRequest {
  /** File name inside the template's files.dir. */
  name: string;
  /** An upload from POST /files. */
  file_id?: string;
  /** Inline UTF-8 text, for small files. */
  content?: string;
}

export interface StartRequest {
  template: string;
  name: string;
  env?: Record<string, string>;
  args?: string[];
  files?: FileRequest[];
}

interface ResolvedFile {
  name: string;
  data: Uint8Array;
}

export const FILE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
export const MAX_INLINE_FILE = 64 * 1024;

interface ContainerRecord {
  name: string;
  template: string;
  dockerId: string;
  dockerName: string;
  createdAt: string;
}

interface NetworkRecord {
  id: string;
  dockerName: string;
  dockerId: string;
  /**
   * Created the first time an internet-enabled template starts on this POC:
   * - an egress network with a route out, whose only member is the proxy;
   * - an internal access network holding the proxy and the internet-enabled
   *   containers, and nothing else. The proxy listens only there, so the agent
   *   (attached to the POC network, never to this one) can't use it;
   * - the filtering proxy, also on the POC network without listening there,
   *   so proxied requests to siblings by name still resolve and connect.
   */
  egress?: { netId?: string; accessNetId?: string; proxyId?: string };
  purpose: string;
  createdAt: string;
  retired: boolean;
  containers: Map<string, ContainerRecord>;
}

export interface BrokerOptions {
  instance: string;
  /** Container (name or id) to attach to every POC network so the agent can reach the services. */
  agentContainer?: string;
  /** Image that contains src/egress-proxy.ts (the broker's own image). Needed only for internet templates. */
  proxyImage?: string;
  /** Pending uploads from POST /files. Without it, only inline file content works. */
  uploads?: UploadStore;
  /** Called for broker-internal events worth auditing (cleanup failures and so on). */
  onEvent?: (event: string, fields: Record<string, unknown>) => void;
}

export class Broker {
  private readonly active = new Map<string, NetworkRecord>();
  private readonly retired = new Set<string>();
  private lock: Promise<unknown> = Promise.resolve();
  /** Bumped by allStop so in-flight work can tell it was overtaken. */
  private epoch = 0;

  constructor(
    private readonly cfg: BrokerConfig,
    private readonly docker: DockerApi,
    private readonly opts: BrokerOptions,
  ) {
    if (!INSTANCE_RE.test(opts.instance)) throw new Error(`invalid broker instance id: ${opts.instance}`);
  }

  get instance() {
    return this.opts.instance;
  }

  /** Mutating operations run one at a time so quota checks can't race. allStop deliberately skips this. */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.lock.then(fn, fn);
    this.lock = run.catch(() => {});
    return run;
  }

  private event(event: string, fields: Record<string, unknown>) {
    this.opts.onEvent?.(event, fields);
  }

  private instanceLabel() {
    return `${LABEL.instance}=${this.opts.instance}`;
  }

  listTemplates() {
    return Object.entries(this.cfg.templates).map(([name, t]) => ({
      template: name,
      description: t.description,
      image: t.image,
      ports: t.ports,
      internet: t.internet,
      settable_env: t.allow_env,
      fixed_env_keys: Object.keys(t.env),
      accepts_args: t.allow_args,
      accepts_files: t.files ? { dir: t.files.dir, max_files: t.files.max_files, max_bytes: t.files.max_bytes } : null,
    }));
  }

  /** Pull every template image that's missing. Failures are reported, not thrown. */
  async prepull() {
    for (const [name, t] of Object.entries(this.cfg.templates)) {
      try {
        await this.ensureImage(t);
        this.event("prepull_ok", { template: name });
      } catch (e) {
        this.event("prepull_failed", { template: name, error: (e as Error).message });
      }
    }
  }

  /**
   * Look up a template by name. Own properties only, so names like
   * "constructor" or "__proto__" don't resolve to Object.prototype members.
   */
  private template(name: string): Template | undefined {
    return Object.hasOwn(this.cfg.templates, name) ? this.cfg.templates[name] : undefined;
  }

  /**
   * Pull the template's image if the host doesn't have it. Checked on every
   * start rather than cached, so an image removed from the host is pulled again.
   */
  private async ensureImage(t: Template) {
    const ref = parseImageRef(t.image)!.canonical;
    if (!(await this.docker.imageExists(ref))) await this.docker.pullImage(ref);
    return ref;
  }

  createNetwork(opts: { purpose?: string } = {}) {
    return this.exclusive(async () => {
      const { limits } = this.cfg;
      if (this.active.size >= limits.max_active_networks)
        throw new BrokerError(
          `Network limit reached (${limits.max_active_networks} active). ` +
            "Shut one down with teardown_network, or use all_stop, before creating another.",
        );

      const epoch = this.epoch;
      const hex = randomBytes(16).toString("hex");
      const id = `net_${hex}`;
      const dockerName = `dbm-${this.opts.instance}-${hex.slice(0, 12)}`;
      // Always internal: no route out. Templates marked internet: true get a separate egress network.
      const dockerId = await this.docker.createNetwork(dockerName, true, {
        [LABEL.managed]: "true",
        [LABEL.instance]: this.opts.instance,
        [LABEL.networkId]: id,
        [LABEL.role]: "poc",
      });
      const record: NetworkRecord = {
        id,
        dockerName,
        dockerId,
        purpose: opts.purpose ?? "",
        createdAt: new Date().toISOString(),
        retired: false,
        containers: new Map(),
      };
      try {
        if (this.opts.agentContainer) await this.docker.connectNetwork(dockerId, this.opts.agentContainer);
        if (epoch !== this.epoch) throw new BrokerError("all_stop was called while this network was being created.");
      } catch (e) {
        await this.removeNetworkQuietly(record);
        throw e;
      }
      this.active.set(id, record);
      return {
        network_id: id,
        agent_attached: Boolean(this.opts.agentContainer),
        ...(this.opts.agentContainer ? { note: MSG.agentAttached } : {}),
      };
    });
  }

  /**
   * Bring up the POC's egress and access networks and the filtering proxy on
   * first use, or replace a proxy that stopped. Caller holds the lock. On
   * failure, whatever this call created is removed.
   */
  private async ensureEgress(net: NetworkRecord): Promise<{ accessNetId: string }> {
    if (net.egress?.proxyId) {
      const state = await this.docker.inspectContainerState(net.egress.proxyId).catch(() => null);
      if (state?.Running) return { accessNetId: net.egress.accessNetId! };
      // The proxy exited or was removed. Replace just the container: internet-enabled containers
      // stay on the access network and find the new proxy by the same alias.
      this.event("egress_proxy_replaced", { network_id: net.id, status: state?.Status ?? "missing" });
      await this.removeContainerQuietly(net.egress.proxyId);
      net.egress.proxyId = undefined;
    }
    const image = this.opts.proxyImage;
    if (!image || !(await this.docker.imageExists(image)))
      throw new BrokerError(
        "This template needs internet access, but the broker's egress proxy image isn't available on this host. " +
          "Ask the host operator to set BROKER_PROXY_IMAGE, or use a template without internet access.",
      );
    const labels = {
      [LABEL.managed]: "true",
      [LABEL.instance]: this.opts.instance,
      [LABEL.networkId]: net.id,
    };
    const fresh = !net.egress;
    try {
      const egress = (net.egress ??= {});
      egress.netId ??= await this.docker.createNetwork(`${net.dockerName}-egress`, false, { ...labels, [LABEL.role]: "egress" }, false);
      egress.accessNetId ??= await this.docker.createNetwork(accessNetName(net), true, { ...labels, [LABEL.role]: "proxy-access" });
      await this.createProxy(net, egress, image, labels);
      return { accessNetId: egress.accessNetId };
    } catch (e) {
      if (fresh) await this.removeEgressQuietly(net);
      else if (net.egress?.proxyId) {
        await this.removeContainerQuietly(net.egress.proxyId);
        net.egress.proxyId = undefined;
      }
      throw e;
    }
  }

  private async createProxy(
    net: NetworkRecord,
    egress: NonNullable<NetworkRecord["egress"]>,
    image: string,
    labels: Record<string, string>,
  ) {
    const accessName = accessNetName(net);
    const memory = 128 * 1024 * 1024;
    const proxyId = await this.docker.createContainer(`${net.dockerName}-${PROXY_NAME}`, {
      Image: image,
      Entrypoint: ["bun", "src/egress-proxy.ts"],
      Cmd: [],
      // No Hostname: Docker publishes a container's hostname as a DNS name on every network it
      // joins, which would make "egress-proxy" resolve on the POC network too, where the agent is.
      Env: [
        `PROXY_PORT=${PROXY_PORT}`,
        `PROXY_BIND_NAME=${PROXY_NAME}`,
        `PROXY_ALLOWED_PORTS=${this.cfg.egress.allowed_ports.join(",")}`,
      ],
      Labels: { ...labels, [LABEL.role]: "proxy", [LABEL.name]: PROXY_NAME },
      HostConfig: {
        // The access network is primary, and the only one where the name "egress-proxy" resolves.
        ...hardenedHostConfig(accessName),
        ReadonlyRootfs: true,
        Tmpfs: { "/tmp": "rw,nosuid,nodev,size=16m" },
        Memory: memory,
        MemorySwap: memory,
        NanoCpus: 5e8,
        PidsLimit: 64,
      },
      NetworkingConfig: { EndpointsConfig: { [accessName]: { Aliases: [PROXY_NAME] } } },
    });
    egress.proxyId = proxyId;
    // On the POC network with no alias: it resolves and reaches siblings there but doesn't listen.
    await this.docker.connectNetwork(net.dockerId, proxyId);
    await this.docker.connectNetwork(egress.netId!, proxyId);
    await this.docker.startContainer(proxyId);
  }

  private async removeEgressQuietly(net: NetworkRecord) {
    if (!net.egress) return;
    const { proxyId, netId, accessNetId } = net.egress;
    if (proxyId) await this.removeContainerQuietly(proxyId);
    for (const id of [netId, accessNetId]) if (id) await this.removeNetworkQuietly({ dockerId: id });
    net.egress = undefined;
  }

  private resolveNetwork(networkId: string | undefined): NetworkRecord {
    if (!networkId) throw new BrokerError(MSG.noNetwork);
    if (!NETWORK_ID_RE.test(networkId)) throw new BrokerError(MSG.unknownNetwork);
    if (this.retired.has(networkId)) throw new BrokerError(MSG.retiredNetwork(networkId));
    const net = this.active.get(networkId);
    if (!net) throw new BrokerError(MSG.unknownNetwork);
    return net;
  }

  private totalContainers() {
    let n = 0;
    for (const net of this.active.values()) n += net.containers.size;
    return n;
  }

  private validateStart(net: NetworkRecord, reqs: StartRequest[]) {
    const { limits } = this.cfg;
    if (reqs.length === 0) throw new BrokerError("containers must list at least one container to start.");
    if (net.containers.size + reqs.length > limits.max_containers_per_network)
      throw new BrokerError(
        `This would put ${net.containers.size + reqs.length} containers on the network; the limit is ` +
          `${limits.max_containers_per_network}. Stop some with stop_container first.`,
      );
    if (this.totalContainers() + reqs.length > limits.max_containers_total)
      throw new BrokerError(
        `This would exceed the broker-wide limit of ${limits.max_containers_total} containers. ` +
          "Stop containers or tear down networks you no longer need.",
      );

    const seen = new Set<string>();
    for (const r of reqs) {
      if (!CONTAINER_NAME_RE.test(r.name))
        throw new BrokerError(
          `Invalid container name "${String(r.name).slice(0, 40)}": use 1-31 lowercase letters, digits or hyphens, starting with a letter. ` +
            "The name becomes the container's hostname on the network.",
        );
      if (r.name === PROXY_NAME)
        throw new BrokerError(`"${PROXY_NAME}" is reserved for the broker's egress proxy. Pick a different name.`);
      if (seen.has(r.name) || net.containers.has(r.name))
        throw new BrokerError(`Container name "${r.name}" is already used on this network. Pick a different name.`);
      seen.add(r.name);

      const t = this.template(r.template);
      if (!t)
        throw new BrokerError(
          `Unknown template "${String(r.template).slice(0, 48)}". Call list_templates to see what the host allows.`,
        );
      for (const [k, v] of Object.entries(r.env ?? {})) {
        if (!t.allow_env.includes(k))
          throw new BrokerError(
            `Template "${r.template}" doesn't allow setting env var ${k.slice(0, 64)}. ` +
              `Settable keys: ${t.allow_env.length ? t.allow_env.join(", ") : "(none)"}.`,
          );
        if (typeof v !== "string" || v.length > MAX_ENV_VALUE || v.includes("\0"))
          throw new BrokerError(`Env var ${k} must be a string under ${MAX_ENV_VALUE} characters.`);
      }
      if (r.args !== undefined) {
        if (!t.allow_args) throw new BrokerError(`Template "${r.template}" doesn't accept args; omit them.`);
        if (r.args.length > MAX_ARGS || r.args.some((a) => a.length > MAX_ARG_LEN || a.includes("\0")))
          throw new BrokerError(`args may have at most ${MAX_ARGS} entries of up to ${MAX_ARG_LEN} characters.`);
      }
    }
  }

  /** Validate a container's file entries and load their bytes. Records which uploads it uses. */
  private resolveFiles(r: StartRequest, usedUploads: Set<string>): ResolvedFile[] {
    if (!r.files?.length) return [];
    const t = this.template(r.template)!;
    if (!t.files)
      throw new BrokerError(`Template "${r.template}" doesn't accept files. Check accepts_files in list_templates.`);
    if (r.files.length > t.files.max_files)
      throw new BrokerError(`Template "${r.template}" accepts at most ${t.files.max_files} files per container.`);

    const out: ResolvedFile[] = [];
    const names = new Set<string>();
    let total = 0;
    for (const f of r.files) {
      if (!FILE_NAME_RE.test(f.name) || f.name.includes(".."))
        throw new BrokerError(
          `Invalid file name "${String(f.name).slice(0, 60)}": use a plain name (letters, digits, ".", "_", "-"; no slashes), up to 100 characters.`,
        );
      if (names.has(f.name)) throw new BrokerError(`File name "${f.name}" is used twice for container "${r.name}".`);
      names.add(f.name);
      if ((f.file_id === undefined) === (f.content === undefined))
        throw new BrokerError(`File "${f.name}" needs exactly one of file_id (from an upload) or content (inline text).`);

      let data: Uint8Array;
      if (f.file_id !== undefined) {
        const up = this.opts.uploads?.get(f.file_id);
        if (!up)
          throw new BrokerError(
            `Unknown or expired file_id for "${f.name}". Upload the file again (POST it to the broker's /files endpoint) and use the new file_id. ` +
              "Each upload works for one successful start_containers call.",
          );
        usedUploads.add(up.id);
        data = up.data;
      } else {
        data = new TextEncoder().encode(f.content!);
        if (data.length > MAX_INLINE_FILE)
          throw new BrokerError(
            `Inline content for "${f.name}" is over ${MAX_INLINE_FILE} bytes. Upload it to the broker's /files endpoint and pass the file_id instead.`,
          );
      }
      total += data.length;
      out.push({ name: f.name, data });
    }
    if (total > t.files.max_bytes)
      throw new BrokerError(`Files for "${r.name}" total ${total} bytes; template "${r.template}" allows ${t.files.max_bytes}.`);
    return out;
  }

  buildCreateBody(net: NetworkRecord, r: StartRequest, t: Template, imageRef: string): ContainerCreateBody {
    const { limits } = this.cfg;
    const memoryBytes = Math.min(t.memory_mb ?? limits.max_memory_mb, limits.max_memory_mb) * 1024 * 1024;
    const cpus = Math.min(t.cpus ?? limits.max_cpus, limits.max_cpus);
    const proxyEnv = t.internet
      ? {
          HTTP_PROXY: PROXY_URL,
          HTTPS_PROXY: PROXY_URL,
          http_proxy: PROXY_URL,
          https_proxy: PROXY_URL,
          NO_PROXY: "localhost,127.0.0.1",
          no_proxy: "localhost,127.0.0.1",
        }
      : {};
    const env = { ...proxyEnv, ...t.env, ...(r.env ?? {}) };
    const cmd = r.args ?? t.command;
    return {
      Image: imageRef,
      Hostname: r.name,
      ...(t.user ? { User: t.user } : {}),
      Env: Object.entries(env).map(([k, v]) => `${k}=${v}`),
      ...(cmd ? { Cmd: cmd } : {}),
      Labels: {
        [LABEL.managed]: "true",
        [LABEL.instance]: this.opts.instance,
        [LABEL.networkId]: net.id,
        [LABEL.name]: r.name,
        [LABEL.template]: r.template,
      },
      HostConfig: {
        ...hardenedHostConfig(net.dockerName),
        CapAdd: t.cap_add,
        ReadonlyRootfs: t.read_only,
        Tmpfs: Object.fromEntries(t.tmpfs.map((p) => [p, "rw,nosuid,nodev,size=256m"])),
        Memory: memoryBytes,
        MemorySwap: memoryBytes,
        NanoCpus: Math.round(cpus * 1e9),
        PidsLimit: limits.pids_limit,
      },
      NetworkingConfig: {
        EndpointsConfig: { [net.dockerName]: { Aliases: [r.name] } },
      },
    };
  }

  /**
   * Create, fill and start one container. The record is pushed onto `started`
   * as soon as Docker creates it, so the caller can roll it back on any later failure.
   */
  private async startOne(net: NetworkRecord, r: StartRequest, files: ResolvedFile[], started: ContainerRecord[]) {
    const t = this.template(r.template)!;
    const imageRef = await this.ensureImage(t);
    const egress = t.internet ? await this.ensureEgress(net) : undefined;
    const dockerName = `${net.dockerName}-${r.name}`;
    const dockerId = await this.docker.createContainer(dockerName, this.buildCreateBody(net, r, t, imageRef));
    started.push({ name: r.name, template: r.template, dockerId, dockerName, createdAt: new Date().toISOString() });
    if (net.retired) throw new BrokerError(MSG.retiredNetwork(net.id));
    // Only internet-enabled containers join the access network, which is where the proxy listens.
    if (egress) await this.docker.connectNetwork(egress.accessNetId, dockerId);

    if (files.length) {
      // Extract at "/" with full relative paths so Docker creates files.dir if the image lacks it.
      const dir = t.files!.dir.slice(1);
      await this.docker.putArchive(dockerId, "/", tar(files.map((f) => ({ path: `${dir}/${f.name}`, data: f.data }))));
      this.event("files_copied", {
        network_id: net.id,
        container: r.name,
        files: files.map((f) => ({ name: f.name, bytes: f.data.length, sha256: createHash("sha256").update(f.data).digest("hex") })),
      });
    }
    await this.docker.startContainer(dockerId);
    if (net.retired) throw new BrokerError(MSG.retiredNetwork(net.id));
  }

  async startContainers(networkId: string | undefined, reqs: StartRequest[]) {
    // Check the network outside the lock too, so a missing/retired ID fails fast with its instruction.
    this.resolveNetwork(networkId);
    return this.exclusive(async () => {
      const net = this.resolveNetwork(networkId);
      this.validateStart(net, reqs);
      const usedUploads = new Set<string>();
      const files = reqs.map((r) => this.resolveFiles(r, usedUploads));

      const started: ContainerRecord[] = [];
      try {
        for (const [i, r] of reqs.entries()) await this.startOne(net, r, files[i]!, started);
      } catch (e) {
        await Promise.all(started.map((c) => this.removeContainerQuietly(c.dockerId)));
        // all_stop may have swept before this call created the egress proxy.
        if (net.retired) await this.removeEgressQuietly(net);
        if (e instanceof BrokerError) throw e;
        const msg = e instanceof DockerError ? e.message : String(e);
        throw new BrokerError(
          `Starting containers failed, and the ones this call had already created were removed. Docker said: ${msg}`,
        );
      }
      for (const c of started) net.containers.set(c.name, c);
      // Uploads are single-use; on failure they're kept so the agent can retry.
      this.opts.uploads?.delete(usedUploads);
      const addrs = started.flatMap((c) => this.template(c.template)!.ports.map((p) => `${c.name}:${p}`));
      const addrText = addrs.length ? addrs.join(", ") : "the container names";
      return {
        next: this.opts.agentContainer ? MSG.reachFromAgent(addrText) : MSG.reachEachOther(addrText),
        network_id: net.id,
        started: started.map((c, i) => {
          const t = this.template(c.template)!;
          return {
            name: c.name,
            template: c.template,
            hostname: c.name,
            ports: t.ports,
            addresses: t.ports.map((p) => `${c.name}:${p}`),
            internet: t.internet,
            ...(files[i]!.length ? { files: files[i]!.map((f) => `${t.files!.dir}/${f.name}`) } : {}),
          };
        }),
      };
    });
  }

  async listContainers(networkId?: string) {
    const nets = networkId ? [this.resolveNetwork(networkId)] : [...this.active.values()];
    return {
      networks: await Promise.all(
        nets.map(async (net) => ({
          network_id: net.id,
          purpose: net.purpose,
          created_at: net.createdAt,
          egress_proxy: net.egress?.proxyId
            ? ((await this.docker.inspectContainerState(net.egress.proxyId).catch(() => null))?.Status ?? "missing")
            : "none",
          containers: await Promise.all(
            [...net.containers.values()].map(async (c) => {
              const s = await this.docker.inspectContainerState(c.dockerId).catch(() => null);
              return {
                name: c.name,
                template: c.template,
                status: s?.Status ?? "missing",
                exit_code: s && !s.Running ? s.ExitCode : undefined,
                health: s?.Health?.Status,
                ports: this.template(c.template)?.ports ?? [],
                internet: this.template(c.template)?.internet ?? false,
              };
            }),
          ),
        })),
      ),
    };
  }

  async getLogs(networkId: string, name: string, tail?: number) {
    const net = this.resolveNetwork(networkId);
    const c = net.containers.get(name);
    if (!c) throw new BrokerError(`No container named "${String(name).slice(0, 40)}" on this network. Call list_containers.`);
    const lines = Math.min(Math.max(1, tail ?? 100), this.cfg.limits.log_tail_max_lines);
    const { text, truncated } = tailBytes(await this.docker.containerLogs(c.dockerId, lines), MAX_LOG_BYTES);
    return { name, lines_requested: lines, truncated, logs: text };
  }

  stopContainer(networkId: string, name: string) {
    return this.exclusive(async () => {
      const net = this.resolveNetwork(networkId);
      const c = net.containers.get(name);
      if (!c) throw new BrokerError(`No container named "${String(name).slice(0, 40)}" on this network. Call list_containers.`);
      await this.docker.stopContainer(c.dockerId, 5).catch(() => {});
      await this.docker.removeContainer(c.dockerId);
      net.containers.delete(name);
      return { network_id: net.id, stopped: name };
    });
  }

  teardownNetwork(networkId: string) {
    return this.exclusive(async () => {
      const net = this.resolveNetwork(networkId);
      net.retired = true;
      this.active.delete(net.id);
      this.retired.add(net.id);
      const names = [...net.containers.keys()];
      await Promise.all(
        [...net.containers.values()].map(async (c) => {
          await this.docker.stopContainer(c.dockerId, 5).catch(() => {});
          await this.removeContainerQuietly(c.dockerId);
        }),
      );
      // Catch anything created for this network that isn't in our map (e.g. a failed rollback).
      const stray = await this.docker
        .listContainers([this.instanceLabel(), `${LABEL.networkId}=${net.id}`])
        .catch(() => []);
      await Promise.all(stray.map((c) => this.removeContainerQuietly(c.Id)));
      await this.removeEgressQuietly(net);
      await this.removeNetworkQuietly(net);
      return { network_id: net.id, removed_containers: names, network_id_retired: true };
    });
  }

  /**
   * Emergency stop: kill and remove every container and network this broker
   * instance created and retire every network ID. Doesn't wait for the
   * operation lock, so it can't be held up by a slow image pull; in-flight
   * starts notice the retirement and clean up after themselves.
   */
  async allStop() {
    this.epoch++;
    const uploadsDiscarded = this.opts.uploads?.clear() ?? 0;
    const nets = [...this.active.values()];
    for (const net of nets) {
      net.retired = true;
      this.retired.add(net.id);
    }
    this.active.clear();

    const containers = await this.docker.listContainers([this.instanceLabel()]).catch((e) => {
      this.event("all_stop_list_failed", { error: (e as Error).message });
      return [];
    });
    const ids = new Set([...containers.map((c) => c.Id), ...nets.flatMap((n) => [...n.containers.values()].map((c) => c.dockerId))]);
    await Promise.all([...ids].map((id) => this.removeContainerQuietly(id)));

    const dockerNets = await this.docker.listNetworks([this.instanceLabel()]).catch(() => []);
    const netIds = new Set([
      ...dockerNets.map((n) => n.Id),
      ...nets.flatMap((n) => [n.dockerId, n.egress?.netId, n.egress?.accessNetId].filter((id): id is string => Boolean(id))),
    ]);
    await Promise.all(
      [...netIds].map(async (id) => {
        if (this.opts.agentContainer) await this.docker.disconnectNetwork(id, this.opts.agentContainer).catch(() => {});
        await this.docker.removeNetwork(id).catch((e) => this.event("cleanup_failed", { network: id, error: e.message }));
      }),
    );
    return {
      containers_removed: ids.size,
      networks_removed: netIds.size,
      retired_network_ids: nets.map((n) => n.id),
      uploads_discarded: uploadsDiscarded,
      note:
        "All broker containers, networks and pending uploads are gone. Retired network IDs can't be reused; " +
        "call create_network to start again.",
    };
  }

  private async removeContainerQuietly(id: string) {
    await this.docker.removeContainer(id).catch((e) => this.event("cleanup_failed", { container: id, error: e.message }));
  }

  private async removeNetworkQuietly(net: Pick<NetworkRecord, "dockerId">) {
    if (this.opts.agentContainer) await this.docker.disconnectNetwork(net.dockerId, this.opts.agentContainer).catch(() => {});
    await this.docker
      .removeNetwork(net.dockerId)
      .catch((e) => this.event("cleanup_failed", { network: net.dockerId, error: e.message }));
  }
}
