/**
 * Minimal Docker Engine API client over the unix socket.
 *
 * This is deliberately not a general client: it exposes only the calls the
 * broker needs, so the set of Engine endpoints this process can ever hit is
 * the list of methods below. No exec, build, volume, plugin, swarm or
 * system endpoints exist here.
 */

export interface ContainerCreateBody {
  Image: string;
  /** Only set for the broker's own egress proxy; templates can't override the entrypoint. */
  Entrypoint?: string[];
  Hostname?: string;
  User?: string;
  Env?: string[];
  Cmd?: string[];
  Labels?: Record<string, string>;
  HostConfig: Record<string, unknown>;
  NetworkingConfig?: Record<string, unknown>;
}

export interface ContainerSummary {
  Id: string;
  Names: string[];
  Labels: Record<string, string>;
  State: string;
}

export interface NetworkSummary {
  Id: string;
  Name: string;
  Labels: Record<string, string>;
}

/** What the broker checks about its own container before listening beyond loopback. */
export interface ContainerExposure {
  NetworkMode: string;
  PublishAllPorts: boolean;
  /** Published ports, from HostConfig.PortBindings. */
  PortBindings: Record<string, unknown>;
  /** Network IDs the container is attached to. */
  NetworkIds: string[];
}

export interface ContainerState {
  Status: string;
  Running: boolean;
  ExitCode: number;
  Health?: { Status: string };
}

/** The subset of the Engine API the broker uses. Tests substitute a fake. */
export interface DockerApi {
  ping(): Promise<void>;
  imageExists(ref: string): Promise<boolean>;
  pullImage(ref: string): Promise<void>;
  /**
   * `icc: false` blocks container-to-container traffic on this network.
   * Internal networks also get no gateway address on the host side (see createNetwork).
   */
  createNetwork(name: string, internal: boolean, labels: Record<string, string>, icc?: boolean): Promise<string>;
  removeNetwork(id: string): Promise<void>;
  connectNetwork(networkId: string, container: string, aliases?: string[]): Promise<void>;
  /** Whether a network is Docker-internal; null if it doesn't exist. */
  networkIsInternal(id: string): Promise<boolean | null>;
  /** Port publishing and networks of a container; null if it doesn't exist. */
  inspectContainerExposure(id: string): Promise<ContainerExposure | null>;
  disconnectNetwork(networkId: string, container: string): Promise<void>;
  listNetworks(labelFilters: string[]): Promise<NetworkSummary[]>;
  createContainer(name: string, body: ContainerCreateBody): Promise<string>;
  /** Extract a tar archive into a (created, not yet started) container at `path`. */
  putArchive(id: string, path: string, archive: Uint8Array): Promise<void>;
  startContainer(id: string): Promise<void>;
  stopContainer(id: string, timeoutSec: number): Promise<void>;
  removeContainer(id: string): Promise<void>;
  inspectContainerState(id: string): Promise<ContainerState | null>;
  containerLogs(id: string, tail: number): Promise<string>;
  listContainers(labelFilters: string[]): Promise<ContainerSummary[]>;
}

export class DockerError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export class DockerClient implements DockerApi {
  constructor(
    private readonly socketPath = "/var/run/docker.sock",
    private readonly apiVersion = "1.44",
  ) {}

  private async request(
    method: string,
    path: string,
    opts: { query?: Record<string, string>; body?: unknown; tar?: Uint8Array } = {},
  ) {
    const qs = opts.query ? `?${new URLSearchParams(opts.query)}` : "";
    const headers = opts.tar
      ? { "content-type": "application/x-tar" }
      : opts.body !== undefined
        ? { "content-type": "application/json" }
        : undefined;
    const res = await fetch(`http://docker/v${this.apiVersion}${path}${qs}`, {
      method,
      unix: this.socketPath,
      headers,
      body: opts.tar ?? (opts.body !== undefined ? JSON.stringify(opts.body) : undefined),
    } as RequestInit);
    return res;
  }

  private async expectOk(res: Response, what: string, okStatuses: number[] = []) {
    if (res.ok || okStatuses.includes(res.status)) return;
    let msg = await res.text();
    try {
      msg = JSON.parse(msg).message ?? msg;
    } catch {}
    throw new DockerError(`${what}: ${msg.trim()}`, res.status);
  }

  async ping() {
    const res = await this.request("GET", "/_ping");
    await this.expectOk(res, "docker ping");
  }

  async imageExists(ref: string) {
    const res = await this.request("GET", `/images/${encodeURIComponent(ref)}/json`);
    if (res.status === 404) return false;
    await this.expectOk(res, `inspect image ${ref}`);
    await res.body?.cancel();
    return true;
  }

  async pullImage(ref: string) {
    const res = await this.request("POST", "/images/create", { query: { fromImage: ref } });
    await this.expectOk(res, `pull ${ref}`);
    // The body is a stream of JSON progress lines; errors arrive in-band.
    const text = await res.text();
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      try {
        const msg = JSON.parse(line);
        if (msg.error) throw new DockerError(`pull ${ref}: ${msg.error}`, 500);
      } catch (e) {
        if (e instanceof DockerError) throw e;
      }
    }
  }

  async createNetwork(name: string, internal: boolean, labels: Record<string, string>, icc = true) {
    const res = await this.request("POST", "/networks/create", {
      body: {
        Name: name,
        Driver: "bridge",
        Internal: internal,
        Attachable: false,
        EnableIPv6: false,
        Labels: labels,
        Options: {
          "com.docker.network.bridge.enable_icc": String(icc),
          // Without this, the host side of an internal bridge still gets the gateway address, and
          // containers on the network can reach every port the host publishes on 0.0.0.0 through it
          // (other containers' `-p` ports, and on Linux the host's own services). With no address on
          // the bridge there's nothing to connect to; containers still reach each other by name.
          ...(internal ? { "com.docker.network.bridge.inhibit_ipv4": "true" } : {}),
        },
      },
    });
    await this.expectOk(res, `create network ${name}`);
    return ((await res.json()) as { Id: string }).Id;
  }

  async removeNetwork(id: string) {
    const res = await this.request("DELETE", `/networks/${encodeURIComponent(id)}`);
    await this.expectOk(res, `remove network ${id}`, [404]);
  }

  async connectNetwork(networkId: string, container: string, aliases?: string[]) {
    const res = await this.request("POST", `/networks/${encodeURIComponent(networkId)}/connect`, {
      body: { Container: container, ...(aliases ? { EndpointConfig: { Aliases: aliases } } : {}) },
    });
    await this.expectOk(res, `connect ${container} to network`);
  }

  async networkIsInternal(id: string) {
    const res = await this.request("GET", `/networks/${encodeURIComponent(id)}`);
    if (res.status === 404) return null;
    await this.expectOk(res, "inspect network");
    return Boolean(((await res.json()) as { Internal?: boolean }).Internal);
  }

  async inspectContainerExposure(id: string) {
    const res = await this.request("GET", `/containers/${encodeURIComponent(id)}/json`);
    if (res.status === 404) return null;
    await this.expectOk(res, "inspect container");
    const c = (await res.json()) as {
      HostConfig?: { NetworkMode?: string; PublishAllPorts?: boolean; PortBindings?: Record<string, unknown> | null };
      NetworkSettings?: { Networks?: Record<string, { NetworkID?: string }> | null };
    };
    return {
      NetworkMode: c.HostConfig?.NetworkMode ?? "",
      PublishAllPorts: Boolean(c.HostConfig?.PublishAllPorts),
      PortBindings: c.HostConfig?.PortBindings ?? {},
      NetworkIds: Object.values(c.NetworkSettings?.Networks ?? {}).map((n) => n.NetworkID ?? ""),
    };
  }

  async disconnectNetwork(networkId: string, container: string) {
    const res = await this.request("POST", `/networks/${encodeURIComponent(networkId)}/disconnect`, {
      body: { Container: container, Force: true },
    });
    await this.expectOk(res, `disconnect ${container} from network`, [404]);
  }

  async listNetworks(labelFilters: string[]) {
    const res = await this.request("GET", "/networks", {
      query: { filters: JSON.stringify({ label: labelFilters }) },
    });
    await this.expectOk(res, "list networks");
    return (await res.json()) as NetworkSummary[];
  }

  async createContainer(name: string, body: ContainerCreateBody) {
    const res = await this.request("POST", "/containers/create", { query: { name }, body });
    await this.expectOk(res, `create container ${name}`);
    return ((await res.json()) as { Id: string }).Id;
  }

  async putArchive(id: string, path: string, archive: Uint8Array) {
    const res = await this.request("PUT", `/containers/${encodeURIComponent(id)}/archive`, {
      query: { path, noOverwriteDirNonDir: "true" },
      tar: archive,
    });
    await this.expectOk(res, "copy files into container");
  }

  async startContainer(id: string) {
    const res = await this.request("POST", `/containers/${encodeURIComponent(id)}/start`);
    await this.expectOk(res, `start container`, [304]);
  }

  async stopContainer(id: string, timeoutSec: number) {
    const res = await this.request("POST", `/containers/${encodeURIComponent(id)}/stop`, {
      query: { t: String(timeoutSec) },
    });
    await this.expectOk(res, `stop container`, [304, 404]);
  }

  async removeContainer(id: string) {
    const res = await this.request("DELETE", `/containers/${encodeURIComponent(id)}`, {
      query: { force: "true", v: "true" },
    });
    await this.expectOk(res, `remove container`, [404]);
  }

  async inspectContainerState(id: string) {
    const res = await this.request("GET", `/containers/${encodeURIComponent(id)}/json`);
    if (res.status === 404) return null;
    await this.expectOk(res, "inspect container");
    return ((await res.json()) as { State: ContainerState }).State;
  }

  async containerLogs(id: string, tail: number) {
    const res = await this.request("GET", `/containers/${encodeURIComponent(id)}/logs`, {
      query: { stdout: "true", stderr: "true", tail: String(tail), timestamps: "false" },
    });
    await this.expectOk(res, "container logs");
    return demuxLogs(new Uint8Array(await res.arrayBuffer()));
  }

  async listContainers(labelFilters: string[]) {
    const res = await this.request("GET", "/containers/json", {
      query: { all: "true", filters: JSON.stringify({ label: labelFilters }) },
    });
    await this.expectOk(res, "list containers");
    return (await res.json()) as ContainerSummary[];
  }
}

/**
 * Non-TTY container logs are multiplexed: each frame is an 8-byte header
 * (stream type, 3 zero bytes, big-endian uint32 length) then the payload.
 * Falls back to plain text when the header doesn't look like a frame.
 */
export function demuxLogs(buf: Uint8Array): string {
  const payloads: Uint8Array[] = [];
  let i = 0;
  while (i + 8 <= buf.length) {
    const stream = buf[i]!;
    if (stream > 2 || buf[i + 1] !== 0 || buf[i + 2] !== 0 || buf[i + 3] !== 0) {
      return new TextDecoder().decode(buf);
    }
    const len = new DataView(buf.buffer, buf.byteOffset + i + 4, 4).getUint32(0);
    payloads.push(buf.subarray(i + 8, i + 8 + len));
    i += 8 + len;
  }
  if (i < buf.length) payloads.push(buf.subarray(i));
  // Decode once at the end, so a character split across two frames comes out whole.
  return new TextDecoder().decode(Buffer.concat(payloads));
}
