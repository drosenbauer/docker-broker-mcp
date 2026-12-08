import type { ContainerCreateBody, ContainerExposure, ContainerState, ContainerSummary, DockerApi, NetworkSummary } from "../src/docker.ts";
import { DockerError } from "../src/docker.ts";

interface FakeContainer {
  id: string;
  name: string;
  body: ContainerCreateBody;
  running: boolean;
}

/** In-memory stand-in for the Engine API, recording every call. */
export class FakeDocker implements DockerApi {
  calls: string[] = [];
  images = new Set<string>();
  networks = new Map<
    string,
    { id: string; name: string; internal: boolean; icc: boolean; labels: Record<string, string>; members: Set<string> }
  >();
  containers = new Map<string, FakeContainer>();
  failStartFor?: string;
  private seq = 0;
  /** Resolve to let a pending pull finish (used to test all_stop racing a start). */
  pullGate?: Promise<void>;

  private nextId(prefix: string) {
    return `${prefix}${(++this.seq).toString().padStart(4, "0")}`;
  }

  private matches(labels: Record<string, string>, filters: string[]) {
    return filters.every((f) => {
      const [k, v] = f.split("=");
      return labels[k!] === v;
    });
  }

  async ping() {}
  async imageExists(ref: string) {
    return this.images.has(ref);
  }
  async pullImage(ref: string) {
    this.calls.push(`pull ${ref}`);
    if (this.pullGate) await this.pullGate;
    this.images.add(ref);
  }
  async createNetwork(name: string, internal: boolean, labels: Record<string, string>, icc = true) {
    const id = this.nextId("netdocker");
    this.networks.set(id, { id, name, internal, icc, labels, members: new Set() });
    this.calls.push(`createNetwork ${name}`);
    return id;
  }
  async removeNetwork(id: string) {
    this.calls.push(`removeNetwork ${id}`);
    this.networks.delete(id);
  }
  /** Aliases each container was given on each network, keyed `${networkId} ${container}`. */
  aliases = new Map<string, string[]>();
  async connectNetwork(networkId: string, container: string, aliases?: string[]) {
    this.networks.get(networkId)?.members.add(container);
    if (aliases) this.aliases.set(`${networkId} ${container}`, aliases);
  }
  async networkIsInternal(id: string) {
    const n = this.networks.get(id) ?? [...this.networks.values()].find((x) => x.name === id);
    return n ? n.internal : null;
  }
  /** Containers outside the broker's own bookkeeping, for the startup exposure check. */
  exposure = new Map<string, ContainerExposure>();
  async inspectContainerExposure(id: string) {
    return this.exposure.get(id) ?? null;
  }
  async disconnectNetwork(networkId: string, container: string) {
    this.networks.get(networkId)?.members.delete(container);
  }
  async listNetworks(filters: string[]): Promise<NetworkSummary[]> {
    return [...this.networks.values()]
      .filter((n) => this.matches(n.labels, filters))
      .map((n) => ({ Id: n.id, Name: n.name, Labels: n.labels }));
  }
  async createContainer(name: string, body: ContainerCreateBody) {
    if ([...this.containers.values()].some((c) => c.name === name)) throw new DockerError("name in use", 409);
    const id = this.nextId("ctr");
    this.containers.set(id, { id, name, body, running: false });
    const mode = body.HostConfig.NetworkMode as string | undefined;
    const primary = [...this.networks.values()].find((n) => n.name === mode);
    primary?.members.add(id);
    this.calls.push(`createContainer ${name}`);
    return id;
  }
  archives: { id: string; path: string; archive: Uint8Array }[] = [];
  async putArchive(id: string, path: string, archive: Uint8Array) {
    this.archives.push({ id, path, archive });
  }
  async startContainer(id: string) {
    const c = this.containers.get(id)!;
    if (this.failStartFor && c.name.endsWith(this.failStartFor)) throw new DockerError("boom", 500);
    c.running = true;
  }
  async stopContainer(id: string) {
    const c = this.containers.get(id);
    if (c) c.running = false;
  }
  async removeContainer(id: string) {
    this.calls.push(`removeContainer ${id}`);
    this.containers.delete(id);
    for (const n of this.networks.values()) n.members.delete(id);
  }
  async inspectContainerState(id: string): Promise<ContainerState | null> {
    const c = this.containers.get(id);
    if (!c) return null;
    return { Status: c.running ? "running" : "exited", Running: c.running, ExitCode: 0 };
  }
  async containerLogs() {
    return "line1\nline2\n";
  }
  async listContainers(filters: string[]): Promise<ContainerSummary[]> {
    return [...this.containers.values()]
      .filter((c) => this.matches(c.body.Labels ?? {}, filters))
      .map((c) => ({ Id: c.id, Names: [`/${c.name}`], Labels: c.body.Labels ?? {}, State: c.running ? "running" : "exited" }));
  }
}
