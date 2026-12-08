import { readFileSync } from "node:fs";
import type { DockerApi } from "./docker.ts";

export function isLoopbackHost(host: string) {
  return host === "localhost" || host === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/** This process's container ID, from the bind mounts Docker adds for /etc/hostname, /etc/hosts and resolv.conf. */
export function ownContainerId(mountinfo: string): string | undefined {
  return /\/containers\/([0-9a-f]{64})\/(?:hostname|hosts|resolv\.conf)\b/.exec(mountinfo)?.[1];
}

function readMountinfo() {
  try {
    return readFileSync("/proc/self/mountinfo", "utf8");
  } catch {
    return "";
  }
}

/**
 * The HTTP endpoint drives the Docker socket, so it may listen beyond loopback only where
 * nothing but the agent can reach it: inside a container that publishes no ports and is
 * attached only to Docker-internal networks (the sidecar's control network). Anything else,
 * such as `docker run -p 8765:8765` or a bare 0.0.0.0 bind on a laptop, is refused at startup.
 */
export async function assertPrivateListener(docker: DockerApi, host: string, mountinfo = readMountinfo()) {
  if (isLoopbackHost(host)) return;
  const refuse = (why: string) =>
    new Error(
      `BROKER_HOST=${host} would listen beyond loopback, which is only allowed inside a container that ` +
        `publishes no ports and is attached only to internal networks. ${why}. Start it with ` +
        "bin/broker-sidecar.sh, or leave BROKER_HOST unset to listen on 127.0.0.1.",
    );
  const id = ownContainerId(mountinfo);
  if (!id) throw refuse("This process doesn't appear to be running in a Docker container");
  const c = await docker.inspectContainerExposure(id);
  if (!c) throw refuse("The Docker daemon doesn't know this container");
  if (c.PublishAllPorts || Object.keys(c.PortBindings ?? {}).length > 0) throw refuse("This container publishes ports");
  if (c.NetworkIds.length === 0) throw refuse(`This container has no networks (network mode ${c.NetworkMode || "unknown"})`);
  for (const netId of c.NetworkIds) {
    if ((await docker.networkIsInternal(netId)) !== true)
      throw refuse(`It's attached to a network that isn't internal (network mode ${c.NetworkMode || "unknown"})`);
  }
}
