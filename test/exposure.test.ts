import { beforeEach, describe, expect, test } from "bun:test";
import { assertPrivateListener, isLoopbackHost, ownContainerId } from "../src/exposure.ts";
import { FakeDocker } from "./fake-docker.ts";

const ID = "2e11bf697575e165c9b3a04180f798a74c5dea25ea467b4c706d9821372c45e3";
const MOUNTINFO = [
  "612 600 0:52 / / ro,relatime master:1 - overlay overlay rw",
  `640 612 254:1 /docker/containers/${ID}/hostname /etc/hostname rw,relatime - ext4 /dev/vda1 rw`,
].join("\n");

let docker: FakeDocker;
let ctl: string;

beforeEach(async () => {
  docker = new FakeDocker();
  ctl = await docker.createNetwork("dbm-ctl-s", true, {});
  docker.exposure.set(ID, { NetworkMode: "dbm-ctl-s", PublishAllPorts: false, PortBindings: {}, NetworkIds: [ctl] });
});

async function refusal(host: string, mountinfo = MOUNTINFO) {
  try {
    await assertPrivateListener(docker, host, mountinfo);
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

describe("listening beyond loopback", () => {
  test("loopback is always fine, even outside a container", async () => {
    for (const h of ["127.0.0.1", "localhost", "::1", "127.0.0.2"]) expect(isLoopbackHost(h)).toBe(true);
    expect(await refusal("127.0.0.1", "")).toBeNull();
  });

  test("0.0.0.0 is fine in a container with no ports on internal networks only (the sidecar)", async () => {
    expect(await refusal("0.0.0.0")).toBeNull();
  });

  test("refused outside a container", async () => {
    expect(await refusal("0.0.0.0", "1 0 0:1 / / rw - ext4 /dev/sda1 rw")).toContain("doesn't appear to be running in a Docker container");
  });

  test("refused when the container publishes ports", async () => {
    docker.exposure.set(ID, { ...docker.exposure.get(ID)!, PortBindings: { "8765/tcp": [{ HostPort: "8765" }] } });
    expect(await refusal("0.0.0.0")).toContain("publishes ports");
    docker.exposure.set(ID, { ...docker.exposure.get(ID)!, PortBindings: {}, PublishAllPorts: true });
    expect(await refusal("0.0.0.0")).toContain("publishes ports");
  });

  test("refused on any non-internal network, including host networking", async () => {
    const bridge = await docker.createNetwork("bridge", false, {});
    docker.exposure.set(ID, { ...docker.exposure.get(ID)!, NetworkIds: [ctl, bridge] });
    expect(await refusal("0.0.0.0")).toContain("isn't internal");
    docker.exposure.set(ID, { NetworkMode: "host", PublishAllPorts: false, PortBindings: {}, NetworkIds: ["host-net-id"] });
    expect(await refusal("0.0.0.0")).toContain("isn't internal");
  });

  test("the container ID comes from mountinfo, not the settable hostname", () => {
    expect(ownContainerId(MOUNTINFO)).toBe(ID);
    expect(ownContainerId("no containers here")).toBeUndefined();
  });
});
