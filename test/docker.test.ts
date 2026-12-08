import { describe, expect, test } from "bun:test";
import { demuxLogs } from "../src/docker.ts";

function frame(stream: number, payload: Uint8Array) {
  const h = new Uint8Array(8);
  h[0] = stream;
  new DataView(h.buffer).setUint32(4, payload.length);
  return Buffer.concat([h, payload]);
}

describe("demuxLogs", () => {
  test("joins frames in order", () => {
    const enc = new TextEncoder();
    expect(demuxLogs(Buffer.concat([frame(1, enc.encode("out\n")), frame(2, enc.encode("err\n"))]))).toBe("out\nerr\n");
  });

  test("keeps a multi-byte character that spans two frames", () => {
    const euro = new TextEncoder().encode("€"); // 3 bytes
    const buf = Buffer.concat([frame(1, euro.subarray(0, 1)), frame(1, euro.subarray(1))]);
    expect(demuxLogs(buf)).toBe("€");
  });

  test("falls back to plain text for non-multiplexed output", () => {
    expect(demuxLogs(new TextEncoder().encode("plain text output"))).toBe("plain text output");
  });
});
