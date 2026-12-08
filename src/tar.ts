/**
 * Minimal ustar writer for the Engine's PUT /containers/{id}/archive.
 * Regular files only; callers validate paths, so every path here is plain
 * ASCII with no "..", no leading slash, and a directory part of at most 155
 * characters and a file name of at most 100.
 */

export interface TarEntry {
  /** Relative path inside the archive, e.g. "docker-entrypoint-initdb.d/01-init.sql". */
  path: string;
  data: Uint8Array;
  mode?: number;
  uid?: number;
  gid?: number;
  mtime?: number;
}

const BLOCK = 512;
const enc = new TextEncoder();

function writeString(buf: Uint8Array, offset: number, len: number, s: string) {
  const b = enc.encode(s);
  if (b.length > len) throw new Error(`tar field too long: ${s}`);
  buf.set(b, offset);
}

function writeOctal(buf: Uint8Array, offset: number, len: number, n: number) {
  writeString(buf, offset, len, n.toString(8).padStart(len - 1, "0") + "\0");
}

function header(e: TarEntry): Uint8Array {
  if (e.path.startsWith("/") || e.path.split("/").includes("..") || !/^[\x21-\x7e]+$/.test(e.path))
    throw new Error(`unsafe tar path: ${e.path}`);
  const slash = e.path.lastIndexOf("/");
  const prefix = slash === -1 ? "" : e.path.slice(0, slash);
  const name = slash === -1 ? e.path : e.path.slice(slash + 1);
  if (name.length > 100 || prefix.length > 155) throw new Error(`tar path too long: ${e.path}`);

  const h = new Uint8Array(BLOCK);
  writeString(h, 0, 100, name);
  writeOctal(h, 100, 8, e.mode ?? 0o644);
  writeOctal(h, 108, 8, e.uid ?? 0);
  writeOctal(h, 116, 8, e.gid ?? 0);
  writeOctal(h, 124, 12, e.data.length);
  writeOctal(h, 136, 12, e.mtime ?? Math.floor(Date.now() / 1000));
  h.fill(0x20, 148, 156); // checksum placeholder: spaces
  h[156] = 0x30; // typeflag '0': regular file
  writeString(h, 257, 6, "ustar\0");
  writeString(h, 263, 2, "00");
  writeString(h, 345, 155, prefix);
  let sum = 0;
  for (const b of h) sum += b;
  writeString(h, 148, 8, sum.toString(8).padStart(6, "0") + "\0 ");
  return h;
}

export function tar(entries: TarEntry[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const e of entries) {
    parts.push(header(e), e.data);
    const pad = (BLOCK - (e.data.length % BLOCK)) % BLOCK;
    if (pad) parts.push(new Uint8Array(pad));
  }
  parts.push(new Uint8Array(BLOCK * 2));
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
