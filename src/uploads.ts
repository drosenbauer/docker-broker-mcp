import { createHash, randomBytes } from "node:crypto";

/** An upload refusal with the HTTP status to answer with. The message is written for the agent. */
export class UploadError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export interface Upload {
  id: string;
  data: Uint8Array;
  sha256: string;
  expiresAt: number;
}

export interface UploadLimits {
  maxBytes: number;
  storeMaxBytes: number;
  maxPending: number;
  ttlMs: number;
}

export const FILE_ID_RE = /^file_[a-f0-9]{32}$/;

/**
 * Holds files the agent uploaded until start_containers uses them. In memory
 * only: nothing touches the broker's filesystem. Each upload is single-use,
 * expires, and is gone after all_stop.
 */
export class UploadStore {
  private readonly files = new Map<string, Upload>();

  constructor(
    readonly limits: UploadLimits,
    private readonly now = () => Date.now(),
  ) {}

  private sweep() {
    const t = this.now();
    for (const [id, f] of this.files) if (f.expiresAt <= t) this.files.delete(id);
  }

  get totalBytes() {
    let n = 0;
    for (const f of this.files.values()) n += f.data.length;
    return n;
  }

  get count() {
    this.sweep();
    return this.files.size;
  }

  put(data: Uint8Array): Upload {
    this.sweep();
    if (data.length === 0) throw new UploadError("Empty upload. Send the file's bytes as the request body.", 400);
    if (data.length > this.limits.maxBytes)
      throw new UploadError(`File is ${data.length} bytes; the limit per upload is ${this.limits.maxBytes}.`, 413);
    if (this.files.size >= this.limits.maxPending)
      throw new UploadError(
        `There are already ${this.files.size} unused uploads. Use them in start_containers or wait for them to expire.`,
        429,
      );
    if (this.totalBytes + data.length > this.limits.storeMaxBytes)
      throw new UploadError(
        "The broker's upload space is full. Use pending uploads in start_containers or wait for them to expire.",
        507,
      );
    const upload: Upload = {
      id: `file_${randomBytes(16).toString("hex")}`,
      data,
      sha256: createHash("sha256").update(data).digest("hex"),
      expiresAt: this.now() + this.limits.ttlMs,
    };
    this.files.set(upload.id, upload);
    return upload;
  }

  get(id: string): Upload | undefined {
    this.sweep();
    return FILE_ID_RE.test(id) ? this.files.get(id) : undefined;
  }

  delete(ids: Iterable<string>) {
    for (const id of ids) this.files.delete(id);
  }

  clear() {
    const n = this.files.size;
    this.files.clear();
    return n;
  }
}
