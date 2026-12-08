import { z } from "zod";

/**
 * Capabilities a template may add back after the broker drops ALL.
 * These are the ones stock database/web images need to switch users and
 * fix file ownership at startup. Anything that touches the kernel, network
 * stack or other processes (SYS_ADMIN, NET_ADMIN, SYS_PTRACE, ...) is refused
 * at config load, even though the config is host-controlled.
 */
export const ALLOWED_CAP_ADD = [
  "CHOWN",
  "DAC_OVERRIDE",
  "FOWNER",
  "FSETID",
  "KILL",
  "SETGID",
  "SETUID",
  "NET_BIND_SERVICE",
] as const;

const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export const TEMPLATE_NAME = /^[a-z][a-z0-9_-]{0,47}$/;

const templateSchema = z
  .object({
    description: z.string().max(500).default(""),
    image: z.string().min(1).max(512),
    /** Fixed environment. The agent can't remove or change these unless listed in allow_env. */
    env: z.record(z.string().regex(ENV_KEY), z.string().max(4096)).default({}),
    /** Env keys the agent may set or override per container. */
    allow_env: z.array(z.string().regex(ENV_KEY)).default([]),
    /** Fixed command (Docker Cmd). Omit to use the image default. */
    command: z.array(z.string().max(4096)).max(64).optional(),
    /** If true, the agent may replace Cmd with its own args. */
    allow_args: z.boolean().default(false),
    user: z
      .string()
      .regex(/^[a-zA-Z0-9_.-]+(:[a-zA-Z0-9_.-]+)?$/)
      .optional(),
    /** Ports the service listens on, reported to the agent. Never published to the host. */
    ports: z.array(z.number().int().min(1).max(65535)).default([]),
    cap_add: z.array(z.enum(ALLOWED_CAP_ADD)).default([]),
    memory_mb: z.number().int().min(16).optional(),
    cpus: z.number().positive().optional(),
    read_only: z.boolean().default(false),
    /**
     * If true, containers from this template get HTTP_PROXY/HTTPS_PROXY
     * pointing at the POC's filtering egress proxy, which forwards to public
     * internet addresses only. They still have no direct route out, so only
     * proxy-aware HTTP(S) traffic leaves. Default false. The agent can't change this.
     */
    internet: z.boolean().default(false),
    /**
     * Lets the agent pass files (init SQL, LDIF, config) into the container.
     * They're copied into `dir` before the container starts, so entrypoints
     * that read an init directory on first boot pick them up.
     */
    files: z
      .object({
        dir: z
          .string()
          .max(150)
          .regex(/^\/[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)*$/, "must be an absolute directory path")
          .refine((d) => !d.split("/").includes(".."), "must not contain '..'"),
        max_files: z.number().int().min(1).max(100).default(20),
        /** Total bytes across all files for one container. */
        max_bytes: z.number().int().min(1).default(5 * 1024 * 1024),
      })
      .strict()
      .optional(),
    tmpfs: z
      .array(z.string().regex(/^\/[A-Za-z0-9_./-]*$/))
      .max(16)
      .default([]),
  })
  .strict();

const configSchema = z
  .object({
    limits: z
      .object({
        max_active_networks: z.number().int().min(1).max(64).default(4),
        max_containers_per_network: z.number().int().min(1).max(64).default(8),
        max_containers_total: z.number().int().min(1).max(256).default(16),
        /** Cap applied to every container, and the default when a template gives none. */
        max_memory_mb: z.number().int().min(16).default(2048),
        max_cpus: z.number().positive().default(2),
        pids_limit: z.number().int().min(16).default(512),
        tool_calls_per_minute: z.number().int().min(1).default(60),
        log_tail_max_lines: z.number().int().min(1).max(10000).default(500),
        /** Largest single upload to /files. */
        upload_max_bytes: z
          .number()
          .int()
          .min(1)
          .max(100 * 1024 * 1024)
          .default(10 * 1024 * 1024),
        /** Total bytes held for uploads not yet used. Uploads live in the broker's memory. */
        upload_store_max_bytes: z
          .number()
          .int()
          .min(1)
          .max(256 * 1024 * 1024)
          .default(50 * 1024 * 1024),
        max_pending_uploads: z.number().int().min(1).max(1000).default(50),
        /** Unused uploads are discarded after this long. */
        upload_ttl_minutes: z.number().int().min(1).max(24 * 60).default(30),
      })
      .strict()
      .prefault({}),
    images: z
      .object({
        /** Refuse to load templates whose image isn't pinned by @sha256 digest. */
        require_digest: z.boolean().default(true),
        /** Pull every template image in the background at startup so start calls don't wait on a pull. */
        prepull: z.boolean().default(true),
      })
      .strict()
      .prefault({}),
    egress: z
      .object({
        /** Destination ports the egress proxy forwards to. */
        allowed_ports: z.array(z.number().int().min(1).max(65535)).min(1).max(32).default([80, 443]),
      })
      .strict()
      .prefault({}),
    templates: z
      .record(z.string().regex(TEMPLATE_NAME, "template names must match ^[a-z][a-z0-9_-]{0,47}$"), templateSchema)
      .refine((t) => Object.keys(t).length > 0, "at least one template is required"),
  })
  .strict();

export type Template = z.infer<typeof templateSchema>;
export type BrokerConfig = z.infer<typeof configSchema>;

export class ConfigError extends Error {}

export function parseConfig(raw: unknown): BrokerConfig {
  const result = configSchema.safeParse(raw);
  if (!result.success) {
    const lines = result.error.issues.map((i) => `  ${i.path.join(".") || "(root)"}: ${i.message}`);
    throw new ConfigError(`invalid broker config:\n${lines.join("\n")}`);
  }
  const cfg = result.data;

  const problems: string[] = [];
  for (const [name, t] of Object.entries(cfg.templates)) {
    const ref = parseImageRef(t.image);
    if (!ref) problems.push(`templates.${name}.image: not a valid image reference`);
    else if (cfg.images.require_digest && !ref.digest)
      problems.push(
        `templates.${name}.image: must be pinned by digest (name@sha256:...) while images.require_digest is true`,
      );
    if (t.memory_mb !== undefined && t.memory_mb > cfg.limits.max_memory_mb)
      problems.push(`templates.${name}.memory_mb exceeds limits.max_memory_mb (${cfg.limits.max_memory_mb})`);
    if (t.cpus !== undefined && t.cpus > cfg.limits.max_cpus)
      problems.push(`templates.${name}.cpus exceeds limits.max_cpus (${cfg.limits.max_cpus})`);
    for (const k of t.allow_env) {
      if (!ENV_KEY.test(k)) problems.push(`templates.${name}.allow_env: bad key ${k}`);
    }
    if (t.files && t.read_only)
      problems.push(`templates.${name}: files can't be copied into a read_only container; drop one of them`);
  }
  if (cfg.limits.upload_max_bytes > cfg.limits.upload_store_max_bytes)
    problems.push("limits.upload_max_bytes can't exceed limits.upload_store_max_bytes");
  if (cfg.limits.max_containers_per_network > cfg.limits.max_containers_total)
    problems.push("limits.max_containers_per_network can't exceed limits.max_containers_total");
  if (problems.length) throw new ConfigError(`invalid broker config:\n  ${problems.join("\n  ")}`);
  return cfg;
}

export async function loadConfig(path: string): Promise<BrokerConfig> {
  const text = await Bun.file(path).text();
  let raw: unknown;
  try {
    raw = path.endsWith(".json") ? JSON.parse(text) : Bun.YAML.parse(text);
  } catch (e) {
    throw new ConfigError(`can't parse ${path}: ${(e as Error).message}`);
  }
  return parseConfig(raw);
}

export interface ImageRef {
  /** Repository, e.g. "docker.io/library/postgres" or "postgres". */
  repo: string;
  tag?: string;
  digest?: string;
  /** What to pass to the Engine API: repo@digest when pinned, else repo:tag. */
  canonical: string;
}

/** Minimal Docker image reference parser. Returns null on anything odd. */
export function parseImageRef(image: string): ImageRef | null {
  if (!/^[a-z0-9][a-z0-9._/:@-]*$/i.test(image)) return null;
  let rest = image;
  let digest: string | undefined;
  const at = rest.indexOf("@");
  if (at !== -1) {
    digest = rest.slice(at + 1);
    rest = rest.slice(0, at);
    if (!/^sha256:[a-f0-9]{64}$/.test(digest)) return null;
  }
  let tag: string | undefined;
  const lastSlash = rest.lastIndexOf("/");
  const colon = rest.indexOf(":", lastSlash + 1);
  if (colon !== -1) {
    tag = rest.slice(colon + 1);
    rest = rest.slice(0, colon);
    if (!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(tag)) return null;
  }
  if (!rest || rest.includes("@") || rest.includes("..")) return null;
  const canonical = digest ? `${rest}@${digest}` : `${rest}:${tag ?? "latest"}`;
  return { repo: rest, tag, digest, canonical };
}
