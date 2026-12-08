# docker-broker-mcp

An MCP server that lets an AI agent start Docker containers for proofs of concept. The agent can only start containers from templates you approve. The broker holds the Docker socket, so the agent never touches it.

I created this using Claude for security testing with [oh-my-pi](https://omp.sh/) (OMP). I was using a low-refusal version of Qwen4-35B to build POCs of security vulnerabilities that I was reporting in several products. I don't trust that model to run an OMP agent with full access to my computer, so it runs within a Docker sandbox of its own. Giving omp-sandbox access to the Docker socket is effectively the same as root on the host. Not acceptable. This MCP broker is the happy medium between the two.

## How it works

The agent asks for a network, then starts one or more containers on it by template name. Containers on the same network reach each other by name, and the agent reaches them too. When it's done, `all_stop` removes everything and retires the network IDs. Network IDs cannot be reused, so the agent is effectively at the start after that.

```
agent container ──HTTP + bearer token──▶ broker container ──docker.sock──▶ Docker
     │            (internal control net)       (allowlist, fixed run specs)
     └──── POC network net_… (internal) ────┬──────────┬──────────┐
                                            db        cache       web
```

## Tools

| Tool | What it does |
| --- | --- |
| `list_templates` | Lists the approved templates, their ports, and the env vars the agent may set. |
| `create_network` | Creates an isolated network and returns a random 128-bit `network_id` such as `net_3f9a…`. The agent's own container joins it. |
| `start_containers` | Starts 1 to 16 containers on a network, optionally with init files. Without a `network_id`, the call is refused and the error tells the agent to call `create_network` first. If any container fails, the call removes the ones it already created. Its description tells the agent to use only throwaway demo secrets and data. |
| `list_containers` | Shows status, exit code, and health for each container. |
| `get_logs` | Returns the last N lines of a container's output as plain text after a one-line header, capped by the host. |
| `stop_container` | Stops and removes one container. |
| `teardown_network` | Removes one network and all of its containers, then retires its ID. |
| `all_stop` | Kills and removes every container and network this broker created and retires every ID. It isn't rate-limited, and it doesn't wait behind a slow image pull. |

Network IDs are single-use. After `teardown_network` or `all_stop`, the ID is refused with a message telling the agent to create a new network. A restarted broker starts empty, so it doesn't recognize any old ID either.

## What the agent can and can't control

The agent chooses:

- a template
- a container name, which becomes its hostname on the network
- values for env keys the template lists in `allow_env`
- a replacement command, only if the template sets `allow_args`
- files copied into the template's `files.dir` before start, only if the template has a `files` block

The template and the broker fix everything else. Every container gets:

- all capabilities dropped (`cap_add` adds back only the few that stock images need, from a short list), plus `no-new-privileges`, with `privileged` never set
- no host port publishing, no bind mounts, no devices, and private IPC
- memory, CPU, and PID limits, with templates capped by the global limits
- only its POC network, which is a Docker `internal` network with no route to the internet or the host. That's true even for templates with internet access, which get a proxy instead (see below).
- no gateway address on that network. A plain `internal` network still gives the host side of the bridge an address, and through it containers reach every port the host publishes on all addresses: any other container started with `-p 5432:5432`, and on Linux the host's own services. The broker creates POC networks (and the sidecar its control network) with `com.docker.network.bridge.inhibit_ipv4`, so there's nothing to connect to. Containers still reach each other by name.
- IP forwarding turned off (`net.ipv4.ip_forward=0`). Docker copies the host's `1` into every container, which would let a container on two networks route packets between them for anyone who can add a route.
- labels that tie it to this broker instance, so cleanup can find it even if the broker loses track

The agent has no tool for `exec`, image builds, volumes, or anything else in the Engine API. The Docker client in [src/docker.ts](src/docker.ts) only implements the endpoints the broker uses.

`start_containers` returns each container's `name:port` addresses. The instructions tell the agent to connect to them directly from its own shell, that names only resolve once a container exists, and to retry for up to a minute while a service starts. In an early test, a model checked DNS before starting the container, wrongly decided it was cut off, and worked around it with init files and logs.

The tool descriptions and server instructions tell the agent to use only throwaway demo values made up for the POC. That rules out real passwords, API keys, tokens, certificates, customer data and production data. Whatever the agent passes is visible to code in the container and on the host. This is guidance to the model, not something the broker can check, so keep real secrets out of template `env` too.

## Passing files

Templates with a `files` block accept init files, such as SQL, LDIF or config, which are copied into `files.dir` before the container starts. Entrypoints that read an init directory on first boot pick them up. Postgres and MySQL images, for example, run `/docker-entrypoint-initdb.d`.

```yaml
templates:
  postgres:
    files:
      dir: /docker-entrypoint-initdb.d
      max_files: 20          # default
      max_bytes: 5242880     # total per container, default 5 MB
```

There are two ways in:

- **Upload, for anything over a few KB.** The agent POSTs the raw bytes to `/files` with the same bearer token it uses for MCP, and gets back a `file_id`. This keeps file contents out of the model's context:

  ```bash
  curl -sS --data-binary @seed.ldif -H "Authorization: Bearer $DOCKER_BROKER_TOKEN" http://docker-broker:8765/files
  ```

- **Inline, for small text.** `content` takes up to 64 KB of UTF-8 text directly in the tool call. In stdio mode there's no upload endpoint, so this is the only option.

Either way, the agent references the file in `start_containers`:

```json
{ "template": "postgres", "name": "db",
  "files": [{ "name": "01-schema.sql", "file_id": "file_…" }, { "name": "02-seed.sql", "content": "insert …" }] }
```

How files are handled:

- **Names** are plain file names: no slashes, no `..`, no leading dot.
- **Ownership:** files are written as root, mode 644, through the Engine's archive endpoint into the created container. There's no host mount and no `exec`.
- **Uploads** live only in the broker's memory. Each one is single-use, though a failed start keeps it so the agent can retry. Unused uploads expire after `upload_ttl_minutes`, and `all_stop` discards them all.
- **Limits:** `limits.upload_max_bytes`, `upload_store_max_bytes` and `max_pending_uploads` cap uploads. Rate limiting applies too.
- **Audit:** every upload and every copy is logged with name, size and SHA-256, never the contents.
- **What can run:** file types aren't restricted. If the image runs `*.sh` from its init directory, the agent can run scripts in that container. That's the same position as any code the agent runs in a container it owns.
- **Read-only templates** can't take files; the config is rejected.

## Internet access

Templates have no internet access unless the config sets `internet: true` on them, and the agent can't change that.

When a container from an internet template first starts in a POC, the broker brings up three things for that POC:

- an egress network with a route out
- an internal access network for the proxy and the POC's internet-enabled containers. The agent is never attached to it.
- a filtering proxy, which is the only container on the egress network. It's also on the POC network, so it can reach siblings by name, but it doesn't listen there.

```
agent ─── POC network ───┬── db
                         ├── online ─── access network ─── egress-proxy ─── egress network ─── internet
                         └── egress-proxy (not listening)
```

The proxy's code is [src/egress-proxy.ts](src/egress-proxy.ts). It runs from the broker's own image with the same hardening, so there's no extra image to trust.

The internet-enabled containers join the POC network and the access network, both internal with no gateway. They get `HTTP_PROXY` and `HTTPS_PROXY` set to `http://egress-proxy:3128`, a name that resolves only on the access network. The proxy:

- forwards plain HTTP and HTTPS `CONNECT` tunnels to public IPv4 addresses on `egress.allowed_ports` (80 and 443 by default)
- resolves each hostname itself, refuses it if any answer is off-limits, and then connects to the checked IP, so DNS can't redirect it to an internal address between the check and the connection
- refuses private, loopback, link-local (including cloud metadata), CGNAT, documentation, multicast and reserved IPv4 ranges, which covers the Docker host and other POCs
- refuses every IPv6 destination: the egress network is IPv4-only, and internal IPv6 ranges (ULA, link-local, loopback, IPv4-mapped, NAT64, 6to4, Teredo, ...) are named as such in the refusal
- allows any port to siblings on the POC and access networks, apart from the first address and the proxy itself, so proxied calls like `http://web:8080` work
- listens only on its access network address, and drops connections from any other source address, so the agent can't use it even by sending packets to that address directly
- logs each allow and deny decision to its container output

If the proxy stops, the next `start_containers` call with an internet template replaces it. Containers already running reach the new proxy under the same name.

Only proxy-aware clients get out: `pip`, `npm`, `git` over HTTPS, `curl`, `wget`, and most HTTP client libraries. A program that doesn't speak to the proxy, such as a database driver connecting to an outside host, gets no route.

That isn't a protocol filter, though. A `CONNECT` tunnel carries any bytes once it's open, so anything that can speak HTTP CONNECT (`ssh -o ProxyCommand`, `ncat --proxy`, a reverse shell) can reach any public IPv4 host on `egress.allowed_ports`. Treat an internet template as having full outbound TCP on those ports.

### Where internet traffic comes from

The proxy decides what's "public" from the address alone, and its traffic leaves through the host's own network. On a work laptop:

- **VPNs:** while you're on a company or client VPN, connections go through it. Hosts with public addresses that are only reachable over the VPN, or that are routed through it, are reachable from internet templates. Don't run internet templates while you're on a client VPN.
- **Source IP:** traffic comes from your network's egress address. Services that allowlist your office or VPN address treat it as coming from you.
- **DNS:** the proxy resolves names with the host's resolvers, including split-horizon internal DNS. Internal names that resolve to private addresses are refused, but ones that resolve to public addresses aren't, and every lookup reaches your DNS servers.

### What still lets the agent out

The agent can't use the proxy, but an internet-enabled container that runs the agent's code can be a relay: a template with `allow_args`, or `files` the image executes, or a service the agent can drive over the network, such as an app with a "fetch this URL" feature or a deploy endpoint. For security scanning and other work where the agent's own network access matters, keep `internet: true` off templates that run agent-supplied code, or accept that those POCs give the agent outbound access.

We chose a proxy over routing the container out directly because on some Docker hosts, OrbStack among them, a container with a normal route out can reach every container on the machine and the host's services. Docker's network isolation isn't enforced there.

## Security controls

These follow the MCP security best practices for an HTTP server with elevated local access.

- **Authentication:** each session gets a random bearer token of at least 32 characters, checked in constant time. A missing or wrong token gets a `401`, and the attempt is audited.
- **DNS rebinding protection:** requests are refused unless the `Host` header is on `BROKER_ALLOWED_HOSTS`. A request with any `Origin` header is also refused unless it's on `BROKER_ALLOWED_ORIGINS`, which is empty by default. Non-browser MCP clients don't send `Origin`.
- **Network exposure:** in the sidecar setup, the broker listens only on an internal Docker network that it shares with the agent container. It has no host port, and POC containers can't reach it. Anywhere else it listens on `127.0.0.1`, including in the image. Setting `BROKER_HOST` to any non-loopback address is refused at startup unless the broker finds its own container through the Docker API and confirms it publishes no ports and is attached only to internal networks. `docker run -p 8765:8765 -e BROKER_HOST=0.0.0.0 docker-broker-mcp` fails to start, and so does a 0.0.0.0 bind directly on a laptop.
- **Fail closed:**
  - an invalid config stops startup
  - an image without a digest stops startup when `require_digest` is on
  - so does a template that asks for a capability outside the allowed set or for a field the schema doesn't know (`privileged`, `volumes`, ...)
- **Input validation:** all tool input is checked against strict schemas, with length caps on names, env values, args, and request bodies: 1 MiB for MCP messages, and `upload_max_bytes` for `/files`, which also requires the token and passes the same Host and Origin checks.
- **Quotas and rate limits:** the config caps networks, containers per network, total containers, and tool calls per minute.
- **Audit trail:** every tool call, refusal, and auth failure is logged as a JSON line. Env values, args and inline file content are redacted to keys, counts and sizes. Uploads and copied files are logged by name, size and SHA-256. The trail goes to stdout (or stderr in stdio mode) and can also go to a file on a host directory the agent can't reach.
- **Pinned base image:** the image is built from `oven/bun` pinned by version and digest, so a rebuild can't pull a different base. The dependencies are pinned in `bun.lock`.
- **Broker container hardening:** non-root user (it reaches the socket through `--group-add`), read-only root filesystem, no capabilities, `no-new-privileges`, and memory, CPU, and PID limits.
- **Cleanup:** on startup and on SIGTERM, the broker removes everything carrying its instance label. `broker-sidecar.sh down` sweeps by label again afterwards.

### Limits of this design

- **The broker is the trust boundary.** Anything that can drive the broker's process or its Docker socket is root on the host. Keep the broker image and config under your control, never in a path the agent can write. For defense in depth, you can put an endpoint-filtering socket proxy between the broker and the daemon.
- **The agent can read the bearer token.** That's by design: the agent has to present it. The token keeps out other containers, other sandboxes, other local processes, and browser pages. It doesn't protect against the agent.
- **This isn't OAuth.** The static token suits a local sidecar. Don't expose the HTTP endpoint on a network other people can reach.
- **The egress proxy is the trust boundary for internet access.** It's a small amount of code that internet-enabled containers can talk to directly, and it has a route out. It runs as non-root, with a read-only filesystem and no capabilities, but a bug in it would give that container the proxy's network position.
- **Network isolation depends on the Docker host.** On OrbStack, containers on ordinary (non-internal) networks can open connections into POC networks, including other sandboxes' agent containers. The other direction is blocked: POC containers have no route out.
- **POC containers can reach the agent container** over the POC network, because the agent is attached to it. Code an internet template downloads, such as an npm install script, can connect to anything the agent container listens on. Don't run services bound to all addresses in the agent container.
- **Gateway blocking needs engine support.** `inhibit_ipv4` on internal networks was tested on Docker Engine 29.8 (OrbStack). `./scripts/e2e.sh` checks it from both a POC container and the agent. Run it on a new engine or Docker host before relying on it.
- **The agent can use up its quotas.** Within your limits, it can start as many containers as it likes. Size `limits` accordingly.
- **Images run with the privileges your template gives them.** Pin digests and only add images you'd run yourself.

## Setup

```bash
cd ~/code/docker-broker-mcp
docker build -t docker-broker-mcp .
cp config.example.yaml ~/.config/docker-broker/config.yaml   # anywhere the agent can't write
```

Edit the config to define your templates. To get a digest for an image:

```bash
docker buildx imagetools inspect redis:7-alpine --format '{{.Manifest.Digest}}'
```

### As a sidecar (recommended)

[bin/broker-sidecar.sh](bin/broker-sidecar.sh) starts a broker next to an agent container for one session.

(This is why I created this tool.)

```bash
bin/broker-sidecar.sh up my-session ~/.config/docker-broker/config.yaml my-agent-container
# prints DOCKER_BROKER_NETWORK=..., DOCKER_BROKER_URL=..., DOCKER_BROKER_TOKEN=...
```

Then:

1. Create the agent container with `DOCKER_BROKER_URL` and `DOCKER_BROKER_TOKEN` in its environment.
2. `docker network connect $DOCKER_BROKER_NETWORK my-agent-container`.
3. Start the agent container.
4. When the session ends, run:

   ```bash
   bin/broker-sidecar.sh down my-session
   ```

My fork of [omp-sandbox](https://github.com/drosenbauer/omp-sandbox) does all of this when `OMP_DOCKER_BROKER_CONFIG` is set.

Set `DOCKER_BROKER_AUDIT_DIR` to keep the audit trail as `<session>.jsonl` files on the host.

Host-side emergency stop, which removes everything every broker on this machine created and doesn't go through MCP:

```bash
bin/broker-sidecar.sh all-stop
```

### Client configuration

Use Streamable HTTP with the bearer token. Image pulls can take a while, so raise the client's request timeout.

omp (`~/.omp/agent/mcp.json`):

```json
{
  "mcpServers": {
    "docker-broker": {
      "type": "http",
      "url": "${DOCKER_BROKER_URL}",
      "headers": { "Authorization": "Bearer ${DOCKER_BROKER_TOKEN}" },
      "timeout": 600000
    }
  }
}
```

Claude Code (`.mcp.json`) uses the same shape: `"type": "http"`, `url`, and `headers` with `${VAR}` expansion.

### stdio mode

For a harness that spawns MCP servers itself and runs on a machine where it's fine for that process to use Docker:

```json
{ "command": "bun", "args": ["/path/to/docker-broker-mcp/src/index.ts", "--stdio", "--config", "/path/to/config.yaml"] }
```

stdio mode has no token: the parent process is trusted. The audit trail goes to stderr. When stdin closes, the broker runs `all_stop` and exits.

### Environment

Run `bun src/index.ts --help` for the full list. The main variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `BROKER_CONFIG` | `/etc/docker-broker/config.yaml` | Allowlist file |
| `BROKER_TOKEN` / `BROKER_TOKEN_FILE` | (none) | Required in HTTP mode |
| `BROKER_HOST`, `BROKER_PORT` | `127.0.0.1`, `8765` | Bind address. Non-loopback values are refused unless the broker's own container publishes no ports and is on internal networks only (the sidecar sets `0.0.0.0`) |
| `BROKER_ALLOWED_HOSTS` | `localhost,127.0.0.1,docker-broker` | Accepted `Host` names |
| `BROKER_INSTANCE` | random | Label scoping this broker's resources |
| `BROKER_AGENT_CONTAINER` | (none) | Container attached to each POC network |
| `BROKER_AUDIT_LOG` | (none) | Extra audit file |
| `BROKER_PROXY_IMAGE` | `docker-broker-mcp` | Image for the egress proxies (the sidecar passes the broker's own image ID) |
| `BROKER_PUBLIC_URL` | (none) | Base URL agents use to reach the broker, shown in the upload instructions (the sidecar sets `http://docker-broker:8765`) |

## Development

There's no Bun on the host? Run the tooling in a container:

```bash
docker run --rm -v "$PWD":/app -w /app oven/bun:1.4.4-debian sh -c 'bun install && bun test test/ && ./node_modules/.bin/tsc --noEmit'
```

To run the end-to-end test against the real daemon:

```bash
./scripts/e2e.sh
```

It builds the image, starts a sidecar and a stand-in agent, and runs postgres, redis, and nginx together. It then checks that:

- the services reach each other by name
- Postgres runs an uploaded and an inline init file, and a used `file_id` can't be reused
- they can't reach the broker or the internet
- neither they nor the agent can reach a port another container publishes on the host, through the POC or control network's gateway
- an internet-enabled template gets out only through the proxy, and the proxy refuses the host, metadata, loopback, other POCs and IPv6 destinations
- the agent can't resolve or use the proxy
- they carry the hardening flags, including IP forwarding turned off
- the broker refuses to start with `BROKER_HOST=0.0.0.0` when its container publishes a port or sits on a non-internal network
- `all_stop` retires the network ID
- nothing is left behind

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
