// Plays the agent in scripts/e2e.sh. Runs inside the stand-in agent container.
//   bun e2e-client.ts up              -> prints {"network_id": ...}
//   bun e2e-client.ts down <net_id>   -> all_stop, then checks the ID can't be reused
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { connect } from "node:net";

const url = process.env.DOCKER_BROKER_URL!;
const token = process.env.DOCKER_BROKER_TOKEN!;

function check(cond: unknown, msg: string): asserts cond {
  if (!cond) {
    console.error(`FAIL: ${msg}`);
    process.exit(1);
  }
  console.error(`ok: ${msg}`);
}

async function client() {
  const c = new Client({ name: "e2e", version: "0" });
  await c.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
  return c;
}

const text = (r: object) => ((r as { content: { text: string }[] }).content)[0]!.text;

async function call(c: Client, name: string, args: Record<string, unknown> = {}) {
  const r = await c.callTool({ name, arguments: args }, undefined, { timeout: 300_000 });
  return { isError: Boolean(r.isError), text: text(r) };
}

/** Connect (optionally send a line and read one back), retrying while the service starts. */
async function tcpTry(host: string, port: number, send?: string, attempts = 60) {
  for (let i = 0; i < attempts; i++) {
    try {
      return await new Promise<string>((resolve, reject) => {
        const s = connect({ host, port }, () => (send ? s.write(send) : (s.end(), resolve("connected"))));
        let buf = "";
        s.on("data", (d) => {
          buf += d.toString();
          if (buf.includes("\n")) {
            s.end();
            resolve(buf.trim());
          }
        });
        s.on("error", reject);
        s.setTimeout(3000, () => (s.destroy(), reject(new Error("timeout"))));
      });
    } catch {
      await Bun.sleep(500);
    }
  }
  throw new Error(`can't reach ${host}:${port}`);
}

const phase = process.argv[2];
const c = await client();

if (phase === "up") {
  const tools = (await c.listTools()).tools.map((t) => t.name);
  check(tools.includes("all_stop") && tools.includes("create_network"), `tools listed: ${tools.join(", ")}`);

  const tpl = JSON.parse((await call(c, "list_templates")).text).templates as { template: string; internet: boolean }[];
  check(tpl.some((t) => t.template === "redis"), `templates: ${tpl.map((t) => t.template).join(", ")}`);
  check(
    tpl.find((t) => t.template === "online")?.internet === true && tpl.find((t) => t.template === "redis")?.internet === false,
    "list_templates reports internet per template",
  );

  const denied = await call(c, "start_containers", { containers: [{ template: "redis", name: "cache" }] });
  check(denied.isError && denied.text.includes("create_network"), "start without network_id is refused with instructions");

  // Upload an init file out of band, as an agent with a shell would.
  const filesUrl = url.replace(/\/mcp$/, "/files");
  const noAuth = await fetch(filesUrl, { method: "POST", body: "x" });
  check(noAuth.status === 401, "upload without token gets 401");
  const upRes = await fetch(filesUrl, {
    method: "POST",
    headers: { authorization: `Bearer ${token}` },
    body: "create table demo(id int, label text);\ninsert into demo values (1, 'from upload');\n",
  });
  const upload = (await upRes.json()) as { file_id: string; sha256: string };
  check(upRes.status === 201 && /^file_[a-f0-9]{32}$/.test(upload.file_id), "upload returns a file_id");

  const startTool = (await c.listTools()).tools.find((t) => t.name === "start_containers")!;
  check(startTool.description?.includes("never real passwords") ?? false, "start_containers tells the agent to use demo secrets only");

  const net = await call(c, "create_network", { purpose: "e2e" });
  check(!net.isError, "create_network");
  const { network_id } = JSON.parse(net.text);

  const started = await call(c, "start_containers", {
    network_id,
    containers: [
      {
        template: "postgres",
        name: "db",
        // Fresh per-run demo password, as the tool guidance asks.
        env: { POSTGRES_DB: "e2e", POSTGRES_PASSWORD: `demo-${crypto.randomUUID()}` },
        files: [
          { name: "01-schema.sql", file_id: upload.file_id },
          { name: "02-more.sql", content: "insert into demo values (2, 'inline');\n" },
        ],
      },
      { template: "redis", name: "cache" },
      { template: "nginx", name: "web" },
      { template: "online", name: "online" },
    ],
  });
  check(!started.isError, `start_containers: ${started.isError ? started.text : "4 started"}`);
  const startedBody = JSON.parse(started.text);
  check(
    startedBody.started[0].addresses[0] === "db:5432" && startedBody.next.includes("from your shell"),
    "start_containers returns addresses and tells the agent to connect directly",
  );

  // A second POC with its own internet-enabled container, for the cross-POC isolation check.
  const net2 = JSON.parse((await call(c, "create_network", { purpose: "e2e second POC" })).text).network_id;
  const started2 = await call(c, "start_containers", { network_id: net2, containers: [{ template: "online", name: "online" }] });
  check(!started2.isError, "second POC started");

  const reused = await call(c, "start_containers", {
    network_id,
    containers: [{ template: "postgres", name: "db3", files: [{ name: "x.sql", file_id: upload.file_id }] }],
  });
  check(reused.isError && reused.text.includes("Upload the file again"), "a used file_id can't be used again");

  const traversal = await call(c, "start_containers", {
    network_id,
    containers: [{ template: "postgres", name: "db4", files: [{ name: "../../etc/x", content: "x" }] }],
  });
  check(traversal.isError && traversal.text.includes("Invalid file name"), "path traversal in file names refused");

  const smuggled = await call(c, "start_containers", {
    network_id,
    containers: [{ template: "postgres", name: "db2", env: { PGDATA: "/tmp/x" } }],
  });
  check(smuggled.isError, "non-settable env var refused");

  check((await tcpTry("cache", 6379, "PING\r\n")) === "+PONG", "agent reaches redis by name");
  const web = await (async () => {
    for (let i = 0; i < 40; i++) {
      try {
        return await fetch("http://web:8080/", { signal: AbortSignal.timeout(3000) });
      } catch {
        await Bun.sleep(500);
      }
    }
  })();
  check(web?.status === 200, "agent reaches nginx by name");
  check((await tcpTry("db", 5432)) === "connected", "agent reaches postgres by name");

  const listed = JSON.parse((await call(c, "list_containers", { network_id })).text);
  const statuses = listed.networks[0].containers.map((x: { name: string; status: string }) => `${x.name}=${x.status}`);
  check(statuses.every((s: string) => s.endsWith("=running")), `list_containers: ${statuses.join(" ")}`);

  const logs = (await call(c, "get_logs", { network_id, name: "db", tail: 20 })).text;
  check(
    logs.startsWith("[get_logs: db, last 20 lines") && logs.split("\n").length > 2 && !logs.includes("\\n"),
    "get_logs returns plain-text postgres output",
  );

  console.log(`NET1=${network_id} NET2=${net2}`);
} else if (phase === "down") {
  const network_id = process.argv[3]!;
  const stop = await call(c, "all_stop");
  check(!stop.isError, `all_stop: ${JSON.parse(stop.text).containers_removed} containers removed`);
  const reuse = await call(c, "start_containers", { network_id, containers: [{ template: "redis", name: "cache" }] });
  check(reuse.isError && reuse.text.includes("can't be reused"), "retired network_id refused after all_stop");
  const fresh = await call(c, "create_network");
  check(!fresh.isError && JSON.parse(fresh.text).network_id !== network_id, "new network_id issued after all_stop");
  await call(c, "all_stop");
} else {
  console.error("usage: e2e-client.ts up|down <network_id>");
  process.exit(2);
}
await c.close();
