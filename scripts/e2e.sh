#!/usr/bin/env bash
# End-to-end smoke test against the real Docker daemon.
# Builds the image, runs a broker sidecar plus a stand-in agent container,
# drives the MCP tools from the agent, checks isolation from the host side,
# then confirms all_stop and teardown leave nothing behind.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SIDECAR="$ROOT/bin/broker-sidecar.sh"
SESSION="e2e-$$"
AGENT="dbm-e2e-agent-$$"
L="io.docker-broker-mcp"
# Same pinned base as the Dockerfile; the stand-in agent runs on it.
BUN_IMAGE="oven/bun:1.4.4-debian@sha256:93d5032fe06d163427822dc1598f420363759bb18155c9cc90eb1be05a64a19e"
# An unrelated container that publishes a port on all host addresses, like a dev database run with -p.
BYSTANDER="dbm-e2e-bystander-$$"

# The example config plus one internet-enabled template, used only by this test.
WORK="$(mktemp -d)"
CONFIG="$WORK/config.yaml"
cp "${1:-$ROOT/config.example.yaml}" "$CONFIG"
REDIS_IMAGE="$(sed -n 's/^ *image: \(redis:[^ ]*\)$/\1/p' "$CONFIG" | head -1)"
cat >>"$CONFIG" <<EOF

  online:
    description: e2e only. Redis with internet access.
    image: $REDIS_IMAGE
    user: "999:1000"
    internet: true
    ports: [6379]
    memory_mb: 256
EOF

pass() { echo "ok: $*"; }
fail() {
  echo "FAIL: $*"
  for c in $(docker ps -aq --filter "label=$L.instance=$SESSION" --filter "label=$L.role=proxy"); do
    echo "--- egress proxy $c log:"; docker logs --tail 20 "$c" 2>&1
  done
  exit 1
}

cleanup() {
  docker rm -f "$AGENT" "$BYSTANDER" >/dev/null 2>&1 || true
  "$SIDECAR" down "$SESSION" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "--- building image"
docker build -q -t docker-broker-mcp "$ROOT" >/dev/null

echo "--- starting broker sidecar"
while IFS='=' read -r k v; do
  case "$k" in
    DOCKER_BROKER_NETWORK) NET="$v" ;;
    DOCKER_BROKER_URL) URL="$v" ;;
    DOCKER_BROKER_TOKEN) TOKEN="$v" ;;
  esac
done < <("$SIDECAR" up "$SESSION" "$CONFIG" "$AGENT")
[ -n "${TOKEN:-}" ] || fail "sidecar didn't print a token"

BROKER="dbm-broker-$SESSION"
[ "$(docker inspect -f '{{.Config.User}}' "$BROKER")" = "bun" ] && pass "broker runs as non-root" || fail "broker user"
[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}' "$BROKER")" = "true [ALL]" ] \
  && pass "broker has read-only rootfs and no capabilities" || fail "broker hardening"
[ "$(docker network inspect -f '{{.Internal}}' "$NET")" = "true" ] && pass "control network is internal" || fail "control network"
inhibited() { [ "$(docker network inspect -f '{{index .Options "com.docker.network.bridge.inhibit_ipv4"}}' "$1")" = "true" ]; }
inhibited "$NET" && pass "control network has no host-side gateway address" || fail "control network inhibit_ipv4"

echo "--- broker refuses to listen where it could be reached"
SOCK="${DOCKER_SOCKET_PATH:-/var/run/docker.sock}"
GID="$(docker run --rm --entrypoint stat -v "$SOCK:/var/run/docker.sock" docker-broker-mcp -c %g /var/run/docker.sock)"
exposed="$(docker run --rm --group-add "$GID" -v "$SOCK:/var/run/docker.sock" -v "$CONFIG:/etc/docker-broker/config.yaml:ro" \
  -e BROKER_TOKEN="$(openssl rand -hex 32)" -e BROKER_HOST=0.0.0.0 -e BROKER_INSTANCE="e2e-exposed-$$" -p 127.0.0.1::8765 \
  docker-broker-mcp 2>&1 || true)"
grep -q "publishes ports" <<<"$exposed" && pass "BROKER_HOST=0.0.0.0 with a published port is refused" || fail "exposed broker started: $exposed"
bridged="$(docker run --rm --group-add "$GID" -v "$SOCK:/var/run/docker.sock" -v "$CONFIG:/etc/docker-broker/config.yaml:ro" \
  -e BROKER_TOKEN="$(openssl rand -hex 32)" -e BROKER_HOST=0.0.0.0 -e BROKER_INSTANCE="e2e-bridged-$$" \
  docker-broker-mcp 2>&1 || true)"
grep -q "isn't internal" <<<"$bridged" && pass "BROKER_HOST=0.0.0.0 on the default bridge is refused" || fail "bridged broker started: $bridged"

docker run -d --name "$BYSTANDER" -p 8080 nginxinc/nginx-unprivileged:alpine >/dev/null
BYSTANDER_PORT="$(docker inspect -f '{{(index (index .NetworkSettings.Ports "8080/tcp") 0).HostPort}}' "$BYSTANDER")"

echo "--- starting stand-in agent container"
docker create --name "$AGENT" \
  --mount "type=bind,src=$ROOT,dst=/app,readonly" \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -e "DOCKER_BROKER_URL=$URL" -e "DOCKER_BROKER_TOKEN=$TOKEN" \
  "$BUN_IMAGE" sleep infinity >/dev/null
docker network connect "$NET" "$AGENT"
docker start "$AGENT" >/dev/null

status=$(docker exec "$AGENT" bun -e "const r = await fetch('$URL', {method:'POST', headers:{'content-type':'application/json'}, body:'{}'}); console.log(r.status)")
[ "$status" = "401" ] && pass "request without token gets 401" || fail "unauthenticated request got $status"

echo "--- agent phase: up"
OUT="$(docker exec -w /app "$AGENT" bun scripts/e2e-client.ts up | tail -1)"
NET_ID="$(sed -E 's/.*NET1=([^ ]+).*/\1/' <<<"$OUT")"
NET2_ID="$(sed -E 's/.*NET2=([^ ]+).*/\1/' <<<"$OUT")"
[[ "$NET_ID" =~ ^net_[a-f0-9]{32}$ && "$NET2_ID" =~ ^net_[a-f0-9]{32}$ ]] || fail "no network ids from agent phase"

echo "--- host-side checks"
ctr() { docker ps -q --filter "label=$L.network-id=$1" --filter "label=$L.name=$2"; }
DB="$(ctr "$NET_ID" db)"
ONLINE="$(ctr "$NET_ID" online)"
ONLINE2="$(ctr "$NET2_ID" online)"
[ -n "$DB" ] && [ -n "$ONLINE" ] && [ -n "$ONLINE2" ] || fail "containers not found by label"
docker exec "$DB" sh -c 'nc -z -w 3 cache 6379' && pass "containers reach each other by name" || fail "db -> cache"
rows=""
for _ in $(seq 1 40); do
  rows="$(docker exec "$DB" psql -U poc -d e2e -tAc "select string_agg(label, ',' order by id) from demo" 2>/dev/null || true)"
  [ -n "$rows" ] && break
  sleep 0.5
done
[ "$rows" = "from upload,inline" ] && pass "postgres ran the uploaded and inline init files" || fail "init files: got '$rows'"
[ "$(docker exec "$DB" stat -c '%a %U' /docker-entrypoint-initdb.d/01-schema.sql)" = "644 root" ] \
  && pass "copied files are root-owned, mode 644" || fail "init file ownership"
if docker exec "$DB" sh -c 'nc -z -w 3 docker-broker 8765' 2>/dev/null; then fail "POC container reached the broker"; else pass "POC containers can't reach the broker"; fi
if docker exec "$DB" sh -c 'nc -z -w 3 1.1.1.1 80' 2>/dev/null; then fail "default template reached the internet"; else pass "default template has no internet route"; fi
if docker exec "$ONLINE" sh -c 'nc -z -w 3 1.1.1.1 80' 2>/dev/null; then fail "internet template has a direct route out"; else pass "internet template has no direct route out"; fi
docker exec "$ONLINE" sh -c 'nc -z -w 3 db 5432' && pass "internet template reaches its POC by name" || fail "online -> db"
docker exec "$ONLINE" sh -c 'wget -q -T 15 -O /dev/null http://example.com/' && pass "internet template reaches the internet over HTTP via the proxy" || fail "HTTP via proxy"
docker exec "$ONLINE" sh -c 'wget -q -T 5 -O /dev/null http://web:8080/' && pass "proxied HTTP to a sibling on a non-standard port works" || fail "proxied sibling request"

# The first address of a subnet is where the host-side gateway would be.
gw() { docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$1" | sed -E 's#\.[0-9]+/[0-9]+$#.1#'; }
POCNET="$(docker network ls -q --filter "label=$L.network-id=$NET_ID" --filter "label=$L.role=poc")"
inhibited "$POCNET" && pass "POC network has no host-side gateway address" || fail "POC network inhibit_ipv4"
if docker exec "$DB" sh -c "nc -z -w 3 $(gw "$POCNET") $BYSTANDER_PORT" 2>/dev/null; then
  fail "POC container reached a host-published port through the gateway"
else pass "POC container can't reach host-published ports through the gateway"; fi

# From the agent: open a TCP connection and send one request; print the first response line, or nothing.
agent_say() { # <host> <port> <request line>
  docker exec "$AGENT" bun -e "
    const s = require('net').connect({ host: '$1', port: $2 });
    let got = '';
    const done = () => { console.log(got.split('\\r\\n')[0]); process.exit(0); };
    s.on('connect', () => s.write('$3\\r\\nHost: x\\r\\n\\r\\n'));
    s.on('data', (d) => { got += d; if (got.includes('\\r\\n')) done(); });
    s.on('error', done); s.on('close', done); setTimeout(done, 5000);" 2>/dev/null || true
}
[ -z "$(agent_say "$(gw "$POCNET")" "$BYSTANDER_PORT" 'GET / HTTP/1.1')" ] \
  && pass "agent can't reach host-published ports through the POC network" || fail "agent reached the POC gateway"
[ -z "$(agent_say "$(gw "$NET")" "$BYSTANDER_PORT" 'GET / HTTP/1.1')" ] \
  && pass "agent can't reach host-published ports through the control network" || fail "agent reached the control gateway"

PROXY1="$(docker ps -q --filter "label=$L.network-id=$NET_ID" --filter "label=$L.role=proxy")"
ACCESS1="$(docker network ls -q --filter "label=$L.network-id=$NET_ID" --filter "label=$L.role=proxy-access")"
PROXY_POC_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$(docker network inspect -f '{{.Name}}' "$POCNET")\").IPAddress}}" "$PROXY1")"
PROXY_ACCESS_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$(docker network inspect -f '{{.Name}}' "$ACCESS1")\").IPAddress}}" "$PROXY1")"
docker exec "$AGENT" getent hosts egress-proxy >/dev/null && fail "egress-proxy resolves for the agent" || pass "egress-proxy doesn't resolve for the agent"
for target in "$PROXY_POC_IP" "$PROXY_ACCESS_IP"; do
  got="$(agent_say "$target" 3128 'CONNECT example.com:443 HTTP/1.1')"
  [ -z "$got" ] && pass "agent can't use the proxy at $target" || fail "agent used the proxy at $target: $got"
done

# Send a raw request to the proxy from the internet template; print the status code.
proxy_status() {
  # Keep stdin open briefly: closing it right away makes nc half-close before the proxy answers.
  docker exec "$ONLINE" sh -c "(printf '%s\r\nHost: x\r\n\r\n' '$1'; sleep 4) | nc -w 8 egress-proxy 3128 | head -1" | awk '{print $2}'
}
expect_status() { # <request line> <status> <description>
  local got
  got="$(proxy_status "$1")"
  [ "$got" = "$2" ] && pass "proxy: $3 ($got)" || fail "proxy: $3 (expected $2, got '${got:-none}')"
}
# The other POC's internet container is on its POC network and its access network: check both addresses.
ONLINE2_IPS="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$ONLINE2")"
expect_status "CONNECT example.com:443 HTTP/1.1" 200 "HTTPS tunnel to a public host"
expect_status "CONNECT example.com:22 HTTP/1.1" 403 "refuses ports outside allowed_ports"
expect_status "CONNECT host.docker.internal:443 HTTP/1.1" 403 "refuses the Docker host"
expect_status "CONNECT 169.254.169.254:80 HTTP/1.1" 403 "refuses link-local metadata address"
expect_status "CONNECT 127.0.0.1:3128 HTTP/1.1" 403 "refuses loopback"
expect_status "CONNECT 2130706433:443 HTTP/1.1" 403 "refuses numeric loopback shorthand"
for ip in $ONLINE2_IPS; do expect_status "CONNECT $ip:443 HTTP/1.1" 403 "refuses another POC's container at $ip"; done
expect_status "CONNECT [::1]:443 HTTP/1.1" 403 "refuses IPv6 loopback"
expect_status "CONNECT [fd00::1]:443 HTTP/1.1" 403 "refuses IPv6 unique-local"
expect_status "CONNECT [fe80::1]:443 HTTP/1.1" 403 "refuses IPv6 link-local"
expect_status "CONNECT [::ffff:127.0.0.1]:443 HTTP/1.1" 403 "refuses IPv4-mapped IPv6"
expect_status "GET http://[::ffff:10.0.0.1]/ HTTP/1.1" 403 "refuses IPv4-mapped IPv6 in plain HTTP"
expect_status "CONNECT [2606:4700:4700::1111]:443 HTTP/1.1" 403 "refuses public IPv6 (IPv4-only egress)"

for ip in $ONLINE2_IPS; do
  if docker exec "$ONLINE" sh -c "nc -z -w 3 $ip 6379" 2>/dev/null; then fail "POCs reached each other directly at $ip"; fi
done
pass "POCs can't reach each other directly"
v6="$(docker exec "$ONLINE" sh -c "grep -v ' lo\$' /proc/net/if_inet6 2>/dev/null || true")"
[ -z "$v6" ] && pass "POC containers have no IPv6 addresses" || fail "POC container has IPv6: $v6"
EGRESS2="$(docker network ls -q --filter "label=$L.network-id=$NET2_ID" --filter "label=$L.role=egress")"
PROXY2="$(docker ps -q --filter "label=$L.network-id=$NET2_ID" --filter "label=$L.role=proxy")"
[ "$(docker network inspect -f '{{.Internal}} {{.EnableIPv6}}' "$EGRESS2")" = "false false" ] && pass "egress network is IPv4-only" || fail "egress network settings"
[ "$(docker inspect -f '{{len .NetworkSettings.Networks}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.Config.User}}' "$PROXY2")" = "3 true [ALL] bun" ] \
  && pass "proxy is hardened and on exactly three networks" || fail "proxy settings"
[ "$(docker inspect -f '{{len .NetworkSettings.Networks}}' "$ONLINE2")" = "2" ] && pass "internet template is on its POC and access networks only" || fail "internet template networks"
for c in "$PROXY2" "$ONLINE2" "$DB"; do
  [ "$(docker exec "$c" cat /proc/sys/net/ipv4/ip_forward)" = "0" ] || fail "IP forwarding is on in $c"
done
pass "proxy and POC containers don't forward IP packets"
[ "$(docker inspect -f '{{.HostConfig.Privileged}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{len .HostConfig.PortBindings}} {{len .Mounts}}' "$DB" | sed 's/ [0-9]*$//')" = "false [ALL] [no-new-privileges:true] 0" ] \
  && pass "POC container hardening (no privileges, no caps, no ports)" || fail "POC hardening: $(docker inspect -f '{{.HostConfig.Privileged}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{len .HostConfig.PortBindings}}' "$DB")"
docker inspect -f '{{range .Mounts}}{{.Type}} {{end}}' "$DB" | grep -q bind && fail "POC container has a bind mount" || pass "POC container has no bind mounts"

echo "--- agent phase: down"
docker exec -w /app "$AGENT" bun scripts/e2e-client.ts down "$NET_ID"
[ -z "$(docker ps -aq --filter "label=$L.instance=$SESSION")" ] && pass "all_stop removed every container" || fail "containers left after all_stop"
[ -z "$(docker network ls -q --filter "label=$L.instance=$SESSION")" ] && pass "all_stop removed every POC network" || fail "networks left after all_stop"

echo "--- teardown"
docker rm -f "$AGENT" >/dev/null
"$SIDECAR" down "$SESSION"
[ -z "$(docker ps -aq --filter "label=$L.control=$SESSION")$(docker network ls -q --filter "label=$L.control=$SESSION")" ] \
  && pass "sidecar down removed broker and control network" || fail "sidecar leftovers"
echo "--- e2e passed"
