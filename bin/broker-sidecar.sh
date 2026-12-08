#!/usr/bin/env bash
set -euo pipefail

# ---------------------------------------------------------------------------
# broker-sidecar.sh: run docker-broker-mcp next to an agent container.
#
#   broker-sidecar.sh up <session> <config.yaml> <agent-container-name>
#       Creates a private control network, starts the broker on it, waits
#       until it answers, and prints three KEY=value lines:
#         DOCKER_BROKER_NETWORK  control network to connect the agent container to
#         DOCKER_BROKER_URL      MCP endpoint as seen from the agent container
#         DOCKER_BROKER_TOKEN    bearer token for this session only
#       The agent container doesn't have to exist yet.
#
#   broker-sidecar.sh down <session>
#       Stops the broker (which removes everything it started), then sweeps
#       anything left with this session's labels and removes the control network.
#
#   broker-sidecar.sh all-stop
#       Host-side emergency stop: removes every container and network any
#       broker on this machine created, without going through a broker.
#
# Optional env:
#   DOCKER_BROKER_IMAGE      image to run (default docker-broker-mcp)
#   DOCKER_BROKER_AUDIT_DIR  host dir for audit logs (<session>.jsonl)
#   DOCKER_SOCKET_PATH       host docker socket (default /var/run/docker.sock)
# ---------------------------------------------------------------------------

IMAGE="${DOCKER_BROKER_IMAGE:-docker-broker-mcp}"
SOCK="${DOCKER_SOCKET_PATH:-/var/run/docker.sock}"
L="io.docker-broker-mcp"

die() { echo "broker-sidecar: $*" >&2; exit 1; }

check_session() {
  [[ "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,40}$ ]] || die "session must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,40}\$"
}

sweep() { # sweep <label filter>
  local ids
  ids="$(docker ps -aq --filter "label=$1")"
  [ -n "$ids" ] && docker rm -f -v $ids >/dev/null 2>&1 || true
  ids="$(docker network ls -q --filter "label=$1")"
  [ -n "$ids" ] && docker network rm $ids >/dev/null 2>&1 || true
}

cmd_up() {
  local session="${1:-}" config="${2:-}" agent="${3:-}"
  [ -n "$session" ] && [ -n "$config" ] && [ -n "$agent" ] || die "usage: up <session> <config.yaml> <agent-container-name>"
  check_session "$session"
  [ -f "$config" ] || die "config not found: $config"
  docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE not found; build it with: docker build -t $IMAGE <broker repo>"

  local config_abs net broker token gid envfile
  config_abs="$(cd "$(dirname "$config")" && pwd)/$(basename "$config")"
  net="dbm-ctl-$session"
  broker="dbm-broker-$session"
  token="$(openssl rand -hex 32)"

  # The socket's group inside a container, so the broker can run as non-root.
  gid="$(docker run --rm --entrypoint stat -v "$SOCK:/var/run/docker.sock" "$IMAGE" -c %g /var/run/docker.sock)"

  # Internal: no route out. Only the broker and the agent container join it. inhibit_ipv4 leaves
  # the host side of the bridge without an address, so members can't reach ports the host
  # publishes on 0.0.0.0 through the gateway.
  docker network create --internal -o com.docker.network.bridge.inhibit_ipv4=true \
    --label "$L.control=$session" "$net" >/dev/null

  local audit_args=()
  if [ -n "${DOCKER_BROKER_AUDIT_DIR:-}" ]; then
    mkdir -p "$DOCKER_BROKER_AUDIT_DIR"
    chmod 700 "$DOCKER_BROKER_AUDIT_DIR"
    audit_args=(
      --mount "type=bind,src=$(cd "$DOCKER_BROKER_AUDIT_DIR" && pwd),dst=/var/log/docker-broker"
      -e "BROKER_AUDIT_LOG=/var/log/docker-broker/$session.jsonl"
    )
  fi

  # Pass the token through a private temp file, not the command line.
  envfile="$(umask 077 && mktemp)"
  printf 'BROKER_TOKEN=%s\n' "$token" >"$envfile"

  if ! docker run -d --rm \
      --name "$broker" \
      --network "$net" \
      --network-alias docker-broker \
      --label "$L.control=$session" \
      --read-only \
      --tmpfs /tmp:rw,nosuid,nodev,size=16m \
      --cap-drop=ALL \
      --security-opt=no-new-privileges \
      --pids-limit=128 \
      --memory=512m \
      --cpus=1 \
      --group-add "$gid" \
      --mount "type=bind,src=$SOCK,dst=/var/run/docker.sock" \
      --mount "type=bind,src=$config_abs,dst=/etc/docker-broker/config.yaml,readonly" \
      ${audit_args[@]+"${audit_args[@]}"} \
      --env-file "$envfile" \
      -e "BROKER_HOST=0.0.0.0" \
      -e "BROKER_INSTANCE=$session" \
      -e "BROKER_AGENT_CONTAINER=$agent" \
      -e "BROKER_PUBLIC_URL=http://docker-broker:8765" \
      -e "BROKER_PROXY_IMAGE=$(docker image inspect -f '{{.Id}}' "$IMAGE")" \
      "$IMAGE" >/dev/null; then
    rm -f "$envfile"
    docker network rm "$net" >/dev/null 2>&1 || true
    die "broker failed to start"
  fi
  rm -f "$envfile"

  local i
  for i in $(seq 1 60); do
    if docker exec "$broker" bun -e 'const r = await fetch("http://localhost:8765/healthz"); process.exit(r.ok ? 0 : 1)' >/dev/null 2>&1; then
      echo "DOCKER_BROKER_NETWORK=$net"
      echo "DOCKER_BROKER_URL=http://docker-broker:8765/mcp"
      echo "DOCKER_BROKER_TOKEN=$token"
      return 0
    fi
    if ! docker inspect "$broker" >/dev/null 2>&1; then break; fi
    sleep 0.25
  done
  echo "broker-sidecar: broker didn't become healthy. Last log lines:" >&2
  docker logs --tail 20 "$broker" >&2 2>&1 || true
  cmd_down "$session"
  exit 1
}

cmd_down() {
  local session="${1:-}"
  [ -n "$session" ] || die "usage: down <session>"
  check_session "$session"
  # SIGTERM makes the broker run all_stop before exiting.
  docker stop -t 20 "dbm-broker-$session" >/dev/null 2>&1 || true
  sweep "$L.instance=$session"
  sweep "$L.control=$session"
}

cmd_all_stop() {
  sweep "$L.managed=true"
  echo "Removed every container and network created by docker-broker-mcp on this host." >&2
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  down) shift; cmd_down "$@" ;;
  all-stop) cmd_all_stop ;;
  *) sed -n '4,26p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
