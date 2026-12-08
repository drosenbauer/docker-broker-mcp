# The broker in this image holds the Docker socket, and the same image runs every egress
# proxy, so the base is pinned by digest: a rebuild can't silently pick up a different
# image. To upgrade, pick a new tag and get its digest with
#   docker buildx imagetools inspect oven/bun:<version>-debian --format '{{.Manifest.Digest}}'
# then update both FROM lines and BUN_IMAGE in scripts/e2e.sh.
FROM oven/bun:1.4.4-debian@sha256:93d5032fe06d163427822dc1598f420363759bb18155c9cc90eb1be05a64a19e AS deps
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

FROM oven/bun:1.4.4-debian@sha256:93d5032fe06d163427822dc1598f420363759bb18155c9cc90eb1be05a64a19e
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
COPY src ./src

# Listens on 127.0.0.1 unless BROKER_HOST says otherwise. The sidecar script sets
# BROKER_HOST=0.0.0.0, which the broker accepts only after checking that its own
# container publishes no ports and sits on internal networks only.
ENV BROKER_PORT=8765 \
    BROKER_CONFIG=/etc/docker-broker/config.yaml \
    NODE_ENV=production \
    BUN_RUNTIME_TRANSPILER_CACHE_PATH=0

# Non-root. The launcher adds the docker socket's group with --group-add.
USER bun
ENTRYPOINT ["bun", "src/index.ts"]
