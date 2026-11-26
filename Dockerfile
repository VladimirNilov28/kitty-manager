# syntax=docker/dockerfile:1
#
# Production image for Kitty Manager (linux/amd64). One image, two entrypoints:
#   default:                      bun src/server/index.ts    the application
#   bun scripts/migrate.ts        one-shot migration (run with the MIGRATOR credentials, separately)
# Build:  docker build --build-arg REVISION=$(git rev-parse HEAD) -t kitty-manager .
# No secrets are used at build time and none are stored in the image.

# Bun 1.4.5 (the version the test suite runs on), pinned by digest.
ARG BUN_IMAGE=oven/bun:1.4.5-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643

# ---- 1. all dependencies, to build the frontend ----
FROM ${BUN_IMAGE} AS build
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile
COPY index.html vite.config.ts svelte.config.js tsconfig*.json ./
COPY public ./public
COPY src ./src
RUN bun run build

# ---- 2. production dependencies only (no Vite, Svelte, Playwright, drizzle-kit, esbuild) ----
FROM ${BUN_IMAGE} AS prod-deps
WORKDIR /app
COPY package.json bun.lock ./
# Bun also installs Elysia's optional peer `typescript` and type-only packages; none is used at run time.
RUN bun install --frozen-lockfile --production \
 && rm -rf node_modules/typescript node_modules/bun-types node_modules/@types node_modules/.bin

# ---- 3. runtime ----
FROM ${BUN_IMAGE} AS runtime
ARG REVISION=unknown
LABEL org.opencontainers.image.title="kitty-manager" \
      org.opencontainers.image.source="https://github.com/VladimirNilov28/kitty-manager" \
      org.opencontainers.image.licenses="PolyForm-Strict-1.0.0" \
      org.opencontainers.image.revision="${REVISION}"
ENV NODE_ENV=production \
    PORT=3000

# A dedicated unprivileged user with no home directory and no shell. Application files stay
# root-owned and read-only to it; the application writes nothing to disk.
RUN groupadd --system --gid 10001 kitty \
 && useradd --system --uid 10001 --gid kitty --no-create-home --shell /usr/sbin/nologin kitty

WORKDIR /app
COPY --from=prod-deps /app/node_modules ./node_modules
COPY package.json ./
COPY src/server ./src/server
COPY src/shared ./src/shared
COPY src/crypto ./src/crypto
COPY drizzle ./drizzle
COPY scripts/migrate.ts ./scripts/migrate.ts
COPY --from=build /app/dist ./dist
# License terms and third-party notices travel with the image; the notices are also served to browsers
# because the JavaScript bundle contains third-party code (docs: THIRD_PARTY_NOTICES.md).
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY THIRD_PARTY_NOTICES.md ./dist/THIRD_PARTY_NOTICES.txt

USER 10001:10001
EXPOSE 3000

# Liveness only (the process answers); readiness is /api/ready and is checked by the deploy script.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["bun", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/api/health').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]

# SIGTERM (docker stop) is handled in src/server/index.ts: bot, HTTP server and pool are closed.
ENTRYPOINT ["bun", "src/server/index.ts"]
