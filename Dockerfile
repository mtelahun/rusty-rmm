# syntax=docker/dockerfile:1
# The ValenceRMM Server. Build from the repository root:
#   docker build -t valencermm-server .
# Running it is in doc/deploy.md ("Docker").

# The web UI, which release builds of the Server embed.
FROM node:24-bookworm-slim AS web
WORKDIR /src/valencermm-web
COPY valencermm-proto/proto /src/valencermm-proto/proto
COPY valencermm-web/package.json valencermm-web/package-lock.json ./
RUN npm ci
COPY valencermm-web ./
RUN npm run build

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
COPY --from=web /src/valencermm-web/dist valencermm-web/dist
# The binary is copied out in the same step: the target cache mount is gone afterwards.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p valencermm-server \
    && cp target/release/valencermm-server /valencermm-server

# Owned by the image's non-root user, so a new volume mounted here is too.
RUN mkdir -p /state/valencermm

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /valencermm-server /usr/local/bin/valencermm-server
# The Agent CA and its key: keep this on a volume, or every Agent must pair again.
COPY --from=build --chown=nonroot:nonroot --chmod=0700 /state/valencermm /var/lib/valencermm
VOLUME /var/lib/valencermm
# Agent port (mTLS) and Operator port (web UI and CLI).
EXPOSE 7443 8443
ENTRYPOINT ["/usr/local/bin/valencermm-server"]
CMD ["--help"]
