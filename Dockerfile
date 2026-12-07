# syntax=docker/dockerfile:1
#
# AckTier multi-stage, multi-target container build:
#   - Server image (acktier-server, default target):
#       docker build --target server -t acktier-server .
#   - Client node & CLI image (acktierd):
#       docker build --target client -t acktierd .

ARG GO_IMAGE=golang:1.27-alpine

# -----------------------------------------------------------------------------
# Stage 1: Cross-compile pure static Go binaries on the host $BUILDPLATFORM.
# Embedded center admin Vue assets are checked into
# internal/server/control/web/assets/vue and embedded directly by go:embed.
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS builder

ARG TARGETOS=linux
ARG TARGETARCH

ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=auto

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/acktier-server ./cmd/acktier-server \
 && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/acktierd ./cmd/acktierd

# -----------------------------------------------------------------------------
# Target: client — pure acktierd node daemon & CLI image (--target client)
# Includes iproute2, iptables, and nftables for OS TUN (/dev/net/tun +
# CAP_NET_ADMIN), subnet routing, and exit-node forwarding, while also
# supporting unprivileged userspace operation (-tun memory).
# -----------------------------------------------------------------------------
FROM alpine:3.21 AS client

LABEL org.opencontainers.image.title="acktierd" \
      org.opencontainers.image.description="AckTier overlay mesh node daemon and CLI" \
      org.opencontainers.image.source="https://github.com/ackwrap/acktier"

RUN apk add --no-cache ca-certificates tzdata iproute2 iptables nftables

COPY --from=builder /out/acktierd /usr/local/bin/acktierd
COPY deploy/docker/entrypoint-client.sh /usr/local/bin/docker-entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
 && chmod 0755 /usr/local/bin/docker-entrypoint.sh /usr/local/bin/acktierd \
 && mkdir -p /var/lib/acktier /etc/acktier \
 && chmod 0700 /var/lib/acktier \
 && chmod 0755 /etc/acktier

WORKDIR /var/lib/acktier
VOLUME ["/var/lib/acktier", "/etc/acktier"]
EXPOSE 15664/tcp 15664/udp 15665/tcp 15665/udp

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

# -----------------------------------------------------------------------------
# Target: server — pure acktier-server coordination, console, STUN & relay
# image (--target server, and the default build target when --target is omitted)
# -----------------------------------------------------------------------------
FROM alpine:3.21 AS server

LABEL org.opencontainers.image.title="acktier-server" \
      org.opencontainers.image.description="AckTier coordination, admin console, STUN, and relay server" \
      org.opencontainers.image.source="https://github.com/ackwrap/acktier"

RUN apk add --no-cache ca-certificates tzdata wget

COPY --from=builder /out/acktier-server /usr/local/bin/acktier-server
COPY deploy/docker/entrypoint-server.sh /usr/local/bin/docker-entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh \
 && chmod 0755 /usr/local/bin/docker-entrypoint.sh /usr/local/bin/acktier-server \
 && mkdir -p /data/center /etc/acktier \
 && chmod 0700 /data/center \
 && chmod 0755 /etc/acktier

WORKDIR /data
VOLUME ["/data", "/etc/acktier"]
EXPOSE 15662/tcp 15663/tcp 3478/udp 3479/udp

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
