# agent-sandbox image: docker:<ver>-dind plus the sandboxd binary.
# Build:  docker build -t agent-sandbox:dev .
# Run:    see the README (M3); sandboxd needs --privileged for dind and
#         publishes 2376 (mTLS API) and 8080 (UI, keep it on 127.0.0.1).

# --- build stage ---
FROM golang:1.26-alpine AS build
WORKDIR /src
ARG VERSION=dev
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/sandboxd ./cmd/sandboxd

# --- runtime stage ---
# The dind image already ships dockerd (SANDBOX_DOCKERD_BIN=dockerd) and the
# CA certificates; tini gives sandboxd a clean PID 1 with signal handling.
FROM docker:28-dind
RUN apk add --no-cache tini
COPY --from=build /out/sandboxd /usr/local/bin/sandboxd

# Durable state: /var/lib/docker (inner images/containers/volumes) and
# /var/lib/agent-sandbox (PKI + config). Mount them as volumes; they may live
# on one volume, separated by these paths.
VOLUME ["/var/lib/docker", "/var/lib/agent-sandbox"]

EXPOSE 2376 2377 2378 8080

ENTRYPOINT ["/sbin/tini", "--", "sandboxd"]
