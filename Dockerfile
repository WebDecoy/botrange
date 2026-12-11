# syntax=docker/dockerfile:1.7
FROM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY mappings ./mappings
COPY sdk/go ./sdk/go
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/botrange ./cmd/botrange

FROM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS caddy-build
WORKDIR /src
COPY tools/caddy/go.mod tools/caddy/go.sum ./
RUN go mod download
COPY tools/caddy/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/caddy .

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS reference-app-build
WORKDIR /src
COPY reference-app/package.json reference-app/package-lock.json ./
RUN npm ci
COPY reference-app/src ./src
RUN npm run build

FROM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS quic-probe-build
WORKDIR /src
COPY tools/quicprobe/go.mod tools/quicprobe/go.sum ./
RUN go mod download
COPY tools/quicprobe/main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/botrange-quic-fixture .

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS botd
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN curl --fail --silent --show-error --location \
      https://registry.npmjs.org/@fingerprintjs/botd/-/botd-2.0.0.tgz \
      --output /tmp/botd.tgz \
    && echo "0bd58c59ee27d9bd6e355a2803a76b81bcdb7683b031ac7b6200346ee4a84af7  /tmp/botd.tgz" | sha256sum --check \
    && mkdir -p /tmp/botd \
    && tar -xzf /tmp/botd.tgz -C /tmp/botd --strip-components=1

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates chromium fonts-liberation tcpdump xvfb \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/botrange /usr/local/bin/botrange
COPY --from=caddy-build /out/caddy /usr/local/bin/caddy
COPY --from=reference-app-build /src/dist/index.mjs /usr/share/botrange/reference-app.mjs
COPY --from=quic-probe-build /out/botrange-quic-fixture /usr/local/bin/botrange-quic-fixture
COPY --from=botd /tmp/botd/dist/botd.esm.js /usr/share/botrange/botd.esm.js
COPY --from=botd /tmp/botd/LICENSE /usr/share/licenses/botd/LICENSE
ENTRYPOINT ["/usr/local/bin/botrange"]
CMD ["version"]
