# syntax=docker/dockerfile:1.7
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,id=botrange-go-mod,target=/go/pkg/mod,sharing=locked \
    go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY mappings ./mappings
COPY schemas/coverage* ./schemas/
COPY sdk/go ./sdk/go
RUN --mount=type=cache,id=botrange-go-mod,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=botrange-go-build,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -ldflags='-s -w' -o /out/botrange ./cmd/botrange

FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS caddy-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY tools/caddy/go.mod tools/caddy/go.sum ./
RUN --mount=type=cache,id=botrange-go-mod,target=/go/pkg/mod,sharing=locked \
    go mod download
COPY tools/caddy/main.go ./
RUN --mount=type=cache,id=botrange-go-mod,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=botrange-go-build,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -ldflags='-s -w' -o /out/caddy .

FROM --platform=$BUILDPLATFORM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS reference-app-build
WORKDIR /src
COPY reference-app/package.json reference-app/package-lock.json ./
COPY reference-app/src ./src
RUN --mount=type=cache,id=botrange-npm,target=/root/.npm,sharing=locked \
    npm ci \
    && npm run build \
    && rm -rf node_modules

FROM --platform=$BUILDPLATFORM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS quic-probe-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY tools/quicprobe/go.mod tools/quicprobe/go.sum ./
RUN --mount=type=cache,id=botrange-go-mod,target=/go/pkg/mod,sharing=locked \
    go mod download
COPY tools/quicprobe/main.go ./
RUN --mount=type=cache,id=botrange-go-mod,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=botrange-go-build,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath -ldflags='-s -w' -o /out/botrange-quic-fixture .

FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS botd
ADD --checksum=sha256:0bd58c59ee27d9bd6e355a2803a76b81bcdb7683b031ac7b6200346ee4a84af7 \
    https://registry.npmjs.org/@fingerprintjs/botd/-/botd-2.0.0.tgz /tmp/botd.tgz
RUN mkdir -p /tmp/botd \
    && tar -xzf /tmp/botd.tgz -C /tmp/botd --strip-components=1

FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS binary-validation
ARG TARGETOS
ARG TARGETARCH
COPY --from=build /out/botrange /out/botrange
COPY --from=caddy-build /out/caddy /out/caddy
COPY --from=quic-probe-build /out/botrange-quic-fixture /out/botrange-quic-fixture
RUN case "$TARGETOS/$TARGETARCH" in \
      linux/amd64) expected_machine=62 ;; \
      linux/arm64) expected_machine=183 ;; \
      *) echo "unsupported image target: $TARGETOS/$TARGETARCH" >&2; exit 1 ;; \
    esac \
    && for binary in /out/botrange /out/caddy /out/botrange-quic-fixture; do \
      set -- $(od -An -t u1 -j 18 -N2 "$binary"); \
      test "$1" = "$expected_machine" && test "$2" = 0 \
        || { echo "wrong ELF machine for $binary: $1 $2" >&2; exit 1; }; \
    done

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates chromium fonts-liberation tcpdump xvfb \
    && rm -rf /var/lib/apt/lists/*
COPY --from=binary-validation /out/botrange /usr/local/bin/botrange
COPY --from=binary-validation /out/caddy /usr/local/bin/caddy
COPY --from=reference-app-build /src/dist/index.mjs /usr/share/botrange/reference-app.mjs
COPY --from=binary-validation /out/botrange-quic-fixture /usr/local/bin/botrange-quic-fixture
COPY --from=botd /tmp/botd/dist/botd.esm.js /usr/share/botrange/botd.esm.js
COPY --from=botd /tmp/botd/LICENSE /usr/share/licenses/botd/LICENSE
ENTRYPOINT ["/usr/local/bin/botrange"]
CMD ["version"]
