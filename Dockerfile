# syntax=docker/dockerfile:1.7
FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/botrange ./cmd/botrange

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

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates chromium fonts-liberation xvfb \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/botrange /usr/local/bin/botrange
COPY --from=botd /tmp/botd/dist/botd.esm.js /usr/share/botrange/botd.esm.js
COPY --from=botd /tmp/botd/LICENSE /usr/share/licenses/botd/LICENSE
ENTRYPOINT ["/usr/local/bin/botrange"]
CMD ["version"]
