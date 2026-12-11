# Support and compatibility

The private alpha is validated on macOS arm64 with Go 1.27 and Docker 29, and on an ephemeral Ubuntu 24.04 GitHub runner with rootless Podman 4.9.3. The source declares Go 1.27 as its minimum language toolchain. Linux container workers use the pinned Debian and Chromium packages resolved during the image build.

Docker 29 is the supported local development runtime. Rootless Podman 4.9.3 on Ubuntu 24.04 is a validated execution runtime for a preloaded BotRange image. The Podman conformance job exercises internal networks, host-owned bind mounts, read-only filesystems, dropped capabilities, configured CPU limits, enforced PID and memory limits, headed Chromium, QUIC capture, failure cleanup, and the complete local plan. Podman machine networking on macOS and SELinux-enabled Linux hosts remain unvalidated.

The source image build uses Docker Buildx and a checksum-qualified remote `ADD`. Podman 4.9's Buildah backend does not accept that Dockerfile instruction. The hosted Podman test therefore builds the exact image with Buildx, exports it as a local archive, removes the Docker image, and loads the archive into rootless Podman without a registry. A public image is not available in this development preview.

Schemas, the detector-adapter and traffic-adapter protocols, and scoring are versioned independently. Before 1.0, BotRange reads and writes only the exact versions in its active compatibility matrix. It performs no implicit schema upgrade or downgrade and never converts results between scoring versions. Reconstruction, replay, and run comparison apply their additional exact-pin checks.

Inspect the machine-readable matrix or fail closed on a specific contract with:

```sh
botrange compatibility show
botrange compatibility check --contract manifest --version manifest.v1 --mode read
```

The proposed stable-release policy is to keep a schema or adapter-protocol major version readable for at least 12 months after its successor is released while writers emit only the current version. That policy is not active and requires named-maintainer approval plus an end-of-life announcement process before release.

Security-fix response levels, third-party adapter support commitments, and the stable scenario-version window require maintainer review before public release. No service level is implied by the current engineering build.
