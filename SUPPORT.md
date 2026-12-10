# Support and compatibility

The private alpha is validated on macOS arm64 with Go 1.27 and Docker 29. The source declares Go 1.25 as its minimum language toolchain. Linux container workers use the pinned Debian and Chromium packages resolved during the image build.

Docker is the only OCI runtime validated in the current implementation evidence. Podman compatibility is intended but unavailable until its containment suite passes.

Schemas, the detector-adapter and traffic-adapter protocols, and scoring are versioned independently. Before 1.0, BotRange reads and writes only the exact versions in its active compatibility matrix. It performs no implicit schema upgrade or downgrade and never converts results between scoring versions. Reconstruction, replay, and run comparison apply their additional exact-pin checks.

Inspect the machine-readable matrix or fail closed on a specific contract with:

```sh
botrange compatibility show
botrange compatibility check --contract manifest --version manifest.v1 --mode read
```

The proposed stable-release policy is to keep a schema or adapter-protocol major version readable for at least 12 months after its successor is released while writers emit only the current version. That policy is not active and requires named-maintainer approval plus an end-of-life announcement process before release.

Security-fix response levels, third-party adapter support commitments, and the stable scenario-version window require maintainer review before public release. No service level is implied by the current engineering build.
