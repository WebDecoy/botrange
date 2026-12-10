# Support and compatibility

The private alpha is validated on macOS arm64 with Go 1.27 and Docker 29. The source declares Go 1.25 as its minimum language toolchain. Linux container workers use the pinned Debian and Chromium packages resolved during the image build.

Docker is the only OCI runtime validated in the current implementation evidence. Podman compatibility is intended but unavailable until its containment suite passes.

Schemas are versioned independently. The alpha reads only `config.v1`, `scenario.v1`, and `manifest.v1` and writes `verdict.v1`, `finding.v1`, and `report.v1`. No compatibility window or end-of-life policy is promised before public beta.

Security-fix, adapter-version, and scenario-version support windows require maintainer review before public release.
