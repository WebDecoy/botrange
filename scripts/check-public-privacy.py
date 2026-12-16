#!/usr/bin/env python3
"""Fail closed on public-export privacy and secret-hygiene patterns without printing content."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
RULES = {
    "absolute-user-path": re.compile(rb"/(?:Users|home)/[A-Za-z0-9._-]+/|[A-Za-z]:\\\\Users\\\\", re.I),
    "known-private-application": re.compile(rb"lowering[.]tax", re.I),
    "private-key-material": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github-token": re.compile(rb"(?:gh[opurs]|github_pat)_[A-Za-z0-9_]{20,}"),
    "gitlab-token": re.compile(rb"glpat-[A-Za-z0-9_-]{20,}"),
    "slack-token": re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "npm-token": re.compile(rb"npm_[A-Za-z0-9]{20,}"),
    "stripe-live-key": re.compile(rb"sk_live_[A-Za-z0-9]{16,}"),
    "google-api-key": re.compile(rb"AIza[0-9A-Za-z_-]{20,}"),
    "aws-access-key": re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    "internal-handoff": re.compile(b"(?:private " + b"PRD|internal handoff " + b"notes|customer data " + b"export)", re.I),
}

def public(path: str) -> bool:
    if path in (".github/workflows/publish-npm.yml", ".github/workflows/release-binaries.yml", ".github/workflows/install-check.yml", ".github/workflows/update-homebrew-tap.yml"):
        return False  # Source exports exclude the repository release workflows.
    top = ("cmd/", "internal/", "mappings/", "sdk/", "proto/", "reference-app/", "schemas/", "scripts/", "tools/", "ui/", "docs-site/", "testdata/", "examples/", ".github/")
    root_files = {"README.md", "LICENSE", "NOTICE", "CONTRIBUTING.md", "SECURITY.md", "SUPPORT.md", "ACCEPTABLE_USE.md", "TRADEMARK.md", "THIRD-PARTY.md", "MAINTAINERS.md", "SCORING.md", "CODE_OF_CONDUCT.md", "ACCESSIBILITY.md", "Makefile", "Dockerfile", "action.yml", "go.mod", "go.sum", "package.json", ".goreleaser.yaml", ".gitignore", ".dockerignore"}
    if path in root_files or path.startswith(top):
        return not any(part in path for part in ("/node_modules/", "/dist/", "internal/uiserver/static/build/"))
    if path.startswith("docs/"):
        return not (path.startswith("docs/product/") or path.startswith("docs/audits/") or path in {"docs/implementation-status.md", "docs/browser-investigations.md"})
    if path.startswith("LICENSES/"):
        return True
    return False

def data_failures(data: bytes):
    return [rule for rule, pattern in RULES.items() if pattern.search(data)]

def main():
    paths = [line.strip() for line in sys.stdin if line.strip()] if not sys.stdin.isatty() else []
    if not paths:
        import subprocess
        paths = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, text=True).splitlines()
    failures = []
    for name in sorted(set(paths)):
        if not public(name):
            continue
        path = ROOT / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 20 * 1024 * 1024:
            failures.append((name, "unsafe-file")); continue
        data = path.read_bytes()
        for rule in data_failures(data): failures.append((name, rule))
    for name, rule in failures:
        print(f"privacy_check=failed path={name} rule={rule}", file=sys.stderr)
    if failures:
        raise SystemExit(1)
    print(f"privacy_check=passed files={sum(public(p) for p in set(paths))}")

if __name__ == "__main__": main()
