"""Make deterministic Action source and standalone example archives from a commit."""
import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import re
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = "examples/assessment-action/"
SOURCES = (
    "action.yml", ".dockerignore", "Dockerfile", "go.mod", "go.sum", "cmd",
    "internal", "mappings", "sdk/go", "reference-app/package.json",
    "reference-app/package-lock.json", "reference-app/src", "tools/caddy",
    "tools/quicprobe", "scripts/action-assess.py", "scripts/action-execute.sh",
    "LICENSE", "LICENSES", "NOTICE", "ACCEPTABLE_USE.md", "SECURITY.md",
    "SUPPORT.md", "THIRD-PARTY.md", "TRADEMARK.md", "docs/github-action.md",
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def write_zip(path, files):
    with zipfile.ZipFile(path, "x") as archive:
        for name, (data, mode) in sorted(files.items()):
            entry = zipfile.ZipInfo(name)  # fixed timestamp
            entry.create_system = 3
            entry.external_attr = (0o100000 | mode) << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("destination", type=Path, help="a new output directory")
    args = parser.parse_args()
    sha = git("rev-parse", "--verify", "--end-of-options", args.revision + "^{commit}").decode().strip()
    snapshot = git("archive", "--format=tar", sha, "--", *SOURCES, TEMPLATE)
    action = {"REVISION": ((sha + "\n").encode(), 0o644)}
    example = {}
    with tarfile.open(fileobj=BytesIO(snapshot)) as archive:
        for item in archive:
            if item.isdir():
                continue
            if not item.isfile():
                raise ValueError("unexpected link or special file in package")
            name = item.name
            data = archive.extractfile(item).read()
            mode = 0o755 if item.mode & 0o111 else 0o644
            if name.startswith(TEMPLATE):
                example[name.removeprefix(TEMPLATE)] = (data, mode)
            else:
                if name == "docs/github-action.md":
                    name = "README.md"
                action[name] = (data, mode)

    workflow = ".github/workflows/botrange.yml"
    text, count = re.subn(rb"uses: WebDecoy/botrange@[a-f0-9]{40}\n",
                          b"uses: ./botrange-action\n", example[workflow][0])
    if count != 1:
        raise ValueError("expected one pinned BotRange step in the example")
    example[workflow] = (text, 0o644)
    example.update({"botrange-action/" + name: value for name, value in action.items()})
    args.destination.mkdir(parents=True, exist_ok=False)
    checks = write_zip(args.destination / "botrange-action.zip", action)
    checks += write_zip(args.destination / "botrange-quickstart.zip", example)
    (args.destination / "SHA256SUMS").write_text(checks, encoding="ascii")
    print(checks, end="")


if __name__ == "__main__":
    main()
