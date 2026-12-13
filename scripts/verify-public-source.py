#!/usr/bin/env python3
"""Verify a BotRange unsigned source export without extracting it."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

EXPECTED_WORKFLOWS = {"assessment-action.yml", "ci.yml", "dco.yml", "local-reference.yml", "podman-conformance.yml", "release-snapshot.yml", "workbench.yml"}
FORBIDDEN_PUBLISH = (b"npm publish", b"gh release create", b"actions/deploy-pages", b"softprops/action-gh-release", b"release-action")
MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  ([^\r\n]+)$")
MAX_FILES = 2000
MAX_TOTAL = 256 << 20
MAX_FILE = 64 << 20

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("public_privacy", ROOT / "scripts/check-public-privacy.py")
privacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(privacy)


def fail(message):
    raise SystemExit(f"invalid source export: {message}")


def safe_name(name):
    path = PurePosixPath(name)
    return bool(name) and "\\" not in name and not path.is_absolute() and str(path) == name and ".." not in path.parts


def verify(path):
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as error:
        fail(str(error))
    with archive:
        entries = {}
        total = 0
        for info in archive.infolist():
            if len(entries) >= MAX_FILES:
                fail("file count exceeds limit")
            if not safe_name(info.filename) or info.filename in entries:
                fail(f"unsafe or duplicate path {info.filename!r}")
            if info.filename not in {"MANIFEST.sha256", "SOURCE-EXPORT.json"} and not privacy.public(info.filename):
                fail(f"path is outside the public allowlist: {info.filename}")
            mode = info.external_attr >> 16
            if not stat.S_ISREG(mode) or stat.S_IMODE(mode) not in (0o644, 0o755):
                fail(f"unsafe file mode for {info.filename}")
            if info.file_size > MAX_FILE:
                fail(f"file exceeds limit: {info.filename}")
            total += info.file_size
            if total > MAX_TOTAL:
                fail("total size exceeds limit")
            try:
                data = archive.read(info)
            except (OSError, RuntimeError, zipfile.BadZipFile) as error:
                fail(f"unreadable file {info.filename}: {error}")
            if len(data) != info.file_size:
                fail(f"incomplete file: {info.filename}")
            failures = privacy.data_failures(data)
            if failures:
                fail(f"privacy rule {failures[0]} matched {info.filename}")
            entries[info.filename] = data
    manifest_data = entries.get("MANIFEST.sha256")
    metadata_data = entries.get("SOURCE-EXPORT.json")
    if manifest_data is None or metadata_data is None:
        fail("required metadata is missing")
    inventory = {}
    try:
        lines = manifest_data.decode("ascii").splitlines()
    except UnicodeDecodeError:
        fail("manifest is not ASCII")
    for line in lines:
        match = MANIFEST_LINE.fullmatch(line)
        if not match or match.group(2) in inventory or not safe_name(match.group(2)):
            fail("manifest contains an invalid or duplicate entry")
        inventory[match.group(2)] = match.group(1)
    expected = set(entries) - {"MANIFEST.sha256"}
    if set(inventory) != expected:
        fail("manifest file set does not match the archive")
    for name, digest in inventory.items():
        if hashlib.sha256(entries[name]).hexdigest() != digest:
            fail(f"changed file: {name}")
    try:
        metadata = json.loads(metadata_data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        fail("invalid export metadata")
    metadata_keys = {"schema", "head_revision", "source_state", "working_tree_clean", "authentication", "history_included", "allowlisted"}
    if (
        not isinstance(metadata, dict)
        or not isinstance(metadata.get("head_revision"), str)
        or set(metadata) != metadata_keys
        or metadata.get("schema") != "botrange-source-export.v1"
        or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", metadata.get("head_revision", ""))
        or metadata.get("source_state") != "working-tree-snapshot"
        or type(metadata.get("working_tree_clean")) is not bool
        or metadata.get("authentication") != "unsigned"
        or metadata.get("history_included") is not False
        or metadata.get("allowlisted") is not True
    ):
        fail("unexpected export metadata")
    workflows = {PurePosixPath(name).name for name in entries if name.startswith(".github/workflows/")}
    if workflows != EXPECTED_WORKFLOWS:
        fail(f"unexpected workflow set: {sorted(workflows)}")
    readme = entries.get("README.md", b"")
    if b"Target-owned bot-defense measurement harness" not in readme and b"open-source harness" not in readme:
        fail("wrong README")
    for name, data in entries.items():
        if name.startswith(".github/workflows/") and any(token in data.lower() for token in FORBIDDEN_PUBLISH):
            fail(f"publishing trigger found in {name}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f"source_export={path}\nfiles={len(entries)}\nauthentication=unsigned\nverification=integrity-only\nsha256={digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    verify(args.archive)


if __name__ == "__main__":
    main()
