#!/usr/bin/env python3
"""Verify a deterministic unsigned BotRange workbench ZIP without extracting it."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

EXPECTED = {"botrange", "README.md", "LICENSE", "NOTICE", "PROVENANCE.json", "SHA256SUMS"}
DEMO = {"scripts/offline-first-success.sh", "testdata/assessment/domains/commerce-workflows.yaml",
        "testdata/assessment/domains/commerce-observations.json",
        "testdata/assessment/domains/commerce-regression-observations.json"}
MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9/._-]+)$")
PREFIX = re.compile(r"^botrange-workbench_[a-z0-9._-]+_[a-z0-9._-]+$")
MAX_FILE = 192 << 20
MAX_TOTAL = 256 << 20


def fail(message):
    raise SystemExit(f"invalid workbench package: {message}")


def verify(path):
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as error:
        fail(str(error))
    entries = {}
    prefix = None
    total = 0
    with archive:
        for info in archive.infolist():
            name = PurePosixPath(info.filename)
            if name.is_absolute() or ".." in name.parts or len(name.parts) < 2 or str(name) != info.filename:
                fail(f"unsafe path {info.filename!r}")
            if prefix is None:
                prefix = name.parts[0]
            if name.parts[0] != prefix or info.filename in entries:
                fail("conflicting prefix or duplicate entry")
            relative = "/".join(name.parts[1:])
            if relative not in EXPECTED | DEMO:
                fail("unexpected package entry")
            mode = info.external_attr >> 16
            expected_mode = 0o755 if relative in {"botrange", "scripts/offline-first-success.sh"} else 0o644
            if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != expected_mode:
                fail(f"unsafe file mode for {info.filename}")
            if info.file_size > MAX_FILE:
                fail(f"file exceeds limit: {info.filename}")
            total += info.file_size
            if total > MAX_TOTAL:
                fail("total size exceeds limit")
            try:
                entries[info.filename] = archive.read(info)
            except (OSError, RuntimeError, zipfile.BadZipFile) as error:
                fail(f"unreadable file {info.filename}: {error}")
    if prefix is None or not PREFIX.fullmatch(prefix):
        fail("missing workbench package prefix")
    basenames = {name.split("/", 1)[1] for name in entries}
    if basenames not in (EXPECTED, EXPECTED | DEMO):
        fail(f"unexpected file set: {sorted(basenames)}")
    by_name = {name.split("/", 1)[1]: data for name, data in entries.items()}
    inventory = {}
    try:
        lines = by_name["SHA256SUMS"].decode("ascii").splitlines()
    except UnicodeDecodeError:
        fail("checksum inventory is not ASCII")
    for line in lines:
        match = MANIFEST_LINE.fullmatch(line)
        if not match or match.group(2) in inventory:
            fail("invalid or duplicate checksum entry")
        inventory[match.group(2)] = match.group(1)
    if set(inventory) != basenames - {"SHA256SUMS"}:
        fail("checksum file set does not match the package")
    for name, digest in inventory.items():
        if hashlib.sha256(by_name[name]).hexdigest() != digest:
            fail(f"changed file: {name}")
    try:
        provenance = json.loads(by_name["PROVENANCE.json"])
    except (UnicodeDecodeError, json.JSONDecodeError):
        fail("invalid provenance metadata")
    provenance_keys = {"schema", "head_revision", "source_state", "working_tree_clean", "viewer_assets", "authentication", "published"}
    if (
        not isinstance(provenance, dict)
        or not isinstance(provenance.get("head_revision"), str)
        or set(provenance) != provenance_keys
        or provenance.get("schema") != "botrange-local-package.v1"
        or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", provenance.get("head_revision", ""))
        or provenance.get("source_state") != "local-working-tree-build"
        or type(provenance.get("working_tree_clean")) is not bool
        or provenance.get("viewer_assets") is not True
        or provenance.get("authentication") != "unsigned"
        or provenance.get("published") is not False
    ):
        fail("unexpected provenance state")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f"workbench_package={path}\nintegrity=verified\nauthentication=unsigned\npublished=false\nsha256={digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    verify(args.archive)


if __name__ == "__main__":
    main()
