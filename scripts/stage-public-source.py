#!/usr/bin/env python3
"""Create a deterministic, unsigned, allowlisted local source export."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile
import importlib.util
import posixpath
import re
import stat
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
import sys
spec = importlib.util.spec_from_file_location("public_privacy", ROOT / "scripts/check-public-privacy.py")
privacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(privacy)

EXPECTED_WORKFLOWS = {"assessment-action.yml", "ci.yml", "dco.yml", "local-reference.yml", "podman-conformance.yml", "release-snapshot.yml", "workbench.yml"}
FORBIDDEN_PUBLISH = (b"npm publish", b"gh release create", b"actions/deploy-pages", b"softprops/action-gh-release", b"release-action")
MARKDOWN_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+['\"][^)]*['\"])?\)")

def files():
    names = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, text=True).splitlines()
    return [name for name in sorted(set(names)) if privacy.public(name)]

def check_links(selected):
    available = set(selected)
    for name in selected:
        if not name.endswith(".md"):
            continue
        text = (ROOT / name).read_text(encoding="utf-8")
        for raw in MARKDOWN_LINK.findall(text):
            target = unquote(raw.strip("<>"))
            if target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            target = target.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
            present = resolved in available or any(path.startswith(resolved.rstrip("/") + "/") for path in available)
            if resolved.startswith("../") or not present:
                raise SystemExit(f"public link target is absent: {name} -> {target}")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    selected = files()
    check_links(selected)
    check = subprocess.run([sys.executable, ROOT / "scripts/check-public-privacy.py"], cwd=ROOT, input="\n".join(selected)+"\n", text=True)
    if check.returncode: raise SystemExit(check.returncode)
    workflows = {Path(p).name for p in selected if p.startswith(".github/workflows/")}
    if workflows != EXPECTED_WORKFLOWS: raise SystemExit(f"unexpected workflow set: {sorted(workflows)}")
    for name in selected:
        if name.startswith(".github/workflows/"):
            lower = (ROOT / name).read_bytes().lower()
            if any(token in lower for token in FORBIDDEN_PUBLISH): raise SystemExit(f"publishing trigger found in {name}")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if "Target-owned bot-defense measurement harness" not in readme and "open-source harness" not in readme: raise SystemExit("wrong README selected")
    if args.output.exists(): raise SystemExit(f"refusing to overwrite {args.output}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    payload = {}
    modes = {}
    for name in selected:
        path = ROOT / name
        if path.is_symlink() or not path.is_file(): raise SystemExit(f"unsafe export entry {name}")
        payload[name] = path.read_bytes()
        modes[name] = 0o755 if path.stat().st_mode & 0o111 else 0o644
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    clean = subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=ROOT).returncode == 0 and not subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT, text=True).strip()
    metadata = json.dumps({"schema":"botrange-source-export.v1","head_revision":revision,"source_state":"working-tree-snapshot","working_tree_clean":clean,"authentication":"unsigned","history_included":False,"allowlisted":True}, sort_keys=True, indent=2).encode()+b"\n"
    payload["SOURCE-EXPORT.json"] = metadata
    modes["SOURCE-EXPORT.json"] = 0o644
    manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(payload.items()))
    payload["MANIFEST.sha256"] = manifest.encode("ascii")
    modes["MANIFEST.sha256"] = 0o644
    with zipfile.ZipFile(args.output, "x") as archive:
        for name, data in sorted(payload.items()):
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0)); entry.create_system = 3; entry.external_attr = ((stat.S_IFREG | modes[name]) << 16)
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    print(f"source_export={args.output}\nfiles={len(payload)}\nauthentication=unsigned\nsha256={hashlib.sha256(args.output.read_bytes()).hexdigest()}")

if __name__ == "__main__": main()
