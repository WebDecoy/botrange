#!/usr/bin/env python3
"""Package the locally built viewer-enabled binary as a deterministic unsigned archive."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    binary = ROOT / "bin/botrange"
    assets = ROOT / "internal/uiserver/static/build/browser/index.html"
    if not binary.is_file() or not assets.is_file():
        raise SystemExit("viewer-enabled binary is missing; run make ui first")
    if binary.stat().st_mtime_ns < assets.stat().st_mtime_ns:
        raise SystemExit("binary predates the staged viewer assets; run make ui before packaging")
    if args.output.exists(): raise SystemExit(f"refusing to overwrite {args.output}")
    machine = {"arm64":"arm64", "aarch64":"arm64", "x86_64":"amd64"}.get(platform.machine().lower(), platform.machine().lower())
    system = platform.system().lower()
    prefix = f"botrange-workbench_{system}_{machine}"
    payload = {
        f"{prefix}/botrange": binary.read_bytes(),
        f"{prefix}/README.md": (ROOT / "docs/first-success.md").read_bytes(),
        f"{prefix}/LICENSE": (ROOT / "LICENSE").read_bytes(),
        f"{prefix}/NOTICE": (ROOT / "NOTICE").read_bytes(),
    }
    for name in ("scripts/offline-first-success.sh", "testdata/assessment/domains/commerce-workflows.yaml",
                 "testdata/assessment/domains/commerce-observations.json",
                 "testdata/assessment/domains/commerce-regression-observations.json"):
        payload[f"{prefix}/{name}"] = (ROOT / name).read_bytes()
    clean = subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=ROOT).returncode == 0 and not subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT, text=True).strip()
    payload[f"{prefix}/PROVENANCE.json"] = json.dumps({"schema":"botrange-local-package.v1","head_revision":subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),"source_state":"local-working-tree-build","working_tree_clean":clean,"viewer_assets":True,"authentication":"unsigned","published":False}, sort_keys=True, indent=2).encode()+b"\n"
    manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {name.removeprefix(prefix + '/')}\n" for name, data in sorted(payload.items()))
    payload[f"{prefix}/SHA256SUMS"] = manifest.encode("ascii")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.output, "x") as archive:
        for name, data in sorted(payload.items()):
            entry = zipfile.ZipInfo(name, (1980,1,1,0,0,0)); entry.create_system = 3
            mode = 0o100755 if name.endswith(("/botrange", "/scripts/offline-first-success.sh")) else 0o100644
            entry.external_attr = mode << 16
            archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    print(f"workbench_package={args.output}\nauthentication=unsigned\nsha256={hashlib.sha256(args.output.read_bytes()).hexdigest()}")

if __name__ == "__main__": main()
