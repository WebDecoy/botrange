#!/usr/bin/env python3
"""Report unresolved SPDX license assertions without guessing or approving them."""
import json
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def unresolved(document):
    records = []
    for package in document.get("packages", []):
        fields = (package.get("licenseConcluded"), package.get("licenseDeclared"))
        if "NOASSERTION" not in fields:
            continue
        locators = [
            item.get("referenceLocator", "")
            for item in package.get("externalRefs", [])
            if item.get("referenceCategory") == "PACKAGE-MANAGER" and item.get("referenceLocator")
        ]
        records.append({
            "name": package.get("name", "unnamed-package"),
            "version": package.get("versionInfo", "unknown"),
            "spdx_id": package.get("SPDXID", "unknown"),
            "package_locator": sorted(locators)[0] if locators else "not_provided",
            "declared": package.get("licenseDeclared", "NOASSERTION"),
            "concluded": package.get("licenseConcluded", "NOASSERTION"),
            "review": "pending_source_evidence",
        })
    return sorted(records, key=lambda item: (item["name"], item["version"], item["spdx_id"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--details", action="store_true", help="list path-safe package coordinates for a human source-evidence review")
    args = parser.parse_args()
    document = json.loads((ROOT / "docs/sbom/botrange-image.spdx.json").read_text(encoding="utf-8"))
    pending = unresolved(document)
    if args.details:
        for item in pending:
            print("license_review=pending " + " ".join(
                f"{key}={json.dumps(item[key], ensure_ascii=True)}"
                for key in ("name", "version", "spdx_id", "package_locator", "declared", "concluded")
            ))
    print(f"noassertion_entries={len(pending)} unique_names={len({item['name'] for item in pending})} legal_approval=false")


if __name__ == "__main__":
    main()
