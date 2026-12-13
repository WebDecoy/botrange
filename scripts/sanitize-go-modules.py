#!/usr/bin/env python3
"""Remove machine-local filesystem fields from a stream of `go list -m -json` objects."""
import json
import sys

text = sys.stdin.read()
decoder = json.JSONDecoder()
index = 0
items = []
while index < len(text):
    while index < len(text) and text[index].isspace():
        index += 1
    if index == len(text):
        break
    item, index = decoder.raw_decode(text, index)
    for key in ("Dir", "GoMod"):
        item.pop(key, None)
    if isinstance(item.get("Replace"), dict):
        item["Replace"].pop("Dir", None)
        item["Replace"].pop("GoMod", None)
    items.append(item)
for item in items:
    # Preserve `go list` field order and indentation so regeneration produces
    # a focused diff while omitting machine-local paths.
    print(json.dumps(item, indent="\t"))
