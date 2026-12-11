#!/usr/bin/env bash
set -euo pipefail
umask 0027

if [[ $# -ne 2 ]]; then
  echo "usage: stage-ci-artifacts.sh RUN_DIRECTORY DESTINATION" >&2
  exit 2
fi

run_directory=$1
destination=$2

if [[ ! -d "$run_directory" || -L "$run_directory" ]]; then
  echo "run directory must be a real directory" >&2
  exit 2
fi
if [[ -e "$destination" || -L "$destination" ]]; then
  echo "destination already exists; refusing to overwrite it" >&2
  exit 2
fi

run_directory=$(realpath "$run_directory")
mkdir -m 0750 "$destination"
destination=$(realpath "$destination")

copy_required() {
  local relative=$1
  local source="$run_directory/$relative"
  if [[ ! -f "$source" || -L "$source" ]]; then
    echo "required redacted artifact is missing or is a symlink: $relative" >&2
    exit 1
  fi
  mkdir -p "$destination/$(dirname "$relative")"
  install -m 0640 "$source" "$destination/$relative"
}

for relative in manifest.json manifest.jws report.json report.html events.jsonl; do
  copy_required "$relative"
done

shareable_count=0
if [[ -d "$run_directory/cells" && ! -L "$run_directory/cells" ]]; then
  while IFS= read -r -d '' source; do
    if [[ -L "$source" ]]; then
      echo "shareable evidence must not be a symlink: $source" >&2
      exit 1
    fi
    relative=${source#"$run_directory"/}
    if [[ ! "$relative" =~ ^cells/[a-f0-9]{24}/evidence/shareable\.json$ ]]; then
      echo "unexpected shareable evidence path: $relative" >&2
      exit 1
    fi
    mkdir -p "$destination/$(dirname "$relative")"
    install -m 0640 "$source" "$destination/$relative"
    shareable_count=$((shareable_count + 1))
  done < <(find "$run_directory/cells" -mindepth 3 -maxdepth 3 -type f -path '*/evidence/shareable.json' -print0)
fi

if [[ $shareable_count -eq 0 ]]; then
  echo "run contains no redacted shareable findings" >&2
  exit 1
fi

staged_symlink=$(find "$destination" -type l -print -quit)
if [[ -n "$staged_symlink" ]]; then
  echo "staged artifact set contains a symlink" >&2
  exit 1
fi

printf 'staged_redacted_files=%s\n' "$(find "$destination" -type f | wc -l | tr -d ' ')"
