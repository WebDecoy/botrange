#!/bin/sh
# Installs the BotRange CLI for macOS or Linux from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/WebDecoy/botrange/main/install.sh | sh
#
# BOTRANGE_VERSION      a release to install, such as 0.2.0. Default: the
#                       newest stable release, or the newest preview when no
#                       stable release ships binaries yet.
# BOTRANGE_INSTALL_DIR  where to put the binary. Default: $HOME/.local/bin.
#
# The download is checked against the release's checksums before anything is
# installed. Nothing is installed when the check fails.
set -eu

repository="WebDecoy/botrange"
releases="https://github.com/$repository/releases"
install_dir=${BOTRANGE_INSTALL_DIR:-"$HOME/.local/bin"}

fail() {
  echo "botrange install: $*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "$1 is required"
}

need curl
need tar
need uname

case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  *) fail "only macOS and Linux are supported; on Windows use WSL" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) fail "unsupported processor $(uname -m); binaries exist for x64 and ARM64" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
  fail "sha256sum or shasum is required to check the download"
fi

# has_binaries reports whether a release ships the archives this script uses.
has_binaries() {
  curl -fsSL -o /dev/null "$releases/download/v$1/checksums.txt" 2>/dev/null
}

# newest_release prints the newest version that ships binaries: a stable
# release when there is one, otherwise a preview.
newest_release() {
  tags=$(curl -fsSL "$releases.atom" | sed -n 's|.*/releases/tag/v\([0-9][0-9A-Za-z.-]*\)".*|\1|p')
  [ -n "$tags" ] || fail "could not list releases; set BOTRANGE_VERSION to install a specific one"
  for tag in $tags; do
    case "$tag" in *-*) continue ;; esac
    if has_binaries "$tag"; then
      echo "$tag"
      return
    fi
  done
  for tag in $tags; do
    if has_binaries "$tag"; then
      echo "$tag"
      return
    fi
  done
  fail "no release ships binaries yet"
}

version=${BOTRANGE_VERSION:-}
version=${version#v}
if [ -z "$version" ]; then
  version=$(newest_release)
fi
case "$version" in
  *[!0-9A-Za-z.-]* | "") fail "\"$version\" is not a release version" ;;
esac

archive="botrange_${version}_${os}_${arch}.tar.gz"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

echo "Downloading BotRange $version for $os/$arch ..."
curl -fsSL -o "$work/checksums.txt" "$releases/download/v$version/checksums.txt" ||
  fail "release $version has no binaries; see $releases"
curl -fsSL -o "$work/$archive" "$releases/download/v$version/$archive" ||
  fail "release $version has no binary for $os/$arch"

expected=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$work/checksums.txt")
[ -n "$expected" ] || fail "the release's checksums do not list $archive"
actual=$(sha256 "$work/$archive")
[ "$expected" = "$actual" ] || fail "the download does not match the release's checksum; nothing was installed"

tar -xzf "$work/$archive" -C "$work" botrange
[ -f "$work/botrange" ] || fail "the archive has no botrange binary"
mkdir -p "$install_dir"
mv "$work/botrange" "$install_dir/botrange"
chmod 755 "$install_dir/botrange"

echo "Installed $("$install_dir/botrange" version) to $install_dir/botrange"
case ":$PATH:" in
  *":$install_dir:"*) ;;
  *) echo "Add $install_dir to your PATH to run it as botrange." ;;
esac
echo "Try: botrange check example.com"
