#!/bin/sh
# Prints the Homebrew formula for a BotRange release from the checksums the
# release published. The output goes in Formula/botrange.rb of the tap.
#
#   scripts/homebrew-formula.sh 0.2.0 > botrange.rb
set -eu

version=${1:?usage: homebrew-formula.sh <version>}
version=${version#v}
base="https://github.com/WebDecoy/botrange/releases/download/v$version"
checksums=$(curl -fsSL "$base/checksums.txt")

sum() {
  value=$(printf '%s\n' "$checksums" | awk -v name="botrange_${version}_$1.tar.gz" '$2 == name { print $1 }')
  [ -n "$value" ] || {
    echo "release $version has no checksum for $1" >&2
    exit 1
  }
  printf '%s' "$value"
}

cat <<FORMULA
class Botrange < Formula
  desc "Test bot defenses and see which automated visitors a site lets through"
  homepage "https://github.com/WebDecoy/botrange"
  version "$version"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$base/botrange_${version}_darwin_arm64.tar.gz"
      sha256 "$(sum darwin_arm64)"
    end
    on_intel do
      url "$base/botrange_${version}_darwin_amd64.tar.gz"
      sha256 "$(sum darwin_amd64)"
    end
  end

  on_linux do
    on_arm do
      url "$base/botrange_${version}_linux_arm64.tar.gz"
      sha256 "$(sum linux_arm64)"
    end
    on_intel do
      url "$base/botrange_${version}_linux_amd64.tar.gz"
      sha256 "$(sum linux_amd64)"
    end
  end

  def install
    bin.install "botrange"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/botrange version")
  end
end
FORMULA
