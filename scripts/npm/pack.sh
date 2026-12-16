#!/usr/bin/env bash
# Builds the npm package. It carries a launcher and the SHA-256 of each
# release archive; the launcher downloads the archive for the machine it
# runs on. Pass the release tag. When that release has published archives
# their checksums are used and the test downloads them from GitHub;
# otherwise, as in a dry run, archives are built here and served locally.
set -euo pipefail
cd "$(dirname "$0")/../.."
export VERSION=${1#v}
output=$(mktemp -d)
trap 'rm -rf "$output"' EXIT
node - "$output" <<'JS'
const fs = require('node:fs');
const dir = process.argv[2];
const version = process.env.VERSION;
if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.test(version)) {
  throw new Error('Expected a semantic version such as v1.2.3 or v1.2.3-beta.1');
}
const pkg = require('./package.json');
delete pkg.private;
Object.assign(pkg, {
  version,
  bin: {botrange: 'botrange.cjs'},
  files: ['botrange.cjs', 'checksums.json', 'LICENSE', 'NOTICE', 'THIRD-PARTY.md'],
  os: ['darwin','linux'], cpu: ['arm64','x64'], engines: {node: '>=18'}
});
fs.writeFileSync(dir + '/package.json', JSON.stringify(pkg,null,2) + '\n');
JS
node scripts/npm/readme.cjs "$output/README.md"
cp scripts/npm/botrange.cjs LICENSE NOTICE THIRD-PARTY.md "$output/"

release="https://github.com/WebDecoy/botrange/releases/download/v$VERSION"
if curl -fsSL "$release/checksums.txt" -o "$output/checksums.txt" 2>/dev/null; then
  base="$release"
else
  echo "No published archives for v$VERSION; building them here for the package test."
  archives="$output/archives"
  mkdir -p "$archives"
  (cd ui && npm ci --ignore-scripts --no-fund && npm run build)
  cp internal/uiserver/static/build/browser/notices.txt "$output/UI-NOTICES.txt"
  for target in darwin_arm64 darwin_amd64 linux_arm64 linux_amd64; do
    stage="$output/stage-$target"
    mkdir "$stage"
    CGO_ENABLED=0 GOOS=${target%_*} GOARCH=${target#*_} go build -mod=readonly -trimpath -ldflags="-s -w" -o "$stage/botrange" ./cmd/botrange
    cp "$output/UI-NOTICES.txt" "$stage/"
    tar -czf "$archives/botrange_${VERSION}_${target}.tar.gz" -C "$stage" botrange UI-NOTICES.txt
  done
  (cd "$archives" && shasum -a 256 botrange_*.tar.gz) > "$output/checksums.txt"
  base="file://$archives"
fi
node - "$output" <<'JS'
const fs = require('node:fs');
const dir = process.argv[2];
const version = process.env.VERSION;
const sums = {};
for (const line of fs.readFileSync(dir + '/checksums.txt', 'utf8').split('\n')) {
  const [sum, name] = line.trim().split(/\s+/);
  if (/^[0-9a-f]{64}$/.test(sum || '') && /_(darwin|linux)_(amd64|arm64)\.tar\.gz$/.test(name || '')) sums[name] = sum;
}
for (const target of ['darwin_arm64', 'darwin_amd64', 'linux_arm64', 'linux_amd64']) {
  if (!sums['botrange_' + version + '_' + target + '.tar.gz']) throw new Error('checksums.txt lacks the ' + target + ' archive');
}
fs.writeFileSync(dir + '/checksums.json', JSON.stringify(sums, null, 2) + '\n');
fs.rmSync(dir + '/checksums.txt');
JS
mkdir -p dist
rm -f "dist/botrange-$VERSION.tgz"
npm pack "$output" --ignore-scripts --pack-destination dist
archive="$PWD/dist/botrange-$VERSION.tgz"
mkdir "$output/test"
npm install --prefix "$output/test" --offline --ignore-scripts --no-audit --no-fund "$archive"
cli="$output/test/node_modules/.bin/botrange"
export BOTRANGE_CACHE_DIR="$output/cache" BOTRANGE_DOWNLOAD_BASE="$base"
"$cli" compatibility show >/dev/null
test "$("$cli" version)" = "$VERSION" || [ "$base" != "$release" ]
BOTRANGE_BINARY="$cli" ./scripts/offline-first-success.sh "$output/demo"
