#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export VERSION=${1#v}
output=$(mktemp -d)
trap 'rm -rf "$output"' EXIT
mkdir "$output/native"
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
  description: 'Test bot defenses, review saved evidence and verify workflow fixes with the BotRange CLI and local workbench.',
  bin: {botrange: 'botrange.cjs'},
  files: ['native', 'botrange.cjs', 'LICENSE', 'NOTICE', 'THIRD-PARTY.md', 'UI-NOTICES.txt'],
  os: ['darwin','linux'], cpu: ['arm64','x64'], engines: {node: '>=18'}
});
fs.writeFileSync(dir + '/package.json', JSON.stringify(pkg,null,2) + '\n');
fs.writeFileSync(dir + '/README.md', fs.readFileSync('scripts/npm/README.md','utf8').replaceAll('@VERSION','@'+version));
JS
cp scripts/npm/botrange.cjs LICENSE NOTICE THIRD-PARTY.md "$output/"
(cd ui && npm ci --ignore-scripts --no-fund && npm run build)
cp internal/uiserver/static/build/browser/notices.txt "$output/UI-NOTICES.txt"
for target in darwin-arm64 darwin-amd64 linux-arm64 linux-amd64; do
  CGO_ENABLED=0 GOOS=${target%-*} GOARCH=${target#*-} go build -mod=readonly -trimpath -ldflags="-s -w" -o "$output/native/$target" ./cmd/botrange
done
mkdir -p dist
npm pack "$output" --ignore-scripts --pack-destination dist
archive="$PWD/dist/botrange-$VERSION.tgz"
mkdir "$output/test"
npm install --prefix "$output/test" --offline --ignore-scripts --no-audit --no-fund "$archive"
cli="$output/test/node_modules/.bin/botrange"
"$cli" compatibility show >/dev/null
BOTRANGE_BINARY="$cli" ./scripts/offline-first-success.sh "$output/demo"
