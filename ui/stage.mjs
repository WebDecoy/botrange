import { readFileSync, writeFileSync, cpSync, copyFileSync, mkdirSync, rmSync } from 'node:fs';
const to = '../internal/uiserver/static/build';
rmSync(to, { recursive: true, force: true });
cpSync('dist', to, { recursive: true });
const target = to + '/browser';
mkdirSync(target + '/schemas');
for (const kind of ['assessment', 'manifest', 'report', 'verdict', 'investigation']) {
  const file = kind + '.v1.schema.json';
  copyFileSync('../schemas/' + file, target + '/schemas/' + file);
}
copyFileSync('../docs/assets/webdecoy-logo.png', target + '/webdecoy-logo.png');

const notices = [
  'dist/3rdpartylicenses.txt',
  'node_modules/@fontsource-variable/ibm-plex-sans/LICENSE',
  'node_modules/@lucide/angular/LICENSE',
];
writeFileSync(target + '/notices.txt', notices.map((file) => readFileSync(file, 'utf8')).join('\n\n'));
