const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const { resolve, sep } = require('node:path');
const root = resolve(__dirname, '../..');
const revision = execFileSync('git', ['rev-parse', 'HEAD'], {cwd: root, encoding: 'utf8'}).trim();
const repo = 'https://github.com/WebDecoy/botrange';
const source = fs.readFileSync(resolve(root, 'README.md'), 'utf8');

function link(target, image) {
  if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target)) return target;
  if (target.startsWith('#')) return repo + target;
  const path = resolve(root, target.split(/[?#]/)[0]);
  if (!path.startsWith(root + sep) || !fs.existsSync(path)) {
    throw new Error('Invalid README link: ' + target);
  }
  const base = image ? 'https://raw.githubusercontent.com/WebDecoy/botrange'
    : repo + (fs.statSync(path).isDirectory() ? '/tree' : '/blob');
  return base + '/' + revision + '/' + target;
}

const readme = source.split(/^(`{3}[\s\S]*?^`{3}[ \t]*$)/gm).map((part, index) => {
  if (index % 2) return part;
  return part.replace(/(\b(?:src|href)=)(["'])([^"']+)\2/gi,
    (_, attr, quote, url) => attr + quote + link(url, attr.toLowerCase() === 'src=') + quote)
    .replace(/(!?\[[^\]]*\]\()([^\s)]+)/g,
      (_, start, url) => start + link(url, start.startsWith('!')));
}).join('');
fs.writeFileSync(process.argv[2], readme);
