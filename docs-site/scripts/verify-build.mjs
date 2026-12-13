import { access, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const siteRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const distRoot = path.join(siteRoot, 'dist');
const required = [
  'dist/index.html',
  'dist/guides/first-success/index.html',
  'dist/guides/assessment/index.html',
  'dist/guides/usage/index.html',
  'dist/guides/github-action/index.html',
  'dist/guides/scenario-authoring/index.html',
  'dist/guides/independent-adapter-conformance/index.html',
  'dist/reference/scoring/index.html',
  'dist/project/release-readiness/index.html',
  'dist/pagefind/pagefind.js',
];

for (const relative of required) {
  await access(path.join(siteRoot, relative));
}

const index = await readFile(path.join(siteRoot, 'dist', 'index.html'), 'utf8');
for (const expected of ['development preview', '/guides/usage/', '/project/release-readiness/']) {
  if (!index.includes(expected)) {
    throw new Error(`built overview is missing ${expected}`);
  }
}
if (index.includes('href="docs/usage.md"')) {
  throw new Error('built overview retained a repository-relative documentation link');
}

const status = await readFile(
  path.join(siteRoot, 'dist', 'project', 'release-readiness', 'index.html'),
  'utf8',
);
if (!status.includes('Human gates that local tests cannot clear')) {
  throw new Error('built status page omitted the outstanding-gates section');
}

const htmlFiles = await collectHtml(distRoot);
let checkedLinks = 0;
for (const htmlFile of htmlFiles) {
  const html = await readFile(htmlFile, 'utf8');
  for (const match of html.matchAll(/(?:href|src)="(\/[^"#?]*)/g)) {
    const target = match[1];
    const relative = target === '/'
      ? 'index.html'
      : target.endsWith('/')
        ? `${target.slice(1)}index.html`
        : target.slice(1);
    await access(path.join(distRoot, relative));
    checkedLinks += 1;
  }
}

process.stdout.write(
  `docs_site_routes=${required.length - 1} search_index=present local_links=${checkedLinks}\n`,
);

async function collectHtml(directory) {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const entryPath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...await collectHtml(entryPath));
    } else if (entry.name.endsWith('.html')) {
      files.push(entryPath);
    }
  }
  return files;
}
