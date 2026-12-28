import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const siteRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const repositoryRoot = path.resolve(siteRoot, '..');
const outputRoot = path.join(siteRoot, 'src', 'content', 'docs');
const assetRoot = path.join(siteRoot, 'public', 'assets');

const pages = [
  ['README.md', 'index.md', 'BotRange', 1],
  ['docs/first-success.md', 'guides/first-success.md', 'Offline first success', 1],
  ['docs/usage.md', 'guides/usage.md', 'Usage and command reference', 2],
  ['docs/assessment.md', 'guides/assessment.md', 'Saved-data assessment', 3],
  ['docs/scenario-authoring.md', 'guides/scenario-authoring.md', 'Scenario authoring', 4],
  ['docs/adapters.md', 'guides/adapters.md', 'Detector adapters', 5],
  ['docs/independent-adapter-conformance.md', 'guides/independent-adapter-conformance.md', 'Independent adapter conformance', 6],
  ['docs/ci-release.md', 'guides/ci-release.md', 'CI and nonpublishing release preparation', 7],
  ['docs/github-action.md', 'guides/github-action.md', 'GitHub Action', 8],
  ['docs/workbench.md', 'guides/workbench.md', 'Local report viewer', 9],
  ['SCORING.md', 'reference/scoring.md', 'Scoring and uncertainty', 1],
  ['sdk/README.md', 'reference/adapter-sdk.md', 'Adapter SDKs', 2],
  ['SUPPORT.md', 'project/support.md', 'Support and compatibility', 1],
  ['SECURITY.md', 'project/security.md', 'Security policy', 2],
  ['ACCEPTABLE_USE.md', 'project/acceptable-use.md', 'Acceptable use', 3],
  ['CONTRIBUTING.md', 'project/contributing.md', 'Contributing', 4],
  ['THIRD-PARTY.md', 'project/third-party.md', 'Third-party software', 5],
  ['TRADEMARK.md', 'project/trademark.md', 'Trademark policy', 6],
  ['CODE_OF_CONDUCT.md', 'project/code-of-conduct.md', 'Code of conduct', 7],
  ['ACCESSIBILITY.md', 'project/accessibility.md', 'Accessibility', 8],
  ['NOTICE', 'project/notice.md', 'Notices', 9],
  ['docs/release-readiness.md', 'project/release-readiness.md', 'Open-source release readiness', 10],
];

const routeBySource = new Map(
  pages.map(([source, destination]) => [source, routeFor(destination)]),
);

function routeFor(destination) {
  if (destination === 'index.md') return '/';
  return `/${destination.replace(/\.md$/, '')}/`;
}

function quote(value) {
  return JSON.stringify(value);
}

function rewriteLinks(markdown, source) {
  const sourceDirectory = path.posix.dirname(source);
  return markdown
    .replace(/(href|src)="docs\/assets\/([^"#?]+)"/g, '$1="/assets/$2"')
    .replace(/href="([^"#][^"]*)"/g, (match, target) => {
      if (/^(?:[a-z]+:|\/)/i.test(target)) return match;
      return `href="${rewriteTarget(target, sourceDirectory)}"`;
    })
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (match, label, target) => {
      if (/^(?:[a-z]+:|#|\/)/i.test(target)) return match;
      return `[${label}](${rewriteTarget(target, sourceDirectory)})`;
    });
}

function rewriteTarget(target, sourceDirectory) {
  const [filePart, fragment = ''] = target.split('#', 2);
  const normalized = path.posix.normalize(path.posix.join(sourceDirectory, filePart));
  const route = routeBySource.get(normalized);
  if (route) return `${route}${fragment ? `#${fragment}` : ''}`;
  const githubPath = normalized.split('/').map(encodeURIComponent).join('/');
  return `https://github.com/WebDecoy/botrange/blob/main/${githubPath}${fragment ? `#${fragment}` : ''}`;
}

function removeFirstHeading(markdown) {
  let start = 0;
  while (markdown.startsWith('<p', start)) {
    const end = markdown.indexOf('</p>', start + 2);
    if (end === -1) return markdown;
    start = end + 4;
    while (start < markdown.length && /\s/.test(markdown[start])) start++;
  }
  if (!markdown.startsWith('# ', start)) return markdown;
  let end = markdown.indexOf('\n', start + 2);
  if (end < 0) return markdown;
  while (markdown[end] === '\n') end++;
  return markdown.slice(0, start) + markdown.slice(end);
}

await rm(outputRoot, { recursive: true, force: true });
await rm(assetRoot, { recursive: true, force: true });
await mkdir(outputRoot, { recursive: true });
await mkdir(assetRoot, { recursive: true });

for (const [source, destination, title, order] of pages) {
  const sourcePath = path.join(repositoryRoot, source);
  const destinationPath = path.join(outputRoot, destination);
  let markdown = await readFile(sourcePath, 'utf8');
  markdown = removeFirstHeading(rewriteLinks(markdown, source));
  const frontmatter = [
    '---',
    `title: ${quote(title)}`,
    'sidebar:',
    `  order: ${order}`,
    '---',
    '',
  ].join('\n');
  await mkdir(path.dirname(destinationPath), { recursive: true });
  await writeFile(destinationPath, `${frontmatter}${markdown}`, 'utf8');
}

await cp(
  path.join(repositoryRoot, 'docs', 'assets', 'check.gif'),
  path.join(assetRoot, 'check.gif'),
);
await cp(
  path.join(repositoryRoot, 'docs', 'assets', 'botrange-banner.png'),
  path.join(assetRoot, 'botrange-banner.png'),
);
await cp(
  path.join(repositoryRoot, 'docs', 'assets', 'botrange-hero.jpg'),
  path.join(assetRoot, 'botrange-hero.jpg'),
);
await cp(
  path.join(repositoryRoot, 'docs', 'assets', 'botrange-banner.svg'),
  path.join(assetRoot, 'botrange-banner.svg'),
);
await cp(
  path.join(repositoryRoot, 'docs', 'assets', 'webdecoy-logo.png'),
  path.join(assetRoot, 'webdecoy-logo.png'),
);

process.stdout.write(`docs_site_pages=${pages.length}\n`);
