import { test, expect, type Page } from '@playwright/test';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { once } from 'node:events';
import AxeBuilder from '@axe-core/playwright';

const feed = 'https://status.example.test/health.json';
const headers = { 'access-control-allow-origin': '*' };
async function openHealth(page: Page) {
  const child = spawn('../bin/botrange', ['ui'], { stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    const link = (await once(child.stdout, 'data'))[0].toString().trim().split('\n').at(-1);
    await page.goto(link);
    await page.getByRole('button', { name: 'Open site checks' }).click();
    await expect(page.getByRole('heading', { name: 'Check bot access' })).toBeVisible();
    await page.getByText('Site health', { exact: true }).click();
    await expect(page.getByRole('button', { name: 'Import report' })).toBeVisible();
  } catch (error) {
    child.kill();
    throw error;
  }
  return child;
}

test('reads published status once per click without credentials or automatic refresh', async ({ page }) => {
  const calls: string[] = [];
  await page
    .context()
    .addCookies([{ url: feed, name: 'private', value: 'example', sameSite: 'None', secure: true }]);
  await page.context().route(
    (url) => url.protocol === 'https:',
    async (route) => {
      const request = route.request();
      const fields = await request.allHeaders();
      expect(request.method()).toBe('GET');
      for (const name of ['cookie', 'referer', 'authorization', 'x-csrf', 'x-bootstrap'])
        expect(fields[name]).toBeUndefined();
      calls.push(request.url());
      if (calls.length === 1) return route.fulfill({ json: { status: { indicator: 'none' } }, headers });
      if (calls.length === 2) return route.fulfill({ json: { status: 'warn' }, headers });
      return route.fulfill({ status: 503, json: { status: 'fail' }, headers });
    },
  );
  const server = await openHealth(page);
  try {
    const check = page.getByRole('button', { name: 'Check now' });
    const input = page.getByLabel('Health feed URL');
    await expect(input).toHaveValue('');
    await input.fill(feed);
    expect(calls).toEqual([]);
    await check.click();
    const latest = page.getByRole('article').first();
    await expect(latest).toContainText('Operational');
    await expect(latest).toContainText(/\d+ ms/);
    await input.fill(feed);
    await input.press('Enter');
    await expect(latest).toContainText('Degraded');
    await check.click();
    await expect(latest).toContainText('Outage');
    expect(calls).toEqual([feed, feed, feed]);
    for (const width of [1440, 768, 360]) {
      await page.setViewportSize({ width, height: 860 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      const result = await new AxeBuilder({ page }).analyze();
      expect(result.violations.map((v) => [v.id, v.nodes[0].failureSummary])).toEqual([]);
    }
    await page.getByRole('button', { name: 'Clear history' }).click();
    await expect(latest).toHaveCount(0);
    await check.click();
    await expect(latest).toBeVisible();
    await page.reload();
    await page.getByText('Site health', { exact: true }).click();
    await expect(input).toHaveValue('');
    await expect(latest).toHaveCount(0);
    expect(calls.length).toEqual(4);
  } finally {
    server.kill();
  }
});

test('rejects unsupported addresses and keeps unreadable feeds distinct from outages', async ({ page }) => {
  const calls: string[] = [];
  await page.context().route(
    (url) => url.protocol === 'https:',
    async (route) => {
      calls.push(route.request().url());
      switch (calls.length) {
        case 1:
          return route.fulfill({ status: 503, json: { status: 'ok' }, headers });
        case 2:
          return route.fulfill({ contentType: 'text/html', body: '<b>untrusted</b>', headers });
        case 3:
          return route.fulfill({ json: { status: 'ok', extra: 'a'.repeat(65536) }, headers });
        case 4:
          return route.fulfill({ json: { status: 'none' }, headers });
        case 5:
          return route.fulfill({ status: 302, headers: { ...headers, location: feed + '/next' } });
        default:
          return route.abort();
      }
    },
  );
  const server = await openHealth(page);
  try {
    const input = page.getByLabel('Health feed URL');
    const check = page.getByRole('button', { name: 'Check now' });
    for (const value of [
      'http://example.test/health',
      'https://127.0.0.1/status',
      'https://example.test/',
      'https://a:b@example.test/status',
      feed + '?query=1',
      feed + '#hash',
      'https://example.test:8080/health',
    ]) {
      await input.fill(value);
      await check.click();
      await expect(page.getByRole('alert')).toBeVisible();
    }
    expect(calls.length).toEqual(0);
    await input.fill(feed);
    for (let n = 1; n <= 6; n++) {
      await check.click();
      await expect(page.getByText('Unknown', { exact: true })).toHaveCount(n);
    }
    expect(calls).toEqual(Array(6).fill(feed));
    await expect(page.getByText('untrusted')).toHaveCount(0);
    await expect(page.getByText('Outage')).toHaveCount(0);
  } finally {
    server.kill();
  }
});

test('cancel a pending read without saving a result', async ({ page }) => {
  const server = await openHealth(page);
  try {
    await page.context().route(feed, async (route) => {
      await page.getByRole('button', { name: 'Cancel' }).click();
      await route.abort();
    });
    await page.getByLabel('Health feed URL').fill(feed);
    await page.getByRole('button', { name: 'Check now' }).click();
    await expect(page.getByText('Check cancelled.')).toBeVisible();
    await expect(page.getByRole('article')).toHaveCount(0);
  } finally {
    server.kill();
  }
});

test('bounds tab history and distinguishes a timeout from an outage', async ({ page }) => {
  const server = await openHealth(page);
  try {
    let calls = 0;
    await page.context().route(feed, async (route) => {
      calls++;
      if (calls === 1) {
        await page.getByText('No status received within 10 seconds.').waitFor({ timeout: 15000 });
        return route.abort();
      }
      return route.fulfill({ json: { status: 'pass' }, headers });
    });
    await page.getByLabel('Health feed URL').fill(feed);
    const check = page.getByRole('button', { name: 'Check now' });
    await check.click();
    await expect(page.getByRole('article')).toContainText('Unknown', { timeout: 15000 });
    for (let i = 1; i <= 20; i++) {
      await check.click();
      await expect(page.getByText('Operational', { exact: true })).toHaveCount(i);
    }
    await expect(page.getByRole('article')).toHaveCount(20);
    await expect(page.getByText('Unknown', { exact: true })).toHaveCount(0);
  } finally {
    server.kill();
  }
});

test('runs the CLI bot check on the entered site and displays its visitor results', async ({ page }) => {
  const site = createServer((_req, res) => {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('Forbidden');
  }).listen(0, '127.0.0.1');
  await once(site, 'listening');
  const address = site.address();
  if (!address || typeof address === 'string') throw Error('Missing fixture port');
  const url = `http://127.0.0.1:${address.port}/shop`;
  const server = await openHealth(page);
  try {
    await page.getByLabel('Health feed URL').fill(url);
    await page.getByText('Bot check', { exact: true }).click();
    await expect(page.getByLabel('Site URL')).toHaveValue(url);
    await page.getByRole('button', { name: 'Run bot check' }).click();
    await expect(page.getByRole('status')).toContainText('Checking automated visitors');
    const results = page.getByRole('region', { name: 'Bot check results' });
    await expect(results).toBeVisible({ timeout: 35000 });
    await expect(results).toContainText(url);
    await expect(results).toContainText('protected');
    const script = results.getByRole('article').filter({ hasText: 'Simple script' });
    await expect(script).toContainText('blocked (HTTP 403 Forbidden)');
    await expect(results).toContainText('Automated browser');
    await page.getByLabel('Site URL').fill('file:///example');
    await page.getByLabel('Site URL').press('Enter');
    await expect(page.getByRole('alert')).toContainText('HTTP or HTTPS');
    await expect(results).toHaveCount(0);
  } finally {
    server.kill();
    site.close();
  }
});

test('cancelling a bot check stops its pending site request', async ({ page }) => {
  const site = createServer().listen(0, '127.0.0.1');
  await once(site, 'listening');
  const address = site.address();
  if (!address || typeof address === 'string') throw Error('Missing fixture port');
  const server = await openHealth(page);
  try {
    const request = once(site, 'request');
    await page.getByText('Bot check', { exact: true }).click();
    await page.getByLabel('Site URL').fill(`http://127.0.0.1:${address.port}`);
    await page.getByRole('button', { name: 'Run bot check' }).click();
    const [, response] = await request;
    const stopped = once(response, 'close');
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(page.getByRole('status')).toHaveText('Check cancelled.');
    await stopped;
    await expect(page.getByRole('region', { name: 'Bot check results' })).toHaveCount(0);
  } finally {
    server.kill();
    site.closeAllConnections();
    site.close();
  }
});

test('switch between checks and model settings with the desktop sidebar and mobile drawer', async ({ page }) => {
  const server = await openHealth(page);
  try {
    await page.context().route('**/api/models', route => route.fulfill({ json: [] }));
    await page.getByLabel('Health feed URL').fill(feed);
    const nav = page.getByRole('navigation', { name: 'Workbench' });
    await nav.getByRole('button', { name: 'Local models' }).click();
    await page.getByLabel('Custom model ID').fill('team/model-v2');
    await expect(page.getByRole('button', { name: 'Copy model ID' })).toBeVisible();
    await page.goBack();
    await expect(page.getByLabel('Health feed URL')).toHaveValue(feed);
    await page.setViewportSize({ width: 360, height: 800 });
    await page.getByRole('button', { name: 'Toggle navigation' }).click();
    await nav.getByRole('button', { name: 'Local models' }).click();
    await expect(page.getByLabel('Custom model ID')).toHaveValue('team/model-v2');
    await expect(nav).toBeHidden();
    await page.getByRole('button', { name: 'Refresh models' }).click();
    await expect(page.getByLabel('Custom model ID')).toHaveValue('team/model-v2');
  } finally {
    server.kill();
  }
});

test('run the AI visitor with the chosen model and show the action outcomes', async ({ page }) => {
  const server = await openHealth(page);
  try {
    await page.route('**/api/models', route => route.fulfill({ json: [{
      provider: 'LM Studio', status: 'ready', models: ['team/visitor','team/second'].map(id => ({ id, kind: 'Language model', bytes: 0 })),
    }] }));
    await page.getByLabel('Health feed URL').fill(feed);
    await page.getByRole('radio', { name: 'AI visitor' }).click();
    await expect(page.getByRole('navigation').getByRole('button', { name: 'Site checks' })).toHaveAttribute('aria-current', 'page');
    const run = page.getByRole('button', { name: 'Start visit' });
    await expect(run).toBeDisabled();
    await page.getByRole('combobox', { name: 'LM Studio model' }).click();
    await page.getByRole('option', { name: 'team/visitor' }).click();
    await expect(page.getByLabel('Site URL')).toBeHidden();
    await page.route('**/api/ai-visitor', route => {
      expect(route.request().postDataJSON()).toEqual({ model: 'team/visitor' });
      return route.fulfill({ json: {
        session: { model: 'team/visitor', outcome: 'completed', usage: { total_tokens: 12 },
          turns: [{ sequence: 1, action: 'catalog' }, { sequence: 2, action: 'finish' }] },
        statuses: [200],
      } });
    });
    await run.click();
    const visit = page.getByRole('region', { name: 'Visit results' });
    await expect(visit.getByRole('heading', { level: 2 })).toHaveText('Visit complete');
    await expect(visit).toContainText('team/visitor');
    await expect(visit.getByRole('listitem').first()).toHaveText(/Browse catalog\s+HTTP 200/);
    await expect(visit).toContainText('12 tokens');
    await expect(visit).toContainText('Built-in store');
    await page.unroute('**/api/ai-visitor');
    await page.route('**/api/ai-visitor', route => {
      expect(route.request().postDataJSON()).toEqual({ model: 'team/visitor', url: 'https://staging.example.test/shop' });
      return route.fulfill({ json: {
        session: { model: 'team/visitor', outcome: 'completed', usage: { total_tokens: 20 },
          turns: [{ sequence: 1, action: 'catalog' }, { sequence: 2, action: 'open_product' }, { sequence: 3, action: 'finish' }] },
        statuses: [200, 403], target: 'https://staging.example.test/shop',
        pages: ['https://staging.example.test/shop', 'https://staging.example.test/items/two'],
        findings: ['allowed: served', 'blocked: refused'], analysis: 'The site served the page and refused the product.',
        test: { id: 'chrome', name: 'Chrome headers' }, runs: [{ test: { id: 'chrome', name: 'Chrome headers' }, outcome: 'completed', statuses: [200, 403] }],
        next: { id: 'ai-agent', name: 'Named AI agent', by: 'model' },
      } });
    });
    await page.getByLabel('Address to visit').fill(' https://staging.example.test/shop ');
    await run.click();
    await expect(visit).toContainText('20 tokens · https://staging.example.test/shop');
    await expect(visit.getByRole('listitem').nth(1)).toHaveText(/Open product\s+HTTP 403\s*blocked: refused\s*https:\/\/staging\.example\.test\/items\/two/);
    await expect(visit).toContainText('The site served the page and refused the product.');
    await expect(visit).toContainText('Test 1: Chrome headers');
    await expect(visit).toContainText('Named AI agent. The model chose it');
    await page.unroute('**/api/ai-visitor');
    await page.route('**/api/ai-visitor', route => {
      expect(route.request().postDataJSON()).toEqual({ model: 'team/visitor', url: 'https://staging.example.test/shop', test: 'ai-agent' });
      return route.fulfill({ json: {
        session: { model: 'team/visitor', outcome: 'completed', usage: { total_tokens: 31 },
          turns: [{ sequence: 1, action: 'catalog' }, { sequence: 2, action: 'finish' }] },
        statuses: [403], target: 'https://staging.example.test/shop', pages: ['https://staging.example.test/shop'],
        findings: ['blocked: refused'], analysis: 'Naming an AI agent got the visit refused.',
        test: { id: 'ai-agent', name: 'Named AI agent' },
        runs: [{ test: { id: 'chrome', name: 'Chrome headers' }, outcome: 'completed', statuses: [200, 403] },
          { test: { id: 'ai-agent', name: 'Named AI agent' }, outcome: 'completed', statuses: [403] }],
      } });
    });
    await visit.getByRole('button', { name: 'Run next test' }).click();
    await expect(visit).toContainText('Test 2: Named AI agent');
    await expect(visit).toContainText('Chrome headers: Visit complete, HTTP 200, 403');
    await expect(visit).toContainText('Every test BotRange can run on this site has run.');
    await expect(visit.getByRole('button', { name: 'Run next test' })).toBeHidden();
    await page.getByLabel('Address to visit').fill('');
    await page.unroute('**/api/ai-visitor');
    await page.route('**/api/ai-visitor', route => route.fulfill({ json: {
      session: { model: 'team/visitor', outcome: 'completed', usage: { total_tokens: 12 },
        turns: [{ sequence: 1, action: 'catalog' }, { sequence: 2, action: 'finish' }] },
      statuses: [200],
    } }));
    await run.click();
    await expect(visit).toContainText('12 tokens');
    await page.goBack();
    await expect(page.getByLabel('Health feed URL')).toHaveValue(feed);
    await page.goForward();
    await expect(visit).toContainText('12 tokens');
    await page.goto(new URL('#/workspace/visitor', page.url()).href);
    await expect(page).toHaveURL(/#\/workspace\/checks\/visitor$/);
    await expect(page.getByRole('radio', { name: 'AI visitor' })).toBeChecked();
    await page.setViewportSize({ width: 360, height: 800 });
    expect(await page.locator('mat-sidenav-content').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    const audit = await new AxeBuilder({ page }).analyze();
    expect(audit.violations.map(v => [v.id, v.nodes[0].failureSummary])).toEqual([]);
  } finally {
    server.kill();
  }
});

test('ui --health starts on Site health and keeps the one-time code out of the address', async ({ page }) => {
  const child = spawn('../bin/botrange', ['ui', '--health'], { stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    const link = (await once(child.stdout, 'data'))[0].toString().trim().split('\n').at(-1);
    await page.goto(link);
    await expect(page.getByLabel(/feed URL/i)).toBeVisible();
    expect(new URL(page.url()).hash).toBe('#/workspace/checks/health');
  } finally {
    child.kill();
  }
});
