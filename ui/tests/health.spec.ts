import { test, expect, type Page } from '@playwright/test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import AxeBuilder from '@axe-core/playwright';

const feed = 'https://status.example.test/health.json';
const headers = { 'access-control-allow-origin': '*' };
async function openHealth(page: Page) {
  const child = spawn('../bin/botrange', ['ui', '--health'], { stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    const link = (await once(child.stdout, 'data'))[0].toString().trim().split('\n').at(-1);
    await page.goto(link);
    await expect(page.getByRole('heading', { name: 'Check site health' })).toBeVisible();
    expect(page.url()).not.toContain('#');
    await expect(page.getByText('Import report')).toHaveCount(0);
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
  await page.route(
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
    await page.getByRole('button', { name: /Use GitHub/ }).click();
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
    expect(calls).toEqual(['https://www.githubstatus.com/api/v2/status.json', feed, feed]);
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
    await expect(input).toHaveValue('');
    await expect(latest).toHaveCount(0);
    expect(calls.length).toEqual(4);
  } finally {
    server.kill();
  }
});

test('rejects unsupported addresses and keeps unreadable feeds distinct from outages', async ({ page }) => {
  const calls: string[] = [];
  await page.route(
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
    await page.route(feed, async (route) => {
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
    await page.route(feed, async (route) => {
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
