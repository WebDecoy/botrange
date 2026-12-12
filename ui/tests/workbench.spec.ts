import { test as base, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';

const test = base.extend<{ app: Page }>({
  app: async ({ page }, use) => {
    const server = spawn('../bin/botrange', ['ui', '--read-only'], { stdio: ['ignore', 'pipe', 'inherit'] });
    const errors: string[] = [];
    try {
      const url = (await once(server.stdout, 'data'))[0].toString().trim().split('\n').at(-1);
      page.on('pageerror', (e) => errors.push(e.message));
      page.on('request', (r) => {
        if (new URL(r.url()).origin !== new URL(url).origin) errors.push(r.url());
      });
      await page.goto(url);
      await expect(page.locator('h1')).toHaveText('commerce.example.test');
      expect(page.url()).not.toContain('#');
      await use(page);
      expect(errors).toEqual([]);
    } finally {
      server.kill();
    }
  },
});
async function accessible(page: Page) {
  const result = await new AxeBuilder({ page }).analyze();
  expect(
    result.violations.map((x) => [x.id, x.nodes[0].html.slice(0, 95), x.nodes[0].failureSummary]),
  ).toEqual([]);
}
test('review linked evidence and preserve report bytes', async ({ app }) => {
  await expect(app.getByText('50%')).toBeVisible();
  const [file] = await Promise.all([app.waitForEvent('download'), app.getByText('Export JSON').click()]);
  expect(readFileSync(await file.path()).equals(readFileSync('public/samples/commerce.json'))).toBe(true);
  await app.locator('.finding').click();
  await expect(app.getByText('Retest condition')).toBeVisible();
  await app.getByText('commerce-order-one', { exact: true }).click();
  await app.getByText('Source record').click();
  await expect(app.locator('pre')).toContainText('order-attempt-one');
  await app.goBack();
  await expect(app.getByText('Retest condition')).toBeVisible();
});
test('use the shared comparison and preserve uncertainty', async ({ app }) => {
  await app.locator('nav').getByText('Compare').click();
  await app.getByText('Compare reports').click();
  await expect(app.getByText('Comparison · Comparable', { exact: true })).toBeVisible();
  await expect(app.getByText(/1 new · 0 persistent/)).toBeVisible();
  await app.getByRole('combobox').click();
  await app.getByRole('option', { name: /scheduling/ }).click();
  await app.getByText('Compare reports').click();
  await expect(app.getByText('Comparison · Incomparable', { exact: true })).toBeVisible();
});
test('inspect every synthetic cell including missing results', async ({ app }) => {
  await app.locator('nav').getByText('Run library').click();
  await app.locator('.library').last().click();
  await app.locator('nav').getByText('Cell matrix').click();
  await expect(app.locator('.row')).toHaveCount(7);
  await app.getByRole('searchbox').fill('missing');
  await expect(app.locator('.row')).toHaveCount(1);
  await app.locator('.row').click();
  await expect(app.locator('main > p').filter({ hasText: /no result was recorded/i })).toBeVisible();
});
test('reject corrupt input and render untrusted text inertly', async ({ app }) => {
  const input = app.locator('input[type=file]');
  await input.setInputFiles({ name: 'bad.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
  await expect(app.getByRole('alert')).toBeVisible();
  const raw = readFileSync('public/samples/commerce.json', 'utf8').replace(
    'Place a synthetic order',
    '<img src=x onerror=alert(1)>',
  );
  await input.setInputFiles({ name: 'local.json', mimeType: 'application/json', buffer: Buffer.from(raw) });
  await expect(app.getByText('<img src=x onerror=alert(1)>')).toBeVisible();
  await expect(app.locator('main img')).toHaveCount(0);
  await app.reload();
  await expect(app.getByText('<img src=x onerror=alert(1)>')).toHaveCount(0);
});
for (const width of [1440, 768, 360]) {
  test('accessible overview ' + width, async ({ app }) => {
    await app.setViewportSize({ width, height: 960 });
    const nav = app.locator('nav');
    if (width <= 768) await expect(nav).toBeHidden();
    await app.evaluate(() => document.fonts.ready);
    expect(await app.locator('mat-sidenav-content').evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    );
    await accessible(app);
    if (width <= 768) await app.getByRole('button', { name: 'Toggle navigation' }).click();
    await nav.getByRole('button', { name: 'Workflows' }).press('Enter');
    await expect(app.locator('h1')).toHaveText('Workflows');
    await accessible(app);
  });
}
