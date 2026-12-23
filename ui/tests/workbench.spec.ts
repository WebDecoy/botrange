import { test as base, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { mkdtempSync, mkdirSync, copyFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync, existsSync } from 'node:fs';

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
      await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
      expect(page.url()).not.toContain('#');
      const nav = page.getByRole('navigation');
      await nav.getByRole('button', { name: 'Run library' }).click();
      await expect(page.getByText('No reports in this workspace.')).toBeVisible();
      await expect(nav.getByRole('button', { name: 'Overview' })).toBeVisible();
      await page.locator('input[type=file]').setInputFiles(
        ['commerce', 'commerce-prior', 'scheduling-prior', 'matrix'].map(name => 'public/samples/' + name + '.json'),
      );
      await expect(page.getByRole('heading', { level: 1 })).toHaveText('commerce.example.test');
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
  await expect(app.getByRole('heading', { name: 'Workflow evidence' })).toBeVisible();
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
    await expect(nav.getByRole('button')).toHaveText([
      'Overview', 'Site checks', /Run library/, 'Investigation review', /Findings/, 'Evidence', 'Workflows', 'Compare', 'Local models',
    ]);
    await nav.getByRole('button', { name: 'Workflows' }).press('Enter');
    await expect(app.getByRole('heading', { level: 1 })).toHaveText('Workflows');
    await accessible(app);
  });
}

test('open Action ZIP and portable bundle without losing integrity state', async ({ app }) => {
  const dir = mkdtempSync(join(tmpdir(), 'botrange-download-'));
  try {
    const demo = join(dir, 'demo');
    execFileSync('../scripts/offline-first-success.sh', [demo]);
    const bundle = join(demo, 'failing.brbundle');
    const archive = join(dir, 'botrange-result.zip');
    execFileSync('python3', [
      '-c',
      'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],"x",zipfile.ZIP_DEFLATED);z.write(sys.argv[2],"assessment.brbundle");z.close()',
      archive,
      bundle,
    ]);
    const input = app.locator('input[type=file]');
    for (const path of [archive, bundle]) {
      await input.setInputFiles(path);
      await expect(app.getByRole('status')).toContainText('Authentication: Unsigned');
      await expect(app.locator('main .sample')).toHaveCount(0);
      await expect(app.getByRole('main')).not.toContainText('Trusted identity');
      await expect(app.locator('main .finding')).toHaveCount(1);
      await expect(app.getByText('Import report')).toBeEnabled();
    }
    await input.setInputFiles({
      name: 'bad.zip',
      mimeType: 'application/zip',
      buffer: Buffer.from('not a zip'),
    });
    await expect(app.getByRole('alert')).toContainText('Could not verify');
    await expect(app.getByRole('status')).toContainText('Authentication: Unsigned');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('explicit history omits samples and preserves retries after importing a report', async ({ page }) => {
  const root = mkdtempSync(join(tmpdir(), 'botrange-history-'));
  for (const name of ['001', '002']) {
    mkdirSync(join(root, name));
    copyFileSync('public/samples/commerce.json', join(root, name, 'assessment.json'));
  }
  const server = spawn('../bin/botrange', ['ui', '--history-root', root], {
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  try {
    const url = (await once(server.stdout, 'data'))[0].toString().trim().split('\n').at(-1);
    await page.goto(url);
    const library = page.locator('nav').getByText('Run library');
    await library.click();
    await expect(page.locator('.library')).toHaveCount(2);
    await expect(page.locator('.library').last()).toContainText('Current');
    await page.locator('input[type=file]').setInputFiles('public/samples/scheduling-prior.json');
    await expect(page.locator('h1')).toHaveText('scheduling.example.test');
    await library.click();
    await expect(page.locator('.library')).toHaveCount(3);
    await expect(page.locator('.library').first()).toContainText('Previous');
  } finally {
    server.kill();
    rmSync(root, { recursive: true, force: true });
  }
});

test('review offline coverage history, select a deployment and export aggregate counts', async ({ page }) => {
  const dir = mkdtempSync(join(tmpdir(), 'botrange-coverage-'));
  const records = join(dir, 'snapshots');
  const observed = join(dir, 'input.json');
  for (const name of ['build-231', 'build-232', 'build-233']) {
    const options = name === 'build-232' ? ['--broken'] : [];
    writeFileSync(observed, execFileSync('python3', ['../examples/coverage/demo.py', ...options]));
    execFileSync('../bin/botrange', ['coverage', '../examples/coverage/policy.json', observed,
      '--record', name, '--history-dir', records]);
  }
  const server = spawn('../bin/botrange', ['history', records, '--ui'], { stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    const url = (await once(server.stdout, 'data'))[0].toString().trim().split('\n').at(-1);
    const outside: string[] = [];
    page.on('request', (r) => {
      if (new URL(r.url()).origin !== new URL(url).origin) outside.push(r.url());
    });
    await page.goto(url);
    await expect(page.getByRole('heading', { name: 'Coverage history' })).toBeVisible();
    const card = page.getByRole('region', { name: 'Selected deployment' });
    await expect(card.getByRole('heading')).toHaveText('build-233');
    await expect(card.getByText('Recoveries').locator('..').locator('b')).toHaveText('3');
    await expect(page.getByRole('row')).toHaveCount(4);
    for (const width of [1440, 768, 360]) {
      await page.setViewportSize({ width, height: 960 });
      await page.evaluate(() => document.fonts.ready);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
      await expect(page.getByRole('heading', { name: 'Coverage history' })).toHaveCount(1);
      expect(await page.locator('thead').evaluate((head) => head.clientHeight)).toBeLessThan(100);
      await accessible(page);
    }
    await page.getByRole('button', { name: 'build-232' }).press('Enter');
    await expect(card.getByRole('heading')).toHaveText('build-232');
    await expect(card.getByText('Regressions').locator('..').locator('b')).toHaveText('3');
    await page.getByRole('button', { name: 'build-231' }).click();
    await expect(card).toContainText('First record');
    const [download] = await Promise.all([page.waitForEvent('download'),page.getByRole('button', { name: 'Export JSON' }).click()]);
    const actual = JSON.parse(readFileSync(await download.path(),'utf8'));
    const expected = JSON.parse(execFileSync('../bin/botrange',['history',records,'--json'],{encoding:'utf8'}));
    expect(actual).toEqual(expected);
    expect(outside).toEqual([]);
  } finally {
    server.kill();
    rmSync(dir,{recursive:true,force:true});
  }
});

test('select a local model, refresh the catalog and retain no selection after reload', async ({ app }) => {
  const lm = {
    provider: 'LM Studio',
    status: 'ready',
    models: [{ id: 'demo', kind: 'Language model', bytes: 3200000000 }],
  };
  const ollama = {
    provider: 'Ollama',
    status: 'ready',
    models: [{ id: 'demo', kind: 'Model', bytes: 900000000 }],
  };
  let requests = 0;
  await app.route('**/api/models', async (route) => {
    expect(route.request().method()).toBe('POST');
    expect(route.request().postData() || '').toBe('');
    requests++;
    await route.fulfill({
      json:
        requests === 2
          ? [
              { ...lm, models: [] },
              { ...ollama, status: 'unavailable', models: [] },
            ]
          : [lm, ollama],
    });
  });
  const nav = app.getByRole('button', { name: 'Local models' });
  await nav.click();
  const picker = app.getByRole('combobox', { name: 'Choose a model' });
  await picker.click();
  await app.getByRole('option', { name: /demo.*LM Studio.*Language model/ }).click();
  await expect(app.getByText('Language model', { exact: true })).toBeVisible();
  await expect(app.getByText('3.20 GB')).toBeVisible();
  await app.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (id: string) => { document.body.dataset['clipboard'] = id; } },
    });
  });
  await app.getByRole('button', { name: 'Copy model ID' }).click();
  await expect(app.locator('body')).toHaveAttribute('data-clipboard', 'demo');
  await expect(app.getByRole('button', { name: 'Copied' })).toBeVisible();
  await app.locator('nav').getByText('Overview').click();
  await nav.click();
  await expect(picker).toContainText('demo · LM Studio');
  await picker.click();
  await app.getByRole('option', { name: /demo.*Ollama/ }).click();
  await expect(app.getByText('0.90 GB')).toBeVisible();
  expect(requests).toBe(1);
  await accessible(app);
  await app.getByRole('button', { name: 'Refresh models' }).click();
  await expect(app.getByText(/No models found/)).toBeVisible();
  await expect(picker).toHaveCount(0);
  await app.getByRole('button', { name: 'Refresh models' }).click();
  await picker.click();
  await app.keyboard.press('ArrowDown');
  await app.keyboard.press('Enter');
  await expect(app.getByRole('button', { name: 'Copy model ID' })).toBeVisible();
  await app.reload();
  await expect(app.getByText(/Refresh to check/)).toBeVisible();
  expect(requests).toBe(3);
  await expect(app.getByRole('button', { name: 'Copy model ID' })).toHaveCount(0);
});

test('local models on a small screen with a restricted server', async ({ app }) => {
  await app.setViewportSize({ width: 360, height: 820 });
  await app.route('**/api/models', (route) =>
    route.fulfill({
      json: [
        { provider: 'LM Studio', status: 'restricted', models: [] },
        {
          provider: 'Ollama',
          status: 'ready',
          models: [{ id: 'local/'.repeat(30), kind: 'Model', bytes: 0 }],
        },
      ],
    }),
  );
  await app.getByRole('button', { name: 'Toggle navigation' }).click();
  await app.getByRole('button', { name: 'Local models' }).click();
  await expect(app.getByText('Access restricted')).toBeVisible();
  await app.getByRole('combobox').click();
  await app.getByRole('option').click();
  await expect(app.getByText('Model ID', { exact: true })).toBeVisible();
  expect(await app.locator('mat-sidenav-content').evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
    true,
  );
  await accessible(app);
});

test('ui --open hands the printed link to the browser and survives a launcher error', async ({ page }) => {
  test.skip(!['darwin', 'linux'].includes(process.platform));
  const dir = mkdtempSync(join(tmpdir(), 'botrange-launch-'));
  const file = join(dir, 'link');
  const tool = process.platform === 'darwin' ? 'open' : 'xdg-open';
  writeFileSync(join(dir, tool), '#!/bin/sh\nprintf "%s" "$1" > "$LINK_FILE"\nexit 1\n', { mode: 0o700 });
  const server = spawn('../bin/botrange', ['ui', '--open'], {
    env: { ...process.env, PATH: dir, LINK_FILE: file },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  try {
    let stdout = '';
    server.stdout.on('data', (chunk) => (stdout += chunk));
    await expect.poll(() => stdout.includes('Could not open the browser.')).toBe(true);
    expect(existsSync(file)).toBe(true);
    const link = readFileSync(file, 'utf8');
    expect(link === stdout.split('\n')[1]).toBe(true);
    await page.goto(link);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Overview');
  } finally {
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

function recordedInvestigation(later = false) {
  const digest = 'a'.repeat(64);
  const day = later ? '02' : '01';
  const steps = (later ? ['initial'] : ['initial', 'trusted_reproduction']).map((kind, i) => {
    const sequence = i + 1;
    const selection = {action_id: 'catalog', account_alias: 'primary', variant_id: 'standard'};
    const proposal = {...selection, hypothesis: 'Check catalog visibility.', expected: 'visible=false', explanation: 'Inspect recorded catalog visibility.'};
    const observation = {
      id: 'observation-' + sequence, selection, status: 200,
      expected_behavior: {outcome: 'denied', statuses: [200], json_field: 'visible', equals: 'false', confusing_success: true},
      observed_behavior: later ? 'visible=false' : 'visible=true', evaluation: later ? 'matched' : 'deviated',
      explanation: 'Compared the recorded visibility field.', evidence_refs: ['evidence-' + sequence],
      context: {untrusted: true, content_type: 'text/plain', text: '<img src=x>', sha256: digest, redacted: true, truncated: false},
    };
    return {
      plan: {kind, sequence, explanation: proposal.explanation, selection},
      policy: {sequence, proposal, allowed: true, reason: 'Within profile.'},
      activity: {sequence, selection, policy_state: 'allowed', execution: 'executed', observation_id: observation.id},
      observation,
      evidence: {id: observation.evidence_refs[0], cell_id: 'cell-' + sequence, kind: 'finding', path: 'cells/cell-' + sequence + '.json', sha256: digest, sequence},
    };
  });
  return {
    schema: 'investigation.v1', investigation_id: later ? 'retest' : 'baseline',
    profile_id: 'catalog', profile_sha256: digest, objective: 'Review catalog visibility.',
    target: {origin: 'https://catalog.example.test', source: 'catalog', revision: 'r' + day},
    provider: {provider: 'fixture', model: 'recorded-model', adapter: 'fixture', mode: 'recorded'},
    started_at: '2026-10-' + day + 'T12:00:00Z', finished_at: '2026-10-' + day + 'T12:01:00Z',
    state: 'completed', plan: steps.map(s => s.plan).reverse(), tool_activity: steps.map(s => s.activity),
    policy_decisions: steps.map(s => s.policy), observations: steps.map(s => s.observation),
    evidence: steps.map(s => s.evidence), hypotheses: [], coverage_gaps: [], ruled_out_hypotheses: [], limitations: [],
    findings: later ? [] : [{
      id: 'visibility', state: 'confirmed_weakness', title: 'Catalog visible', action: steps[0].plan.selection,
      evidence_refs: ['evidence-1'], reproduction_evidence_refs: ['evidence-2'], expected_behavior: 'visible=false',
      observed_behavior: 'visible=true', prerequisites: ['Recorded catalog.'], minimal_reproduction: [steps[0].plan.selection],
      bounded_impact: 'Catalog visibility.', severity: 'low', severity_rationale: 'Recorded fixture.',
      remediation: 'Require catalog authorization.', retest_guidance: 'Check catalog visibility.',
      limitations: ['Recorded fixture only.'], reproduction_verified: true,
    }],
    costs: {requests: steps.length, response_bytes: 200, mutations: 0, turns: 1, input_tokens: 10, output_tokens: 10, latency_ms: 1},
  };
}

test('review saved decisions, evidence and retests from Bot check', async ({ app }) => {
  const file = (record: unknown) => ({name: 'investigation.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(record))});
  const requests: string[] = [];
  app.on('request', r => { if (r.url().includes('/api/')) requests.push(new URL(r.url()).pathname); });
  await app.getByRole('button', {name: 'Site checks'}).click();
  await app.getByRole('button', {name: 'Review a saved investigation'}).click();
  const picker = app.waitForEvent('filechooser');
  await app.getByRole('button', {name: 'Import investigation'}).click();
  await (await picker).setFiles(file(recordedInvestigation()));
  await expect(app.getByRole('heading', {name: 'https://catalog.example.test'})).toBeVisible();
  await expect(app.getByText('recorded-model · fixture')).toBeVisible();
  await app.getByRole('button', {name: 'Next', exact: true}).click();
  await expect(app.getByText('Decision 2 of 2 · Trusted reproduction')).toBeVisible();
  await app.getByText('Catalog visible · Confirmed weakness').click();
  await expect(app.getByText('Require catalog authorization.')).toBeVisible();
  await app.getByRole('button', {name: 'evidence-1 · Decision 1'}).click();
  await expect(app.getByText('Decision 1 of 2 · Initial')).toBeVisible();
  await app.getByText('Recorded response and evidence').click();
  await expect(app.locator('pre')).toHaveText('<img src=x>');
  await expect(app.locator('main img')).toHaveCount(0);

  const input = app.getByLabel('Retest file');
  const later = recordedInvestigation(true);
  await input.setInputFiles(file(later));
  await expect(app.getByText('Now meets expectation')).toBeVisible();
  await expect(app.getByText('Missing from retest')).toBeVisible();
  await app.getByRole('button', {name: 'Inspect retest'}).click();
  await expect(app.getByText('No findings were recorded.')).toBeVisible();
  await input.setInputFiles(file({...later, target: {...later.target, origin: 'https://another.example.test'}}));
  await expect(app.getByRole('alert')).toContainText('same target');
  await expect(app.getByText('Now meets expectation')).toBeVisible();
  await input.setInputFiles(file(recordedInvestigation()));
  await expect(app.getByRole('alert')).toContainText('distinct run');
  await input.setInputFiles(file({...later, policy_decisions: []}));
  await expect(app.getByRole('alert')).toContainText('Invalid investigation');
  later.observations[0].expected_behavior.equals = 'changed';
  await input.setInputFiles(file(later));
  await expect(app.getByText('Expectation changed')).toBeVisible();
  await app.getByRole('button', {name: 'Site checks'}).click();
  await app.getByRole('button', {name: 'Investigation review', exact: true}).click();
  await expect(app.getByText('Expectation changed')).toBeVisible();
  await app.setViewportSize({width: 360, height: 800});
  expect(await app.locator('mat-sidenav-content').evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await accessible(app);
  expect([...new Set(requests)]).toEqual(['/api/investigation']);
});
