// Drives the real app in a real browser. Skipped where no browser is installed.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { leaky, tidy, listen } from './sites.js';
import { scan } from '../src/scan.js';
import { browser, open, opts } from './browser.js';
test.after(() => browser?.close());

test('check a site, read the report, fix order, filters, exports, re-check and history', opts, async (t) => {
  const site = await listen(leaky()); t.after(() => site.close());
  const { page, errors } = await open(t);
  await page.click('#scan-go'); assert.match(await page.textContent('#scan-msg'), /Enter a website/);
  await page.fill('#address', 'nope nope'); await page.click('#scan-go'); await page.waitForFunction(() => /does not look like/.test(document.querySelector('#scan-msg').textContent)); errors.length = 0;
  await page.fill('#address', site.url); await page.check('#mode-owner'); await page.click('#scan-go');
  await page.waitForSelector('#report-title', { timeout: 60_000 });
  assert.match(await page.textContent('#report-title'), /doors are wide open/); assert.ok(await page.locator('.shots img').count() === 2);
  const total = await page.locator('details.f').count(); assert.ok(total > 40);
  await page.click('.chip:has-text("Design")'); const design = await page.locator('details.f').count(); assert.ok(design > 0 && design < total);
  await page.locator('#view-report .part[data-part=shed]').focus(); await page.keyboard.press('Enter'); assert.ok(await page.locator('.chip:has-text("Shed only")').count());
  await page.locator('.steps .link').first().click(); assert.ok(await page.locator('details.f[open]').count() === 1);
  await page.selectOption('#platform', 'caddy'); assert.match(await page.textContent('.fixbox pre'), /^header \{/);
  await page.click('#copy-brief'); assert.match(await page.evaluate(() => navigator.clipboard.readText()), /Please fix the problems/);
  const [d] = await Promise.all([page.waitForEvent('download'), page.click('#save-json')]); assert.ok(JSON.parse(fs.readFileSync(await d.path(), 'utf8')).findings.length === total);
  await page.click('#again'); await page.waitForFunction(() => location.hash.startsWith('#/run')); await page.waitForSelector('.change', { timeout: 60_000 }); assert.match(await page.textContent('.change'), /nothing has changed/);
  await page.reload(); await page.waitForSelector('html[data-ready]'); assert.match(await page.textContent('#report-title'), /wide open/);
  await page.click('[data-nav=home]'); await page.waitForSelector('#recent-list li'); assert.equal(await page.locator('#recent-list li').count(), 1); await page.click('#recent-list .link'); assert.ok(await page.locator('#recent').isHidden());
  assert.deepEqual(errors, []);
});

test('text from a hostile site is shown as text', opts, async (t) => {
  const { page, errors } = await open(t), bad = '<img src=x onerror="window.pwned=1">';
  await page.evaluate((b) => { const f = { id: 'no-csp', title: b, part: 'windows', area: 'security', group: 'headers', severity: 'high', effort: 1, sure: true, impact: b, fix: [b], refs: [{ name: b, url: 'javascript:window.pwned=1' }], items: [{ where: b, detail: b }], count: 1, owasp: b }; localStorage.setItem('latchcheck.reports', JSON.stringify([{ id: 'x', target: b, mode: 'visitor', finishedAt: '2026-01-01', areas: { security: { letter: b, score: b } }, findings: [f], plan: [{ id: 'headers', name: b, how: b, effortLabel: b, closes: ['no-csp'] }], headerFix: { detected: 'a', options: [{ id: 'a', name: b, code: b }] }, passed: [{ label: b }], skipped: [{ label: b, reason: b }], requests: 1 }])); }, bad);
  await page.goto(page.url().split('#')[0] + '#/report/x'); await page.waitForSelector('#report-title'); await page.waitForTimeout(200);
  assert.equal(await page.evaluate(() => window.pwned), undefined); assert.equal(await page.locator('#view-report img').count(), 0); assert.equal(await page.locator('a[href^=javascript]').count(), 0); assert.deepEqual(errors, []);
});

test('the owner step, stopping, code check and hand checks work', opts, async (t) => {
  const { page, errors, url } = await open(t);
  await page.check('#mode-owner'); await page.fill('#address', 'example.com'); await page.click('#scan-go'); await page.waitForSelector('#owner-panel:not([hidden])');
  assert.match(await page.textContent('#own-file'), /^[0-9a-f]{40}$/); assert.equal(await page.textContent('#own-dns-name'), '_latchcheck.example.com');
  await page.click('[data-copy=own-file]'); assert.equal(await page.evaluate(() => navigator.clipboard.readText()), await page.textContent('#own-file')); await page.click('#own-cancel'); assert.ok(await page.locator('#owner-panel').isHidden());
  const slow = await listen((await import('node:http')).createServer(() => {})); t.after(() => slow.close());
  await page.fill('#address', slow.url); await page.check('#mode-visitor'); await page.click('#scan-go'); await page.waitForFunction(() => location.hash === '#/run'); await page.click('#run-stop'); assert.match(await page.textContent('#scan-msg'), /stopped/); assert.ok(await page.locator('#scan-go').isEnabled());
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lc-')), proj = path.join(dir, 'shop'); t.after(() => fs.rmSync(dir, { recursive: true }));
  fs.mkdirSync(path.join(proj, 'node_modules/x'), { recursive: true }); fs.writeFileSync(path.join(proj, 'db.js'), 'db.query("SELECT * FROM users WHERE id = " + id)'); fs.writeFileSync(path.join(proj, 'node_modules/x/i.js'), 'eval(a)');
  await page.goto(url + '/#/code'); await page.setInputFiles('#folder', proj); await page.waitForSelector('#report-title'); assert.match(await page.textContent('#report-title'), /One door is wide open/); assert.match(await page.textContent('#findings'), /db\.js:1/); assert.ok(!(await page.textContent('#findings')).includes('node_modules'));
  await page.goto(url + '/#/how'); await page.check('#hand-admin'); await page.reload(); await page.waitForSelector('html[data-ready]'); assert.ok(await page.isChecked('#hand-admin'));
  assert.deepEqual(errors, []);
});

test('the browser part measures pages and never lets a write through', opts, async (t) => {
  const site = leaky(), a = await listen(site), b = await listen(tidy()); t.after(() => Promise.all([a.close(), b.close()]));
  const [bad, good] = await Promise.all([a, b].map((s) => scan(s.url, { mode: 'owner', allowPrivate: true })));
  const ids = bad.findings.map((f) => f.id);
  for (const id of ['console-error', 'button-error', 'dead-button', 'broken-asset', 'contrast', 'a11y-serious']) assert.ok(ids.includes(id), id);
  const f = bad.findings.find((x) => x.id === 'dead-button'); assert.deepEqual(f.items.map((x) => x.detail), ['"Nothing"']);
  assert.ok(!site.log.some((x) => x.method === 'POST')); assert.deepEqual(good.findings.map((x) => x.id), []);
});
