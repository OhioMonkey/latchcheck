// Drives the real app in a real browser. Skipped where no browser is installed.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { listen } from './sites.js';
import { scan } from '../src/scan.js';
import { browser, open, opts } from './browser.js';
test.after(() => browser?.close());

test('Latchcheck passes its own check', opts, async (t) => {
  const { url } = await open(t);
  const r = await scan(url, { mode: 'owner', allowPrivate: true });
  // Links to the project's own GitHub pages depend on the network, so they are not judged here.
  const own = r.findings.map((f) => ({ ...f, items: f.items.filter((x) => !x.detail.includes('github.com/OhioMonkey')) })).filter((f) => f.severity !== 'info' && f.items.length);
  assert.deepEqual(own.map((f) => [f.id, f.items]), []);
});

for (const colorScheme of ['light', 'dark']) test(`every screen is accessible and fits: ${colorScheme}`, opts, async (t) => {
  const { page, url } = await open(t);
  const problems = [], axe = fs.readFileSync(path.join(import.meta.dirname, '../node_modules/axe-core/axe.min.js'), 'utf8');
  for (const width of [360, 720, 1280]) {
    await page.setViewportSize({ width, height: 800 }); await page.emulateMedia({ colorScheme });
    for (const v of ['', 'sample', 'code', 'how']) {
      await page.goto(`${url}/#/${v}`); await page.waitForFunction((x) => document.querySelector(`#view-${{ '': 'home', sample: 'report' }[x] || x}`).hidden === false, v);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `sideways scroll: ${v} ${width}`);
      if (width === 720) continue;
      if (!(await page.evaluate(() => !!window.axe))) await page.evaluate(axe);
      const bad = await page.evaluate(() => window.axe.run(document, { resultTypes: ['violations'] }).then((x) => x.violations.map((q) => `${q.id}: ${q.nodes.slice(0, 3).map((n) => n.target + ' ' + (n.any[0]?.message || '')).join(' | ')}`)));
      problems.push(...bad.map((b) => `${v || 'home'} ${width}: ${b}`));
    }
  }
  assert.deepEqual(problems, []);
});

test('the public copy works without a server, from a subfolder', opts, async (t) => {
  const root = path.join(import.meta.dirname, '..');
  execFileSync(process.execPath, ['scripts/build-pages.js'], { cwd: root });
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' };
  const s = await listen(http.createServer((q, r) => { const f = path.join(root, '_site', q.url.replace('/latchcheck/', '') || 'index.html'); if (!q.url.startsWith('/latchcheck/') || !fs.existsSync(f)) { r.writeHead(404); return r.end(); } r.setHeader('content-type', types[path.extname(f)] || 'application/octet-stream'); r.end(fs.readFileSync(f)); })), c = await browser.newContext({ permissions: ['clipboard-read', 'clipboard-write'] }), page = await c.newPage(), errors = [];
  t.after(async () => { await c.close(); await s.close(); });
  page.on('pageerror', (e) => errors.push(e.message)); page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  await page.goto(`${s.url}/latchcheck/`); await page.waitForSelector('#static-note:not([hidden])'); assert.ok(await page.locator('#scan-form').isHidden());
  await page.click('[data-copy=run-cmd]'); assert.match(await page.evaluate(() => navigator.clipboard.readText()), /^npx /);
  await page.click('#static-note .btn'); await page.waitForSelector('.paths article'); await page.click('.paths .link'); assert.equal(await page.locator('details.f[open]').count(), 1);
  assert.deepEqual(errors, []);
});
