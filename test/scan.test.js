import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { leaky, tidy, listen } from './sites.js';
import { scan, normalise } from '../src/scan.js';
import { grade, plan, attackPaths, toMarkdown, toBrief, compare, Findings } from '../src/report.js';
import { cspGaps, parseCookie } from '../src/checks/headers.js';
import { fromUrl, fixedIn } from '../src/checks/libraries.js';
import { registrable } from '../src/checks/network.js';

const run = (url, o) => scan(url, { mode: 'owner', allowPrivate: true, browser: false, ...o });

test('every planted mistake is found, and nothing on the site is changed', async (t) => {
  const site = leaky(), s = await listen(site); t.after(() => s.close());
  const r = await run(s.url), ids = r.findings.map((f) => f.id);
  for (const id of ['leaked-secret', 'exposed-secrets-file', 'exposed-repo', 'exposed-backup', 'db-error', 'echo-unescaped', 'open-redirect', 'host-header', 'cors-reflect', 'cookie-httponly', 'cookie-samesite', 'no-csp', 'framing', 'no-nosniff', 'eol-software', 'version-shown', 'error-details', 'dir-listing', 'source-maps', 'broken-link', 'dead-anchor', 'dom-sink', 'message-origin', 'jwt-storage', 'no-viewport', 'heading-structure', 'placeholder-text', 'comment-leak', 'no-sri', 'risky-methods', 'password-get', 'csrf-missing', 'session-in-url', 'form-no-submit']) assert.ok(ids.includes(id), `missing ${id}`);
  assert.deepEqual([...new Set(site.log.map((x) => x.method))].sort(), ['GET', 'OPTIONS']);
  assert.ok(!site.log.some((x) => /delete/i.test(x.path)), 'followed a delete link');
  const all = JSON.stringify(r) + toMarkdown(r) + toBrief(r);
  for (const secret of ['hunter2', 'a1B2c3D4e5F6', 'abcdef123456']) assert.ok(!all.includes(secret), `report leaks ${secret}`);
  assert.equal(r.areas.security.letter, 'F'); assert.equal(r.areas.design, null);
});

test('a well-built site gets no findings', async (t) => {
  const s = await listen(tidy()); t.after(() => s.close());
  const r = await run(s.url);
  assert.deepEqual(r.findings.map((f) => f.id), []); assert.equal(r.areas.security.score, 100);
});

test('the visitor check never asks for private files or sends markers', async (t) => {
  const site = leaky(), s = await listen(site); t.after(() => s.close());
  const r = await run(s.url, { mode: 'visitor' });
  assert.ok(!site.log.some((x) => /\.env|\.git|\.sql|lc7q|latchcheck/.test(x.path)));
  assert.ok(r.skipped.some((x) => /Private files/.test(x.label)));
});

test('sites that answer OK to everything do not cause false alarms', async (t) => {
  const s = await listen(http.createServer((q, r) => { r.writeHead(200, { 'content-type': 'text/html' }); r.end('<!doctype html><html lang="en"><title>App</title><div id="root"></div></html>'); })); t.after(() => s.close());
  const ids = (await run(s.url)).findings.map((f) => f.id);
  assert.ok(ids.includes('no-404')); assert.ok(!ids.some((i) => i.startsWith('exposed') || i === 'admin-page' || i === 'user-listing'));
});

test('refusals are explained instead of graded', async (t) => {
  const s = await listen(http.createServer((q, r) => { r.writeHead(403); r.end(); })); t.after(() => s.close());
  await assert.rejects(run(s.url), { code: 'refused' });
  await assert.rejects(scan(s.url, { allowPrivate: false }), { code: 'blocked' });
  await assert.rejects(scan('http://169.254.169.254/', { allowPrivate: true }), { code: 'blocked' });
  await assert.rejects(run('http://127.0.0.1:1/'), { code: 'unreachable' });
});

test('robots.txt is respected in the visitor check', async (t) => {
  const seen = [], s = await listen(http.createServer((q, r) => { seen.push(q.url); r.setHeader('content-type', q.url === '/robots.txt' ? 'text/plain' : 'text/html'); r.end(q.url === '/robots.txt' ? 'User-agent: *\nDisallow: /private\nAllow: /private/ok' : '<a href="/private/x">a</a><a href="/private/ok">b</a><a href="/open">c</a>'); })); t.after(() => s.close());
  await run(s.url, { mode: 'visitor' });
  assert.ok(seen.includes('/open') && seen.includes('/private/ok') && !seen.includes('/private/x'));
});

test('addresses are tidied or refused', () => {
  assert.equal(normalise(' example.com ').url.href, 'https://example.com/'); assert.equal(normalise('localhost:3000').url.port, '3000'); assert.equal(normalise('http://a.com/x#y').url.href, 'http://a.com/x');
  for (const bad of ['', 'javascript:alert(1)', 'file:///etc/passwd', 'https://user:pw@example.com', 'word', 'http://', null, 'a'.repeat(3000)]) assert.throws(() => normalise(bad), { name: 'Error' }, String(bad));
});

test('content policies and cookies are judged correctly', () => {
  assert.equal(cspGaps("default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'").length, 0);
  assert.equal(cspGaps("script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'").length, 0);
  assert.ok(cspGaps("default-src *").length >= 3); assert.ok(cspGaps("script-src 'self' 'unsafe-inline'")[0].includes('unsafe-inline'));
  assert.ok(parseCookie('connect.sid=1; HttpOnly').session); assert.ok(!parseCookie('_ga=1').session); assert.ok(!parseCookie('csrf_token=1').session);
});

test('library versions are read from common addresses', () => {
  const v = (u) => { const r = fromUrl(u); return r && `${r.name}@${r.version}`; };
  assert.equal(v('https://code.jquery.com/jquery-3.4.1.min.js'), 'jquery@3.4.1'); assert.equal(v('https://cdn.jsdelivr.net/npm/vue@2.6.10/dist/vue.min.js'), 'vue@2.6.10'); assert.equal(v('https://unpkg.com/@angular/core@12.0.0/x.js'), '@angular/core@12.0.0');
  assert.equal(v('https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.10/lodash.min.js'), 'lodash@4.17.10'); assert.equal(v('https://x.com/app.js'), null); assert.equal(v('https://x.com/unknown-1.2.3.js'), null);
  assert.equal(fixedIn({ affected: [{ package: { name: 'a' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '1.0.10' }] }, { events: [{ introduced: '2.0.0' }, { fixed: '2.3.0' }] }] }] }, 'a', '1.0.9'), '1.0.10');
  assert.equal(registrable('a.b.example.com'), 'example.com'); assert.equal(registrable('shop.example.co.uk'), 'example.co.uk');
});

test('grades, order and comparison make sense', () => {
  const F = new Findings(); F.add('no-csp'); F.add('exposed-secrets-file'); F.add('no-title');
  const l = F.list(); assert.equal(l[0].id, 'exposed-secrets-file'); assert.equal(grade(l).letter, 'F'); assert.equal(plan(l)[0].id, 'files'); assert.equal(grade([]).score, 100);
  assert.deepEqual(compare(['no-csp', 'no-title'], [{ id: 'no-title' }, { id: 'no-spf' }]), { fixed: ['no-csp'], added: ['no-spf'] });
});

const one = async (t, html) => { const s = await listen(http.createServer((q, r) => { r.writeHead(q.url === '/' ? 200 : 404, { 'content-type': 'text/html' }); r.end(html); })); t.after(() => s.close()); return (await run(s.url, { mode: 'visitor' })).findings.map((f) => f.id); };
test('traps planted for visitors are noticed, and honest pages are not accused', async (t) => {
  const lure = await one(t, '<title>x</title><h1>Verify you are human</h1><p>Press Windows + R, then press Ctrl + V and Enter.</p>');
  assert.ok(lure.includes('hacked-lure'));
  assert.ok((await one(t, '<div style="position:absolute;left:-9999px"><a href="https://a.example/casino">casino</a><a href="https://b.example/viagra">viagra</a></div>')).includes('hacked-spam'));
  assert.ok((await one(t, '<script>eval(atob("YWxlcnQoMSk="))</script>')).includes('hacked-code'));
  const honest = await one(t, '<title>x</title><h1>Shortcuts</h1><p>Press Windows + R to open Run. Our casino night is on Friday.</p><a href="/casino-night">Casino night</a><form><input type="checkbox" checked name="remember"><input type="password" name="p" maxlength="128"><button>Go</button></form>');
  for (const id of ['hacked-lure', 'hacked-spam', 'hacked-code', 'pre-ticked', 'password-short']) assert.ok(!honest.includes(id), id);
  const pushy = await one(t, '<form><input type="password" name="p" maxlength="12" onpaste="return false"><input type="checkbox" checked name="newsletter"><button>Go</button></form><p>Hurry! Only 2 left</p>');
  for (const id of ['password-paste', 'password-short', 'pre-ticked', 'pressure']) assert.ok(pushy.includes(id), id);
});

test('the attacker view follows from the findings', () => {
  const F = new Findings(); F.add('no-dmarc'); F.add('leaked-secret'); const p = attackPaths(F.list());
  assert.deepEqual(p.map((x) => x.id), ['bots', 'mail']); assert.ok(p[0].stop && p[1].mind); assert.deepEqual(attackPaths([]), []);
});
