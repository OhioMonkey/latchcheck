import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createServer } from '../src/server.js';
import { tokenFor, verifyOwner } from '../src/ownership.js';
import { makeClient } from '../src/net/client.js';
import { makeGuard } from '../src/net/guard.js';
import { cspGaps } from '../src/checks/headers.js';
import { tidy, listen } from './sites.js';
process.env.LATCHCHECK_SECRET = 'test-secret';

const ask = (base, path, { method = 'GET', headers = {}, body } = {}) => new Promise((ok, no) => { const r = http.request(base + path, { method, headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...headers } }, (res) => { let t = ''; res.on('data', (c) => (t += c)); res.on('end', () => ok({ status: res.statusCode, headers: res.headers, text: t, json: () => JSON.parse(t) })); }); r.on('error', no); r.end(body && (typeof body === 'string' ? body : JSON.stringify(body))); });
const up = async (t, o) => { const s = await listen(createServer(o)); t.after(() => s.close()); return s.url; };

test('pages carry strong headers and nothing private is served', async (t) => {
  const u = await up(t), r = await ask(u, '/');
  assert.equal(r.status, 200); assert.equal(cspGaps(r.headers['content-security-policy']).filter((g) => !/object/.test(g)).length, 0); assert.equal(r.headers['x-content-type-options'], 'nosniff');
  for (const p of ['/lib/ownership.js', '/lib/server.js', '/../package.json', '/%2e%2e/package.json', '/lib/../server.js', '/package.json', '/.git/HEAD', '/fonts/']) assert.equal((await ask(u, p)).status, 404, p);
  assert.equal((await ask(u, '/lib/knowledge.js')).status, 200);
});

test('other sites cannot drive a local copy', async (t) => {
  const u = await up(t), body = { url: 'example.com' };
  assert.equal((await ask(u, '/api/info', { headers: { host: 'evil.example' } })).status, 421);
  assert.equal((await ask(u, '/api/scan', { method: 'POST', body, headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await ask(u, '/api/scan', { method: 'POST', body, headers: { origin: 'null' } })).status, 403);
  assert.equal((await ask(u, '/api/scan', { method: 'POST', body, headers: { 'content-type': 'text/plain' } })).status, 415);
});

test('bad requests get clear answers, not crashes', async (t) => {
  const u = await up(t), post = (body) => ask(u, '/api/scan', { method: 'POST', body });
  for (const b of ['{', 'null', '[]', '{}', '{"url":5}', '{"url":"javascript:alert(1)"}', '{"url":{"a":1}}']) assert.equal((await post(b)).status, 400, b);
  assert.equal((await post(JSON.stringify({ url: 'a'.repeat(20000) }))).status, 413);
  assert.equal((await ask(u, '/api/scan/' + 'a'.repeat(22))).status, 404); assert.equal((await ask(u, '/api/scan', { method: 'PUT', body: {} })).status, 405); assert.equal((await ask(u, '/', { method: 'POST', body: {} })).status, 405);
});

test('a checkup runs from start to finish and stays with the person who began it', async (t) => {
  const site = await listen(tidy()); t.after(() => site.close());
  const u = await up(t), a = await ask(u, '/api/scan', { method: 'POST', body: { url: site.url, mode: 'visitor' } });
  assert.equal(a.status, 202); const cookie = a.headers['set-cookie'][0]; assert.match(cookie, /HttpOnly; SameSite=Strict/);
  const { id } = a.json(), mine = { cookie: cookie.split(';')[0] };
  assert.equal((await ask(u, '/api/scan/' + id)).status, 404, 'a stranger can read it');
  let s; do { await new Promise((r) => setTimeout(r, 200)); s = (await ask(u, '/api/scan/' + id, { headers: mine })).json(); } while (s.state === 'running');
  assert.equal(s.state, 'done', s.error); assert.equal(s.report.areas.security.score, 100);
});

test('the public setting refuses private targets, odd ports and overuse', async (t) => {
  const u = await up(t, { publicServer: true, perHour: 2 });
  const go = async (url) => { const a = await ask(u, '/api/scan', { method: 'POST', body: { url } }); if (a.status !== 202) return a.status; const h = { cookie: a.headers['set-cookie'][0].split(';')[0] }; let s; do { await new Promise((r) => setTimeout(r, 60)); s = (await ask(u, '/api/scan/' + a.json().id, { headers: h })).json(); } while (s.state === 'running'); return s.code; };
  assert.equal(await go('http://127.0.0.1/'), 'blocked'); assert.equal(await go('http://[::ffff:10.0.0.1]/'), 'blocked'); assert.equal(await go('http://127.0.0.1/'), 429);
});

test('ownership needs the right code, for the right person, on the right host', async (t) => {
  let content = '', where = 'file';
  const s = await listen(http.createServer((q, r) => { if (where === 'away') { r.writeHead(302, { location: 'http://localhost:1/' }); return r.end(); } if (q.url === '/.well-known/latchcheck.txt') { r.statusCode = where === 'file' ? 200 : 404; return r.end(content); } r.end(where === 'meta' ? `<head><meta name="latchcheck" content="${content}"></head>` : where === 'comment' ? `<!-- <meta name="latchcheck" content="${content}"> -->` : ''); }));
  t.after(() => s.close());
  const url = new URL(s.url), c = makeClient({ guard: makeGuard({ privateHosts: ['127.0.0.1'] }), gap: 0 }), check = (who) => verifyOwner(url, c, who);
  assert.equal(await check('ann'), null); content = tokenFor(url.host, 'ann');
  assert.equal(await check('ann'), 'file'); assert.equal(await check('bob'), null);
  where = 'meta'; assert.equal(await check('ann'), 'meta tag'); where = 'comment'; assert.equal(await check('ann'), null); where = 'away'; assert.equal(await check('ann'), null);
  assert.notEqual(tokenFor('a.com', 'ann'), tokenFor('b.com', 'ann')); c.close();
});
