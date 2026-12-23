import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import { classify, makeGuard } from '../src/net/guard.js';
import { makeClient } from '../src/net/client.js';
import { startProxy } from '../src/net/proxy.js';
import { listen } from './sites.js';

test('addresses are classified, including disguised ones', () => {
  const want = {
    public: ['8.8.8.8', '1.1.1.1', '172.15.0.1', '172.32.0.1', '2606:4700::1111', '::ffff:8.8.8.8', '64:ff9b::808:808'],
    private: ['127.0.0.1', '127.9.9.9', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::7f00:1', '[::1]'],
    forbidden: ['0.0.0.0', '169.254.169.254', '100.64.0.1', '224.0.0.1', '255.255.255.255', '::', 'fe80::1', 'fe80::1%en0', 'ff02::1', '2001:db8::1', '::ffff:169.254.169.254', '2002:7f00:1::', '2001:0:1::1', 'not-an-ip', ''],
  };
  for (const [kind, list] of Object.entries(want)) for (const ip of list) assert.equal(classify(ip), kind, ip);
});

test('number tricks in web addresses do not get past the guard', () => {
  const g = makeGuard();
  for (const u of ['http://2130706433/', 'http://0x7f.1/', 'http://0177.0.0.1/', 'http://127.1/', 'http://[::ffff:127.0.0.1]/', 'http://169.254.169.254/latest/', 'file:///etc/passwd', 'ftp://example.com/', 'gopher://x/']) assert.throws(() => g.checkUrl(u), { code: 'EBLOCKED' }, u);
  assert.throws(() => makeGuard({ ports: [80, 443] }).checkUrl('http://example.com:6379/'), { code: 'EBLOCKED' });
  assert.throws(() => makeGuard({ privateHosts: ['169.254.169.254'] }).checkUrl('http://169.254.169.254/'), { code: 'EBLOCKED' });
});

test('a public name that resolves to a private address is refused when connecting', async (t) => {
  const s = await listen(http.createServer((q, r) => r.end('secret')));
  const real = dns.lookup;
  t.after(() => { dns.lookup = real; return s.close(); });
  for (const answers of [[{ address: '127.0.0.1', family: 4 }], [{ address: '8.8.8.8', family: 4 }, { address: '127.0.0.1', family: 4 }]]) {
    dns.lookup = (h, o, cb) => cb(null, answers);
    const c = makeClient({ guard: makeGuard() });
    await assert.rejects(c.get(`http://rebind.example:${s.port}/`), { code: 'EBLOCKED' });
    c.close();
  }
});

test('redirects to private addresses are refused', async (t) => {
  const inside = http.createServer((q, r) => r.end('secret')); let hits = 0; inside.on('request', () => hits++);
  const a = await listen(inside), b = await listen(http.createServer((q, r) => { r.writeHead(302, { location: `http://127.0.0.2:${a.port}/` }); r.end(); }));
  t.after(() => Promise.all([a.close(), b.close()]));
  const c = makeClient({ guard: makeGuard({ privateHosts: ['127.0.0.1'] }) });
  await assert.rejects(c.get(b.url, { follow: true }), { code: 'EBLOCKED' });
  assert.equal(hits, 0); c.close();
});

test('the client only reads, caps size and keeps to its budget', async (t) => {
  const s = await listen(http.createServer((q, r) => r.end('x'.repeat(500_000)))); t.after(() => s.close());
  const c = makeClient({ guard: makeGuard({ privateHosts: ['127.0.0.1'] }), budget: 2, gap: 0 });
  await assert.rejects(c.get(s.url, { method: 'POST' }), /read-only/);
  const r = await c.get(s.url, { maxBytes: 1000 });
  assert.ok(r.truncated && r.body.length < 200_000);
  await assert.rejects(c.get(s.url), { code: 'EBUDGET' }); c.close();
});

test('the browser proxy refuses private targets', async (t) => {
  const s = await listen(http.createServer((q, r) => r.end('secret'))), p = await startProxy(makeGuard());
  t.after(() => { p.close(); return s.close(); });
  const plain = await new Promise((ok, no) => http.get({ host: '127.0.0.1', port: p.port, path: s.url }, (r) => ok(r.statusCode)).on('error', no));
  assert.equal(plain, 403);
  for (const target of [`127.0.0.1:${s.port}`, `localhost:${s.port}`, '169.254.169.254:80', '[::1]:80']) {
    const line = await new Promise((ok, no) => { const c = net.connect(p.port, '127.0.0.1', () => c.write(`CONNECT ${target} HTTP/1.1\r\nHost: x\r\n\r\n`)); c.once('data', (d) => { ok(d.toString().split('\r\n')[0]); c.destroy(); }); c.on('error', no); });
    assert.match(line, /403/, target);
  }
});
