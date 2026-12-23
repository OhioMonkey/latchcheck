// A small, careful HTTP client: read-only, size-capped, paced and limited to a request budget.
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';

export const USER_AGENT = process.env.LATCHCHECK_USER_AGENT || 'Mozilla/5.0 (compatible; Latchcheck/1.0; website checkup)';
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

export function makeClient({ guard, budget = 80, concurrency = 4, gap = 40, signal } = {}) {
  let used = 0, active = 0, last = 0;
  const waiting = [];
  const agents = { 'http:': new http.Agent({ keepAlive: true, maxSockets: 6 }), 'https:': new https.Agent({ keepAlive: true, maxSockets: 6 }) };

  const slot = async () => {
    if (active >= concurrency) await new Promise((r) => waiting.push(r)); else active++;
    const wait = Math.max(0, last + gap - Date.now());
    last = Date.now() + wait;
    if (wait) await new Promise((r) => setTimeout(r, wait));
  };
  const release = () => { const next = waiting.shift(); if (next) next(); else active--; };

  function once(url, { method = 'GET', headers = {}, maxBytes = 2_000_000, timeout = 12_000 } = {}) {
    if (!SAFE.has(method)) throw new Error('Latchcheck only sends read-only requests');
    guard.checkUrl(url);
    return new Promise((resolve, reject) => {
      const t0 = performance.now();
      const mod = url.protocol === 'https:' ? https : http;
      let settled = false;
      const fail = (e) => { if (!settled) { settled = true; clearTimeout(timer); req.destroy(); reject(e); } };
      const req = mod.request(url, {
        method, agent: agents[url.protocol], lookup: guard.lookup, signal,
        // Sites with a bad certificate still need the rest of their checkup; tls.js reports the certificate itself.
        rejectUnauthorized: false, // latchcheck-ignore: read-only, sends nothing private
        headers: { 'user-agent': USER_AGENT, accept: 'text/html,application/xhtml+xml,*/*;q=0.8', 'accept-language': 'en', 'accept-encoding': 'gzip, br', ...headers },
      }, (res) => {
        const ttfb = performance.now() - t0;
        const enc = (res.headers['content-encoding'] || '').toLowerCase();
        let wire = 0, size = 0, truncated = false;
        const chunks = [];
        const done = () => {
          if (settled) return;
          settled = true; clearTimeout(timer);
          resolve({ url: url.href, status: res.statusCode, headers: res.headers, raw: res.rawHeaders, httpVersion: res.httpVersion, body: Buffer.concat(chunks), wire, truncated, ttfb, encoding: enc });
        };
        res.on('data', (c) => { wire += c.length; });
        const dec = enc === 'gzip' || enc === 'x-gzip' ? zlib.createGunzip({ finishFlush: zlib.constants.Z_SYNC_FLUSH }) : enc === 'br' ? zlib.createBrotliDecompress() : null;
        const stream = dec ? res.pipe(dec) : res;
        stream.on('data', (c) => {
          if (truncated) return;
          size += c.length;
          chunks.push(c);
          if (size >= maxBytes) { truncated = true; done(); res.destroy(); }
        });
        stream.on('end', done);
        stream.on('error', () => (chunks.length ? done() : fail(new Error('The response could not be read'))));
        res.on('error', (e) => { if (!truncated) fail(e); });
        res.on('aborted', () => { if (!truncated) fail(new Error('The server closed the connection early')); });
      });
      const timer = setTimeout(() => fail(new Error('The server took too long to answer')), timeout);
      req.on('error', fail);
      req.end();
    });
  }

  /** Fetch one address. Set follow to walk redirects; each hop is guarded separately. */
  async function get(target, opts = {}) {
    let url = new URL(target);
    const chain = [];
    for (let hop = 0; ; hop++) {
      if (used >= budget) throw Object.assign(new Error('Request budget reached'), { code: 'EBUDGET' });
      used++;
      await slot();
      let res;
      try { res = await once(url, opts); } finally { release(); }
      const loc = res.headers.location;
      if (opts.follow && [301, 302, 303, 307, 308].includes(res.status) && loc) {
        chain.push({ url: url.href, status: res.status, location: loc, headers: res.headers });
        if (hop >= 8) throw new Error('Too many redirects');
        let next;
        try { next = new URL(loc, url); } catch { throw new Error('The site redirects to an address that is not valid'); }
        url = next;
        continue;
      }
      res.chain = chain;
      res.text = () => (res._t ??= res.body.toString('utf8'));
      return res;
    }
  }
  return { get, used: () => used, close: () => { agents['http:'].destroy(); agents['https:'].destroy(); } };
}
