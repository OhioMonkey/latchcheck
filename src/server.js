import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { scan, normalise, ScanError } from './scan.js';
import { instructions } from './ownership.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.json': 'application/json; charset=utf-8', '.txt': 'text/plain; charset=utf-8' };
/** Source modules the page is allowed to load. Nothing else in src is served. */
export const SHARED = ['knowledge.js', 'report.js', 'secrets.js', 'code-rules.js', 'hand-checks.js', 'checks/libraries.js'];
export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' https://api.osv.dev; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

function loadStatic() {
  const files = new Map();
  const add = (url, file) => {
    const body = fs.readFileSync(file), type = TYPES[path.extname(file)] || 'application/octet-stream', text = /text|json|svg/.test(type);
    files.set(url, { body, type, gz: text ? zlib.gzipSync(body) : null, etag: `"${crypto.createHash('sha256').update(body).digest('base64url').slice(0, 20)}"` });
  };
  const walk = (dir, base) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) if (!e.name.startsWith('.') ) e.isDirectory() ? walk(path.join(dir, e.name), `${base}${e.name}/`) : add(base + e.name, path.join(dir, e.name)); };
  walk(path.join(ROOT, 'public'), '/');
  for (const f of SHARED) add(`/lib/${f}`, path.join(ROOT, 'src', f));
  files.set('/', files.get('/index.html'));
  return files;
}

export function createServer({ publicServer = false, allowPrivate = !publicServer, maxRunning = 3, perHour = 12, trustProxy = false } = {}) {
  const files = loadStatic(), jobs = new Map(), hits = new Map();
  const running = () => [...jobs.values()].filter((j) => j.state === 'running').length;
  const sweep = setInterval(() => { const old = Date.now() - 36e5; for (const [id, j] of jobs) if (j.state !== 'running' && j.at < old) jobs.delete(id); for (const [k, l] of hits) if (!l.some((t) => t > old)) hits.delete(k); }, 60_000);
  sweep.unref();
  const allow = (key, max) => { const now = Date.now(), l = (hits.get(key) || []).filter((t) => t > now - 36e5); if (l.length >= max) { hits.set(key, l); return false; } l.push(now); hits.set(key, l); return true; };

  const server = http.createServer(async (req, res) => {
    const secure = trustProxy && req.headers['x-forwarded-proto'] === 'https';
    const headers = { 'content-security-policy': CSP, 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=(), microphone=(), geolocation=()', 'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin', ...(secure ? { 'strict-transport-security': 'max-age=63072000' } : {}) };
    const send = (code, body, type = TYPES['.json'], extra = {}) => { const b = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body)); res.writeHead(code, { ...headers, 'content-type': type, 'content-length': b.length, 'cache-control': 'no-store', ...extra }); res.end(req.method === 'HEAD' ? undefined : b); };
    try {
      const host = req.headers.host || '';
      // On a personal computer, only answer to its own names, so another site cannot reach this one through DNS tricks.
      if (!publicServer && !/^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(host)) return send(421, { error: 'Open Latchcheck at http://localhost' });
      const url = new URL(req.url, 'http://x');
      if (!url.pathname.startsWith('/api/')) {
        if (!['GET', 'HEAD'].includes(req.method)) return send(405, { error: 'Not allowed' }, undefined, { allow: 'GET, HEAD' });
        const f = files.get(url.pathname);
        if (!f) return send(404, files.get('/404.html')?.body || 'Not found', TYPES['.html']);
        const cache = f.type === 'font/woff2' ? 'public, max-age=31536000, immutable' : 'no-cache';
        if (req.headers['if-none-match'] === f.etag) { res.writeHead(304, { ...headers, etag: f.etag, 'cache-control': cache }); return res.end(); }
        const gz = f.gz && /\bgzip\b/.test(req.headers['accept-encoding'] || '');
        return send(200, gz ? f.gz : f.body, f.type, { etag: f.etag, 'cache-control': cache, vary: 'accept-encoding', ...(gz ? { 'content-encoding': 'gzip' } : {}) });
      }

      let client = /(?:^|;\s*)lc=([\w-]{32})(?:;|$)/.exec(req.headers.cookie || '')?.[1];
      const cookie = client ? {} : { 'set-cookie': `lc=${(client = crypto.randomBytes(24).toString('base64url'))}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000${secure ? '; Secure' : ''}` };
      const reply = (code, body) => send(code, body, undefined, cookie);
      if (req.method === 'GET' && url.pathname === '/api/info') return reply(200, { app: 'latchcheck', version: '1.0.0', public: publicServer, allowPrivate });

      const id = /^\/api\/scan\/([\w-]{22})$/.exec(url.pathname)?.[1];
      if (id && req.method === 'GET') { const j = jobs.get(id); return j && j.client === client ? reply(200, { state: j.state, step: j.step, report: j.report, error: j.error, code: j.code }) : reply(404, { error: 'That checkup is no longer stored. Run it again' }); }
      if (req.method === 'GET') return reply(404, { error: 'Not found' });

      if (req.headers.origin && new URL(req.headers.origin === 'null' ? 'http://null.invalid' : req.headers.origin).host !== host) return reply(403, { error: 'Requests from other sites are not accepted' });
      if (id && req.method === 'DELETE') { const j = jobs.get(id); if (!j || j.client !== client) return reply(404, { error: 'Not found' }); j.stop.abort(); return reply(200, { ok: true }); }
      if (req.method !== 'POST') return reply(405, { error: 'Not allowed' });
      if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return reply(415, { error: 'Send JSON' });
      let raw = ''; for await (const c of req) { raw += c; if (raw.length > 10_000) return reply(413, { error: 'Too much data' }); }
      let body; try { body = JSON.parse(raw); } catch { return reply(400, { error: 'That request could not be read' }); }
      if (!body || typeof body !== 'object') return reply(400, { error: 'That request could not be read' });

      if (url.pathname === '/api/owner') return reply(200, instructions(normalise(body.url).url, client));
      if (url.pathname === '/api/scan') {
        const target = normalise(body.url).url;
        if (running() >= maxRunning) return reply(429, { error: 'Several checkups are already running. Try again in a minute' });
        if (publicServer) {
          const ip = (trustProxy && (req.headers['x-forwarded-for'] || '').split(',').pop().trim()) || req.socket.remoteAddress;
          if (!allow(`ip:${ip}`, perHour)) return reply(429, { error: 'You have reached the hourly limit. Try again later' });
          if (!allow(`site:${target.hostname}`, perHour)) return reply(429, { error: 'This site was checked a lot in the last hour. Try again later' });
        }
        const job = { state: 'running', step: 'Starting', at: Date.now(), client, stop: new AbortController() }, jid = crypto.randomBytes(16).toString('base64url');
        jobs.set(jid, job);
        scan(body.url, { mode: body.mode === 'owner' ? 'owner' : 'visitor', allowPrivate, publicServer, client, signal: job.stop.signal, onStep: (s) => { job.step = s; } })
          .then((r) => { job.report = r; job.state = 'done'; })
          .catch((e) => { job.state = 'failed'; job.code = e.code; job.error = e instanceof ScanError ? e.message : 'Something went wrong during the checkup'; if (!(e instanceof ScanError)) console.error(e); });
        return reply(202, { id: jid });
      }
      return reply(404, { error: 'Not found' });
    } catch (e) {
      if (e instanceof ScanError) return send(400, { error: e.message });
      console.error(e);
      if (!res.headersSent) send(500, { error: 'Something went wrong' });
    }
  });
  server.headersTimeout = 10_000; server.requestTimeout = 20_000;
  server.on('close', () => { clearInterval(sweep); for (const j of jobs.values()) j.stop.abort(); });
  return server;
}
