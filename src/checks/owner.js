// Runs only after ownership is proven. Everything here is a read-only request that asks "is this door open?"
// and stops there: nothing is exploited, no content is kept, and no form is ever sent.
import crypto from 'node:crypto';
import { showsError } from './page.js';

const env = (t) => /^\s*(?:export\s+)?[A-Z][A-Z0-9_]+\s*=/m.test(t) && !/<html|<!doctype/i.test(t);
const notHtml = (t) => !/<html|<!doctype|<head/i.test(t);
const bin = (sig) => (t, b) => b.subarray(0, sig.length).equals(Buffer.from(sig));
const ZIP = bin([0x50, 0x4b, 3, 4]), GZ = bin([0x1f, 0x8b]);
const SQL = (t) => /(?:CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(t) && notHtml(t);
const PHP = (t) => /<\?php/.test(t);

const FILES = [
  ...['.env', '.env.local', '.env.production', '.env.backup', 'api/.env', 'backend/.env'].map((p) => [p, 'exposed-secrets-file', env]),
  ['.aws/credentials', 'exposed-secrets-file', (t) => /aws_access_key_id/i.test(t)],
  ['.npmrc', 'exposed-secrets-file', (t) => /_authToken|_password/.test(t)],
  ['.htpasswd', 'exposed-secrets-file', (t) => /^[\w.-]+:(?:\$|\{SHA\})/m.test(t)],
  ['id_rsa', 'exposed-secrets-file', (t) => /PRIVATE KEY/.test(t)],
  ...['wp-config.php.bak', 'wp-config.php~', 'wp-config.txt', 'config.php.bak', 'index.php.bak'].map((p) => [p, 'exposed-secrets-file', PHP]),
  ['.git/HEAD', 'exposed-repo', (t) => /^ref: refs\/|^[0-9a-f]{40}\s*$/.test(t)],
  ['.svn/entries', 'exposed-repo', (t) => /^\d+\s/.test(t) && notHtml(t)],
  ['.hg/requires', 'exposed-repo', (t) => /revlogv1|dotencode/.test(t)],
  ...['backup.zip', 'site.zip', 'www.zip'].map((p) => [p, 'exposed-backup', ZIP]),
  ...['backup.tar.gz', 'backup.sql.gz'].map((p) => [p, 'exposed-backup', GZ]),
  ...['backup.sql', 'dump.sql', 'database.sql', 'db.sql'].map((p) => [p, 'exposed-backup', SQL]),
  ['db.sqlite3', 'exposed-backup', (t) => t.startsWith('SQLite format 3')], ['database.sqlite', 'exposed-backup', (t) => t.startsWith('SQLite format 3')],
  ...['phpinfo.php', 'info.php'].map((p) => [p, 'exposed-debug', (t) => /<title>[^<]*phpinfo\(\)/i.test(t)]),
  ['server-status', 'exposed-debug', (t) => /Apache Server Status/i.test(t)],
  ['actuator/env', 'exposed-debug', (t) => /"propertySources"/.test(t)],
  ['_profiler/', 'exposed-debug', (t) => /Symfony Profiler/i.test(t)],
  ['debug/pprof/', 'exposed-debug', (t) => /Types of profiles available/i.test(t)],
  ['.DS_Store', 'exposed-info', (t, b) => b.subarray(4, 8).toString() === 'Bud1'],
  ['docker-compose.yml', 'exposed-info', (t) => /^services:/m.test(t) && notHtml(t)],
  ['composer.lock', 'exposed-info', (t) => /"packages"/.test(t) && notHtml(t)],
  ['package-lock.json', 'exposed-info', (t) => /"lockfileVersion"/.test(t)],
  ['.gitlab-ci.yml', 'exposed-info', (t) => /^\s*(?:script|stages):/m.test(t) && notHtml(t)],
  ['wp-json/wp/v2/users', 'user-listing', (t) => /^\s*\[\s*\{\s*"id"\s*:\s*\d+\s*,\s*"name"/.test(t)],
  ['wp-login.php', 'admin-page', (t) => /id="loginform"/.test(t)],
  ['phpmyadmin/', 'admin-page', (t) => /phpMyAdmin/.test(t) && /<form/i.test(t)],
  ['adminer.php', 'admin-page', (t) => /Adminer/.test(t) && /<form/i.test(t)],
  ['admin/', 'admin-page', (t) => /type=["']?password/i.test(t)],
];

const DB = [/you have an error in your sql syntax/i, /unclosed quotation mark after the character string/i, /pg_query\(\)|PG::SyntaxError|syntax error at or near "/i, /SQLITE_ERROR|sqlite3\.OperationalError|unrecognized token: "/i, /ORA-\d{5}:/, /SQLSTATE\[\d/, /quoted string not properly terminated/i, /org\.hibernate\.\w*Exception/];
const REDIRECT = /^(?:next|url|redirect|redirect_?ur[il]|return|return_?(?:to|url)|goto|dest|destination|continue|target|rurl|out)$/i;
const UNSAFE_LINK = /log-?out|sign-?out|delete|remove|unsubscribe|cancel|destroy|purge|reset|disable|add-to|checkout|\bpay\b|download/i;
export const harmless = (u) => !UNSAFE_LINK.test(u);

export async function checkOwner(ctx, pages, mapsFrom) {
  const base = new URL(pages[0].res.url);
  const get = (u, o) => ctx.http.get(u, { maxBytes: 4096, headers: { 'accept-encoding': 'identity', ...(o?.headers || {}) }, ...o });
  const at = (p) => new URL(p, base.origin + '/').href;
  const quiet = async (fn) => { try { return await fn(); } catch (e) { if (e.code === 'EBUDGET') throw e; return null; } };

  // Learn what a missing page looks like here first, so "always answers OK" sites do not cause false alarms.
  const lost = await quiet(() => ctx.http.get(at(`latchcheck-${crypto.randomBytes(6).toString('hex')}`), { maxBytes: 60_000 }));
  if (lost) {
    if (lost.status === 200) ctx.add('no-404', { where: base.origin }); else ctx.pass('Missing pages answer properly', 'path');
    if (showsError(lost.text())) ctx.add('error-details', { where: base.origin, detail: 'The "not found" page' });
  }

  ctx.step('Looking for private files');
  let open = 0, failed = 0;
  await Promise.all(FILES.map(async ([p, id, test]) => {
    const r = await quiet(() => get(at(p)));
    if (!r) { failed++; return; }
    if (r.status === 200 && test(r.body.toString('latin1'), r.body)) { open++; ctx.add(id, { where: at(p) }); }
  }));
  if (failed > FILES.length / 2) ctx.skip('Private files', 'Most requests failed, so the site may be limiting the checkup');
  else if (!open) ctx.pass(`None of ${FILES.length} commonly leaked files can be downloaded`, 'shed');

  const sec = await quiet(() => get(at('.well-known/security.txt')));
  if (!(sec?.status === 200 && /^contact:/im.test(sec.text()))) ctx.add('security-txt', { where: base.origin });

  const dirs = [...new Set(pages.flatMap(({ page }) => [...page.scripts, ...page.images].map((x) => x.url)).filter((u) => u?.startsWith(base.origin)).map((u) => new URL('.', u).href))].filter((d) => new URL(d).pathname !== '/').slice(0, 6);
  for (const d of dirs) { const r = await quiet(() => get(d)); if (r?.status === 200 && /<title>\s*(?:Index of|Directory listing)|<h1>\s*Index of/i.test(r.text())) ctx.add('dir-listing', { where: d }); }

  for (const { url, map } of mapsFrom.slice(0, 5)) { const r = await quiet(() => get(new URL(map, url))); if (r?.status === 200 && /"(?:mappings|sources)"/.test(r.text())) ctx.add('source-maps', { where: new URL(map, url).href }); }

  ctx.step('Checking what the server allows');
  const strange = 'https://latchcheck.invalid';
  const cors = await quiet(() => get(base, { headers: { origin: strange } }));
  if (cors?.headers['access-control-allow-origin'] === strange) ctx.add('cors-reflect', { where: base.href, severity: cors.headers['access-control-allow-credentials'] === 'true' ? 'high' : 'low', detail: cors.headers['access-control-allow-credentials'] === 'true' ? 'Cookies are allowed too' : 'Cookies are not allowed, which limits the harm' });
  else ctx.pass('Unknown sites are not given access', 'windows');

  const opt = await quiet(() => get(base, { method: 'OPTIONS' }));
  const methods = (opt?.headers.allow || '').toUpperCase().split(/\s*,\s*/).filter((m) => ['TRACE', 'PUT', 'DELETE', 'CONNECT'].includes(m));
  if (methods.length) ctx.add('risky-methods', { where: base.href, detail: methods.join(', '), sure: false });

  // The random query keeps this answer out of any shared cache.
  const fwd = await quiet(() => get(at(`?latchcheck=${crypto.randomBytes(6).toString('hex')}`), { maxBytes: 400_000, headers: { 'x-forwarded-host': 'latchcheck.invalid' } }));
  if (fwd && (/latchcheck\.invalid/.test(fwd.headers.location || '') || /latchcheck\.invalid/.test(fwd.text()))) ctx.add('host-header', { where: base.href });

  const gq = await quiet(() => get(at('graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D'), { headers: { accept: 'application/json' } }));
  if (gq?.status === 200 && /"__schema"/.test(gq.text())) ctx.add('graphql-introspection', { where: at('graphql') });

  ctx.step('Checking how input is handled');
  await checkInputs(ctx, pages, base, quiet);
}

/** Sends one harmless marker to search-style (GET) inputs already on the site and sees how it comes back. */
async function checkInputs(ctx, pages, base, quiet) {
  const targets = new Map();
  const consider = (url, name) => { if (url.origin === base.origin && harmless(url.pathname + '?' + name)) targets.set(`${url.pathname}|${name}`, { url, name }); };
  for (const { page } of pages) {
    for (const a of page.anchors) { let u; try { u = new URL(a.url); } catch { continue; } for (const name of u.searchParams.keys()) consider(u, name); }
    for (const f of page.forms) if (f.method === 'get' && f.action && !f.fields.some((x) => x.type === 'password')) {
      const u = new URL(f.action); for (const x of f.fields) if (x.name) u.searchParams.set(x.name, x.type === 'hidden' ? '' : 'a');
      for (const x of f.fields) if (x.name && !['hidden', 'checkbox', 'radio'].includes(x.type)) consider(u, x.name);
    }
  }
  if (!targets.size) return ctx.skip('Input handling', 'No search boxes or addresses with parameters were found');
  let bad = 0;
  for (const { url, name } of [...targets.values()].slice(0, 20)) {
    const where = `${url.origin}${url.pathname}`, detail = `Input "${name}"`;
    const plain = new URL(url); plain.searchParams.set(name, 'latchcheck');
    const mark = new URL(url); mark.searchParams.set(name, `lc7q'"<lc7q>`);
    const [a, b] = [await quiet(() => ctx.http.get(plain, { maxBytes: 500_000 })), await quiet(() => ctx.http.get(mark, { maxBytes: 500_000 }))];
    if (b && /html/i.test(b.headers['content-type'] || '') && b.text().includes('<lc7q>')) { bad++; ctx.add('echo-unescaped', { where, detail }); }
    if (b && DB.some((r) => r.test(b.text())) && !(a && DB.some((r) => r.test(a.text())))) { bad++; ctx.add('db-error', { where, detail }); }
    if (REDIRECT.test(name)) {
      const away = new URL(url); away.searchParams.set(name, 'https://example.com/');
      const r = await quiet(() => ctx.http.get(away, { maxBytes: 2048 }));
      if (r && r.status >= 300 && r.status < 400 && /^https:\/\/example\.com\/?$/.test(r.headers.location || '')) { bad++; ctx.add('open-redirect', { where, detail }); }
    }
  }
  if (!bad) ctx.pass(`Visitor input came back safely in ${Math.min(20, targets.size)} place(s)`, 'letterbox');
}
