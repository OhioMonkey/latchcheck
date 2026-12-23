import crypto from 'node:crypto';
import net from 'node:net';
import dns from 'node:dns/promises';
import { classify, makeGuard, BlockedError } from './net/guard.js';
import { makeClient } from './net/client.js';
import { parsePage } from './parse.js';
import { Findings, buildReport, detectPlatform } from './report.js';
import { checkHeaders } from './checks/headers.js';
import { checkPage, inspectCode } from './checks/page.js';
import { checkTls, checkDns } from './checks/network.js';
import { checkLibraries, fromUrl, fromCode } from './checks/libraries.js';
import { checkOwner, harmless } from './checks/owner.js';
import { checkBrowser } from './browser.js';
import { verifyOwner } from './ownership.js';

export class ScanError extends Error { constructor(m, code = 'scan') { super(m); this.code = code; } }

export function normalise(input) {
  let s = typeof input === 'string' ? input.trim() : '';
  if (!s || s.length > 2000) throw new ScanError('Enter a website address, such as example.com');
  const typed = /^https?:\/\//i.test(s);
  if (!typed && /^[a-z][a-z0-9+.-]*:(?!\d)/i.test(s)) throw new ScanError('Only http and https addresses can be checked');
  let url;
  try { url = new URL(typed ? s : `https://${s}`); } catch { throw new ScanError('That does not look like a website address'); }
  if (url.username || url.password) throw new ScanError('Leave user names and passwords out of the address');
  url.hash = '';
  if (!url.hostname.includes('.') && !net.isIP(url.hostname.replace(/[[\]]/g, '')) && url.hostname !== 'localhost') throw new ScanError('That address is missing its ending, such as .com');
  return { url, typed };
}

function robots(text) {
  const rules = []; let mine = false, inAgents = false;
  for (const line of text.split('\n')) {
    const m = /^\s*(user-agent|disallow|allow)\s*:\s*([^#]*)/i.exec(line); if (!m) continue;
    const key = m[1].toLowerCase(), v = m[2].trim();
    if (key === 'user-agent') { mine = inAgents ? mine || v === '*' : v === '*'; inAgents = true; } else { inAgents = false; if (mine && v) rules.push({ allow: key === 'allow', path: v }); }
  }
  const hit = (path, rule) => { const end = rule.endsWith('$'), parts = (end ? rule.slice(0, -1) : rule).split('*'); if (!path.startsWith(parts[0])) return false; let at = parts[0].length; for (const p of parts.slice(1)) { const i = path.indexOf(p, at); if (i < 0) return false; at = i + p.length; } return !end || at === path.length; };
  return (path) => { const r = rules.filter((x) => hit(path, x.path)).sort((a, b) => b.path.length - a.path.length || b.allow - a.allow)[0]; return !r || r.allow; };
}

function buildCsp(pages, hosts = {}, origin) {
  const ext = (list) => [...new Set(list.filter((u) => /^https:/.test(u || '')).map((u) => new URL(u).origin).filter((o) => o !== origin))].sort();
  const all = (k) => pages.flatMap((p) => p.page[k]).map((x) => x.url);
  const inline = [...new Set(pages.flatMap((p) => p.page.scripts).filter((s) => !s.url && s.code.trim() && (!s.type || /javascript|module|importmap/.test(s.type))).map((s) => `'sha256-${crypto.createHash('sha256').update(s.code).digest('base64')}'`))];
  const sheets = pages.flatMap((p) => p.page.links).filter((l) => /stylesheet/i.test(l.rel || '')).map((l) => l.url);
  const d = {
    'default-src': [], 'script-src': [...ext([...all('scripts'), ...(hosts.script || [])]), ...inline.slice(0, 12)],
    'style-src': ["'unsafe-inline'", ...ext([...sheets, ...(hosts.stylesheet || [])])], 'img-src': ['data:', ...ext([...all('images'), ...(hosts.image || [])])],
    'font-src': ['data:', ...ext(hosts.font || [])], 'connect-src': ext([...(hosts.fetch || []), ...(hosts.xhr || [])]), 'media-src': ext(hosts.media || []), 'frame-src': ext(all('iframes')),
  };
  return [...Object.entries(d).filter(([k, v]) => k === 'default-src' || v.length).map(([k, v]) => [k, "'self'", ...v].join(' ')), "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'self'"].join('; ');
}

/**
 * Run a checkup. mode 'visitor' looks only at what any visitor sees; 'owner' needs proof of ownership.
 * allowPrivate lets the typed address itself be on this computer or network (never links or redirects away from it).
 */
export async function scan(input, { mode = 'visitor', allowPrivate = false, publicServer = false, client = 'local', browser = true, onStep = () => {}, signal, deadline = 240_000 } = {}) {
  const startedAt = new Date().toISOString();
  let { url, typed } = normalise(input);
  const bare = url.hostname.replace(/[[\]]/g, '');
  const ips = net.isIP(bare) ? [{ address: bare }] : await dns.lookup(bare, { all: true }).catch(() => { throw new ScanError(`${bare} could not be found. Check the spelling`, 'dns'); });
  const kinds = ips.map((i) => classify(i.address));
  const local = kinds.includes('private');
  if (kinds.includes('forbidden') || (local && !allowPrivate)) throw new ScanError('That address is on a private or reserved network, so it cannot be checked from here', 'blocked');

  const guard = makeGuard({ privateHosts: allowPrivate && local ? [bare] : [], ports: publicServer ? [80, 443] : null });
  const limit = AbortSignal.timeout(deadline), sig = signal ? AbortSignal.any([signal, limit]) : limit;
  const http = makeClient({ guard, budget: mode === 'owner' ? 320 : 70, gap: local ? 5 : 60, signal: sig });
  const F = new Findings(), data = {};
  const ctx = { http, guard, local, data, signal: sig, step: onStep, add: (id, o) => F.add(id, o), pass: (l, p) => F.pass(l, p), skip: (l, r, a) => F.skip(l, r, a) };

  try {
    onStep('Opening the site');
    if (local && !typed) url.protocol = 'http:';
    let home, firstError;
    try { home = await http.get(url, { follow: true }); } catch (e) {
      firstError = e;
      if (e instanceof BlockedError) throw new ScanError('That address leads to a private or reserved network, so it cannot be checked', 'blocked');
      if (!typed && !local) { const plain = new URL(url); plain.protocol = 'http:'; home = await http.get(plain, { follow: true }).catch(() => null); }
    }
    if (!home) throw new ScanError(sig.aborted ? 'The checkup was stopped' : `The site did not answer: ${plainError(firstError)}`, 'unreachable');
    url = new URL(home.url);
    if ([401, 403, 407, 429, 503].includes(home.status)) throw new ScanError(`The site turned the checkup away (status ${home.status}). A bot filter, sign-in or limit is probably in front of it. If it is your site, allow this computer for a while or check a local copy`, 'refused');
    if (home.status >= 400) throw new ScanError(`That page answered with an error (status ${home.status}). Try the home page address`, 'refused');
    if (!/html/i.test(home.headers['content-type'] || 'text/html')) throw new ScanError('That address is a file, not a web page. Try the home page address', 'refused');

    if (mode === 'owner' && !local) {
      onStep('Confirming that the site is yours');
      const typedHost = normalise(input).url.host;
      if (url.host !== typedHost) throw new ScanError(`${typedHost} sends visitors to ${url.host}. Enter ${url.host} and confirm that one`, 'unverified');
      if (!(await verifyOwner(url, http, client))) throw new ScanError('Ownership is not confirmed yet. Add the code to your site, then try again', 'unverified');
    }

    const first = { res: home, page: parsePage(home.text(), home.url) }, pages = [first];
    data.platform = detectPlatform(home.headers);
    if (!local && url.protocol === 'http:') ctx.add('no-https', { where: url.host });
    if (url.protocol === 'https:' && !url.port && !local) {
      const r = await http.get(`http://${url.host}/`, { follow: true, maxBytes: 1024, timeout: 7000 }).catch(() => null);
      if (r && r.url.startsWith('http:') && r.status < 400) ctx.add('no-https-redirect', { where: `http://${url.host}/` }); else ctx.pass('Plain http:// is not left open', 'foundation');
    }

    onStep('Checking encryption and domain records');
    await Promise.all([url.protocol === 'https:' ? checkTls(ctx, url) : null, checkDns(ctx, url, home.text())]);

    onStep('Reading the pages');
    checkHeaders(ctx, home, first.page);
    await crawl(ctx, first, pages, mode);
    for (const p of pages) checkPage(ctx, p.res, p.page);
    checkContent(ctx, first);

    onStep('Reading the scripts');
    const scripts = [...new Set(pages.flatMap((p) => p.page.scripts.map((s) => s.url)).filter((u) => /^https?:/.test(u || '')))];
    const libs = [], maps = []; let assets = 0, zipped = 0, cached = 0;
    for (const u of scripts) { const l = fromUrl(u); if (l) libs.push({ ...l, where: u }); }
    await Promise.all(scripts.filter((u) => new URL(u).origin === url.origin || !fromUrl(u)).slice(0, 20).map(async (u) => {
      let r; try { r = await http.get(u, { follow: true, maxBytes: 3_000_000 }); } catch { return; }
      if (r.status !== 200 || /html/.test(r.headers['content-type'] || '')) return;
      const code = r.text(), own = new URL(u).origin === url.origin;
      if (!fromUrl(u)) for (const l of fromCode(code)) libs.push({ ...l, where: u });
      if (own) {
        inspectCode(ctx, code, u);
        if (code.length > 2000) { assets++; if (r.encoding) zipped++; }
        if (/max-age=(?:[1-9]\d{4,})|immutable/.test(r.headers['cache-control'] || '')) cached++;
        const m = /\/\/# sourceMappingURL=(?!data:)(\S+)\s*$/.exec(code.slice(-500)); if (m) maps.push({ url: u, map: m[1] });
      }
    }));
    if ((home.text().length > 2000 && !home.encoding) || (assets && !zipped)) ctx.add('no-compression', { where: url.href }); else if (home.encoding) ctx.pass('Text files are sent compressed', 'chimney');
    if (assets > 1 && !cached) ctx.add('no-caching', { where: url.href });
    if (home.ttfb > 1500) ctx.add('slow-server', { where: url.href, detail: `${(home.ttfb / 1000).toFixed(1)} seconds from here`, sure: false });
    await checkLibraries(ctx, libs);

    if (mode === 'owner') await checkOwner(ctx, pages, maps);
    else ctx.skip('Private files, input handling and server settings', 'Part of the owner check. Confirm that the site is yours to include them');

    if (browser) {
      try { await checkBrowser(ctx, url, { clicks: mode === 'owner' }); } catch (e) { ctx.skip('Design, speed and buttons', sig.aborted ? 'Time ran out' : 'The page could not be opened in the browser', ['design', 'speed']); if (process.env.DEBUG) console.error(e); }
    } else ctx.skip('Design, speed and buttons', 'The browser part was turned off', ['design', 'speed']);

    if (signal?.aborted) throw new ScanError('The checkup was stopped', 'stopped');
    data.csp = buildCsp(pages, data.hosts, url.origin);
    data.pages = pages.length;
    return buildReport({ target: url.href, mode, findings: F, data, startedAt, requests: http.used() });
  } catch (e) {
    if (e instanceof ScanError) throw e;
    if (sig.aborted) throw new ScanError(signal?.aborted ? 'The checkup was stopped' : 'The site was too slow, so the checkup ran out of time', 'stopped');
    if (e.code === 'EBUDGET') throw new ScanError('The site needed more requests than a checkup allows', 'budget');
    throw e;
  } finally { http.close(); }
}

async function crawl(ctx, first, pages, mode) {
  const origin = new URL(first.res.url).origin, max = mode === 'owner' ? 25 : 8;
  let allowed = () => true;
  if (mode !== 'owner') { const r = await ctx.http.get(new URL('/robots.txt', origin), { maxBytes: 100_000 }).catch(() => null); if (r?.status === 200 && !/<html/i.test(r.text())) allowed = robots(r.text()); }
  const key = (u) => { const x = new URL(u); x.hash = ''; return x.href; };
  const seen = new Set([key(first.res.url)]), queue = [], outside = new Set(), shape = new Set(); let broken = 0, tried = 0;
  const collect = (p, from) => {
    for (const a of p.anchors) {
      if (!/^https?:/.test(a.url || '')) continue;
      const u = new URL(a.url);
      if (u.origin !== origin) { outside.add(key(a.url)); continue; }
      const k = key(a.url), s = u.pathname + '?' + [...u.searchParams.keys()].sort();
      if (seen.has(k) || (u.search && shape.has(s)) || !harmless(u.pathname + u.search) || !allowed(u.pathname + u.search)) continue;
      seen.add(k); shape.add(s); queue.push({ k, from, text: a.text });
    }
  };
  collect(first.page, first.res.url);
  while (queue.length && tried < max) {
    const batch = queue.splice(0, Math.min(4, max - tried)); tried += batch.length;
    await Promise.all(batch.map(async ({ k, from, text }) => {
      let r; try { r = await ctx.http.get(k, { follow: true, maxBytes: 1_000_000 }); } catch { return; }
      if ([404, 410].includes(r.status) || r.status === 500) { broken++; ctx.add('broken-link', { where: from, detail: `"${text || 'link'}" goes to ${k} (${r.status})` }); return; }
      if (r.status !== 200 || new URL(r.url).origin !== origin || !/html/i.test(r.headers['content-type'] || '') || pages.some((p) => p.res.url === r.url)) return;
      const page = parsePage(r.text(), r.url);
      pages.push({ res: r, page }); collect(page, r.url);
    }));
  }
  if (mode === 'owner') await Promise.all([...outside].slice(0, 15).map(async (u) => { const r = await ctx.http.get(u, { follow: true, maxBytes: 512, timeout: 8000 }).catch(() => null); if (r && [404, 410].includes(r.status)) { broken++; ctx.add('broken-link', { where: origin, detail: `${u} (${r.status})` }); } }));
  if (!broken && tried) ctx.pass(`Every link followed works (${tried})`, 'path');
}

function checkContent(ctx, { res, page }) {
  const where = res.url;
  if (!page.metas.some((m) => /viewport/i.test(m.name || ''))) ctx.add('no-viewport', { where });
  if (!page.title) ctx.add('no-title', { where });
  if (!page.meta('description')) ctx.add('no-description', { where });
  if (!page.meta('og:image')) ctx.add('no-social', { where });
  const menu = new Set(page.anchors.filter((a) => a.nav && !a.buried).map((a) => a.url)).size;
  if (menu > 12) ctx.add('crowded-menu', { where, detail: `${menu} links`, sure: false });
  if (page.text.length > 400 && !page.anchors.some((a) => /^(?:mailto|tel):/i.test(a.raw) || /contact|about|support|help|imprint|impressum|issues|instagram|linkedin|github\.com/i.test(`${a.text} ${a.raw}`))) ctx.add('no-contact', { where, sure: false });
  // Pages drawn by script have no heading in their HTML, so only judge pages that arrive with text.
  if (page.text.length > 200 && page.h1 !== 1 && !(page.h1 === 0 && page.hiddenH1)) ctx.add('heading-structure', { where, detail: page.h1 ? `${page.h1} main headings` : 'No main heading' });
}

function plainError(e) {
  return { ENOTFOUND: 'the name could not be found', ECONNREFUSED: 'the connection was refused', ECONNRESET: 'the connection was cut', ETIMEDOUT: 'it took too long', EPROTO: 'the secure connection failed' }[e?.code] || e?.message || 'unknown reason';
}
