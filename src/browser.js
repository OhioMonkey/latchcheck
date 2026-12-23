// Opens the page in a real browser, on a phone and a computer, and measures what a visitor would experience.
import { createRequire } from 'node:module';
import fs from 'node:fs';
import { startProxy } from './net/proxy.js';
import { harmless } from './checks/owner.js';

const require = createRequire(import.meta.url);
const PHONE = { width: 390, height: 844 }, DESK = { width: 1280, height: 800 };

async function launch(proxyPort) {
  const { chromium } = await import('playwright-core');
  const args = ['--proxy-bypass-list=<-loopback>', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--disable-quic', '--mute-audio'];
  const opts = { headless: true, proxy: { server: `http://127.0.0.1:${proxyPort}`, bypass: '<-loopback>' }, args };
  const tries = process.env.LATCHCHECK_BROWSER ? [{ executablePath: process.env.LATCHCHECK_BROWSER }] : [{ channel: 'chrome' }, { channel: 'msedge' }, ...['/usr/bin/chromium', '/usr/bin/chromium-browser'].filter((p) => fs.existsSync(p)).map((executablePath) => ({ executablePath })), {}];
  let last;
  for (const t of tries) try { return await chromium.launch({ ...opts, ...t }); } catch (e) { last = e; }
  throw last;
}

const VITALS = () => {
  window.__lc = { lcp: 0, cls: 0 };
  try {
    new PerformanceObserver((l) => { for (const e of l.getEntries()) window.__lc.lcp = e.startTime; }).observe({ type: 'largest-contentful-paint', buffered: true });
    new PerformanceObserver((l) => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.__lc.cls += e.value; }).observe({ type: 'layout-shift', buffered: true });
  } catch { /* older browser */ }
};

/** Runs inside the page. */
function measure() {
  const label = (el) => { const t = (el.innerText || el.getAttribute('aria-label') || el.alt || '').trim().replace(/\s+/g, ' ').slice(0, 40); return el.tagName.toLowerCase() + (el.id ? '#' + el.id : typeof el.className === 'string' && el.className.trim() ? '.' + el.className.trim().split(/\s+/)[0] : '') + (t ? ` "${t}"` : ''); };
  const shown = (el) => { const r = el.getBoundingClientRect(), s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.opacity !== '0'; };
  const vw = document.documentElement.clientWidth, vh = innerHeight, out = {};
  out.overflow = document.documentElement.scrollWidth - vw;
  const contained = (el) => { for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) if (/auto|scroll|hidden|clip/.test(getComputedStyle(p).overflowX)) return true; return false; };
  out.wide = out.overflow > 2 ? [...document.body.querySelectorAll('*')].filter((e) => e.getBoundingClientRect().right > vw + 2 && shown(e) && !contained(e)).slice(-5).map(label) : [];
  const controls = [...document.querySelectorAll('a[href],button,input:not([type=hidden]),select,textarea,[role=button]')].filter(shown);
  out.small = controls.filter((e) => { const r = e.getBoundingClientRect(); return (r.width < 24 || r.height < 24) && r.width > 2 && r.height > 2 && !(getComputedStyle(e).display === 'inline' && (e.parentElement?.textContent.trim().length || 0) > e.textContent.trim().length + 3) && !/^(checkbox|radio)$/.test(e.type); }).slice(0, 8).map(label);
  out.controls = controls.length;
  out.viewport = !!document.querySelector('meta[name=viewport i]');
  out.action = controls.some((e) => { const r = e.getBoundingClientRect(); return r.top >= 0 && r.bottom <= vh && !e.closest('nav,header,footer') && r.height >= 28; }) || controls.some((e) => { const s = getComputedStyle(e); return e.getBoundingClientRect().bottom <= vh && s.backgroundColor !== 'rgba(0, 0, 0, 0)' && e.getBoundingClientRect().height >= 28; });
  const fonts = {}, sizes = {}; let chars = 0, tiny = 0, long = 0;
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n, i = 0; (n = walk.nextNode()) && i < 6000; i++) {
    const t = n.data.trim(), el = n.parentElement; if (!t || !el || /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE)$/.test(el.tagName) || !shown(el)) continue;
    const s = getComputedStyle(el), px = parseFloat(s.fontSize); chars += t.length;
    fonts[s.fontFamily.split(',')[0].replace(/["']/g, '').trim()] = (fonts[s.fontFamily.split(',')[0].replace(/["']/g, '').trim()] || 0) + t.length;
    sizes[Math.round(px)] = (sizes[Math.round(px)] || 0) + t.length;
    if (px < 12) tiny += t.length;
    if (t.length > 200 && el.getBoundingClientRect().width / (px * 0.5) > 110) long++;
  }
  Object.assign(out, { chars, tiny, long, fonts: Object.keys(fonts).filter((f) => fonts[f] > 15 && !/icon|awesome|symbol/i.test(f)), sizes: Object.keys(sizes).map(Number).sort((a, b) => a - b) });
  out.big = [...document.images].filter((i) => i.naturalWidth && i.clientWidth > 20 && i.naturalWidth > i.clientWidth * 3 && i.naturalWidth > 1000 && !/\.svg/.test(i.currentSrc)).slice(0, 6).map((i) => `${i.currentSrc.split('?')[0].slice(-80)} is ${i.naturalWidth}px wide, shown at ${i.clientWidth}px`);
  out.sheets = [...document.styleSheets].map((s) => s.href).filter(Boolean);
  const nav = performance.getEntriesByType('navigation')[0];
  out.ttfb = nav ? nav.responseStart - nav.requestStart : 0;
  const rel = [...document.querySelectorAll('link[rel~=icon],link[rel~=apple-touch-icon]')].length; out.icon = rel > 0;
  return { ...out, ...window.__lc };
}

export async function checkBrowser(ctx, url, { clicks }) {
  const proxy = await startProxy(ctx.guard);
  let browser;
  try { browser = await launch(proxy.port); } catch {
    proxy.close();
    return ctx.skip('Design, speed and buttons', 'This needs Chrome, Edge or Chromium. Install one, or set LATCHCHECK_BROWSER to its path', ['design', 'speed']);
  }
  const stop = () => { browser.close().catch(() => {}); };
  ctx.signal?.addEventListener('abort', stop, { once: true });
  try {
    const shots = {}, where = url.href;
    const open = async (viewport, phone) => {
      const c = await browser.newContext({ viewport, isMobile: phone, hasTouch: phone, deviceScaleFactor: 1, ignoreHTTPSErrors: true, serviceWorkers: 'block', acceptDownloads: false, locale: 'en-US' });
      c.setDefaultTimeout(8000);
      // The checkup must never change anything, so anything that could write is stopped before it leaves the browser.
      await c.route('**/*', (r) => (['GET', 'HEAD', 'OPTIONS'].includes(r.request().method()) ? r.continue() : r.abort('blockedbyclient')));
      if (c.routeWebSocket) await c.routeWebSocket(/.*/, () => {});
      await c.addInitScript(VITALS);
      const page = await c.newPage();
      page.on('dialog', (d) => d.dismiss().catch(() => {}));
      return { c, page };
    };
    const goto = async (page, quiet = 4000) => { await page.goto(where, { waitUntil: 'load', timeout: 25_000 }).catch((e) => { if (!/Timeout/.test(e.message)) throw e; }); await page.waitForLoadState('networkidle', { timeout: quiet }).catch(() => {}); };

    ctx.step('Opening the site on a phone screen');
    const phone = await open(PHONE, true);
    await goto(phone.page);
    const m = await phone.page.evaluate(measure);
    shots.phone = (await phone.page.screenshot({ type: 'jpeg', quality: 62 })).toString('base64');
    await phone.c.close();

    ctx.step('Opening the site on a computer screen');
    const desk = await open(DESK, false);
    const errors = [], missing = [], files = [], hosts = {}; let blocked = 0;
    desk.page.on('pageerror', (e) => errors.push(e.message.split('\n')[0].slice(0, 180)));
    desk.page.on('requestfailed', (r) => { if (/blockedbyclient|BLOCKED_BY_CLIENT/i.test(r.failure()?.errorText || '')) blocked++; });
    const sizes = [];
    desk.page.on('response', (r) => {
      const type = r.request().resourceType(), u = r.url();
      if (r.status() >= 400 && ![401, 403].includes(r.status()) && type !== 'document' && !/favicon\.ico$/.test(u) && r.request().method() === 'GET') missing.push(`${u.split('?')[0]} (${r.status()})`);
      if (/^https?:/.test(u)) (hosts[type] ||= new Set()).add(new URL(u).origin);
      sizes.push(r.request().sizes().then((s) => files.push({ u, type, size: s.responseBodySize })).catch(() => {}));
    });
    await goto(desk.page);
    const d = await desk.page.evaluate(measure);
    shots.desktop = (await desk.page.screenshot({ type: 'jpeg', quality: 62 })).toString('base64');
    await Promise.race([Promise.all(sizes), new Promise((r) => setTimeout(r, 1500))]);
    ctx.data.hosts = Object.fromEntries(Object.entries(hosts).map(([t, s]) => [t, [...s]]));

    for (const e of new Set(errors)) ctx.add('console-error', { where, detail: e });
    if (!errors.length) ctx.pass('The page runs without script errors', 'path');
    for (const x of new Set(missing)) ctx.add('broken-asset', { where, detail: x });
    if (!missing.length) ctx.pass('Every file the page asks for is there', 'path');

    if (m.overflow > 2) ctx.add('overflow-mobile', { where, detail: `${Math.round(m.overflow)}px too wide${m.wide.length ? ': ' + m.wide.join(', ') : ''}` }); else if (m.viewport) ctx.pass('The page fits a phone screen', 'paint');
    for (const s of m.small) ctx.add('small-targets', { where, detail: s });
    if (m.chars > 100 && m.tiny / m.chars > 0.15) ctx.add('small-text', { where, detail: `${Math.round((m.tiny / m.chars) * 100)}% of the text is under 12px` });
    if (d.long > 0) ctx.add('long-lines', { where, detail: `${d.long} paragraph(s) run past about 110 characters a line on a computer` });
    if (d.fonts.length > 3) ctx.add('many-fonts', { where, detail: d.fonts.join(', ') });
    if (d.sizes.length > 10) ctx.add('many-sizes', { where, detail: `${d.sizes.length} sizes: ${d.sizes.join(', ')}px` });
    if (!d.action && !m.action) ctx.add('no-main-action', { where, sure: false });
    if (!d.icon && !(await ctx.http.get(new URL('/favicon.ico', url), { maxBytes: 512 }).then((r) => r.status === 200 && !/html/.test(r.headers['content-type'] || '')).catch(() => true))) ctx.add('no-favicon', { where });

    const total = files.reduce((n, f) => n + f.size, 0), mb = (n) => (n >= 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.round(n / 1e3) + ' KB');
    ctx.data.speed = { lcp: Math.round(d.lcp), cls: +d.cls.toFixed(3), bytes: total, files: files.length };
    if (total > 2_500_000) for (const [i, f] of files.sort((a, b) => b.size - a.size).slice(0, 4).entries()) ctx.add('heavy-page', { where, detail: `${i ? '' : `${mb(total)} in total. Largest: `}${f.u.split('?')[0].slice(-90)} (${mb(f.size)})` });
    else ctx.pass(`The page is light (${mb(total)})`, 'chimney');
    if (d.lcp > 2500) ctx.add('slow-lcp', { where, detail: `${(d.lcp / 1000).toFixed(1)} seconds from here`, severity: d.lcp > 4000 ? 'high' : 'medium' }); else if (d.lcp) ctx.pass(`The main content appears in ${(d.lcp / 1000).toFixed(1)} seconds`, 'chimney');
    const cls = Math.max(d.cls, m.cls);
    if (cls > 0.1) ctx.add('layout-shift', { where, detail: `Shift score ${cls.toFixed(2)}; good is 0.1 or less` }); else ctx.pass('The page stays still while loading', 'chimney');
    for (const b of d.big) ctx.add('oversized-images', { where, detail: b });

    ctx.step('Checking accessibility');
    try {
      // evaluate() is not subject to the site's content policy, so strict sites can be checked too.
      await desk.page.evaluate(fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8'));
      const r = await desk.page.evaluate(() => window.axe.run(document, { resultTypes: ['violations'], runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] }));
      for (const v of r.violations) {
        const at = v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(', ') + (v.nodes.length > 3 ? ` and ${v.nodes.length - 3} more` : '');
        if (v.id === 'color-contrast') ctx.add('contrast', { where, detail: at });
        else if (!['page-has-heading-one', 'document-title', 'meta-viewport', 'target-size'].includes(v.id)) ctx.add(/critical|serious/.test(v.impact) ? 'a11y-serious' : 'a11y-minor', { where, detail: `${v.help}: ${at}` });
      }
      if (!r.violations.some((v) => /critical|serious/.test(v.impact))) ctx.pass('No serious accessibility problems found automatically', 'paint');
    } catch { ctx.skip('Accessibility', 'The page stopped the test from running'); }

    const focus = await desk.page.evaluate(async () => {
      const els = [...document.querySelectorAll('a[href],button')].filter((e) => e.offsetParent && !e.disabled).slice(0, 6); if (!els.length) return null;
      const look = (e) => { const s = getComputedStyle(e); return [s.outlineStyle, s.outlineWidth, s.outlineColor, s.boxShadow, s.backgroundColor, s.borderColor, s.color, s.textDecorationLine].join(); };
      let same = 0; document.activeElement?.blur();
      for (const e of els) { e.style.transition = 'none'; const a = look(e); e.focus({ focusVisible: true }); if (document.activeElement === e && look(e) === a) same++; e.blur(); }
      return { same, of: els.length };
    }).catch(() => null);
    if (focus && focus.same > focus.of / 2) ctx.add('no-focus', { where, detail: `${focus.same} of ${focus.of} tried show no change`, sure: false });

    if (clicks) await clickThrough(ctx, desk.page, where, goto); else ctx.skip('Clicking every button', 'Part of the owner check');
    ctx.data.shots = shots;
    if (blocked) ctx.data.blockedWrites = blocked;
    await desk.c.close();
  } finally { ctx.signal?.removeEventListener('abort', stop); await browser.close().catch(() => {}); proxy.close(); }
}

/** Click each button on a fresh page. Writes are blocked by the route rule, and risky names are left alone. */
async function clickThrough(ctx, page, where, goto) {
  ctx.step('Trying the buttons');
  const find = () => [...document.querySelectorAll('button,[role=button],summary,input[type=button]')].filter((e) => e.checkVisibility?.({ visibilityProperty: true, opacityProperty: true }) !== false && e.getBoundingClientRect().width && !e.disabled && e.getAttribute('aria-disabled') !== 'true');
  const src = `(${find})()`;
  const list = await page.evaluate(`${src}.map((e) => ({ name: (e.innerText || e.getAttribute('aria-label') || e.value || e.title || '').trim().replace(/\\s+/g, ' ').slice(0, 50), submit: e.form && (e.type === 'submit') }))`).catch(() => []);
  const total = Math.min(list.length, 25), bad = { dead: 0, err: 0 };
  let tried = 0, left = 0, next = 0;
  // Each button gets a freshly loaded page, so a few tabs share the work.
  const worker = async (page) => {
    const errors = []; let requests = 0;
    page.on('pageerror', (e) => errors.push(e.message.split('\n')[0].slice(0, 160))); page.on('request', () => { requests++; });
    page.on('dialog', (d) => d.dismiss().catch(() => {}));
    while (next < total && !ctx.signal?.aborted) {
      const i = next++, b = list[i], name = b.name || `button ${i + 1}`;
      ctx.step(`Trying the buttons (${i + 1} of ${total})`);
      if (b.submit || !harmless(b.name) || /buy|order|send|submit|save|publish|sign|log ?in|print/i.test(b.name)) { left++; continue; }
      try {
        await goto(page, 1200);
        const el = (await page.evaluateHandle(`${src}[${i}]`)).asElement(); if (!el) continue;
        await el.scrollIntoViewIfNeeded();
        await page.evaluate(() => {
          window.__changed = 0;
          new MutationObserver((l) => { window.__changed += l.length; }).observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
          for (const t of ['play', 'pause', 'toggle', 'scroll', 'change', 'fullscreenchange', 'copy']) addEventListener(t, () => window.__changed++, true);
          const c = navigator.clipboard; if (c) for (const k of ['write', 'writeText']) try { c[k] = () => { window.__changed++; return Promise.resolve(); }; } catch { /* read-only */ }
          const p = HTMLCanvasElement.prototype; const g = p.getContext; p.getContext = function (...a) { window.__changed++; return g.apply(this, a); };
          window.__canvases = [...document.querySelectorAll('canvas')].map((x) => { try { return x.toDataURL(); } catch { return ''; } }).join();
        });
        errors.length = 0; requests = 0;
        const before = page.url(), focused = await page.evaluate(() => document.activeElement?.tagName);
        await el.click({ timeout: 2500 }); tried++;
        await page.waitForTimeout(450);
        const changed = page.url() !== before ? 1 : await page.evaluate((was) => window.__changed + (['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName) && document.activeElement.tagName !== was ? 1 : 0) + ([...document.querySelectorAll('canvas')].map((x) => { try { return x.toDataURL(); } catch { return ''; } }).join() !== window.__canvases ? 1 : 0), focused).catch(() => 1);
        if (errors.length) { bad.err++; ctx.add('button-error', { where, detail: `"${name}": ${errors[0]}` }); }
        else if (!changed && !requests) { bad.dead++; ctx.add('dead-button', { where, detail: `"${name}"`, sure: false }); }
      } catch { /* covered by something or gone: not counted as tried */ }
    }
    await page.close().catch(() => {});
  };
  const tabs = await Promise.all(Array.from({ length: Math.min(4, total) }, () => page.context().newPage()));
  await Promise.all(tabs.map(worker));
  if (tried && !bad.dead && !bad.err) ctx.pass(`Every button tried does something (${tried})`, 'path');
  if (left) ctx.skip(`${left} button(s)`, 'They might send, buy or delete something, so please try them yourself');
}
