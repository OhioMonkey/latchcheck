const SESSION = /sess|sid$|^sid|auth|token|jwt|login|remember|identity|connect\.sid|^id$/i;
const NOT_SESSION = /csrf|xsrf|^_ga|^__cf|^cf_|analytics|consent|theme|lang/i;

export function parseCsp(value) {
  const policy = {};
  for (const part of value.split(';')) {
    const [name, ...src] = part.trim().split(/\s+/);
    if (name && !(name.toLowerCase() in policy)) policy[name.toLowerCase()] = src;
  }
  return policy;
}

export function cspGaps(value) {
  const p = parseCsp(value), gaps = [];
  const script = p['script-src-elem'] || p['script-src'] || p['default-src'];
  if (!script) gaps.push('No script-src or default-src, so scripts may load from anywhere');
  else {
    const strict = script.some((s) => /^'(nonce-|sha(256|384|512)-)/i.test(s));
    if (script.includes("'unsafe-inline'") && !strict) gaps.push("script-src allows 'unsafe-inline', so injected scripts run");
    if (!script.includes("'strict-dynamic'") && script.some((s) => /^(\*|https?:|data:|blob:\*)$/i.test(s))) gaps.push('script-src allows scripts from any host or from data: addresses');
    if (script.includes("'unsafe-eval'")) gaps.push("script-src allows 'unsafe-eval', which turns text into code");
  }
  const object = p['object-src'] || p['default-src'];
  if (!object || object.some((s) => /^(\*|https?:|data:)$/.test(s))) gaps.push("object-src is not limited; set it to 'none'");
  if (!p['base-uri']) gaps.push("base-uri is not set, so injected markup could change where relative links point");
  return gaps;
}

export function parseCookie(line) {
  const [pair, ...attrs] = line.split(';');
  const flags = Object.fromEntries(attrs.map((a) => { const [k, ...v] = a.trim().split('='); return [k.toLowerCase(), v.join('=') || true]; }));
  const name = pair.split('=')[0].trim();
  return { name, flags, session: SESSION.test(name) && !NOT_SESSION.test(name) };
}

export function checkHeaders(ctx, res, page) {
  const h = res.headers, where = res.url, https = where.startsWith('https:');

  if (https) {
    const max = +(/max-age="?(\d+)/i.exec(h['strict-transport-security'] || '')?.[1] ?? -1);
    if (max <= 0) ctx.add('no-hsts', { where });
    else if (max < 15552000) ctx.add('weak-hsts', { where, detail: `max-age is ${max} seconds, about ${Math.max(1, Math.round(max / 86400))} day(s)` });
    else ctx.pass('Browsers are told to always use HTTPS', 'foundation');
  }

  const metaCsp = page.httpEquiv('content-security-policy');
  const csp = h['content-security-policy'] || metaCsp;
  if (csp) {
    const gaps = csp.split(/,(?=\s*[a-z-]+-src)/).map(cspGaps).sort((a, b) => a.length - b.length)[0];
    if (gaps.length) for (const g of gaps) ctx.add('weak-csp', { where, detail: g });
    else ctx.pass('The content policy blocks injected scripts', 'windows');
  } else if (h['content-security-policy-report-only']) ctx.add('csp-report-only', { where });
  else ctx.add('no-csp', { where });

  const ancestors = parseCsp(h['content-security-policy'] || '')['frame-ancestors'];
  if (ancestors ? ancestors.some((s) => /^(\*|https?:)$/.test(s)) : !/^\s*(deny|sameorigin)/i.test(h['x-frame-options'] || '')) ctx.add('framing', { where });
  else ctx.pass('Other sites cannot put this site inside theirs', 'windows');

  if (!/nosniff/i.test(h['x-content-type-options'] || '')) ctx.add('no-nosniff', { where }); else ctx.pass('Browsers do not guess file types', 'windows');
  // With no policy, browsers already default to strict-origin-when-cross-origin, so only an explicitly leaky one counts.
  const ref = (h['referrer-policy'] || page.meta('referrer') || '').split(',').pop().trim().toLowerCase();
  if (/^(unsafe-url|no-referrer-when-downgrade)$/.test(ref)) ctx.add('referrer', { where, detail: `Set to ${ref}` });
  else ctx.pass('Full page addresses are not shared with other sites', 'windows');
  if (!h['permissions-policy']) ctx.add('no-permissions-policy', { where });
  if (!h['cross-origin-opener-policy']) ctx.add('no-coop', { where });

  if (h['access-control-allow-origin'] === '*') ctx.add('cors-open', { where });

  let bad = 0;
  const cookies = (h['set-cookie'] || []).map(parseCookie);
  for (const c of cookies) {
    if (!c.flags.secure && !ctx.local) { bad++; ctx.add('cookie-secure', { where, detail: `Cookie "${c.name}"`, severity: c.session ? 'medium' : 'low' }); }
    if (c.session && !c.flags.httponly) { bad++; ctx.add('cookie-httponly', { where, detail: `Cookie "${c.name}"` }); }
    if (c.session && !c.flags.samesite) { bad++; ctx.add('cookie-samesite', { where, detail: `Cookie "${c.name}"` }); }
  }
  if (cookies.length && !bad) ctx.pass('Cookies are locked down', 'door');

  const banner = [h.server, h['x-powered-by'], h['x-aspnet-version'] && `ASP.NET ${h['x-aspnet-version']}`, page.meta('generator')].filter(Boolean);
  for (const b of banner) {
    if (/\d+\.\d+/.test(b)) ctx.add('version-shown', { where, detail: b });
    const php = /PHP\/(\d+)\.(\d+)/.exec(b);
    if (php && (+php[1] < 8 || (+php[1] === 8 && +php[2] < 2))) ctx.add('eol-software', { where, detail: `PHP ${php[1]}.${php[2]}` });
    const apache = /Apache\/2\.([0-3])\./.exec(b);
    if (apache) ctx.add('eol-software', { where, detail: `Apache 2.${apache[1]}` });
    const iis = /Microsoft-IIS\/([1-8])\./.exec(b);
    if (iis) ctx.add('eol-software', { where, detail: `IIS ${iis[1]}` });
  }

  const pass = page.forms.some((f) => f.fields.some((x) => x.type === 'password'));
  if (pass && !/no-store|private/i.test(h['cache-control'] || '')) ctx.add('cacheable-private', { where });
}
