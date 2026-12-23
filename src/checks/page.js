import { findSecrets } from '../secrets.js';

const ERRORS = [/Traceback \(most recent call last\)/, /<b>(?:Fatal error|Warning|Parse error|Notice)<\/b>:.{0,300}on line <b>\d+/s, /at [\w.$<>]+ \((?:\/|[A-Z]:\\|file:)[^)\n]+:\d+:\d+\)/, /You're seeing this error because you have <code>DEBUG = True/, /Whoops\\Exception|Illuminate\\[A-Z]\w+\\/, /org\.springframework\.[\w.]+Exception|java\.lang\.\w+Exception/, /Server Error in '.*' Application/];
const LEAK = /\b(password|passwd|pwd|secret|api[_ -]?key|credentials?)\b\s*(?:is|[:=])\s*\S+|\b(?:TODO|FIXME|HACK)\b.{0,80}\b(auth|security|password|admin|vuln|bypass)/i;
export const showsError = (body) => ERRORS.some((r) => r.test(body));

/** Everything that can be judged from a page's HTML and the scripts it loads. */
export function checkPage(ctx, res, page) {
  const where = res.url, https = where.startsWith('https:'), html = res.text();
  const origin = new URL(where).origin, insecure = (u) => u?.startsWith('http:') && !/^http:\/\/(localhost|127\.)/.test(u);

  if (https) {
    const parts = [...page.scripts, ...page.images, ...page.iframes, ...page.links.filter((l) => /stylesheet|icon|preload/i.test(l.rel || ''))];
    for (const x of parts) if (insecure(x.url)) ctx.add('mixed-content', { where, detail: x.url });
  }
  for (const s of [...page.scripts.filter((x) => x.url), ...page.links.filter((l) => /stylesheet/i.test(l.rel || '') && l.url && !/fonts\.googleapis\.com/.test(l.url))]) {
    if (/^https?:/.test(s.url) && new URL(s.url).origin !== origin && !s.integrity && !sameSite(s.url, where)) ctx.add('no-sri', { where, detail: s.url.split('?')[0] });
  }

  for (const f of page.forms) {
    const pw = f.fields.some((x) => x.type === 'password');
    const label = f.id ? `Form "${f.id}"` : `Form sent to ${f.action ? new URL(f.action).pathname : 'an invalid address'}`;
    if (pw && !ctx.local && (!https || insecure(f.action))) ctx.add('password-http', { where, detail: label });
    else if (https && insecure(f.action)) ctx.add('form-http', { where, detail: label });
    if (pw && f.method === 'get' && !page.scripts.length) ctx.add('password-get', { where, detail: label });
    else if (pw && f.method === 'get') ctx.add('password-get', { where, detail: `${label}. A script may take over sending, so check this one`, severity: 'low', sure: false });
    if (f.method === 'post' && !f.fields.some((x) => x.type === 'hidden' && /csrf|xsrf|token|nonce|authenticity|__requestverification/i.test(x.name))) ctx.add('csrf-missing', { where, detail: label, sure: false });
    if (f.fields.length > 1 && !f.submit) ctx.add('form-no-submit', { where, detail: label, sure: false });
  }

  for (const c of page.comments) if (LEAK.test(c)) ctx.add('comment-leak', { where, detail: `Comment that mentions "${LEAK.exec(c)[0].split(/[:=]|\bis\b/)[0].trim().slice(0, 40)}"`, sure: false });
  if (showsError(html)) ctx.add('error-details', { where });
  if (/<title>\s*Index of \/|<h1>\s*(?:Index of|Directory listing for) \//i.test(html)) ctx.add('dir-listing', { where });
  for (const a of page.anchors) if (/[?&;](?:phpsessid|jsessionid|session_?id|access_token|auth_token)=[\w-]{8,}/i.test(a.url || '')) ctx.add('session-in-url', { where, detail: a.url.replace(/=[\w-]{8,}/g, '=••••') });
  if (/\blorem ipsum\b/i.test(page.text)) ctx.add('placeholder-text', { where, detail: 'Lorem ipsum' });
  for (const a of page.anchors) if (a.raw.length > 1 && a.raw[0] === '#' && !/^#(top$|!|\/)/.test(a.raw) && !page.ids.has(decode(a.raw.slice(1)))) ctx.add('dead-anchor', { where, detail: `"${a.text || 'link'}" goes to ${a.raw}`, sure: !page.scripts.length });

  inspectCode(ctx, html, where, true);
  checkPeople(ctx, page, where);
}

const COMMAND = /(?:press|hit|hold)[^.]{0,40}(?:win(?:dows)?(?: key| button)?|⊞|cmd|command)\s*(?:key)?\s*(?:\+|and)\s*(?:r\b|x\b|space)/i;
const HUMAN = /(?:verify|prove|confirm)[^.]{0,40}(?:human|not a robot)|cloudflare|captcha|verification steps/i;
const SPAM = /\b(?:viagra|cialis|casino|slot gacor|togel|payday loans?|judi online|betting|escort)\b/i;
const NUDGE = /newsletter|marketing|offers|promo|subscribe|consent|agree|partners|terms/i;

/** Things that work on people instead of machines: planted traps, and design that pushes or blocks visitors. */
function checkPeople(ctx, page, where) {
  const scripts = page.scripts.map((s) => s.code).join('\n'), words = `${page.text} ${scripts}`;
  if (COMMAND.test(words) && HUMAN.test(words) && /(?:ctrl|cmd|⌘|control)\s*\+\s*v|paste/i.test(words) || /(?:writeText|execCommand)[\s\S]{0,400}\b(?:powershell|mshta|cmd(?:\.exe)? \/c|curl [^\n]{0,80}\|\s*(?:ba|z)?sh)\b/i.test(scripts) && HUMAN.test(words)) ctx.add('hacked-lure', { where, sure: false });
  const spam = page.anchors.filter((a) => a.buried && SPAM.test(`${a.text} ${a.url}`));
  if (spam.length > 1) ctx.add('hacked-spam', { where, detail: `${spam.length} hidden links` });
  if (/\beval\s*\(\s*(?:atob|unescape|String\.fromCharCode|decodeURIComponent\s*\(\s*escape)\s*\(|(?:\\x[0-9a-f]{2}){60}|String\.fromCharCode\((?:\s*\d{2,3}\s*,){60}/i.test(scripts)) ctx.add('hacked-code', { where, sure: false });

  for (const f of page.forms) {
    for (const x of f.fields) {
      if (x.type === 'password' && /return\s+false|preventDefault/.test(x.paste)) ctx.add('password-paste', { where, detail: `Field "${x.name || 'password'}"` });
      if (x.type === 'password' && x.max && x.max < 64) ctx.add('password-short', { where, detail: `Stops at ${x.max} characters` });
      if (x.type === 'checkbox' && x.checked && NUDGE.test(x.about)) ctx.add('pre-ticked', { where, detail: `Box "${x.name || x.about.trim()}"` });
    }
    const asked = f.fields.filter((x) => !['hidden', 'button', 'reset', 'radio', 'checkbox'].includes(x.type)).length;
    if (asked > 8) ctx.add('long-form', { where, detail: `${asked} questions` });
  }
  const push = /\b(?:only \d+ left|\d+ people (?:are )?(?:viewing|looking)|offer ends in|hurry[,!]|selling fast|last chance)/i.exec(page.text);
  if (push) ctx.add('pressure', { where, detail: `"${push[0]}"`, sure: false });
  const vague = page.anchors.filter((a) => /^(?:click here|here|read more|learn more|more|link|this)\W*$/i.test(a.text));
  if (vague.length > 1) ctx.add('vague-links', { where, detail: `${vague.length} links such as "${vague[0].text}"` });
}

/** Look for leaked keys and risky patterns in HTML or script text. */
export function inspectCode(ctx, code, where, isHtml = false) {
  for (const s of findSecrets(code)) ctx.add(s.level === 'secret' ? 'leaked-secret' : 'public-key', { where, detail: `${s.name}: ${s.masked}` });
  if (/(?:localStorage|sessionStorage)(?:\.setItem\(\s*|\[)["'`][^"'`]*(?:jwt|access_?token|auth_?token|id_?token|refresh_?token)/i.test(code)) ctx.add('jwt-storage', { where, sure: false });
  // Published libraries are judged by their version instead; guesses about their code are mostly noise.
  if (isHtml || (code.length < 400_000 && !/\/(?:vendor|lib|libs|node_modules)\/|\.min\.js|\.bundle\.js/.test(where))) {
    const sink = /(?:\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|document\.write(?:ln)?\(|insertAdjacentHTML\()[^;\n]{0,160}\blocation\.(?:hash|search|href)\b/.exec(code);
    if (sink) ctx.add('dom-sink', { where, detail: sink[0].slice(0, 120), sure: false });
    for (const m of code.matchAll(/addEventListener\(\s*["'`]message["'`]\s*,/g)) {
      const body = code.slice(m.index, m.index + 700);
      if (/^addEventListener\(\s*["'`]message["'`]\s*,\s*(?:async\s*)?(?:function|\(|[\w$]+\s*=>)/.test(body) && !/origin|\.source\b/.test(body) && /\.data\b/.test(body)) { ctx.add('message-origin', { where, sure: false }); break; }
    }
  }
}

const decode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
export const sameSite = (a, b) => {
  const tail = (u) => new URL(u).hostname.split('.').slice(-2).join('.');
  try { return tail(a) === tail(b) && !/^(github\.io|vercel\.app|netlify\.app|pages\.dev|co\.\w\w|com\.\w\w)$/.test(tail(a)); } catch { return false; }
};
