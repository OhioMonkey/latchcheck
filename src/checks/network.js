import { Resolver } from 'node:dns/promises';
import net from 'node:net';
import { inspectTls } from '../net/tls.js';

const UNCLAIMED = [
  [/\.github\.io$/, /There isn't a GitHub Pages site here/i], [/\.herokuapp\.com$|\.herokudns\.com$/, /No such app/i],
  [/\.s3[.-].*amazonaws\.com$/, /NoSuchBucket/], [/\.netlify\.app$/, /Not Found - Request ID/i],
  [/\.surge\.sh$/, /project not found/i], [/\.readthedocs\.io$/, /unknown to Read the Docs/i],
  [/\.ghost\.io$/, /The thing you were looking for is no longer here/i], [/\.pantheonsite\.io$/, /404 error unknown site/i],
];
const MULTI = /\.(?:co|com|org|net|gov|edu|ac)\.[a-z]{2}$|\.(?:github\.io|vercel\.app|netlify\.app|pages\.dev|web\.app|workers\.dev|herokuapp\.com|onrender\.com)$/;
/** The part of a name someone registers. Good enough for mail records; unusual suffixes just mean a skipped check. */
export const registrable = (h) => h.split('.').slice(MULTI.test(h) ? -3 : -2).join('.');
const HOSTED = /(?:github\.io|vercel\.app|netlify\.app|pages\.dev|web\.app|workers\.dev|herokuapp\.com|onrender\.com|firebaseapp\.com)$/;

export async function checkTls(ctx, url) {
  const { main, old } = await inspectTls(url, ctx.guard);
  if (!main.ok) return ctx.skip('Encryption details', 'The secure connection could not be examined');
  const where = url.host;
  if (!main.trusted) {
    const why = { CERT_HAS_EXPIRED: 'It has expired', DEPTH_ZERO_SELF_SIGNED_CERT: 'It is self-signed', SELF_SIGNED_CERT_IN_CHAIN: 'It is self-signed', ERR_TLS_CERT_ALTNAME_INVALID: 'It belongs to a different name', UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'Part of the certificate chain is missing' }[main.error] || main.error;
    ctx.add('cert-invalid', { where, detail: why, severity: ctx.local ? 'info' : undefined });
  } else {
    const days = Math.floor((main.expires - Date.now()) / 864e5);
    // Certificates that live 90 days or less are normally renewed with about a third left, so only the last stretch is a warning.
    if (days < 14) ctx.add('cert-expiring', { where, detail: `${days} day(s) left`, severity: days < 5 ? 'high' : 'medium' });
    else ctx.pass(`The certificate is trusted and valid for ${days} more days`, 'foundation');
  }
  if (old.length) ctx.add('old-tls', { where, detail: `Accepts ${old.join(' and ')}` });
  else ctx.pass('Outdated encryption is refused', 'foundation');
}

export async function checkDns(ctx, url, body) {
  const host = url.hostname;
  if (ctx.local || net.isIP(host.replace(/[[\]]/g, '')) || !host.includes('.')) return ctx.skip('Domain and email records', 'This address is not a public domain');
  const r = new Resolver({ timeout: 4000, tries: 2 });
  // null means the lookup itself failed, which must never be reported as a missing record.
  const ask = (fn, name) => r[fn](name).catch((e) => (['ENODATA', 'ENOTFOUND'].includes(e.code) ? [] : null));

  for (const c of (await ask('resolveCname', host)) || []) for (const [name, sign] of UNCLAIMED) if (name.test(c) && sign.test(body)) ctx.add('takeover', { where: host, detail: `Points to ${c}` });
  if (HOSTED.test(host)) return ctx.skip('Email records', 'The hosting company owns this domain');

  const root = registrable(host);
  const [txt, dmarc, caa] = await Promise.all([ask('resolveTxt', root), ask('resolveTxt', `_dmarc.${root}`), ask('resolveCaa', root)]);
  const join = (l) => l.map((x) => x.join(''));
  if (!txt) ctx.skip('SPF record', 'The DNS lookup failed');
  else if (!join(txt).some((t) => /^v=spf1\b/i.test(t))) ctx.add('no-spf', { where: root });
  else ctx.pass('There is a list of who may send email for this domain', 'letterbox');
  if (!dmarc) ctx.skip('DMARC record', 'The DNS lookup failed');
  else {
    const rec = join(dmarc).find((t) => /^v=DMARC1/i.test(t));
    if (!rec) ctx.add('no-dmarc', { where: root });
    else if (/;\s*p=none/i.test(rec)) ctx.add('weak-dmarc', { where: root });
    else ctx.pass('Forged email in this domain\'s name is rejected or sent to spam', 'letterbox');
  }
  if (caa && !caa.length) ctx.add('no-caa', { where: root });
}
