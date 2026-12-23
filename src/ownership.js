// The deeper checks only run on a site whose owner has placed a code there.
// The code depends on who is asking, so one person's proof does not unlock the site for anyone else.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Resolver } from 'node:dns/promises';
import { parsePage } from './parse.js';

let secret;
function getSecret() {
  if (secret) return secret;
  if (process.env.LATCHCHECK_SECRET) return (secret = process.env.LATCHCHECK_SECRET);
  const file = path.join(process.env.LATCHCHECK_HOME || path.join(os.homedir(), '.latchcheck'), 'secret');
  try { secret = fs.readFileSync(file, 'utf8').trim(); } catch { /* first run */ }
  if (!secret) {
    secret = crypto.randomBytes(32).toString('hex');
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, secret, { mode: 0o600 });
  }
  return secret;
}

export const tokenFor = (host, client = 'local') => crypto.createHmac('sha256', getSecret()).update(`${client}|${host.toLowerCase()}`).digest('hex').slice(0, 40);

export function instructions(url, client) {
  const token = tokenFor(url.host, client);
  return { token, file: { path: '/.well-known/latchcheck.txt', content: token }, meta: `<meta name="latchcheck" content="${token}">`, dns: { type: 'TXT', name: `_latchcheck.${url.hostname}`, value: token } };
}

/** Returns how ownership was shown, or null. Redirects to another host never count. */
export async function verifyOwner(url, http, client) {
  const token = tokenFor(url.host, client);
  const get = async (u) => { const r = await http.get(u, { follow: true, maxBytes: 300_000 }); return r.status === 200 && new URL(r.url).host === url.host ? r : null; };
  try { const r = await get(new URL('/.well-known/latchcheck.txt', url)); if (r && r.text().trim() === token) return 'file'; } catch { /* try the next way */ }
  try { const r = await get(new URL('/', url)); if (r && parsePage(r.text(), r.url).metas.some((m) => m.name === 'latchcheck' && m.content === token)) return 'meta tag'; } catch { /* try the next way */ }
  try { const t = await new Resolver({ timeout: 4000, tries: 2 }).resolveTxt(`_latchcheck.${url.hostname}`); if (t.some((x) => x.join('').trim() === token)) return 'DNS record'; } catch { /* no record */ }
  return null;
}
