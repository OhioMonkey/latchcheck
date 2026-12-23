import tls from 'node:tls';
import net from 'node:net';

function handshake(host, port, guard, extra = {}) {
  return new Promise((resolve) => {
    // latchcheck-ignore: the point here is to examine certificates, bad ones included
    const sock = tls.connect({ host, port, lookup: guard.lookup, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: 8000, ...extra }, () => {
      const cert = sock.getPeerCertificate(false);
      const out = {
        ok: true, protocol: sock.getProtocol(), cipher: sock.getCipher()?.name,
        trusted: sock.authorized, error: sock.authorizationError ? String(sock.authorizationError.code || sock.authorizationError) : null,
        expires: cert.valid_to ? new Date(cert.valid_to) : null, issuer: cert.issuer?.O || cert.issuer?.CN || null,
        bits: cert.bits, ec: !!cert.asn1Curve,
      };
      sock.destroy(); resolve(out);
    });
    sock.on('error', (e) => resolve({ ok: false, error: e.code || e.message }));
    sock.on('timeout', () => { sock.destroy(); resolve({ ok: false, error: 'ETIMEDOUT' }); });
  });
}

/** One normal handshake, then one each to see whether outdated versions are still accepted. */
export async function inspectTls(url, guard) {
  const { host, port } = guard.checkUrl(url);
  const main = await handshake(host, port, guard);
  if (!main.ok) return { main, old: [] };
  const old = [];
  for (const v of ['TLSv1', 'TLSv1.1']) {
    const r = await handshake(host, port, guard, { minVersion: v, maxVersion: v, ciphers: 'DEFAULT:@SECLEVEL=0' }).catch(() => ({ ok: false }));
    if (r.ok && r.protocol === v) old.push(v === 'TLSv1' ? 'TLS 1.0' : 'TLS 1.1');
  }
  return { main, old };
}
