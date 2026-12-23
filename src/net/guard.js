// Keeps the scanner from being turned against private networks (SSRF).
// Every address is judged at connect time, inside the socket's own DNS lookup,
// so a name cannot resolve to one address for the check and another for the connection.
import net from 'node:net';
import dns from 'node:dns';

const v4 = (list) => { const b = new net.BlockList(); for (const [a, p] of list) b.addSubnet(a, p, 'ipv4'); return b; };
const PRIVATE4 = v4([['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8]]);
const FORBIDDEN4 = v4([
  ['0.0.0.0', 8], ['100.64.0.0', 10], ['169.254.0.0', 16], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]);

/** Expand an IPv6 address to eight numbers, or null. */
export function groups(ip) {
  let s = ip.replace(/^\[|\]$/g, '').split('%')[0];
  const dotted = s.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (dotted) s = dotted[1] + ((+dotted[2] << 8) | +dotted[3]).toString(16) + ':' + ((+dotted[4] << 8) | +dotted[5]).toString(16);
  const [a, b] = s.split('::');
  const left = a ? a.split(':') : [], right = b ? b.split(':') : [];
  const fill = b === undefined ? 0 : 8 - left.length - right.length;
  const out = [...left, ...Array(Math.max(0, fill)).fill('0'), ...right].map((x) => parseInt(x, 16));
  return out.length === 8 && out.every((n) => n >= 0 && n <= 0xffff) ? out : null;
}

/** 'public', 'private' (your own machine or network) or 'forbidden' (never contacted). */
export function classify(ip) {
  ip = ip.replace(/^\[|\]$/g, '');
  const fam = net.isIP(ip);
  if (fam === 4) return FORBIDDEN4.check(ip) ? 'forbidden' : PRIVATE4.check(ip) ? 'private' : 'public';
  if (fam !== 6) return 'forbidden';
  const g = groups(ip);
  if (!g) return 'forbidden';
  const embedded = (hi, lo) => classify([hi >> 8, hi & 255, lo >> 8, lo & 255].join('.'));
  if (g.slice(0, 7).every((n) => n === 0) && g[7] === 1) return 'private';
  if (g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff) return embedded(g[6], g[7]);
  if (g[0] === 0x64 && g[1] === 0xff9b) return g.slice(2, 6).every((n) => n === 0) ? embedded(g[6], g[7]) : 'forbidden';
  if ((g[0] & 0xfe00) === 0xfc00) return 'private';
  if ((g[0] & 0xe000) !== 0x2000) return 'forbidden';
  if (g[0] === 0x2002) return embedded(g[1], g[2]) === 'public' ? 'public' : 'forbidden';
  if (g[0] === 0x2001 && (g[1] < 0x200 || g[1] === 0xdb8)) return 'forbidden';
  if (g[0] === 0x3fff && g[1] < 0x1000) return 'forbidden';
  return 'public';
}

export class BlockedError extends Error {
  constructor(message) { super(message); this.name = 'BlockedError'; this.code = 'EBLOCKED'; }
}

/** privateHosts: the exact names allowed to be private, normally only the site the person typed. */
export function makeGuard({ privateHosts = [], ports = null } = {}) {
  const allowed = new Set(privateHosts.map((h) => h.toLowerCase().replace(/^\[|\]$/g, '')));
  const ok = (host, ip) => {
    const kind = classify(ip);
    return kind === 'public' || (kind === 'private' && allowed.has(host.toLowerCase().replace(/^\[|\]$/g, '')));
  };
  const lookup = (host, options, cb) => {
    if (typeof options === 'function') { cb = options; options = {}; }
    dns.lookup(host, { all: true, family: options?.family || 0 }, (err, list) => {
      if (err) return cb(err);
      if (!list.length || list.some((a) => !ok(host, a.address))) return cb(new BlockedError(`${host} points to a private or reserved address`));
      if (options?.all) cb(null, list); else cb(null, list[0].address, list[0].family);
    });
  };
  /** Checks that need no DNS: scheme, port and literal addresses. Throws BlockedError. */
  const checkUrl = (u) => {
    const url = u instanceof URL ? u : new URL(u);
    if (!/^(https?|wss?):$/.test(url.protocol)) throw new BlockedError('Only http and https addresses can be checked');
    const port = +url.port || (/^(https|wss):$/.test(url.protocol) ? 443 : 80);
    if (ports && !ports.includes(port)) throw new BlockedError(`Port ${port} is not allowed here`);
    const bare = url.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(bare) && !ok(bare, bare)) throw new BlockedError(`${bare} is a private or reserved address`);
    return { host: bare, port };
  };
  return { lookup, checkUrl };
}
