// The browser resolves names by itself, so it would skip the guard. All of its traffic goes through this
// loopback-only proxy, which applies the same rules to every connection a page tries to open.
import http from 'node:http';
import net from 'node:net';

export async function startProxy(guard) {
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    let url;
    try { url = new URL(req.url); if (url.protocol !== 'http:') throw 0; guard.checkUrl(url); } catch { res.writeHead(403).end(); return; }
    const headers = { ...req.headers };
    delete headers['proxy-connection'];
    const up = http.request(url, { method: req.method, headers, lookup: guard.lookup, timeout: 15_000 }, (r) => {
      try { res.writeHead(r.statusCode, r.rawHeaders); r.pipe(res); } catch { res.destroy(); }
    });
    up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
    up.on('timeout', () => up.destroy());
    req.pipe(up);
  });
  server.on('connect', (req, client, head) => {
    client.on('error', () => {});
    const refuse = () => client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    let host, port;
    try { ({ host, port } = guard.checkUrl(`https://${req.url}`)); } catch { return refuse(); }
    const up = net.connect({ host, port, lookup: guard.lookup });
    up.on('connect', () => { client.write('HTTP/1.1 200 OK\r\n\r\n'); if (head.length) up.write(head); up.pipe(client); client.pipe(up); });
    up.on('error', () => (client.bytesWritten ? client.destroy() : refuse()));
    client.on('close', () => up.destroy());
    up.on('close', () => client.destroy());
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { port: server.address().port, close: () => { for (const s of sockets) s.destroy(); server.close(); } };
}
