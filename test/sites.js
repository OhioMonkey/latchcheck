// Two small practice sites: one with a mistake behind every check, one built properly.
import http from 'node:http';

const page = (head, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8">${head}</head><body>${body}</body></html>`;
export const listen = (server) => new Promise((r) => server.listen(0, '127.0.0.1', () => r({ url: `http://127.0.0.1:${server.address().port}`, port: server.address().port, close: () => { server.closeAllConnections(); return new Promise((d) => server.close(d)); } })));

export function leaky() {
  const log = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), send = (code, body, h = {}) => { res.writeHead(code, { 'content-type': 'text/html', ...h }); res.end(body); };
    log.push({ method: req.method, path: u.pathname + u.search });
    if (req.method === 'OPTIONS') return send(200, '', { allow: 'GET, POST, TRACE, DELETE' });
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(200, 'changed');
    const origin = req.headers.origin ? { 'access-control-allow-origin': req.headers.origin, 'access-control-allow-credentials': 'true' } : {};
    if (u.pathname === '/') {
      const stripe = 'sk_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
      return send(200, page('<title>Leaky</title>', `<!-- TODO: remove admin password before launch -->
        <h1>One</h1><h1>Two</h1><p>${'Lorem ipsum dolor sit amet. '.repeat(12)}</p>
        <a href="/missing">Broken</a> <a href="/about">About</a> <a href="#nowhere">Jump</a> <a href="/search?q=hat">Search</a> <a href="/item?id=1">Item</a> <a href="/go?next=/about">Go</a> <a href="/delete?id=5">Delete it</a> <a href="/account?session_id=abcdef123456">Account</a>
        <form action="/login" method="get" id="login"><input name="user"><input type="password" name="pass"><button>Sign in</button></form>
        <form action="/contact" method="post"><input name="email"><input name="msg"></form>
        <img src="/gone.png"><div style="width:900px;height:20px;background:#eee">wide</div><p style="color:#ccc;background:#fff">Hard to read</p>
        <p>${req.headers['x-forwarded-host'] || ''}</p><button id="dead">Nothing</button><button id="boom">Explode</button><button id="ok">Works</button><button id="post">Vote</button><button>Buy now</button>
        <script src="/js/jquery-3.4.1.min.js"></script><script src="https://cdn.example.net/widget.js"></script><script src="/js/app.js"></script>
        <script>const key='${stripe}';localStorage.setItem('access_token','x');window.addEventListener('message',(e)=>{window.last=e.data});</script>`), { 'set-cookie': ['sessionid=abc; Path=/', 'theme=dark'], server: 'nginx/1.18.0', 'x-powered-by': 'PHP/7.4.3', ...origin });
    }
    if (u.pathname === '/about') return send(200, page('<title>About</title>', `<h1>About</h1><p>${req.headers['x-forwarded-host'] || 'here'}</p>`));
    if (u.pathname === '/search') return send(200, page('<title>Search</title>', `<h1>Results for ${u.searchParams.get('q')}</h1>`));
    if (u.pathname === '/item') return u.searchParams.get('id')?.includes("'") ? send(500, 'You have an error in your SQL syntax; check the manual') : send(200, page('<title>Item</title>', '<h1>Item</h1>'));
    if (u.pathname === '/go') return send(302, '', { location: u.searchParams.get('next') });
    if (u.pathname === '/.env') return send(200, 'DB_PASSWORD=hunter2hunter2\nAPI_KEY=abc', { 'content-type': 'text/plain' });
    if (u.pathname === '/.git/HEAD') return send(200, 'ref: refs/heads/main\n', { 'content-type': 'text/plain' });
    if (u.pathname === '/backup.sql') return send(200, '-- MySQL dump 10.13\nCREATE TABLE users', { 'content-type': 'text/plain' });
    if (u.pathname === '/js/') return send(200, '<html><title>Index of /js/</title><h1>Index of /js/</h1></html>');
    if (u.pathname === '/js/jquery-3.4.1.min.js') return send(200, '/*! jQuery v3.4.1 */', { 'content-type': 'text/javascript' });
    if (u.pathname === '/js/app.js.map') return send(200, '{"version":3,"sources":["a.ts"],"mappings":"AA"}', { 'content-type': 'application/json' });
    if (u.pathname === '/js/app.js') return send(200, `document.querySelector('#boom').onclick=()=>{throw new Error('kaput')};document.querySelector('#ok').onclick=()=>{document.title='yes'};document.querySelector('#post').onclick=()=>fetch('/vote',{method:'POST'}).catch(()=>{});if(location.hash)document.body.innerHTML = 'Hi ' + location.hash;missingFunction();\n//# sourceMappingURL=app.js.map`, { 'content-type': 'text/javascript' });
    return send(404, 'Traceback (most recent call last):\n File "app.py"');
  });
  server.log = log; return server;
}

export function tidy() {
  const log = [];
  const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'";
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'); log.push({ method: req.method, path: req.url });
    const send = (code, body, type = 'text/html; charset=utf-8') => { res.writeHead(code, { 'content-type': type, 'content-security-policy': csp, 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()', 'cross-origin-opener-policy': 'same-origin', 'cache-control': 'max-age=86400', 'set-cookie': 'sessionid=1; HttpOnly; Secure; SameSite=Lax' }); res.end(body); };
    const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
    const wrap = (t, b) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${t}</title><meta name="description" content="A tidy site"><meta property="og:image" content="/i.png"><link rel="icon" href="/i.svg"><link rel="stylesheet" href="/s.css"></head><body><main><h1>${t}</h1>${b}</main><script src="/a.js"></script></body></html>`;
    if (req.method === 'OPTIONS') { res.writeHead(204, { allow: 'GET, HEAD' }); return res.end(); }
    if (u.pathname === '/') return send(200, wrap('Tidy site', '<p>Everything here is in order.</p><p><a class="b" href="/find?q=tea">Find tea</a></p><p><button class="b" id="t" type="button" aria-expanded="false">Show more</button></p><p id="more" hidden>More words.</p>'));
    if (u.pathname === '/find') return send(200, wrap('Find', `<p>You looked for ${esc(u.searchParams.get('q') || '')}</p>`));
    if (u.pathname === '/s.css') return send(200, 'body{font:18px/1.5 sans-serif;margin:20px;color:#111;background:#fff}.b{display:inline-block;padding:12px 18px;background:#123;color:#fff;border:0;font:inherit}.b:focus-visible{outline:3px solid #c00;outline-offset:3px}', 'text/css');
    if (u.pathname === '/a.js') return send(200, "const t=document.querySelector('#t');if(t)t.onclick=()=>{const m=document.querySelector('#more');m.hidden=!m.hidden;t.ariaExpanded=String(!m.hidden)};", 'text/javascript');
    if (u.pathname === '/i.svg') return send(200, '<svg xmlns="http://www.w3.org/2000/svg"/>', 'image/svg+xml');
    if (u.pathname === '/.well-known/security.txt') return send(200, 'Contact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z', 'text/plain');
    return send(404, wrap('Not found', '<p><a href="/">Home</a></p>'));
  });
  server.log = log; return server;
}
