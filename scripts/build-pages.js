// Builds the public copy of the site (no server): code check, hand checks and a sample report.
import fs from 'node:fs';
import path from 'node:path';
import { SHARED, CSP } from '../src/server.js';
fs.rmSync('_site', { recursive: true, force: true });
fs.cpSync('public', '_site', { recursive: true });
for (const f of SHARED) { fs.mkdirSync(path.dirname(`_site/lib/${f}`), { recursive: true }); fs.copyFileSync(`src/${f}`, `_site/lib/${f}`); }
// Static hosts cannot send headers, so the policy goes in the page. frame-ancestors only works as a header.
const meta = `<meta http-equiv="Content-Security-Policy" content="${CSP.replace(/; frame-ancestors [^;]+/, '')}">\n<meta name="referrer" content="no-referrer">`;
for (const p of ['index.html', '404.html']) fs.writeFileSync(`_site/${p}`, fs.readFileSync(`_site/${p}`, 'utf8').replace('<meta charset="utf-8">', `<meta charset="utf-8">\n${meta}`).replace('<html lang="en">', '<html lang="en" data-build="static">'));
fs.writeFileSync('_site/.nojekyll', '');
console.log('Built _site');
