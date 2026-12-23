#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { parseArgs } from 'node:util';
import { scan, normalise, ScanError } from '../src/scan.js';
import { checkCode, wanted, SKIP_DIR } from '../src/code-rules.js';
import { AREAS, toMarkdown, toBrief } from '../src/report.js';
import { SEVERITIES } from '../src/knowledge.js';
import { instructions } from '../src/ownership.js';

const HELP = `Latchcheck: a checkup for your own website

  latchcheck                      open the app in your browser
  latchcheck scan <address>       check a site the way a visitor sees it
  latchcheck scan <address> --owner   deeper check, for a site you have confirmed
  latchcheck owner <address>      show the code that confirms a site is yours
  latchcheck code [folder]        check source code on this computer

Options
  --json, --md, --brief   print as JSON, Markdown, or a brief for a coding assistant
  --out <file>            save the output to a file
  --fail-on <level>       exit with 1 if anything this serious is found
                          (critical, high, medium, low); useful in CI
  --no-browser            skip the design, speed and button tests
  --offline               code check only: do not look up package versions
  --port <number>         port for the app (default 4173)
  --no-open               do not open the browser`;

const { values: o, positionals } = parseArgs({ allowPositionals: true, options: { json: { type: 'boolean' }, md: { type: 'boolean' }, brief: { type: 'boolean' }, out: { type: 'string' }, 'fail-on': { type: 'string' }, owner: { type: 'boolean' }, 'no-browser': { type: 'boolean' }, offline: { type: 'boolean' }, port: { type: 'string' }, 'no-open': { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } });
const [cmd = 'serve', arg] = positionals;
const color = (n, s) => (process.stdout.isTTY && !process.env.NO_COLOR ? `\x1b[${n}m${s}\x1b[0m` : s);
const step = (s) => { if (process.stderr.isTTY) process.stderr.write(`\r\x1b[K${s}…`); };
const quit = (m) => { if (process.stderr.isTTY) process.stderr.write('\r\x1b[K'); console.error(m); process.exit(2); };

function show(r) {
  const paint = { critical: 41, high: 31, medium: 33, low: 36, info: 90 }, L = ['', color(1, r.target), Object.entries(AREAS).filter(([k]) => r.areas[k]).map(([k, n]) => `${n} ${color(1, r.areas[k].letter)} (${r.areas[k].score})`).join('   '), ''];
  for (const f of r.findings) { L.push(`${color(paint[f.severity], f.severity.padEnd(8))} ${color(1, f.title)}${f.sure ? '' : ' (please confirm)'}`); for (const x of f.items.slice(0, 3)) L.push(`         ${[x.where, x.detail].filter(Boolean).join('  ')}`); if (f.count > 3) L.push(`         and ${f.count - 3} more`); L.push(`         ${color(32, 'Fix:')} ${f.fix[0]}`, ''); }
  if (!r.findings.length) L.push('Nothing found by the automated checks.', '');
  if (r.plan.length) { L.push(color(1, 'Fix in this order')); r.plan.forEach((p, i) => L.push(`${i + 1}. ${p.name}: ${p.effortLabel.toLowerCase()}, closes ${p.closes.length}`)); L.push(''); }
  for (const s of r.skipped) L.push(color(90, `Not checked: ${s.label}. ${s.reason}`));
  L.push('', 'An automated check cannot find everything. Add --md for the full report.');
  return L.join('\n');
}

async function* readFolder(root) {
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let list; try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of list) {
      const full = path.join(dir, e.name), rel = path.relative(root, full).split(path.sep).join('/');
      if (e.isDirectory()) { if (!SKIP_DIR.test(rel + '/')) stack.push(full); } else if (e.isFile()) { try { if (wanted(rel, fs.statSync(full).size)) yield { path: rel, text: fs.readFileSync(full, 'utf8') }; } catch { /* unreadable */ } }
    }
  }
}

function finish(r) {
  if (process.stderr.isTTY) process.stderr.write('\r\x1b[K');
  const text = o.json ? JSON.stringify(r, null, 2) : o.brief ? toBrief(r) : o.md ? toMarkdown(r) : show(r);
  if (o.out) { fs.writeFileSync(o.out, text); console.log(`Saved to ${path.resolve(o.out)}`); } else process.stdout.write(text + '\n');
  if (o['fail-on'] && r.findings.some((f) => f.sure && SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(o['fail-on']))) process.exitCode = 1;
}

if (o['fail-on'] && !SEVERITIES.slice(0, 4).includes(o['fail-on'])) quit('--fail-on takes critical, high, medium or low');
if (o.help || cmd === 'help') console.log(HELP);
else if (cmd === 'serve') {
  const { createServer } = await import('../src/server.js');
  const publicServer = process.env.LATCHCHECK_PUBLIC === '1', port = +(o.port || process.env.PORT || 4173);
  const server = createServer({ publicServer, trustProxy: process.env.LATCHCHECK_TRUST_PROXY === '1' });
  server.on('error', (e) => quit(e.code === 'EADDRINUSE' ? `Port ${port} is in use. Try: latchcheck --port ${port + 1}` : e.message));
  server.listen(port, publicServer ? '0.0.0.0' : '127.0.0.1', () => {
    const url = `http://localhost:${server.address().port}`;
    console.log(`Latchcheck is ready at ${url}\nPress Ctrl+C to stop.`);
    if (!publicServer && !o['no-open'] && process.stdout.isTTY) { const [c, a] = process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['explorer', [url]] : ['xdg-open', [url]]; spawn(c, a, { stdio: 'ignore', detached: true }).on('error', () => {}).unref(); }
  });
} else if (cmd === 'scan' || cmd === 'owner') {
  if (!arg) quit(`Add an address, for example: latchcheck ${cmd} example.com`);
  try {
    if (cmd === 'owner') {
      const { url } = normalise(arg), i = instructions(url, 'local');
      console.log(`Do one of these on ${url.host}, then run: latchcheck scan ${arg} --owner\n\n1. Create the file ${i.file.path} containing:\n   ${i.file.content}\n\n2. Or add this to the <head> of the home page:\n   ${i.meta}\n\n3. Or add a DNS record:\n   TXT  ${i.dns.name}  ${i.dns.value}`);
    } else finish(await scan(arg, { mode: o.owner ? 'owner' : 'visitor', allowPrivate: true, browser: !o['no-browser'], onStep: step }));
  } catch (e) { quit(e instanceof ScanError ? e.message + (e.code === 'unverified' ? `\nRun: latchcheck owner ${arg}` : '') : e.stack); }
} else if (cmd === 'code') {
  const root = path.resolve(arg || '.');
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) quit(`${root} is not a folder`);
  finish(await checkCode(readFolder(root), { name: path.basename(root), online: !o.offline, onStep: step }));
} else quit(`Unknown command "${cmd}"\n\n${HELP}`);
