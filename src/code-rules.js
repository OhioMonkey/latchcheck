// Reads source files and points at risky lines. Runs in the browser as well as in Node, so files never leave the computer.
import { findSecrets } from './secrets.js';
import { Findings, buildReport } from './report.js';
import { askOsv } from './checks/libraries.js';

export const SKIP_DIR = /(?:^|\/)(?:node_modules|\.git|dist|build|out|\.next|\.nuxt|\.svelte-kit|vendor|venv|\.venv|env|__pycache__|coverage|target|\.cache|Pods|bower_components|_site|\.turbo|\.vercel)(?:\/|$)/;
const CODE = /\.(?:m?[jt]sx?|cjs|cts|mts|vue|svelte|astro|py|php|rb|html?|ejs|hbs|sql|rules|ya?ml|json|toml|ini|conf|env|sh|java|kt|go|cs)$|(?:^|\/)(?:\.env[\w.-]*|\.gitignore|Dockerfile|requirements[\w.-]*\.txt|composer\.lock)$/i;
const IS_TEST = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|examples?|mocks?|e2e)\/|\.(?:test|spec)\.\w+$/i;
const MIN = /\.min\.(?:js|css)$|\.bundle\.js$/;
export const wanted = (path, size) => !SKIP_DIR.test(path) && CODE.test(path) && !MIN.test(path) && (size === undefined || size < (/lock/.test(path) ? 15e6 : 600_000));

const JS = /\.(?:m?[jt]sx?|cjs|cts|mts|vue|svelte|astro|html?|ejs)$/i, PY = /\.py$/i, PHP = /\.php$/i, ANY = /./;
const INPUT = String.raw`(?:req|request|ctx\.request|ctx)\.(?:query|params|body|args|form|GET|POST|values|headers)\b`;
const R = (id, files, re, sure = true, unless = null) => ({ id, files, re, sure, unless });
const RULES = [
  R('code-sql', JS, /(?:\.|\b)(?:query|execute|raw|all|get|run|exec|prepare|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\b[^`]*\$\{/i),
  R('code-sql', JS, /["'`]\s*(?:SELECT\s.+\sFROM|INSERT\s+INTO|UPDATE\s.+\sSET|DELETE\s+FROM)\b[^"'`\n]*["'`]?["'`]\s*\+\s*[\w$.[]/i),
  R('code-sql', PY, /\.execute(?:many)?\(\s*(?:f["']|["'][^"'\n]*["']\s*(?:%\s*[\w(]|\+|\.format\())/i),
  R('code-sql', PHP, /["'][^"'\n]*(?:SELECT\s.+\sFROM|INSERT\s+INTO|UPDATE\s.+\sSET|DELETE\s+FROM)\b[^\n;]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|["']\s*\.\s*\$)/i),
  R('code-command', JS, /\b(?:exec|execSync)\(\s*(?:`[^`]*\$\{|["'][^"'\n]*["']\s*\+)/),
  R('code-command', PY, /\bos\.(?:system|popen)\(\s*(?:f["']|[^"')\n]*\+|["'][^"'\n]*["']\s*(?:%|\+|\.format))|subprocess\.\w+\(\s*(?:f["']|["'][^"'\n]*["']\s*(?:\+|%|\.format))[^\n]*shell\s*=\s*True/),
  R('code-command', PHP, /\b(?:shell_exec|system|passthru|exec|popen)\([^)\n]*\$_(?:GET|POST|REQUEST|COOKIE)/),
  R('code-eval', JS, /(?<![\w.$])eval\(\s*(?!["'`][^$]*["'`]\s*\))[^)]|\bnew Function\(\s*[^)"'`]*[\w$]+\s*\)/),
  R('code-eval', PY, /(?<![\w.])(?:eval|exec)\(\s*(?!["'][^"']*["']\s*\))[^)]/), R('code-eval', PHP, /(?<![\w>])eval\s*\(\s*\$/),
  R('code-html', JS, /\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!["'`]{2})(?:`[^`]*\$\{|[^;\n"'`]*[\w$)\]]\s*(?:;|$)|[^;\n]*["'`]\s*\+\s*[\w$])/, false, /DOMPurify|[sS]anitiz|[eE]scape|\besc\(|\.innerHTML\s*=\s*(?:[\w$.]+\.innerHTML|[A-Z][A-Z0-9_]*\s*;)/),
  R('code-html', JS, /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:|\bv-html\s*=|\{@html\s/, false, /DOMPurify|sanitiz|JSON\.stringify/i),
  R('code-html', PHP, /\becho\s+[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)/, true, /htmlspecialchars|htmlentities|esc_html|esc_attr|intval/),
  R('code-html', PY, /\bmark_safe\(\s*(?!["'])|\bMarkup\(\s*f?["'][^"']*["']\s*(?:%|\+|\.format)|render_template_string\(\s*(?!["'])/, false),
  R('code-deserialize', PY, /\b(?:c?[pP]ickle|dill)\.loads?\(|\byaml\.load\((?![^)\n]*Safe)|\bmarshal\.loads?\(/, false), R('code-deserialize', PHP, /\bunserialize\(\s*\$_/), R('code-deserialize', JS, /require\(["']node-serialize["']\)/),
  R('code-path', JS, new RegExp(String.raw`\b(?:readFile|readFileSync|createReadStream|sendFile|writeFile|writeFileSync|unlink|unlinkSync)\([^)\n]*${INPUT}`)),
  R('code-path', PY, /\b(?:open|send_file)\([^)\n]*request\.(?:args|form|GET|POST|values)/), R('code-path', PHP, /\b(?:include|require|include_once|require_once|readfile|file_get_contents|fopen)\b[\s(]*[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)/),
  R('code-ssrf', JS, new RegExp(String.raw`(?<![\w.])(?:fetch|axios(?:\.\w+)?|got(?:\.\w+)?|request(?:\.get)?)\(\s*(?:\x60\$\{)?${INPUT}`)), R('code-ssrf', PY, /\b(?:requests|httpx)\.\w+\(\s*request\.|urlopen\(\s*request\./),
  R('code-redirect', JS, new RegExp(String.raw`\bredirect\(\s*(?:\d+\s*,\s*)?${INPUT}`)), R('code-redirect', PY, /\bredirect\(\s*request\.(?:args|GET|form|POST|values)/), R('code-redirect', PHP, /header\(\s*["']Location:\s*["']\s*\.\s*\$_(?:GET|POST|REQUEST)/i),
  R('code-mass-assign', JS, /\.(?:create|insert|insertMany|update|updateOne|findByIdAndUpdate|assign|upsert)\([^)\n]*(?:\.\.\.\s*)?req\.body\s*[,)}]/, false), R('code-mass-assign', PY, /\*\*request\.(?:json|form|POST|data)/, false),
  R('code-tls-off', JS, /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED["'\]]*\s*=\s*["']?0/), R('code-tls-off', PY, /\bverify\s*=\s*False\b|_create_unverified_context/), R('code-tls-off', PHP, /CURLOPT_SSL_VERIFYPEER\s*(?:,|=>)\s*(?:false|0)/i),
  R('code-weak-hash', ANY, /(?:md5|sha1)\s*\(\s*[^)\n]*\b(?:password|passwd|pwd|pass)\b|createHash\(\s*["'](?:md5|sha1|sha256)["']\s*\)\s*\.update\([^)\n]*(?:password|passwd|pwd)|hashlib\.(?:md5|sha1|sha256)\([^)\n]*(?:password|passwd|pwd)/i),
  R('code-weak-random', JS, /\b(?:\w*(?:token|secret|password|otp|session|nonce|api_?key|reset)\w*)\s*[:=]\s*[^;\n]*Math\.random\(/i), R('code-weak-random', PY, /\b\w*(?:token|secret|password|otp|session|nonce)\w*\s*=\s*[^\n]*\brandom\.(?:choice|choices|randint|random|sample)\(/i),
  R('code-jwt', JS, /\bjwt\.decode\(|algorithms?\s*:\s*\[?\s*["']none["']/, false), R('code-jwt', PY, /verify_signature["']\s*:\s*False|jwt\.decode\([^)\n]*verify\s*=\s*False/),
  R('code-cors', JS, /cors\(\s*\{(?=[^}]*credentials\s*:\s*true)[^}]*origin\s*:\s*(?:true|["']\*["'])/), R('code-cors', JS, /Access-Control-Allow-Origin["']\s*,\s*req\.(?:headers\.origin|get\(|header\()/), R('code-cors', PY, /allow_origins\s*=\s*\[\s*["']\*["'][^)]*allow_credentials\s*=\s*True/),
  R('code-debug', PY, /^\s*DEBUG\s*=\s*True\b|\.run\([^)\n]*debug\s*=\s*True/m), R('code-debug', PHP, /ini_set\(\s*["']display_errors["']\s*,\s*["']?(?:1|on)/i),
  R('code-open-rules', /\.rules$/i, /allow\s+[\w,\s]+:\s*if\s+true\b|allow\s+(?:read|write)(?:\s*,\s*\w+)*\s*;/), R('code-open-rules', /rules[\w.-]*\.json$/i, /["']\.(?:read|write)["']\s*:\s*(?:true|["']true["'])/),
];
const PASSWORD = /\b(?:\w*_)?(?:password|passwd|secret|api_?key|access_?token|auth_?token|private_?key|client_?secret)\s*[:=]\s*(["'])((?:(?!\1)[^\s\\]){8,})\1/gi;
const FAKE = /example|sample|placeholder|dummy|changeme|your|test|password|secret|xxx|\*\*\*|\.\.\.|<|\{|\$|process\.env|^[a-z0-9]{1,8}([-_. ][a-z0-9]{1,8})*$|\banon\b|^[A-Z_]+$|^https?:/i;

const lineAt = (text, i) => text.slice(0, i).split('\n').length;
const COMMENT = /^\s*(?:\/\/|#(?!!)|\*|\/\*|<!--|--\s)/;

/** Check one file. Returns [{id, line, detail, sure, severity}]. */
export function checkFile(path, text) {
  const out = [], lines = text.split('\n'), test = IS_TEST.test(path);
  const push = (id, i, detail, sure = true, severity) => {
    const n = lineAt(text, i), line = lines[n - 1] || '';
    if (/latchcheck-ignore/.test(line) || /latchcheck-ignore/.test(lines[n - 2] || '')) return;
    out.push({ id, line: n, detail: detail ?? line.trim().slice(0, 140), sure, severity });
  };
  const envFile = /(?:^|\/)\.env[\w.-]*$/.test(path);
  if (envFile) return out;
  for (const s of findSecrets(text)) if (s.level === 'secret') push('leaked-secret', s.index, `${s.name}: ${s.masked}`, !test, test ? 'medium' : undefined);
  if (test || /lock(?:\.json|\.ya?ml)?$/.test(path)) return out;

  for (const r of RULES) {
    if (!r.files.test(path)) continue;
    const re = new RegExp(r.re.source, [...new Set(r.re.flags + 'g')].join(''));
    let n = 0;
    for (const m of text.matchAll(re)) {
      const start = m.index + (m[0].length - m[0].trimStart().length), line = lines[lineAt(text, start) - 1] || '';
      if (COMMENT.test(line) || (r.unless && r.unless.test(line))) continue;
      push(r.id, start, undefined, r.sure);
      if (++n >= 10) break;
    }
  }
  if (!/\.(?:json|html?|sql)$/.test(path)) for (const m of text.matchAll(PASSWORD)) if (!FAKE.test(m[2]) && /\d/.test(m[2]) && !COMMENT.test(lines[lineAt(text, m.index) - 1])) push('code-password', m.index, `${m[0].split(/\s*[:=]/)[0]} = ••••••`, false);
  if (/\.github\/workflows\/.+\.ya?ml$/.test(path)) {
    if (/pull_request_target/.test(text) && /github\.event\.pull_request\.head|github\.head_ref/.test(text) && /actions\/checkout/.test(text)) push('code-workflow', text.indexOf('pull_request_target'));
    for (const m of text.matchAll(/uses:\s*([\w.-]+)\/[\w./-]+@(?![0-9a-f]{40}\b)[\w.-]+/g)) if (!/^(actions|github)$/.test(m[1])) push('code-unpinned-action', m.index);
  }
  return out;
}

/** Exact package versions from lock files. */
export function readPackages(path, text) {
  const name = path.split('/').pop(), out = [];
  try {
    if (name === 'package-lock.json') {
      const j = JSON.parse(text);
      for (const [k, v] of Object.entries(j.packages || {})) if (k.includes('node_modules/') && v.version && !v.link) out.push({ eco: 'npm', name: v.name || k.split('node_modules/').pop(), version: v.version, dev: !!v.dev });
      if (!j.packages) (function walk(d) { for (const [k, v] of Object.entries(d || {})) { if (v.version) out.push({ eco: 'npm', name: k, version: v.version, dev: !!v.dev }); walk(v.dependencies); } })(j.dependencies);
    } else if (name === 'yarn.lock') {
      for (const m of text.matchAll(/^"?((?:@[^/\s"]+\/)?[^@\s"]+)@[^\n]*:\n\s+version:? "?([\d][^"\s]*)/gm)) out.push({ eco: 'npm', name: m[1], version: m[2] });
    } else if (name === 'pnpm-lock.yaml') {
      for (const m of text.matchAll(/^ {2}'?\/?((?:@[\w.-]+\/)?[\w.-]+)[@/](\d+\.\d+\.\d+[\w.-]*)(?:\([^\n]*\))?'?:/gm)) out.push({ eco: 'npm', name: m[1], version: m[2] });
    } else if (/^requirements.*\.txt$/.test(name)) {
      for (const m of text.matchAll(/^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.]+)/gm)) out.push({ eco: 'PyPI', name: m[1].toLowerCase(), version: m[2] });
    } else if (name === 'composer.lock') {
      const j = JSON.parse(text); for (const p of [...(j.packages || []), ...(j['packages-dev'] || [])]) out.push({ eco: 'Packagist', name: p.name, version: p.version.replace(/^v/, '') });
    }
  } catch { /* unreadable lock file */ }
  return out;
}
export const LOCKS = /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements[\w.-]*\.txt|composer\.lock)$/;

async function checkPackages(F, packages, online) {
  const list = [...new Map(packages.map((p) => [`${p.eco}:${p.name}@${p.version}`, p])).values()];
  if (!list.length) return F.skip('Package versions', 'No lock file was found');
  if (!online) return F.skip('Package versions', 'Looking them up was turned off');
  try {
    const hit = [];
    for (let i = 0; i < list.length; i += 500) {
      const part = list.slice(i, i + 500);
      const r = await fetch('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: part.map((p) => ({ package: { name: p.name, ecosystem: p.eco }, version: p.version })) }), signal: AbortSignal.timeout(30_000) });
      if (!r.ok) throw new Error('OSV');
      (await r.json()).results.forEach((x, n) => { if (x.vulns?.length) hit.push(part[n]); });
    }
    for (let i = 0; i < hit.length; i += 8) {
      const batch = hit.slice(i, i + 8);
      for (const eco of new Set(batch.map((b) => b.eco))) for (const l of await askOsv(batch.filter((b) => b.eco === eco), eco)) {
        const worst = ['critical', 'high', 'medium', 'low'].find((s) => l.vulns.some((v) => v.level === s)); if (!worst) continue;
        F.add('vulnerable-library', { where: l.path, severity: l.dev ? 'low' : worst, detail: `${l.name} ${l.version}${l.dev ? ' (only used while developing)' : ''}: ${l.vulns.slice(0, 3).map((v) => v.id).join(', ')}${l.vulns.length > 3 ? ` and ${l.vulns.length - 3} more` : ''}. ${l.fix ? `Update to ${l.fix} or newer` : 'No fixed version is listed, so consider replacing it'}` });
      }
    }
    if (!hit.length) F.pass(`None of ${list.length} packages has a known hole`, 'roof');
  } catch { F.skip('Package versions', 'The vulnerability database could not be reached'); }
}

/** files: an iterable (or async iterable) of { path, text }. paths: every path seen, including ones not read. */
export async function checkCode(files, { name = 'Your code', online = true, onStep = () => {} } = {}) {
  const F = new Findings(), startedAt = new Date().toISOString(), packages = [], tables = new Map(), secured = new Set();
  let n = 0, ignore = '', envs = [], manifest = null, sql = false;
  for await (const { path, text } of files) {
    n++; if (n % 25 === 0) { onStep(`Read ${n} files`); await new Promise((r) => setTimeout(r)); }
    if (/(?:^|\/)\.gitignore$/.test(path)) ignore += '\n' + text;
    if (/(?:^|\/)\.env(?:\.(?:local|production|development|prod))?$/.test(path) && /=\s*\S{8,}/.test(text)) envs.push(path);
    if (/(?:^|\/)package\.json$/.test(path) && /"dependencies"/.test(text)) manifest ||= path;
    if (LOCKS.test(path)) packages.push(...readPackages(path, text).map((p) => ({ ...p, path })));
    if (/supabase\/.*\.sql$/.test(path)) {
      sql = true;
      for (const m of text.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?(\w+)"?\s*\(/gi)) tables.set(m[1].toLowerCase(), `${path}:${lineAt(text, m.index)}`);
      for (const m of text.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:"?public"?\.)?"?(\w+)"?\s+enable\s+row\s+level\s+security/gi)) secured.add(m[1].toLowerCase());
      // Some projects switch it on in a loop: execute format('alter table %I enable row level security', t).
      if (/%I\s+enable\s+row\s+level\s+security/i.test(text)) for (const m of text.matchAll(/'(\w+)'/g)) secured.add(m[1].toLowerCase());
      for (const m of text.matchAll(/drop\s+table\s+(?:if\s+exists\s+)?(?:"?public"?\.)?"?(\w+)"?/gi)) tables.delete(m[1].toLowerCase());
    }
    for (const x of checkFile(path, text)) F.add(x.id, { where: `${path}:${x.line}`, detail: x.detail, sure: x.sure, severity: x.severity });
  }
  for (const [t, where] of tables) if (!secured.has(t)) F.add('code-rls', { where, detail: `Table "${t}"` });
  if (sql && [...tables.keys()].every((t) => secured.has(t))) F.pass('Every Supabase table has row security', 'door');
  if (envs.length && !/^\s*(?:\/|\*\*\/)?\.env/m.test(ignore)) for (const e of envs) F.add('code-env-file', { where: e });
  if (manifest && !packages.some((p) => p.eco === 'npm')) F.add('code-no-lock', { where: manifest });
  onStep('Looking up package versions');
  await checkPackages(F, packages, online);
  const found = new Set(F.list().map((f) => f.id));
  if (n) for (const [id, label, part] of [['leaked-secret', 'No known kind of key found in the code', 'shed'], ['code-sql', 'No glued-together database queries found', 'letterbox'], ['code-command', 'No glued-together system commands found', 'letterbox']]) if (!found.has(id)) F.pass(label, part);
  F.skip('Whether each action checks permission', 'Only a person who knows the rules of the site can judge this. Use the hand checks');
  const r = buildReport({ target: name, mode: 'code', findings: F, startedAt, areas: ['security'] });
  r.files = n; return r;
}
