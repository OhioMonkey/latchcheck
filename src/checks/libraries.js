// Works out library versions from script addresses and banners, then asks OSV (osv.dev) about known holes.
const NAMES = { jquery: 'jquery', 'jquery-ui': 'jquery-ui', 'jquery.validate': 'jquery-validation', bootstrap: 'bootstrap', angular: 'angular', vue: 'vue', react: 'react', 'react-dom': 'react-dom', lodash: 'lodash', underscore: 'underscore', moment: 'moment', handlebars: 'handlebars', dompurify: 'dompurify', axios: 'axios', d3: 'd3', chart: 'chart.js', 'chart.js': 'chart.js', three: 'three', swiper: 'swiper', select2: 'select2', marked: 'marked', knockout: 'knockout', backbone: 'backbone', ember: 'ember-source', 'socket.io': 'socket.io-client', highlight: 'highlight.js', 'highlight.js': 'highlight.js', prismjs: 'prismjs', tinymce: 'tinymce', ckeditor: 'ckeditor4', 'video.js': 'video.js', datatables: 'datatables.net', next: 'next' };
const BANNERS = [[/jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/, 'jquery'], [/jQuery UI - v(\d+\.\d+\.\d+)/, 'jquery-ui'], [/Bootstrap v(\d+\.\d+\.\d+)/, 'bootstrap'], [/AngularJS v(1\.\d+\.\d+)/, 'angular'], [/Vue\.js v(\d+\.\d+\.\d+)/, 'vue'], [/@license DOMPurify (\d+\.\d+\.\d+)/, 'dompurify'], [/Lodash <https:\/\/lodash\.com\/>[\s\S]{0,300}?VERSION ?= ?["'](\d+\.\d+\.\d+)/, 'lodash'], [/\/\/! moment\.js[\s\S]{0,40}?version : (\d+\.\d+\.\d+)/, 'moment']];

export function fromUrl(url) {
  let p; try { p = decodeURIComponent(new URL(url).pathname); } catch { return null; }
  let m = /\/(?:npm\/|)((?:@[\w.-]+\/)?[\w.-]+)@(\d+\.\d+\.\d+)(?=\/|$|\+)/.exec(p);
  if (m) return { name: m[1].toLowerCase(), version: m[2] };
  m = /\/ajax\/libs\/([\w.-]+)\/(\d+\.\d+\.\d+)\//.exec(p) || /\/([\w.]+?(?:-[a-z.]+)*)[-.@/]v?(\d+\.\d+\.\d+)(?:[./-](?:slim|min|bundle|prod(?:uction)?|js|css|umd|global|esm|[\w.-]+))*\.js$/i.exec(p);
  if (!m) return null;
  const name = NAMES[m[1].toLowerCase().replace(/\.min$|\.js$/, '')] || NAMES[m[1].toLowerCase()];
  return name ? { name, version: m[2] } : null;
}
export function fromCode(code) {
  const head = code.slice(0, 3000), out = [];
  for (const [re, name] of BANNERS) { const m = re.exec(name === 'lodash' ? code : head); if (m) out.push({ name, version: m[1] }); }
  return out;
}

const cmp = (a, b) => { const x = a.split(/[.-]/).map(Number), y = b.split(/[.-]/).map(Number); for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0); return 0; };
/** From an advisory, the first fixed version above the one in use. */
export function fixedIn(vuln, name, version) {
  const all = (vuln.affected || []).filter((a) => a.package?.name === name).flatMap((a) => a.ranges || []).flatMap((r) => r.events || []).map((e) => e.fixed).filter((v) => /^\d+(\.\d+)*$/.test(v || ''));
  return all.filter((v) => cmp(v, version) > 0).sort(cmp)[0] || null;
}
const LEVEL = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
export const level = (v) => LEVEL[(v.database_specific?.severity || '').toUpperCase()] || 'medium';

/** libs: [{name, version, where}]. Only the library name and version are sent, never the site. */
export async function askOsv(libs, ecosystem = 'npm', fetcher = fetch) {
  return Promise.all(libs.map(async (l) => {
    const r = await fetcher('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name: l.name, ecosystem }, version: l.version }), signal: AbortSignal.timeout(10_000) });
    if (!r.ok) throw new Error(`OSV answered ${r.status}`);
    const vulns = ((await r.json()).vulns || []).filter((v) => !v.withdrawn);
    const fixes = vulns.map((v) => fixedIn(v, l.name, l.version));
    return { ...l, vulns: vulns.map((v) => ({ id: (v.aliases || []).find((a) => a.startsWith('CVE')) || v.id, summary: v.summary || '', level: level(v) })), fix: fixes.filter(Boolean).sort(cmp).pop() || null, unfixed: fixes.some((x) => !x) };
  }));
}

export async function checkLibraries(ctx, found) {
  const libs = [...new Map(found.map((l) => [`${l.name}@${l.version}`, l])).values()].slice(0, 25);
  if (!libs.length) return ctx.skip('Library versions', 'No library showed its version, so none could be looked up. Use the code check to cover them');
  let results;
  try { results = await askOsv(libs); } catch { return ctx.skip('Library versions', 'The vulnerability database could not be reached'); }
  const order = ['critical', 'high', 'medium', 'low'];
  for (const l of results) {
    if (!l.vulns.length) { ctx.pass(`${l.name} ${l.version} has no known holes`, 'roof'); continue; }
    const worst = order.find((s) => l.vulns.some((v) => v.level === s));
    ctx.add('vulnerable-library', { where: l.where, severity: worst, detail: `${l.name} ${l.version}: ${l.vulns.slice(0, 4).map((v) => v.id).join(', ')}${l.vulns.length > 4 ? ` and ${l.vulns.length - 4} more` : ''}. ${l.fix ? `Update to ${l.fix} or newer` : 'No fixed version is listed, so replace it'}` });
  }
}
