import { KNOWLEDGE, PARTS, SEVERITIES } from './lib/knowledge.js';
import { AREAS, compare, toMarkdown, toBrief } from './lib/report.js';
import { checkCode, wanted, SKIP_DIR } from './lib/code-rules.js';
import { HAND_CHECKS } from './lib/hand-checks.js';
import { drawHouse } from './house.js';

const $ = (id) => document.getElementById(id);
/** Build an element. Strings always become text, never markup, because reports contain words from other sites. */
function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') n.className = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v === true ? '' : v);
  }
  n.append(...kids.flat().filter((x) => x != null && x !== false));
  return n;
}
const out = (url, text) => el('a', { href: /^https?:\/\//.test(url) ? url : '#', target: '_blank', rel: 'noopener noreferrer' }, text);
const store = { get(k, d) { try { return JSON.parse(localStorage.getItem('latchcheck.' + k)) ?? d; } catch { return d; } }, set(k, v) { try { localStorage.setItem('latchcheck.' + k, JSON.stringify(v)); } catch { /* storage is full or off */ } } };
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const WORDS = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Tip' };

let app = null, report = null, job = null, pollTimer = null;

// ---------- Moving between screens
const VIEWS = ['home', 'run', 'report', 'code', 'how'];
function show(view, focus = true) {
  for (const v of VIEWS) $('view-' + v).hidden = v !== view;
  for (const a of document.querySelectorAll('[data-nav]')) a.toggleAttribute('aria-current', a.dataset.nav === view) || a.removeAttribute('aria-current');
  scrollTo(0, 0);
  if (focus) $('main').focus({ preventScroll: true });
}
async function route(first) {
  const [, name, id] = location.hash.split('/');
  if (name === 'code' || name === 'how') return show(name, !first);
  if (name === 'run' && job) return show('run');
  if (name === 'sample') {
    try { const r = await fetch('sample.json'); if (!r.ok) throw 0; report = await r.json(); } catch { location.hash = '#/'; $('scan-msg').textContent = 'The sample report could not be loaded'; return; }
    return showReport(report, null, true);
  }
  if (name === 'report') {
    const saved = report && report.id === id ? report : store.get('reports', []).find((r) => r.id === id);
    if (saved) { report = saved; return showReport(saved, saved.before); }
  }
  if (name) history.replaceState(null, '', '#/');
  drawRecent(); show('home', !first);
}
addEventListener('hashchange', () => route());

// ---------- Copy buttons
async function copyText(text, button) {
  let ok = true;
  try { await navigator.clipboard.writeText(text); } catch {
    const t = el('textarea', { class: 'sr', 'aria-hidden': 'true' }); t.value = text; document.body.append(t); t.select();
    try { ok = document.execCommand('copy'); } catch { ok = false; } t.remove();
  }
  const was = button.dataset.label ||= button.textContent;
  button.textContent = ok ? 'Copied' : 'Copy failed'; clearTimeout(button.timer);
  button.timer = setTimeout(() => { button.textContent = was; }, 1800);
}
document.addEventListener('click', (e) => { const b = e.target.closest('[data-copy]'); if (b) copyText($(b.dataset.copy).textContent, b); });
const codeBox = (text) => el('div', { class: 'cmd' }, el('pre', { tabindex: 0 }, el('code', {}, text)), el('button', { type: 'button', class: 'copy', onclick: (e) => copyText(text, e.currentTarget) }, 'Copy'));

// ---------- Start screen
function partList() {
  $('parts').replaceChildren(...Object.entries(PARTS).map(([id, p]) => {
    const titles = Object.values(KNOWLEDGE).filter((k) => k.part === id).sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)).map((k) => k.title);
    const list = el('ul', { id: 'list-' + id, hidden: true }, titles.map((t) => el('li', {}, t)));
    const b = el('button', { type: 'button', id: 'part-' + id, 'aria-expanded': 'false', 'aria-controls': 'list-' + id, onclick: () => { const open = list.hidden; list.hidden = !open; b.setAttribute('aria-expanded', String(open)); } }, el('b', {}, p.name), el('span', {}, `${p.about}. ${titles.length} checks`));
    return el('div', {}, b, list);
  }));
}
const pickPart = (p) => { const b = $('part-' + p); if (b.getAttribute('aria-expanded') !== 'true') b.click(); b.scrollIntoView({ block: 'center' }); b.focus({ preventScroll: true }); };
function drawRecent() {
  const list = store.get('reports', []);
  $('recent').hidden = !list.length;
  $('recent-list').replaceChildren(...list.map((r) => el('li', {}, el('a', { href: `#/report/${r.id}` }, r.target), el('span', {}, `Security ${r.areas.security?.letter ?? 'not tested'}`), el('span', {}, new Date(r.finishedAt).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })), el('button', { type: 'button', class: 'link', 'aria-label': `Remove the checkup of ${r.target}`, onclick: () => { store.set('reports', store.get('reports', []).filter((x) => x.id !== r.id)); drawRecent(); } }, 'Remove'))));
}

// ---------- Running a site check
async function api(path, options = {}) {
  let r; try { r = await fetch('api/' + path, { ...options, headers: options.body ? { 'content-type': 'application/json' } : {} }); } catch { throw new Error('Latchcheck is not answering. Check that it is still running in the terminal'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || 'Something went wrong');
  return j;
}
const LOCAL = /^(?:https?:\/\/)?(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\])/i;

$('scan-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = $('address').value.trim(), mode = document.querySelector('[name=mode]:checked').value;
  $('scan-msg').textContent = ''; $('owner-panel').hidden = true;
  if (!url) { $('scan-msg').textContent = 'Enter a website address, such as example.com'; $('address').focus(); return; }
  if (mode === 'owner' && !(app.allowPrivate && LOCAL.test(url))) return askOwner(url);
  start(url, mode, $('scan-msg'));
});
async function askOwner(url) {
  try {
    const i = await api('owner', { method: 'POST', body: JSON.stringify({ url }) });
    $('own-host').textContent = i.dns.name.replace('_latchcheck.', ''); $('own-path').textContent = i.file.path; $('own-file').textContent = i.file.content; $('own-meta').textContent = i.meta; $('own-dns-name').textContent = i.dns.name; $('own-dns').textContent = i.dns.value;
    $('own-msg').textContent = ''; $('owner-panel').dataset.url = url; $('owner-panel').hidden = false;
    $('owner-panel').scrollIntoView({ block: 'start' }); $('owner-panel').querySelector('h2').focus({ preventScroll: true });
  } catch (e) { $('scan-msg').textContent = e.message; }
}
$('own-go').addEventListener('click', () => start($('owner-panel').dataset.url, 'owner', $('own-msg')));
$('own-cancel').addEventListener('click', () => { $('owner-panel').hidden = true; $('address').focus(); });

async function start(url, mode, messageAt) {
  if (job) return;
  const buttons = [$('scan-go'), $('own-go')];
  for (const b of buttons) b.disabled = true;
  messageAt.textContent = '';
  const fail = (m) => { job = null; if (location.hash.startsWith('#/run')) history.replaceState(null, '', '#/'); show('home', false); messageAt.textContent = m; messageAt.scrollIntoView({ block: 'center' }); };
  try {
    const { id } = await api('scan', { method: 'POST', body: JSON.stringify({ url, mode }) });
    job = { id }; $('run-title').textContent = `Checking ${url.replace(/^https?:\/\//, '').replace(/\/$/, '')}`; $('run-step').textContent = 'Starting';
    location.hash = '#/run'; show('run', false); $('run-title').focus({ preventScroll: true });
    let misses = 0;
    while (job) {
      await new Promise((r) => { pollTimer = setTimeout(r, 700); });
      if (!job) break;
      let s; try { s = await api('scan/' + id); misses = 0; } catch (e) { if (++misses < 4) continue; throw e; }
      if (s.state === 'running') { if ($('run-step').textContent !== s.step) $('run-step').textContent = s.step; continue; }
      if (s.state === 'failed') { fail(s.error); if (s.code === 'unverified' && $('owner-panel').hidden) await askOwner(url); break; }
      job = null; keep(s.report);
    }
  } catch (e) { fail(e.message); } finally { for (const b of buttons) b.disabled = false; }
}
$('run-stop').addEventListener('click', () => { if (!job) return; const id = job.id; clearTimeout(pollTimer); job = null; api('scan/' + id, { method: 'DELETE' }).catch(() => {}); for (const b of [$('scan-go'), $('own-go')]) b.disabled = false; location.hash = '#/'; $('scan-msg').textContent = 'Checkup stopped'; });

function keep(r) {
  const list = store.get('reports', []), last = list.find((x) => x.target === r.target && x.mode === r.mode);
  r.id = Math.random().toString(36).slice(2, 10);
  r.before = last ? last.findings.map((f) => f.id) : null;
  report = r;
  store.set('reports', [{ ...r, shots: null }, ...list.filter((x) => x !== last)].slice(0, 12));
  location.hash = `#/report/${r.id}`;
}

// ---------- The report
function headline(r) {
  const s = (x) => r.findings.filter((f) => f.severity === x && f.sure).length, c = s('critical'), h = s('high');
  if (c) return `${c === 1 ? 'One door is' : `${c} doors are`} wide open`;
  if (h) return `${h === 1 ? 'One serious problem' : `${h} serious problems`} to fix`;
  if (r.findings.some((f) => f.severity === 'medium')) return 'Mostly shut, with a few loose latches';
  return r.findings.some((f) => f.severity === 'low') ? 'In good shape, with small things to tidy' : 'Everything checked is shut tight';
}
function showReport(r, before, sample = false) {
  const code = r.mode === 'code', state = { area: 'all', part: null }, counts = {};
  for (const f of r.findings) { const c = (counts[f.part] ||= { n: 0, level: f.severity }); c.n++; if (SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(c.level)) c.level = f.severity; }
  const title = new Map(r.findings.map((f) => [f.id, f]));

  const jump = (id) => { state.area = 'all'; state.part = null; drawFindings(); const d = $('f-' + id); if (d) { d.open = true; d.scrollIntoView({ block: 'start' }); d.querySelector('summary').focus({ preventScroll: true }); } };
  const list = el('div', { id: 'findings' }), chips = el('div', { class: 'tools', role: 'group', 'aria-label': 'Show' });
  const drawFindings = () => {
    const areas = [['all', 'Everything'], ...Object.entries(AREAS).filter(([a]) => r.findings.some((f) => f.area === a))];
    chips.replaceChildren(...areas.map(([a, n]) => el('button', { type: 'button', class: 'chip', 'aria-pressed': String(!state.part && state.area === a), onclick: () => { state.area = a; state.part = null; drawFindings(); } }, `${n} (${a === 'all' ? r.findings.length : r.findings.filter((f) => f.area === a).length})`)), ...(state.part ? [el('button', { type: 'button', class: 'chip', 'aria-pressed': 'true', onclick: () => { state.part = null; drawFindings(); } }, `${PARTS[state.part].name} only. Show all`)] : []));
    const mine = r.findings.filter((f) => (state.part ? f.part === state.part : state.area === 'all' || f.area === state.area));
    list.replaceChildren(...(mine.length ? mine.map((f) => finding(f)) : [el('p', {}, state.part ? `Nothing was found at the ${PARTS[state.part].name.toLowerCase()}.` : 'The automated checks found nothing. Go through the hand checks next, since they cover what no scanner can see.')]));
  };
  const finding = (f) => el('details', { class: 'f', id: 'f-' + f.id },
    el('summary', {}, el('span', { class: `sev ${f.severity}` }, WORDS[f.severity]), el('h3', {}, f.title), el('span', { class: 'tag' }, [PARTS[f.part].name, { 1: 'One setting', 2: 'Small code change', 3: 'A piece of work' }[f.effort], !f.sure && 'Please confirm, this may be a false alarm'].filter(Boolean).join(' · '))),
    el('div', { class: 'body' },
      el('div', {}, el('h4', {}, 'How this affects you'), el('p', {}, f.impact), f.owasp && el('p', { class: 'small' }, `OWASP Top 10: ${f.owasp}`)),
      el('div', {}, el('h4', {}, 'Quickest fix'), el('ol', {}, f.fix.map((s) => el('li', {}, s))), f.refs.length > 0 && el('p', { class: 'small' }, 'Read more: ', out(f.refs[0].url, f.refs[0].name))),
      el('div', { class: 'wide' }, el('h4', {}, 'Where'), el('ul', { class: 'where' }, f.items.map((x) => el('li', {}, x.detail && el('span', { class: 'd' }, x.detail), el('span', { class: 'w' }, x.where))), f.count > f.items.length && el('li', {}, `and ${f.count - f.items.length} more`)))));

  const headerBox = () => {
    const h = r.headerFix, box = el('div'), pick = el('select', { id: 'platform', 'aria-label': 'Where your site runs', onchange: () => draw() }, h.options.map((o) => el('option', { value: o.id, selected: o.id === h.detected }, o.name)));
    const draw = () => box.replaceChildren(codeBox(h.options.find((o) => o.id === pick.value).code));
    if (!h.detected) pick.prepend(el('option', { value: '', disabled: true, selected: true }, 'Choose where your site runs'));
    if (h.detected) draw();
    return el('div', { class: 'fixbox' }, el('div', { class: 'bar2' }, pick), box, h.hasCsp && el('p', { class: 'small' }, 'The content policy starts in watch-only mode, so it cannot break your site. When the browser console shows no reports, remove "-Report-Only" from its name. Sign-in or checkout pages may need extra hosts.'));
  };
  const plan = el('ol', { class: 'steps' }, r.plan.map((p) => el('li', {}, el('h3', {}, p.name), el('p', { class: 'meta' }, `${p.effortLabel}, closes ${p.closes.length}`), el('p', {}, p.how), el('p', {}, p.closes.map((id, i) => [i ? ' · ' : '', el('button', { type: 'button', class: 'link', onclick: () => jump(id) }, title.get(id)?.title || id)]).flat()), p.id === 'headers' && r.headerFix && headerBox())));

  const save = (name, text, type) => { const a = el('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); };
  const file = 'latchcheck-' + r.target.replace(/^https?:\/\//, '').replace(/[^\w.-]+/g, '-').replace(/-+$/, '');
  const diff = before ? compare(before, r.findings) : null;
  const names = (ids) => ids.map((i) => KNOWLEDGE[i].title).join('; ');

  $('view-report').replaceChildren(...[
    el('div', { class: 'hero' },
      el('div', { class: 'pitch' }, el('h1', { tabindex: -1, id: 'report-title' }, headline(r)),
        el('p', { class: 'lead' }, `${r.target}${sample ? '. This is a sample: a practice site with mistakes built in.' : ''}`),
        el('ul', { class: 'grades' }, Object.entries(AREAS).filter(([a]) => !code || a === 'security').map(([a, n]) => el('li', { class: `grade ${r.areas[a] ? '' : 'none'}` }, el('b', {}, r.areas[a] ? r.areas[a].letter : 'Not tested'), el('span', {}, r.areas[a] ? `${n} ${r.areas[a].score}` : n)))),
        el('p', {}, `${plural(r.findings.length, 'finding')}. ${code ? `${plural(r.files, 'file')} read.` : `${plural(r.pages || 1, 'page')} read with ${plural(r.requests, 'request')}.`} ${r.mode === 'visitor' ? 'Visitor check.' : r.mode === 'owner' ? 'Owner check.' : ''}`),
        el('div', { class: 'row' }, r.findings.length > 0 && el('button', { type: 'button', class: 'btn', id: 'copy-brief', onclick: (e) => copyText(toBrief(r), e.currentTarget) }, 'Copy fix brief for an AI assistant'), !sample && !code && app && el('button', { type: 'button', class: 'btn quiet', id: 'again', onclick: () => { location.hash = '#/'; $('address').value = r.target; $(r.mode === 'owner' ? 'mode-owner' : 'mode-visitor').checked = true; $('scan-form').requestSubmit(); } }, 'Check again'))),
      el('div', { class: 'scene' }, drawHouse(PARTS, counts, (p) => { state.part = p; drawFindings(); $('findings-title').scrollIntoView({ block: 'start' }); $('findings-title').focus({ preventScroll: true }); }))),
    el('div', { class: 'band' },
      diff && el('div', { class: 'change' }, el('p', {}, el('b', {}, 'Since last time: '), diff.fixed.length || diff.added.length ? `${diff.fixed.length} fixed${diff.fixed.length ? ` (${names(diff.fixed)})` : ''}, ${diff.added.length} new${diff.added.length ? ` (${names(diff.added)})` : ''}.` : 'nothing has changed.')),
      r.plan.length ? [el('h2', {}, 'Fix in this order'), el('p', { class: 'lead' }, 'Problems that share one fix are grouped, so each step closes as much as possible.'), plan] : [el('h2', {}, 'Nothing to fix from the automated checks')]),
    r.paths?.length > 0 && el('div', { class: 'band' }, el('h2', {}, 'How someone would come at this site'), el('p', { class: 'lead' }, 'The likeliest ways in, judging by what was found, and the first step that stops each one.'), el('div', { class: 'paths' }, r.paths.map((p) => el('article', {}, el('p', { class: `sev ${p.severity}` }, `${WORDS[p.severity]}${p.sure ? '' : ', please confirm'}`), el('h3', {}, p.title), el('p', {}, p.story), el('p', {}, el('b', {}, 'Why it works on people: '), p.mind), el('p', { class: 'stop' }, el('b', {}, 'Stop it: '), p.stop, ' ', el('button', { type: 'button', class: 'link', 'aria-label': `Show the problem behind: ${p.title}`, onclick: () => jump(p.uses[0]) }, 'Show the problem')))))),
    el('div', { class: 'band' }, el('h2', { id: 'findings-title', tabindex: -1 }, 'Everything found'), chips, list),
    (r.shots || r.speed) && el('div', { class: 'band' }, el('h2', {}, 'How it looks and loads'),
      r.speed && el('div', { class: 'figs' }, el('div', {}, el('b', {}, `${(r.speed.lcp / 1000).toFixed(1)} s`), 'until the main content shows'), el('div', {}, el('b', {}, r.speed.bytes >= 1e6 ? `${(r.speed.bytes / 1e6).toFixed(1)} MB` : `${Math.round(r.speed.bytes / 1e3)} KB`), `in ${plural(r.speed.files, 'file')}`), el('div', {}, el('b', {}, String(r.speed.cls)), 'shift score, best under 0.1')),
      r.shots && el('div', { class: 'shots' }, [['desktop', 'On a computer'], ['phone', 'On a phone']].map(([k, n]) => el('figure', {}, el('img', { src: `data:image/jpeg;base64,${r.shots[k]}`, alt: `The site ${n.toLowerCase()}`, width: k === 'phone' ? 390 : 1280, height: k === 'phone' ? 844 : 800 }), el('figcaption', {}, n))))),
    el('div', { class: 'band cols' }, el('div', {}, el('h2', {}, 'Already good'), r.passed.length ? el('ul', { class: 'ok' }, r.passed.map((p) => el('li', {}, p.label))) : el('p', {}, 'None of the checks passed cleanly.')), el('div', {}, el('h2', {}, 'Not checked'), el('ul', { class: 'no' }, r.skipped.map((s) => el('li', {}, el('b', {}, s.label), s.reason)), el('li', {}, el('b', {}, 'Things only a person can judge'), 'Such as whether one customer can see another\'s orders. ', el('a', { href: '#/how' }, 'Do the hand checks'))))),
    el('div', { class: 'band' }, el('h2', {}, 'Save or share'), el('p', {}, 'The report lists weak spots, so share it only with people who will fix them.'), el('div', { class: 'row' }, el('button', { type: 'button', class: 'btn quiet', id: 'save-md', onclick: () => save(file + '.md', toMarkdown(r), 'text/markdown') }, 'Save as Markdown'), el('button', { type: 'button', class: 'btn quiet', id: 'save-json', onclick: () => save(file + '.json', JSON.stringify(r, null, 2), 'application/json') }, 'Save as JSON'), el('button', { type: 'button', class: 'btn quiet', id: 'print', onclick: () => { for (const d of document.querySelectorAll('details.f')) d.open = true; print(); } }, 'Print'))),
  ].filter(Boolean));
  drawFindings(); show('report', false); $('report-title').focus({ preventScroll: true });
}

// ---------- Checking code, all inside this page
async function runCode(entries, name) {
  const msg = $('code-msg');
  if (!entries.length) { msg.textContent = 'No code files were found in that folder'; return; }
  async function* read() { for (const { path, file } of entries) { let text; try { text = await file.text(); } catch { continue; } yield { path, text }; } }
  try { const r = await checkCode(read(), { name, online: $('online').checked, onStep: (s) => { msg.textContent = s; } }); msg.textContent = ''; keep(r); } catch (e) { console.error(e); msg.textContent = 'The folder could not be checked'; }
}
$('folder').addEventListener('change', (e) => {
  const files = [...e.target.files], root = files[0]?.webkitRelativePath.split('/')[0] || 'Your code';
  runCode(files.map((file) => ({ path: file.webkitRelativePath.split('/').slice(1).join('/'), file })).filter((x) => wanted(x.path, x.file.size)), root); e.target.value = '';
});
async function walk(entry, path, found) {
  if (entry.isFile) { const file = await new Promise((r) => entry.file(r, () => r(null))); if (file && wanted(path, file.size)) found.push({ path, file }); return; }
  if (path && SKIP_DIR.test(path + '/')) return;
  const reader = entry.createReader();
  for (;;) { const batch = await new Promise((r) => reader.readEntries(r, () => r([]))); if (!batch.length) break; for (const x of batch) await walk(x, path ? `${path}/${x.name}` : x.name, found); }
}
for (const t of ['dragover', 'dragenter']) $('drop').addEventListener(t, (e) => { e.preventDefault(); $('drop').classList.add('over'); });
$('drop').addEventListener('dragleave', (e) => { if (!$('drop').contains(e.relatedTarget)) $('drop').classList.remove('over'); });
$('drop').addEventListener('drop', async (e) => {
  e.preventDefault(); $('drop').classList.remove('over');
  const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry?.()).filter(Boolean), found = [];
  $('code-msg').textContent = 'Reading the folder';
  const one = entries.length === 1 && entries[0].isDirectory;
  for (const x of entries) await walk(x, one ? '' : x.name, found);
  runCode(found, one ? entries[0].name : 'Your code');
});

// ---------- Hand checks
function drawHand() {
  const done = new Set(store.get('hand', []));
  $('hand').replaceChildren(...HAND_CHECKS.map((h) => {
    const box = el('input', { type: 'checkbox', id: 'hand-' + h.id, onchange: () => { box.checked ? done.add(h.id) : done.delete(h.id); row.classList.toggle('done', box.checked); store.set('hand', [...done]); } }); box.checked = done.has(h.id);
    const row = el('div', { class: `hand${box.checked ? ' done' : ''}` }, box, el('div', {}, el('label', { for: 'hand-' + h.id }, h.title), el('p', { class: 'why' }, h.why), el('p', {}, el('b', {}, 'Try it'), h.how), el('p', {}, el('b', {}, 'If it fails'), h.fix)));
    return row;
  }));
}

// ---------- Go
partList(); drawHand();
$('home-scene').append(drawHouse(PARTS, null, pickPart));
$('run-scene').append(drawHouse(PARTS, null, () => {}));
if (document.documentElement.dataset.build !== 'static') try { const r = await fetch('api/info'), j = r.ok && /json/.test(r.headers.get('content-type') || '') ? await r.json() : null; if (j?.app === 'latchcheck') app = j; } catch { /* the public copy has no server */ }
if (!app) { $('scan-form').hidden = true; $('sample-line').hidden = true; $('static-note').hidden = false; }
await route(true);
document.documentElement.dataset.ready = '1';
