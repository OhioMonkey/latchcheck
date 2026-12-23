import { parse } from 'parse5';

const SKIP_TEXT = new Set(['script', 'style', 'noscript', 'template', 'svg']);

/** Turn HTML into the few lists the checks need. */
export function parsePage(html, base) {
  const p = { title: '', lang: '', base, metas: [], links: [], anchors: [], scripts: [], styles: 0, images: [], forms: [], iframes: [], comments: [], handlers: 0, h1: 0, ids: new Set(), text: '', buttons: 0 };
  let baseUrl = base, form = null;
  const abs = (v) => { try { return new URL(v.trim(), baseUrl).href; } catch { return null; } };
  const inner = (n) => (n.childNodes || []).map((c) => (c.nodeName === '#text' ? c.value : inner(c))).join('');
  const text = [];
  const stack = [[parse(html), false, null, false, false]];
  while (stack.length) {
    let [n, hidden, owner, inNav, buried] = stack.pop();
    let hide = hidden, own = owner;
    if (n.nodeName === '#comment') p.comments.push(n.data);
    if (n.nodeName === '#text' && !hidden) text.push(n.value);
    if (n.attrs) {
      const a = Object.fromEntries(n.attrs.map((x) => [x.name, x.value]));
      const t = n.tagName;
      if (t === 'nav') inNav = true;
      if (/(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|(?:left|top|text-indent)\s*:\s*-\d{4,}px)/i.test(a.style || '')) buried = true;
      if (a.id) p.ids.add(a.id);
      if (t === 'a' && a.name) p.ids.add(a.name);
      for (const key of Object.keys(a)) if (/^on[a-z]+$/.test(key)) p.handlers++;
      if (SKIP_TEXT.has(t) || 'hidden' in a) hide = true;
      if (t === 'html') p.lang = a.lang || '';
      else if (t === 'base' && a.href) baseUrl = abs(a.href) || baseUrl;
      else if (t === 'title' && !p.title && !hidden) p.title = inner(n).trim();
      else if (t === 'meta') p.metas.push(a);
      else if (t === 'link') p.links.push({ ...a, url: a.href ? abs(a.href) : null });
      else if (t === 'a' && a.href !== undefined) p.anchors.push({ raw: a.href.trim(), url: abs(a.href), text: (inner(n).trim() || a['aria-label'] || '').slice(0, 80), nav: inNav, buried });
      else if (t === 'script') p.scripts.push({ ...a, url: a.src ? abs(a.src) : null, code: a.src ? '' : inner(n) });
      else if (t === 'style') p.styles++;
      else if (t === 'img') p.images.push({ ...a, url: a.src ? abs(a.src) : null });
      else if (t === 'iframe') p.iframes.push({ ...a, url: a.src ? abs(a.src) : null });
      else if (t === 'h1') { if (hide) p.hiddenH1 = true; else p.h1++; }
      else if (t === 'form') { form = { action: abs(a.action || base), method: (a.method || 'get').toLowerCase(), fields: [], submit: false, id: a.id || '' }; p.forms.push(form); own = form; }
      if (t === 'button') { p.buttons++; if (own && (a.type || 'submit').toLowerCase() === 'submit') own.submit = true; }
      if (own && (t === 'input' || t === 'textarea' || t === 'select')) {
        const type = t === 'input' ? (a.type || 'text').toLowerCase() : t;
        if (type === 'submit' || type === 'image') own.submit = true;
        else own.fields.push({ type, name: a.name || '', max: +a.maxlength || 0, paste: a.onpaste || '', checked: 'checked' in a, about: `${a.id || ''} ${a.name || ''} ${a['aria-label'] || ''}` });
      }
    }
    const kids = n.childNodes || [];
    for (let i = kids.length - 1; i >= 0; i--) stack.push([kids[i], hide, own, inNav, buried]);
  }
  p.text = text.join(' ').replace(/\s+/g, ' ').trim();
  p.meta = (name) => p.metas.find((m) => (m.name || m.property || '').toLowerCase() === name)?.content;
  p.httpEquiv = (name) => p.metas.find((m) => (m['http-equiv'] || '').toLowerCase() === name)?.content;
  return p;
}
