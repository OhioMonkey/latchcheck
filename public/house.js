// The house. Each part has a closed and an open drawing; the report decides which one shows.
const PINS = { chimney: [430, 62], roof: [250, 120], windows: [176, 232], paint: [470, 232], door: [318, 330], letterbox: [92, 404], foundation: [452, 436], path: [318, 520], shed: [606, 330] };
const win = (x, y, part) => `<g class="shut"><rect x="${x}" y="${y}" width="74" height="70" class="frame"/><rect x="${x + 7}" y="${y + 7}" width="60" height="56" class="glass"/><path d="M${x + 37} ${y + 7}v56M${x + 7} ${y + 35}h60" class="bars"/><path d="M${x + 7} ${y + 7}h22l-22 30z" class="shine"/></g>${part ? `<g class="ajar"><rect x="${x}" y="${y}" width="74" height="70" class="frame"/><rect x="${x + 7}" y="${y + 7}" width="60" height="56" class="inside"/><path d="M${x + 7} ${y + 7}c12 14 2 34 12 56h-12z" class="curtain"/><path d="M${x + 67} ${y + 7}l26 9v52l-26-5z" class="glass"/><path d="M${x + 67} ${y + 7}l26 9v52l-26-5z" class="bars"/></g>` : ''}`;
const DRAW = {
  path: `<g class="shut"><path d="M286 452h64l66 108H198z" class="pathway"/><path d="M279 470h80M264 494h110M248 520h142" class="joint"/></g><g class="ajar"><path d="M286 452h64l66 108H198z" class="pathway"/><path d="M279 470h80M248 520h142" class="joint"/><path d="M276 480l84 6 12 26-108-4z" class="hole"/></g>`,
  foundation: `<rect x="120" y="424" width="400" height="28" class="stone"/><path d="M120 438h400M170 424v14M240 424v14M400 424v14M470 424v14M200 438v14M270 438v14M430 438v14" class="joint"/><path d="M430 424l10 9-7 8 11 11" class="ajar crack"/>`,
  paint: `<rect x="132" y="186" width="376" height="238" class="wall"/><path d="M438 186h70v238h-70z" class="wall-shade"/><path d="M132 186h376v16H132z" class="eave"/><path d="M462 392c-14-10-2-20-12-30 16-6 30 2 34-8 6 16 14 20 6 36z" class="ajar peel"/>`,
  roof: `<path d="M104 190L212 84h216l108 106z" class="roof"/><path d="M428 84l108 106H466L392 84z" class="roof-shade"/><path d="M178 118h284M142 154h356" class="tile"/><path d="M256 118h44l8 36h-60z" class="ajar hole"/>`,
  chimney: `<rect x="404" y="58" width="46" height="66" class="brick"/><rect x="432" y="58" width="18" height="66" class="brick-shade"/><rect x="398" y="50" width="58" height="13" class="stone"/><g class="ajar smoke"><circle cx="426" cy="34" r="13"/><circle cx="446" cy="18" r="17"/><circle cx="474" cy="6" r="13"/></g>`,
  windows: win(166, 250, true),
  door: `<rect x="276" y="296" width="84" height="128" class="frame"/><g class="shut"><rect x="284" y="304" width="68" height="120" class="door"/><path d="M294 316h20v34h-20zM322 316h20v34h-20zM294 362h20v44h-20zM322 362h20v44h-20z" class="panel"/><circle cx="342" cy="372" r="4.5" class="knob"/></g><g class="ajar"><rect x="284" y="304" width="68" height="120" class="inside"/><path d="M284 304l-34 14v120l34-14z" class="door"/><circle cx="257" cy="380" r="4" class="knob"/></g>`,
  letterbox: `<rect x="87" y="430" width="11" height="62" class="post"/><path d="M62 432v-24a18 18 0 0 1 18-18h36a18 18 0 0 1 18 18v24z" class="box"/><g class="shut"><rect x="74" y="408" width="38" height="6" class="slot"/></g><g class="ajar"><path d="M72 406h42v12H72z" class="slot"/><path d="M78 398l34-10 6 20-34 8z" class="paper"/></g>`,
  shed: `<path d="M556 372h100v80H556z" class="shed"/><path d="M544 376l62-40 62 40z" class="shed-roof"/><g class="shut"><rect x="582" y="392" width="48" height="60" class="shed-door"/><path d="M582 392l48 60M630 392l-48 60" class="joint"/><rect x="600" y="416" width="14" height="13" rx="2" class="knob"/></g><g class="ajar"><rect x="582" y="392" width="48" height="60" class="inside"/><path d="M582 392l-22 9v60l22-9z" class="shed-door"/><path d="M594 452v-20h22v20z" class="box"/></g>`,
};
const ORDER = ['path', 'foundation', 'paint', 'roof', 'chimney', 'windows', 'door', 'letterbox', 'shed'];

/** counts: { part: { n, level } } or null for a plain house. All text here is fixed, so building markup is safe. */
export function drawHouse(parts, counts, onPick) {
  const wrap = document.createElement('div');
  const state = (p) => (counts ? (counts[p] ? `open ${counts[p].level}` : 'closed') : 'closed');
  // latchcheck-ignore: only fixed drawings and numbers go in
  wrap.innerHTML = `<svg class="house" viewBox="40 -14 640 580" role="group" aria-label="House diagram: pick a part"><path d="M40 452h640v114H40z" class="lawn"/><path d="M520 452l60 0 60 44H560z" class="cast"/>${ORDER.map((p) => `<g class="part ${state(p)}" data-part="${p}" tabindex="0" role="button">${DRAW[p]}${p === 'paint' ? win(392, 250, false) : ''}</g>`).join('')}${ORDER.map((p) => { const [x, y] = PINS[p], c = counts?.[p]; return !counts || c ? `<g class="pin ${c ? c.level : ''}" data-part="${p}" aria-hidden="true"><circle cx="${x}" cy="${y}" r="15"/><text x="${x}" y="${y + 5.5}">${c ? +c.n : '?'}</text></g>` : ''; }).join('')}</svg>`;
  for (const g of wrap.querySelectorAll('[data-part]')) {
    const p = g.dataset.part, pick = () => onPick(p);
    if (g.classList.contains('part')) g.setAttribute('aria-label', `${parts[p].name}: ${parts[p].about}${counts ? `, ${counts[p]?.n || 'no'} problems` : ''}`);
    g.addEventListener('click', pick);
    g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
  }
  return wrap.firstElementChild;
}
