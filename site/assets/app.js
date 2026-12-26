/* ThreatClock page. No libraries. Feed text only ever goes in through textContent. */
(() => {
'use strict';
const $ = i => document.getElementById(i), TAU = Math.PI * 2, H = [...Array(12).keys()], DAY = 864e5;
const CAT = { breach: 'Breaches', vuln: 'Vulnerabilities', mal: 'Malware and actors', stealer: 'Infostealers', law: 'Law and industry' };
const ONE = { breach: 'Breach', vuln: 'Vulnerability', mal: 'Malware and actors', stealer: 'Infostealer', law: 'Law and industry' };

/* The site's own data, then the data branch of the repository it was published from. */
const fork = location.hostname.endsWith('.github.io') && location.pathname.split('/')[1];
const REPO = fork ? location.hostname.split('.')[0] + '/' + fork : 'indocanadian416/ThreatClock';
const BASES = ['data/', `https://raw.githubusercontent.com/${REPO}/data/`];

let index = null, base = BASES[0], offline = false, saved = new Map();   // saved: UTC day -> entries
let day, half, pin, hov = null, on = new Set(Object.keys(CAT)), run = null, at = 0, utc = false, all = [], ready = false, today, fetched = 0, turn = 0;
let minorToo = false, auto = true;   // auto: follow the latest hour with entries until the visitor picks one

/* ---------- time ---------- */
const p2 = n => String(n).padStart(2, '0');
const parts = d => utc ? { k: d.toISOString().slice(0, 10), h: d.getUTCHours(), m: d.getUTCMinutes(), s: d.getUTCSeconds() }
  : { k: `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`, h: d.getHours(), m: d.getMinutes(), s: d.getSeconds() };
const shift = (k, n) => new Date(Date.parse(k + 'T00:00:00Z') + n * DAY).toISOString().slice(0, 10);
const nice = (k, o) => new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric', ...o }).format(new Date(k + 'T00:00:00Z'));
const fmt = m => { const h = Math.floor(m / 60) % 24; return (h % 12 || 12) + ':' + p2(m % 60); };
const ap = h => h < 12 ? 'AM' : 'PM';
const nowMin = () => { const p = parts(new Date()); return p.h * 60 + p.m; };
const firstDay = () => index ? Object.keys(index.days).sort()[0] : today;
/* The UTC days that the chosen day touches. */
const utcDays = k => {
  if (utc) return [k];
  const [y, m, d] = k.split('-').map(Number);
  return [...new Set([new Date(y, m - 1, d), new Date(y, m - 1, d + 1, 0, 0, -1)].map(t => t.toISOString().slice(0, 10)))];
};

/* ---------- small DOM helpers ---------- */
const make = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const svg = (tag, attrs, ...kids) => { const e = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const k in attrs) e.setAttribute(k, attrs[k]); e.append(...kids); return e; };
const fill = (e, kids) => { e.textContent = ''; e.append(...kids); };
const safe = u => { try { return new URL(u).protocol === 'https:' ? u : null; } catch { return null; } };
const link = (text, url) => { const u = safe(url), e = make(u ? 'a' : 'span', '', text); if (u) { e.href = u; e.target = '_blank'; e.rel = 'noopener noreferrer'; } return e; };

/* ---------- data ---------- */
async function get(url) {
  const stop = new AbortController(), t = setTimeout(() => stop.abort(), 15000);
  try {
    const r = await fetch(url, { cache: 'no-cache', signal: stop.signal });
    if (!r.ok) throw new Error(r.status);
    return await r.json();
  } finally { clearTimeout(t); }
}
const keep = (k, v) => {   // last copy in this browser; the newest days only
  try {
    localStorage.setItem('tc:' + k, JSON.stringify(v));
    Object.keys(localStorage).filter(x => x.startsWith('tc:2')).sort().slice(0, -5).forEach(x => localStorage.removeItem(x));
  } catch { /* storage is full or off */ }
};
const kept = k => { try { return JSON.parse(localStorage.getItem('tc:' + k)); } catch { return null; } };
const goodIndex = i => i && i.days && Object.keys(i.days).length && Date.parse(i.updated) ? i : null;
const goodDay = d => Array.isArray(d && d.entries) ? d.entries.filter(e => e && CAT[e.c] && typeof e.t === 'string' && Date.parse(e.at) && Array.isArray(e.s)) : null;

async function loadIndex() {
  let best = null;
  for (const b of BASES) {
    const i = goodIndex(await get(b + 'index.json').catch(() => null));
    if (i && (!best || Date.parse(i.updated) > Date.parse(best.updated))) { best = i; base = b; }
    if (best && Date.now() - Date.parse(best.updated) < 90 * 6e4) break;   // recent enough, no need to ask the next place
  }
  offline = !best;
  if (best) { index = best; keep('index', best); } else index = index || goodIndex(kept('index'));
}
async function loadDay(k) {
  if (!index || !(k in index.days)) return true;   // nothing was saved for this day
  for (const b of new Set([base, ...BASES])) {
    const d = goodDay(await get(`${b}days/${k}.json`).catch(() => null));
    if (d) { saved.set(k, d); keep(k, { entries: d }); return true; }
  }
  if (!saved.has(k)) { const d = goodDay(kept(k)); if (d) saved.set(k, d); }
  return saved.has(k);
}
/* Show the chosen day; fresh also asks again for days already loaded. */
async function show(fresh) {
  const mine = ++turn;
  if (fresh || !index) { await loadIndex(); fetched = Date.now(); }
  const need = utcDays(day);
  if (need.some(k => !saved.has(k))) { ready = false; if (mine === turn) { collect(); draw(); } }
  const got = await Promise.all(need.map(k => !fresh && saved.has(k) ? true : loadDay(k)));
  if (mine !== turn) return;   // another day was chosen meanwhile
  ready = got.every(Boolean) && index ? true : 'failed';
  collect();
  if (auto && day === today && !run) latest();
  draw();
}
function collect() {
  all = [];
  for (const k of utcDays(day)) for (const e of saved.get(k) || []) { const p = parts(new Date(e.at)); if (p.k === day) all.push({ ...e, m: p.h * 60 + p.m }); }
  all.sort((a, b) => a.m - b.m);
}

/* ---------- the clock face ---------- */
/* What matters: exploited, covered by several outlets, or likely to be exploited. A critical CVE that is only
   an NVD listing is minor and stays hidden until asked for. */
const outlets = e => new Set(e.s.map(s => s[0])).size;
const big = e => !!e.x || outlets(e) > 1;
const minor = e => !e.x && !(e.epss >= .01) && e.s.every(s => s[0] === 'NVD');
const shown = () => minorToo ? all : all.filter(e => !minor(e));
const best = () => all.filter(e => !minor(e)).sort((a, b) => !!b.x - !!a.x || outlets(b) - outlets(a) || (a.c === 'law') - (b.c === 'law') || b.m - a.m).slice(0, 3);
const latest = () => { const l = shown().filter(e => on.has(e.c) && e.m <= nowMin()); if (l.length) { pin = Math.floor(l[l.length - 1].m / 60); half = +(pin > 11); } };

const lim = () => run ? at : day === today ? nowMin() : 1440;
const evs = () => shown().filter(e => on.has(e.c) && e.m <= lim());
const pt = (m, r) => { const a = m / 720 * TAU; return [(210 + r * Math.sin(a)).toFixed(1), (210 - r * Math.cos(a)).toFixed(1)]; };
const wedge = h => `M210 210L${pt(h * 60, 192)}A192 192 0 0 1 ${pt(h * 60 + 60, 192)}Z`;
$('dial').append(svg('circle', { class: 'face', cx: 210, cy: 210, r: 203 }),
  ...H.map(h => svg('path', { class: 'w', 'data-h': h, d: wedge(h) })),
  ...[...Array(60).keys()].map(i => svg('path', { class: i % 5 ? 'min' : 'five', d: `M${pt(i * 12, 197)}L${pt(i * 12, i % 5 ? 191 : 184)}` })),
  svg('g', { id: 'dots' }),
  ...H.map(h => { const [x, y] = pt(h * 60, 103), t = svg('text', { x, y }); t.textContent = h || 12; return svg('g', { class: 'n', 'data-h': h, tabindex: 0, role: 'button', 'aria-label': `${h || 12} o'clock` }, svg('circle', { cx: x, cy: y, r: 20 }), t); }),
  svg('g', { id: 'hands' }, svg('path', { id: 'hh', d: 'M210 222V146' }), svg('path', { id: 'mh', d: 'M210 226V92' }), svg('path', { id: 'sh', d: 'M210 234V76' }), svg('circle', { cx: 210, cy: 210, r: 7 })));

const cur = () => run ? Math.min(23, Math.floor(at / 60)) : hov ?? pin;

function row(e) {
  const li = make('li', 'c-' + e.c), box = make('div'), src = make('div', 'src'), facts = [];
  e.s.forEach((s, i) => {
    const p = parts(new Date(s[2]));
    if (i) src.append(' · ');
    if (i === 1) src.append('Later: ');
    src.append(link(s[0], s[1]));
    if (i) src.append(' ' + (p.k !== day ? nice(p.k) + ', ' : '') + fmt(p.h * 60 + p.m) + ' ' + ap(p.h));
  });
  if (e.x) facts.push(make('span', 'x', 'Exploited'));
  if (typeof e.cvss === 'number') facts.push(`CVSS ${e.cvss.toFixed(1)}`);
  if (typeof e.epss === 'number') facts.push(`EPSS ${e.epss < .01 ? 'under 1' : Math.round(e.epss * 100)}%`);
  if (e.hunt) facts.push(link('CyberDetect hunt', e.hunt));
  box.append(make('span', 'k', ONE[e.c]), make('b', '', e.t), e.d || '');
  if (facts.length) { const f = make('div', 'src'); facts.forEach((x, i) => f.append(i ? ' · ' : '', x)); box.append(f); }
  box.append(src);
  li.append(make('time', '', fmt(e.m)), box);
  return li;
}

function draw() {
  const L = evs(), c = cur(), last = day > today ? -1 : Math.min(23, Math.floor(lim() / 60));
  document.querySelectorAll('#dial [data-h]').forEach(e => {
    const h = +e.dataset.h + half * 12, l = e.classList;
    l.toggle('on', h === c); l.toggle('past', h <= last); l.toggle('fut', h > last);
    if (l.contains('n')) e.setAttribute('aria-pressed', h === c);
  });
  const put = [];
  fill($('dots'), L.filter(e => Math.floor(e.m / 720) === half).map(e => {
    const s = big(e) ? 9 : 5; let x, y;
    for (let r = 134; r < 176; r += 3) { [x, y] = pt(e.m, r).map(Number); if (put.every(p => Math.hypot(p[0] - x, p[1] - y) >= p[2] + s + 1)) break; }
    put.push([x, y, s]);
    return svg('circle', { class: 'c-' + e.c, cx: x, cy: y, r: s });
  }));
  const I = L.filter(e => Math.floor(e.m / 60) === c), hh = c % 12 || 12;
  const hidden = on.has('vuln') && !minorToo ? all.filter(e => minor(e) && Math.floor(e.m / 60) === c && e.m <= lim()).length : 0;
  $('hr').textContent = `${hh}:00 to ${hh}:59 ${ap(c)}`;
  $('sum').textContent = c > last ? 'This hour has not happened yet.'
    : I.length ? `${I.length} ${I.length > 1 ? 'entries' : 'entry'} on ${nice(day, { weekday: 'short' })}`
    : !ready ? 'Loading…' : ready === 'failed' ? 'This day could not be loaded. Check your connection; the page will try again.'
    : hidden ? `Nothing major. ${hidden} CVE${hidden > 1 ? 's' : ''} listed only by NVD ${hidden > 1 ? 'are' : 'is'} hidden.`
    : on.size < Object.keys(CAT).length ? 'Nothing here with the current filters.' : 'A quiet hour in these sources.';
  fill($('list'), I.map(row));
  const count = f => [...Array(24).keys()].map(h => f.filter(e => Math.floor(e.m / 60) === h)), n = count(L), mx = Math.max(8, ...count(shown()).map(x => x.length));
  [...$('strip').children].forEach((b, h) => {
    b.className = (h <= last ? 'past ' : '') + (h === c ? 'on' : '');
    b.setAttribute('aria-label', `${h % 12 || 12} ${ap(h)}, ${n[h].length} entries`);
    fill(b, n[h].map(e => { const i = make('i', 'c-' + e.c); i.style.height = `calc(${92 / mx}% - 1px)`; return i; }));
  });
  $('date').value = day; $('date').min = firstDay(); $('date').max = today;
  $('dprev').disabled = day <= firstDay(); $('dnext').disabled = day >= today;
  $('today').setAttribute('aria-pressed', day === today);
  document.querySelectorAll('#halves button').forEach(b => b.setAttribute('aria-pressed', +b.dataset.h === half));
  document.querySelectorAll('#zones button').forEach(b => b.setAttribute('aria-pressed', (b.dataset.z === 'utc') === utc));
  document.querySelectorAll('#cats [data-c]').forEach(b => { b.setAttribute('aria-pressed', on.has(b.dataset.c)); b.lastElementChild.textContent = shown().filter(e => e.c === b.dataset.c).length; });
  const more = all.filter(minor).length;
  $('more').hidden = !more; $('more').setAttribute('aria-pressed', minorToo);
  $('more').textContent = minorToo ? 'Show fewer CVEs' : `Show all critical CVEs (+${more})`;
  const top = best();
  $('best').hidden = !top.length;
  $('besth').textContent = `Top ${top.length > 1 ? top.length + ' ' : ''}${day === today ? 'today' : 'on ' + nice(day, { weekday: 'short' })}`;
  fill($('bestl'), top.map(e => { const b = make('button', 'c-' + e.c); b.type = 'button'; b.append(make('i'), make('span', '', e.t)); b.onclick = () => go(Math.floor(e.m / 60)); return b; }));
  $('play').textContent = run ? 'Stop replay' : 'Replay the day';
  status();
}

function status() {
  if (!index) { $('status').textContent = ready === 'failed' ? 'No data could be loaded yet.' : ''; return; }
  const u = new Date(index.updated), p = parts(u), age = (Date.now() - u) / 6e4;
  const behind = (index.sources || []).filter(s => !(u - Date.parse(s.ok) < 60 * 6e4)).map(s => s.name);
  $('status').textContent = `Last updated ${p.k === today ? '' : nice(p.k) + ', '}${fmt(p.h * 60 + p.m)} ${ap(p.h)}${utc ? ' UTC' : ''}.`
    + (offline ? ' You are seeing the copy last saved in this browser.' : age > 150 ? ' New updates are running late.' : '')
    + (behind.length ? ` Behind right now: ${behind.join(', ')}.` : offline || age > 150 ? '' : ' All sources are up to date.');
}

function tick() {
  const p = parts(new Date());
  if (p.k !== today) { const follow = day === today; today = p.k; if (follow) { stop(); day = today; pin = p.h; half = +(pin > 11); auto = true; show(true); } else draw(); }
  const m = run ? at : p.h * 60 + p.m, s = run ? 0 : p.s, t = (i, a) => $(i).setAttribute('transform', `rotate(${a} 210 210)`);
  t('hh', (m % 720) / 2 + s / 120); t('mh', m % 60 * 6 + s / 10); t('sh', s * 6); $('sh').style.display = run ? 'none' : '';
  $('dig').textContent = fmt(m) + (run ? '' : ':' + p2(s)) + ' ' + ap(Math.floor(m / 60) % 24) + (utc ? ' UTC' : '');
}

/* ---------- controls ---------- */
const stop = () => { if (run) { clearInterval(run); run = null; pin = Math.min(23, Math.floor(at / 60)); tick(); } };
const go = h => { stop(); auto = false; pin = (h + 24) % 24; half = pin < 12 ? 0 : 1; hov = null; draw(); };
const goDay = k => { stop(); hov = null; day = k < firstDay() ? firstDay() : k > today ? today : k; show(); };
const button = (sel, f) => { $(sel).onclick = e => { const b = e.target.closest('button'); if (b) f(b); }; };

$('cats').append(...Object.entries(CAT).map(([k, v]) => { const b = make('button', 'c-' + k); b.type = 'button'; b.dataset.c = k; b.append(make('i'), v + ' ', make('span')); return b; }));
{ const b = make('button'); b.type = 'button'; b.id = 'more'; $('cats').append(b); }
$('strip').append(...[...Array(24).keys()].map(h => { const b = make('button'); b.type = 'button'; b.onclick = () => go(h); return b; }));
$('dprev').onclick = () => goDay(shift(day, -1));
$('dnext').onclick = () => goDay(shift(day, 1));
$('today').onclick = () => { stop(); pin = parts(new Date()).h; half = +(pin > 11); auto = true; goDay(today); };
$('date').onchange = e => { if (/^\d{4}-\d\d-\d\d$/.test(e.target.value)) goDay(e.target.value); else draw(); };
button('halves', b => go(pin % 12 + 12 * b.dataset.h));
button('zones', b => {
  const follow = day === today; stop(); utc = b.dataset.z === 'utc';
  const p = parts(new Date()); today = p.k;
  if (follow) { day = today; pin = p.h; half = +(pin > 11); auto = true; }
  zone(); tick(); goDay(day);
});
button('cats', b => { const c = b.dataset.c; if (!c) minorToo = !minorToo; else on.has(c) ? on.delete(c) : on.add(c); draw(); });
$('prev').onclick = () => go(pin - 1); $('next').onclick = () => go(pin + 1);
const hit = e => { const t = e.target.closest('[data-h]'); return t ? +t.dataset.h + half * 12 : null; };
$('dial').addEventListener('pointermove', e => { if (e.pointerType !== 'mouse' || run) return; const h = hit(e); if (h !== null && h !== hov) { hov = h; draw(); } });
$('dial').addEventListener('pointerleave', () => { if (hov !== null) { hov = null; draw(); } });
$('dial').addEventListener('click', e => { const h = hit(e); if (h !== null) go(h); });
$('dial').addEventListener('keydown', e => { const h = hit(e); if (h !== null && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); go(h); } });
$('play').onclick = () => {
  if (run) { stop(); draw(); return; }
  const max = day === today ? nowMin() : 1439; at = 0; hov = null; half = 0;
  run = setInterval(() => { at = Math.min(max, at + 5); half = at < 720 ? 0 : 1; if (at >= max) stop(); tick(); draw(); }, 100);
  tick(); draw();
};
const zone = () => { $('zone').textContent = utc ? 'UTC' : `your local time (${Intl.DateTimeFormat().resolvedOptions().timeZone || 'this device'})`; };

/* ---------- start ---------- */
{ const p = parts(new Date()); day = today = p.k; pin = p.h; half = +(pin > 11); }
zone(); tick(); show(true);
setInterval(() => { if (!run) tick(); }, 1000);
setInterval(() => show(true), 10 * 6e4);
document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - fetched > 10 * 6e4) show(true); });
})();
