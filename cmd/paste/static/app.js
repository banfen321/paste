'use strict';
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const E2E_MAX = 512 * 1024 * 1024; // whole file is held in memory for WebCrypto
const PAGE = 20, PREVIEW_MAX = 256 * 1024, FULL_CACHE_MAX = 64 * 1024, FOREVER = 253402300799;
const MEDIA = window.PasteMedia;
let me = null, timer = null, items = [], lastSig = '', shown = PAGE, searchHits = null, searchSeq = 0;
const previews = new Map(), fulls = new Map(), thumbs = new Map(), ui = new Map(), gone = new Map(); // by item id
const players = new Map(); // item id -> {url, node}: the same <audio>/<video> node is re-attached on every render, so playback survives refreshes

// ---- persistence of UI state (draft, options): per-browser convenience only ----
const store = {
  get(k, d) { try { const v = localStorage.getItem('paste.' + k); return v === null ? d : v; } catch { return d; } },
  set(k, v) { try { localStorage.setItem('paste.' + k, v); } catch { /* private mode */ } },
};

async function api(path, opts = {}) {
  opts.headers = Object.assign({ 'X-Paste': '1' }, opts.headers);
  opts.credentials = 'same-origin';
  const r = await fetch(path, opts);
  if (r.status === 401 && path !== '/api/login' && path !== '/api/recover') { showLogin(); throw new Error('login'); }
  return r;
}
async function errText(r) { try { return (await r.json()).error; } catch { return 'error ' + r.status; } }

// ---- syntax highlighting (hl.js) and copy feedback ----
const HL = window.PasteHL;
const hlNodes = (text, lang, perLine) => HL.toNodes(!lang ? [['', text]] : perLine ? HL.tokenizeLines(text, lang) : HL.tokenize(text, lang), document);
const flashes = new Map(); // item id -> ms until which its Copy button shows "Copied"
const FLASH_MS = 1600;
function flashBtn(b, label = '✓ Copied') { // for static buttons that survive re-renders
  const o = b.dataset.label || (b.dataset.label = b.textContent);
  b.textContent = label; b.classList.add('ok');
  clearTimeout(b._t); b._t = setTimeout(() => { b.textContent = o; b.classList.remove('ok'); }, FLASH_MS);
}

// ---- E2E (PBKDF2-SHA256 -> AES-256-GCM); blob = "PE1" | salt16 | iv12 | ciphertext ----
async function deriveKey(pass, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(pass, bytes) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await deriveKey(pass, salt), bytes));
  const out = new Uint8Array(3 + 16 + 12 + ct.length);
  out.set(enc.encode('PE1')); out.set(salt, 3); out.set(iv, 19); out.set(ct, 31);
  return out;
}
async function open(pass, buf) {
  const b = new Uint8Array(buf);
  if (b.length < 47 || dec.decode(b.subarray(0, 3)) !== 'PE1') throw new Error('bad format');
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(19, 31) },
    await deriveKey(pass, b.subarray(3, 19)), b.subarray(31)));
}
function packFile(name, data) { // u16 name length | name | data (the server never sees the real name)
  const n = enc.encode(name), out = new Uint8Array(2 + n.length + data.length);
  new DataView(out.buffer).setUint16(0, n.length); out.set(n, 2); out.set(data, 2 + n.length);
  return out;
}
function unpackFile(b) {
  const l = new DataView(b.buffer, b.byteOffset).getUint16(0);
  return { name: dec.decode(b.subarray(2, 2 + l)), data: b.subarray(2 + l) };
}

// ---- ZIP (store, UTF-8 names, '/' separators: opens on Windows, Linux and macOS) ----
const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(b) { let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
async function makeZip(files) { // files: [{path, file}]
  const parts = [], central = [], d = new Date();
  const dosT = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
  const dosD = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  let off = 0, total = 0;
  for (const { path, file } of files) {
    const data = new Uint8Array(await file.arrayBuffer()), name = enc.encode(path);
    total += data.length;
    if (total > 0xFFFFFFFF - 1e6 || files.length > 65000) throw new Error('folder too large for zip');
    const crc = crc32(data), lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true); lh.setUint16(8, 0, true);
    lh.setUint16(10, dosT, true); lh.setUint16(12, dosD, true); lh.setUint32(14, crc, true);
    lh.setUint32(18, data.length, true); lh.setUint32(22, data.length, true); lh.setUint16(26, name.length, true); lh.setUint16(28, 0, true);
    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true); ch.setUint16(10, 0, true);
    ch.setUint16(12, dosT, true); ch.setUint16(14, dosD, true); ch.setUint32(16, crc, true);
    ch.setUint32(20, data.length, true); ch.setUint32(24, data.length, true); ch.setUint16(28, name.length, true); ch.setUint32(42, off, true);
    parts.push(lh.buffer, name, data); central.push(ch.buffer, name);
    off += 30 + name.length + data.length;
  }
  const cdSize = central.reduce((s, p) => s + (p.byteLength ?? p.length), 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
  end.setUint32(12, cdSize, true); end.setUint32(16, off, true);
  return new Blob([...parts, ...central, end.buffer], { type: 'application/zip' });
}

// ---- Markdown -> DOM (no innerHTML: untrusted text can never become markup) ----
function safeHref(u) { try { const x = new URL(u); return ['http:', 'https:', 'mailto:'].includes(x.protocol) ? x.href : null; } catch { return null; } }
function link(parent, label, href) {
  const h = safeHref(href);
  if (!h) { parent.append(label); return; }
  const a = document.createElement('a'); a.href = h; a.target = '_blank'; a.rel = 'noopener noreferrer nofollow'; a.textContent = label; parent.append(a);
}
const INLINE_SRC = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(~~[^~\n]+~~)|(\[[^\]\n]+\]\([^)\s]+\))|(https?:\/\/[^\s<>)\]]+)|(\*[^*\n]+\*)|((?<![A-Za-z0-9])_[^_\n]+_(?![A-Za-z0-9]))/g;
function mdInline(text, parent) {
  const re = new RegExp(INLINE_SRC.source, 'g'); // own regex per call: nested calls must not share lastIndex
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) parent.append(text.slice(last, m.index));
    const t = m[0];
    if (m[1]) parent.append(Object.assign(document.createElement('code'), { textContent: t.slice(1, -1) }));
    else if (m[2]) { const e = document.createElement('strong'); mdInline(t.slice(2, -2), e); parent.append(e); }
    else if (m[3]) { const e = document.createElement('del'); mdInline(t.slice(2, -2), e); parent.append(e); }
    else if (m[4]) { const k = t.indexOf(']('); link(parent, t.slice(1, k), t.slice(k + 2, -1)); }
    else if (m[5]) link(parent, t, t);
    else { const e = document.createElement('em'); mdInline(t.slice(1, -1), e); parent.append(e); }
    last = re.lastIndex;
  }
  if (last < text.length) parent.append(text.slice(last));
}
const indentOf = s => s.match(/^[ \t]*/)[0].replace(/\t/g, '    ').length;
const LI = /^([ \t]*)([-*+]|\d+[.)])\s+(.*)$/;
const isBlockStart = l => /^\s*(```|#{1,6}\s|>|([-*_])(\s*\2){2,}\s*$)/.test(l) || LI.test(l);
function mdList(lines, i, parent) { // returns next index
  const base = indentOf(lines[i]), ordered = /\d/.test(LI.exec(lines[i])[2]);
  const list = document.createElement(ordered ? 'ol' : 'ul'); parent.append(list);
  while (i < lines.length) {
    let m = LI.exec(lines[i]);
    if (!m) { // blank line: continue only when the list goes on
      let j = i; while (j < lines.length && !lines[j].trim()) j++;
      if (j > i && j < lines.length && LI.test(lines[j]) && indentOf(lines[j]) >= base) { i = j; continue; }
      break;
    }
    const ind = indentOf(lines[i]);
    if (ind < base) break;
    if (ind === base && /\d/.test(m[2]) !== ordered) break; // a different marker type starts a new list
    if (ind > base) { const prev = list.lastElementChild; i = mdList(lines, i, prev || list); continue; }
    const li = document.createElement('li'); let body = m[3];
    const task = /^\[([ xX])\]\s+(.*)$/.exec(body);
    if (task) { li.className = 'task'; const c = document.createElement('input'); c.type = 'checkbox'; c.disabled = true; c.checked = task[1] !== ' '; li.append(c, ' '); body = task[2]; }
    mdInline(body, li); list.append(li); i++;
  }
  return i;
}
function codeBlock(text, lang) { // fenced block: highlighted (given or detected language) with its own copy button
  const pre = document.createElement('pre'), code = document.createElement('code');
  code.append(...hlNodes(text, lang || HL.detect(text)));
  const b = el('button', { class: 'cp sm', textContent: 'Copy', type: 'button' });
  b.onclick = async () => { try { await navigator.clipboard.writeText(text); flashBtn(b); } catch { flashBtn(b, 'Copy failed'); } };
  pre.append(code, b); return pre;
}
function mdRender(src) {
  const lines = src.replace(/\r\n?/g, '\n').split('\n'), root = document.createElement('div'); root.className = 'md';
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    let fence = /^\s*```\s*([\w+#.-]*)/.exec(line);
    if (fence) {
      const buf = []; i++;
      while (i < lines.length && !/^\s*```/.test(lines[i])) buf.push(lines[i++]);
      i++; root.append(codeBlock(buf.join('\n'), HL.lang(fence[1]))); continue;
    }
    let m = /^(#{1,6})\s+(.*)$/.exec(line);
    if (m) { const h = document.createElement('h' + m[1].length); mdInline(m[2].replace(/\s+#+\s*$/, ''), h); root.append(h); i++; continue; }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) { root.append(document.createElement('hr')); i++; continue; }
    if (line.includes('|') && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(lines[i + 1])) {
      const cells = l => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());
      const tb = document.createElement('table'), head = document.createElement('tr');
      for (const c of cells(line)) { const th = document.createElement('th'); mdInline(c, th); head.append(th); }
      tb.append(head); i += 2;
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        const tr = document.createElement('tr');
        for (const c of cells(lines[i])) { const td = document.createElement('td'); mdInline(c, td); tr.append(td); }
        tb.append(tr); i++;
      }
      root.append(tb); continue;
    }
    if (/^\s*>/.test(line)) {
      const buf = []; while (i < lines.length && /^\s*>/.test(lines[i])) buf.push(lines[i++].replace(/^\s*>\s?/, ''));
      const bq = document.createElement('blockquote'); bq.append(mdRender(buf.join('\n'))); root.append(bq); continue;
    }
    if (LI.test(line)) { i = mdList(lines, i, root); continue; }
    const buf = []; // paragraph: single newlines are kept (white-space: pre-wrap), like a chat message
    while (i < lines.length && lines[i].trim() && (buf.length === 0 || !isBlockStart(lines[i]))) buf.push(lines[i++]);
    const p = document.createElement('p'); mdInline(buf.join('\n'), p); root.append(p);
  }
  return root;
}
const looksMarkdown = t => /^(#{1,6} \S|\s*[-*+] \S|\s*\d+[.)] \S|```|> \S|\|.+\|\s*$)/m.test(t) || /\*\*[^*\n]+\*\*|\[[^\]\n]+\]\(https?:[^)\s]+\)|`[^`\n]+`/.test(t);

// ---- dropped folders / files ----
function readEntries(reader) { return new Promise((res, rej) => reader.readEntries(res, rej)); }
async function walk(entry, prefix, out) {
  if (entry.isFile) { out.push({ path: prefix + entry.name, file: await new Promise((res, rej) => entry.file(res, rej)) }); return; }
  const r = entry.createReader();
  for (let batch = await readEntries(r); batch.length; batch = await readEntries(r)) // readEntries returns chunks
    for (const e of batch) await walk(e, prefix + entry.name + '/', out);
}
async function handleDrop(dt) {
  const entries = [...dt.items].map(i => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean); // must run before any await
  if (!entries.length) { for (const f of dt.files) await sendFile(f); return; }
  for (const e of entries) {
    if (e.isFile) { await sendFile(await new Promise((res, rej) => e.file(res, rej))); continue; }
    const files = []; await walk(e, '', files);
    await sendFolder(e.name, files);
  }
}
async function sendFolder(name, files) {
  if (!files.length) { setMsg('Folder is empty'); return; }
  setMsg('Zipping ' + name + '… (' + files.length + ' files)');
  try { await sendFile(new File([await makeZip(files)], name + '.zip', { type: 'application/zip' })); }
  catch (e) { setMsg(e.message); }
}

// ---- helpers ----
function showLogin() { me = null; $('recover').hidden = false; $('tNew').hidden = true; $('tVal').textContent = ''; clearInterval(timer); $('login').hidden = false; $('app').hidden = true; $('who').hidden = true; }
function showApp() {
  $('login').hidden = true; $('recover').hidden = true; $('app').hidden = false; $('who').hidden = false; $('whoName').textContent = me.user; $('users').hidden = !me.admin;
  refresh(); devicesBoot(); clearInterval(timer); timer = setInterval(() => { if (!document.hidden && !$('search').value.trim()) refresh(); }, 3000);
}
function fmtSize(n) { return n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB'; }
function fmtLeft(exp) {
  if (exp >= FOREVER) return 'kept';
  const s = exp - Math.floor(Date.now() / 1000);
  if (s <= 0) return 'expiring'; if (s < 3600) return Math.ceil(s / 60) + ' min left'; if (s < 86400) return Math.floor(s / 3600) + ' h left'; return Math.floor(s / 86400) + ' d left';
}
function dayLabel(ts) {
  const d = new Date(ts * 1000), t = new Date(), y = new Date(t - 864e5), same = (a, b) => a.toDateString() === b.toDateString();
  return same(d, t) ? 'Today' : same(d, y) ? 'Yesterday' : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: d.getFullYear() === t.getFullYear() ? undefined : 'numeric' });
}
const hhmm = ts => new Date(ts * 1000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
function setMsg(t) { $('msg').textContent = t || ''; }
function need() { // only for items sealed with a passphrase before device keys existed
  const p = $('pass').value;
  if (!p) { $('pass').hidden = false; $('more').open = true; $('pass').focus(); setMsg('This item uses a passphrase: enter it under Options'); return null; }
  return p;
}
const names = new Map(); // decrypted file names of device-sealed items
const mediaOf = it => { // picture/song/video info; device-sealed files know their name only after decryption
  const n = it.kind === 'file' ? (it.e2e ? names.get(it.id) : it.name) : '';
  return n ? MEDIA.info(n) : null;
};
const isImage = it => mediaOf(it)?.kind === 'image';
function el(tag, props = {}, ...kids) { const e = document.createElement(tag); for (const [k, v] of Object.entries(props)) k === 'class' ? e.className = v : e[k] = v; e.append(...kids); return e; }
function btn(label, fn, cls = '') { const b = el('button', { textContent: label, className: 'sm ' + cls }); b.onclick = fn; return b; }
function save(blob, name) { const a = el('a', { href: URL.createObjectURL(blob), download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); }
const mediaBlob = (data, name) => new Blob([data], { type: MEDIA.info(name)?.mime || 'application/octet-stream' });

// full-size view of a picture (GIFs keep animating); click anywhere or Esc closes it
function lightbox(src, alt) {
  const img = el('img', { src, alt }), box = el('div', { class: 'lightbox', role: 'dialog', title: 'Close' }, img);
  const close = () => { box.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = e => { if (e.key === 'Escape') close(); };
  box.onclick = close; document.addEventListener('keydown', onKey); document.body.append(box);
}
const zoomable = (src, alt) => { const i = el('img', { src, alt, loading: 'lazy', className: 'zoom', title: 'Open full size' }); i.onclick = () => lightbox(src, alt); return i; };
const loads = new Map(); // item id -> placeholder node shown while a picture/song/video is fetched and decrypted
const paint = () => new Promise(r => setTimeout(r, 30)); // let the label appear before a blocking step
function placeholder(kind) {
  const bar = el('progress', { max: 100, value: 0 }), text = el('span', { textContent: 'Loading…' });
  return { node: el('div', { class: 'loading' + (kind === 'audio' ? ' low' : '') }, text, bar), bar, text };
}
function dropPlayer(id) { const p = players.get(id); if (p) { p.node.pause?.(); URL.revokeObjectURL(p.url); players.delete(id); } }
async function openMedia(it, st) { // decrypts/downloads the item and shows it inline: picture, song or video
  const cap = Math.max(MEDIA.MAX, (me && me.maxFile) || 0); // the whole file is held in memory; the server's file limit is the ceiling
  if (it.size > cap) { setMsg('Too large to play in the browser (over ' + fmtSize(cap) + ') — download it'); return; }
  if (loads.has(it.id)) return;
  const ld = placeholder(mediaOf(it)?.kind);
  loads.set(it.id, ld); render();
  let got;
  try {
    got = await plain(it, async n => {
      const p = MEDIA.percent(n, it.size);
      ld.bar.value = p; ld.text.textContent = 'Loading ' + p + '%';
      if (p === 100 && it.e2e) { ld.bar.removeAttribute('value'); ld.text.textContent = 'Decrypting…'; }
    });
  } catch (e) { loads.delete(it.id); render(); throw e; }
  loads.delete(it.id);
  const { data, name } = got, m = MEDIA.info(name);
  if (!m) { render(); setMsg('Not a picture, song or video — download it'); return; }
  const url = URL.createObjectURL(mediaBlob(data, name));
  dropPlayer(it.id);
  if (it.burn) gone.set(it.id, it); // read once: keep showing it after the server has dropped it
  const node = m.kind === 'image' ? zoomable(url, name) : el(m.kind, { src: url, controls: true, preload: 'metadata', className: 'player' });
  if (m.kind === 'video') node.playsInline = true;
  node.onerror = () => setMsg(name + ': this browser cannot show this format — download it');
  players.set(it.id, { url, node });
  ui.set(it.id, { ...st, media: true }); if (it.burn) setTimeout(refresh, 300); render();
  if (m.kind !== 'image') node.play?.().catch(() => { /* autoplay refused: the controls are there */ });
}

async function fetchItem(it, onprog) {
  const r = await api('/api/items/' + encodeURIComponent(it.id));
  if (!r.ok) throw new Error(await errText(r));
  return onprog ? MEDIA.readAll(r, it.size, onprog) : r.arrayBuffer();
}
async function plain(it, onprog) { // -> {data, name} of the user-visible content
  const buf = await fetchItem(it, onprog);
  if (onprog) await paint();
  if (!it.e2e) return { data: new Uint8Array(buf), name: it.name };
  if (isDevEnv(new Uint8Array(buf))) {
    const o = await devOpen(new Uint8Array(buf), it);
    if (it.kind === 'file' && o.meta.name && !names.has(it.id)) { names.set(it.id, o.meta.name); scheduleRender(); } // large files learn their name when opened
    return { data: o.payload, name: it.kind === 'file' ? o.meta.name || 'file' : '' };
  }
  const p = need(); if (!p) throw new Error('no pass');
  try { const o = await open(p, buf); return it.kind === 'file' ? unpackFile(o) : { data: o, name: '' }; }
  catch (e) { throw new Error('decryption failed: wrong passphrase?'); }
}
async function fullText(it) { // raw text of a text item, cached when small; one-time items stay readable after the server drops them
  if (fulls.has(it.id)) return fulls.get(it.id);
  const t = dec.decode((await plain(it)).data);
  if (t.length <= FULL_CACHE_MAX || it.burn) fulls.set(it.id, t);
  if (it.burn) gone.set(it.id, it);
  return t;
}

// head + tail preview so the start AND the end of a long text are visible at a glance
const codeLang = t => HL.detect(t);
function makePreview(t) {
  const p = previewOf(t); p.lang = codeLang(t) || (looksMarkdown(t) ? 'md' : ''); return p;
}
function previewOf(t) {
  const cut = (s, n) => s.length > n ? s.slice(0, n) + '…' : s;
  const lines = t.replace(/\s+$/, '').split('\n');
  if (lines.length <= 5 && t.length <= 500) return { head: t.replace(/\s+$/, ''), tail: '', more: 0 };
  if (lines.length <= 5) return { head: t.slice(0, 320) + '…', tail: '…' + t.trimEnd().slice(-160), more: t.length - 480 };
  return { head: lines.slice(0, 3).map(l => cut(l, 200)).join('\n'), tail: lines.slice(-2).map(l => cut(l, 200)).join('\n'), more: lines.length - 5, lines: true };
}
async function loadPreviews(list) { // only what is on screen
  for (const it of list) {
    if (it.burn) continue;
    if (it.e2e) { await e2ePreview(it); continue; }
    try {
      if (it.kind === 'text' && !previews.has(it.id) && it.size <= PREVIEW_MAX) {
        const t = dec.decode(await fetchItem(it));
        previews.set(it.id, makePreview(t)); if (t.length <= FULL_CACHE_MAX) fulls.set(it.id, t); scheduleRender();
      } else if (isImage(it) && !thumbs.has(it.id) && it.size <= 8 << 20) {
        thumbs.set(it.id, URL.createObjectURL(mediaBlob(await fetchItem(it), it.name))); scheduleRender();
      }
    } catch { /* gone or logged out */ }
  }
}
let renderQueued = false;
function scheduleRender() { if (!renderQueued) { renderQueued = true; setTimeout(() => { renderQueued = false; render(); }, 50); } }
document.addEventListener('visibilitychange', () => { if (!document.hidden && me) refresh(); });

function matches(it) {
  const f = $('filter').value;
  return f === 'all' || (f === 'text' && it.kind === 'text') || (f === 'file' && it.kind === 'file') || (f === 'image' && (isImage(it) || (it.kind === 'file' && it.e2e && !names.has(it.id)))); // sealed files are looked at once to learn their type
}
function source() { // search results from the server (all history), else the full list; plus one-time items viewed in this tab
  const base = searchHits ?? items, ids = new Set(base.map(i => i.id));
  return [...[...gone.values()].filter(g => !ids.has(g.id) && searchHits === null).map(g => ({ ...g, _gone: true })), ...base].filter(matches);
}

function render() {
  const box = $('list'); box.replaceChildren();
  const all = source(), list = all.slice(0, shown);
  $('empty').hidden = all.length > 0;
  $('empty').textContent = searchHits !== null || $('filter').value !== 'all' ? 'Nothing found.' : 'Empty.';
  $('moreRow').hidden = all.length <= shown;
  $('moreInfo').textContent = `showing ${list.length} of ${all.length}`;
  let day = '';
  const gallery = $('filter').value === 'image'; // pictures only: a masonry wall instead of a dated feed
  box.classList.toggle('gallery', gallery);
  for (const it of list) {
    const d = dayLabel(it.created);
    if (!gallery && d !== day) { day = d; box.append(el('h2', { textContent: d })); }
    box.append(renderItem(it));
  }
}

function renderItem(it) {
  const st = ui.get(it.id) || {};
  const title = it.kind === 'text' ? 'Text' : (it.e2e ? (names.get(it.id) || 'file (name encrypted)') : it.name);
  const meta = [hhmm(it.created), fmtSize(it.size), it._gone ? 'read once · deleted from server' : fmtLeft(it.expires), it.burn && !it._gone ? '🔥 one-time' : ''].filter(Boolean).join(' · ');
  const li = el('li', { className: it._gone ? 'gone' : '' }, el('div', { class: 'top' }, el('span', { class: 'name', textContent: (it.e2e ? '🔒 ' : '') + title }), el('span', { class: 'meta', textContent: meta })));
  const acts = el('div', { class: 'acts' });
  if (it.kind === 'text') {
    const pv = previews.get(it.id);
    if (st.open && fulls.has(it.id)) { // expanded: rendered markdown or raw
      const t = fulls.get(it.id), cl = codeLang(t), md = st.md === true;
      const raw = el('pre', { class: 'raw' }); raw.append(...hlNodes(t, cl || (looksMarkdown(t) ? 'md' : '')));
      li.append(el('div', { class: 'full' }, md ? mdRender(t) : raw));
      acts.append(btn('Collapse', () => { ui.set(it.id, { ...st, open: false }); render(); }),
        btn(md ? 'Raw' : 'Markdown', () => { ui.set(it.id, { ...st, md: !md }); render(); }, md ? '' : 'on'));
    } else {
      if (pv) {
        const p = el('div', { class: 'prev' }, ...hlNodes(pv.head, pv.lang, true));
        if (pv.tail) p.append(el('div', { class: 'gap', textContent: `⋯ ${pv.more} more ${pv.lines ? 'lines' : 'chars'} ⋯` }), ...hlNodes(pv.tail, pv.lang, true));
        li.append(p);
      }
      acts.append(btn('Open', async () => {
        try { await fullText(it); ui.set(it.id, { ...st, open: true }); if (it.burn) setTimeout(refresh, 300); render(); } catch (e) { setMsg(e.message); }
      }));
    }
    const copied = (flashes.get(it.id) || 0) > Date.now();
    const cb = btn(copied ? '✓ Copied' : 'Copy', async () => {
      try {
        await navigator.clipboard.writeText(await fullText(it)); setMsg('');
        flashes.set(it.id, Date.now() + FLASH_MS); render(); setTimeout(render, FLASH_MS + 50); // survives re-renders in between
        if (it.burn) setTimeout(refresh, 300);
      } catch (e) { setMsg(e.message); }
    }, copied ? 'ok' : '');
    acts.append(cb);
  } else {
    const m = mediaOf(it), pl = st.media && players.get(it.id);
    const ld = loads.get(it.id);
    if (thumbs.has(it.id) && !pl) li.append(zoomable(thumbs.get(it.id), it.name));
    if (ld) li.append(ld.node);
    if (pl) {
      li.append(pl.node);
      acts.append(btn('Hide', () => { dropPlayer(it.id); ui.set(it.id, { ...st, media: false }); render(); }));
    } else if (!ld && ((m && !thumbs.has(it.id)) || it.e2e)) {
      acts.append(btn(m && m.kind !== 'image' ? '▶ Play' : 'Open', async () => { try { await openMedia(it, st); } catch (e) { setMsg(e.message); } }));
    }
    acts.append(btn('Download', async () => {
      try { const { data, name } = await plain(it); save(new Blob([data]), name); if (it.burn) setTimeout(refresh, 300); } catch (e) { setMsg(e.message); }
    }));
  }
  if (it._gone) acts.append(btn('Dismiss', () => { gone.delete(it.id); fulls.delete(it.id); dropPlayer(it.id); render(); }));
  else acts.append(btn('Delete', async () => { await api('/api/items/' + encodeURIComponent(it.id), { method: 'DELETE' }); refresh(); }, 'danger'));
  li.append(acts); return li;
}

async function refresh() {
  try {
    const [r, m] = await Promise.all([api('/api/items'), api('/api/me')]);
    if (r.ok) {
      items = await r.json();
      const ids = new Set(items.map(i => i.id));
      for (const [id, u] of thumbs) if (!ids.has(id)) { URL.revokeObjectURL(u); thumbs.delete(id); }
      for (const id of previews.keys()) if (!ids.has(id)) previews.delete(id);
      for (const id of fulls.keys()) if (!ids.has(id) && !gone.has(id)) fulls.delete(id);
      for (const id of ui.keys()) if (!ids.has(id) && !gone.has(id)) { ui.delete(id); dropPlayer(id); }
      const sig = items.map(i => i.id).join();
      if (sig !== lastSig) { lastSig = sig; render(); }
      loadPreviews(source().slice(0, shown));
    }
    if (m.ok) { me = await m.json(); $('quota').textContent = `${fmtSize(me.used)} of ${fmtSize(me.quota)} used · max file ${fmtSize(me.maxFile)}`; }
  } catch (e) { /* login redirect handled in api() */ }
}

let searchTimer = null;
function onSearch() {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(async () => {
    const q = $('search').value.trim(), seq = ++searchSeq;
    if (!q) { searchHits = null; shown = PAGE; render(); loadPreviews(source().slice(0, shown)); return; }
    try {
      const r = await api('/api/items?q=' + encodeURIComponent(q));
      if (seq !== searchSeq || !r.ok) return;
      searchHits = await r.json(); shown = PAGE; render(); loadPreviews(source().slice(0, shown));
    } catch { /* login redirect */ }
  }, 250);
}

// ---- sending ----
// A CDN in front may cap one request body (Cloudflare free: 100 MB), so big bodies go up in parts and are assembled by the server.
const PART_AT = 90 * 1024 * 1024, PART = 48 * 1024 * 1024;
// Progress under the composer. frac 0..1 = determinate bar, undefined = a step with no known length; no label hides it.
function stage(label, frac) {
  const bar = $('prog'), text = $('progText');
  bar.hidden = text.hidden = !label; text.textContent = label || '';
  if (frac === undefined) bar.removeAttribute('value'); else bar.value = frac;
}
const sending = frac => frac >= 1 ? stage('Saving…') : stage('Uploading ' + Math.floor(frac * 100) + '%', frac);
function xhrJson(method, url, body, onprog) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open(method, url); x.setRequestHeader('X-Paste', '1');
    if (onprog) x.upload.onprogress = e => onprog(e.loaded);
    x.onload = () => { let j = {}; try { j = JSON.parse(x.responseText || '{}'); } catch {} x.status === 200 ? resolve(j) : reject(Object.assign(new Error(j.error || 'error ' + x.status), { status: x.status })); };
    x.onerror = () => reject(Object.assign(new Error('network error'), { status: 0 }));
    x.send(body);
  });
}
async function uploadParts(query, body, size) {
  const { id } = await xhrJson('POST', '/api/uploads?' + query);
  try {
    let done = 0;
    for (let n = 0, off = 0; off < size; n++, off += PART) {
      const part = body.slice(off, Math.min(off + PART, size));
      for (let attempt = 0; ; attempt++) {
        try { await xhrJson('PUT', '/api/uploads/' + id + '/' + n, part, l => sending((done + l) / size)); break; }
        catch (e) { if (e.status !== 0 || attempt >= 2) throw e; } // only a dropped connection is retried; parts overwrite
      }
      done += part.size === undefined ? part.byteLength : part.size;
    }
    stage('Saving…');
    const it = await xhrJson('POST', '/api/uploads/' + id + '/complete');
    stage();
    return it;
  } catch (e) {
    stage();
    xhrJson('DELETE', '/api/uploads/' + id).catch(() => {});
    throw e;
  }
}
function upload(query, body, path = '/api/items') {
  const size = body.size !== undefined ? body.size : body.byteLength;
  if (path === '/api/items' && size > PART_AT) return uploadParts(query, body, size);
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open('POST', path + '?' + query); x.setRequestHeader('X-Paste', '1');
    x.upload.onprogress = e => { if (e.lengthComputable) sending(e.loaded / e.total); };
    x.onload = () => { stage(); x.status === 200 ? resolve(JSON.parse(x.responseText || '{}')) : reject(new Error(JSON.parse(x.responseText || '{}').error || 'error ' + x.status)); };
    x.onerror = () => { stage(); reject(new Error('network error')); };
    x.send(body);
  });
}
function baseQuery(kind, name, e2e) {
  const q = new URLSearchParams({ kind, ttl: $('ttl').value });
  if (name) q.set('name', name);
  if ($('burn').checked) q.set('burn', '1');
  if (e2e) q.set('e2e', '1');
  return q.toString();
}
async function sendText(value) {
  const t = typeof value === 'string' ? value : $('text').value; if (!t) return;
  setMsg('');
  if ($('asLink').checked) { if (await sendLink('text', '', 'text/plain', enc.encode(t)) && typeof value !== 'string') { $('text').value = ''; store.set('draft', ''); } return; }
  if ($('toUser').checked) { if (await sendToUser('text', '', 'text/plain', enc.encode(t)) && typeof value !== 'string') { $('text').value = ''; store.set('draft', ''); } return; }
  try {
    let body = enc.encode(t), e2e = false;
    if (!$('plainSave').checked) { body = await devSeal('text', '', 'text/plain', body); e2e = true; }
    await upload(baseQuery('text', '', e2e), body);
    if (typeof value !== 'string') { $('text').value = ''; store.set('draft', ''); }
    setMsg('Saved'); setTimeout(() => { if ($('msg').textContent === 'Saved') setMsg(''); }, 1500);
    refresh();
  } catch (e) { setMsg(e.message); if (e.nodevice && window.openSettings) window.openSettings('devices'); }
}
async function sendFile(f) {
  setMsg('');
  if ($('toUser').checked) { await sendToUser('file', f.name, f.type, f); return; }
  if ($('asLink').checked) {
    const max = me && me.maxFile ? me.maxFile - linkOverhead(f.size) : Infinity; // the server limits the sealed object
    if (f.size > max) { setMsg(f.name + ': links support files up to ' + fmtSize(max)); return; }
    await sendLink('file', f.name, f.type, f); return;
  }
  try {
    let body = f, name = f.name, e2e = false;
    if (!$('plainSave').checked) {
      if (f.size > E2E_MAX) { setMsg('Browser encryption supports files up to ' + fmtSize(E2E_MAX) + '; use Options > store without encryption'); return; }
      stage('Encrypting ' + f.name + '…'); await paint();
      body = await devSeal('file', f.name, f.type, new Uint8Array(await f.arrayBuffer())); name = 'encrypted.bin'; e2e = true;
    }
    await upload(baseQuery('file', name, e2e), body); setMsg(''); refresh();
  } catch (e) { stage(); setMsg(f.name + ': ' + e.message); if (e.nodevice && window.openSettings) window.openSettings('devices'); }
}

// ---- API / MCP tokens (browser session only) ----
async function loadTokens() {
  try {
    const r = await api('/api/tokens'); if (!r.ok) return;
    const ts = await r.json(), ul = $('tList'); ul.replaceChildren();
    for (const t of ts) {
      const used = t.lastUsed ? 'used ' + new Date(t.lastUsed * 1000).toLocaleDateString('en-GB') : 'never used';
      ul.append(el('li', {},
        el('span', {}, el('b', { textContent: t.label }), ' ', el('span', { class: 'tmeta', textContent: (t.readOnly ? 'read-only' : 'read+write') + ' · ' + used })),
        btn('Revoke', async () => {
          if (!confirm('Revoke token "' + t.label + '"? Clients using it stop working.')) return;
          await api('/api/tokens/' + encodeURIComponent(t.label), { method: 'DELETE' }); loadTokens();
        }, 'danger')));
    }
  } catch { /* login redirect handled in api() */ }
}
async function copy(text, b) {
  try { await navigator.clipboard.writeText(text); flashBtn(b); }
  catch { $('tErr').textContent = 'Copy failed: select the token and copy it manually'; }
}
async function loadSessions() {
  try {
    const r = await api('/api/sessions'); if (!r.ok) return;
    const ss = await r.json(), ul = $('sList'); ul.replaceChildren();
    const when = ts => new Date(ts * 1000).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    for (const s of ss) {
      ul.append(el('li', {},
        el('span', {}, el('b', { textContent: s.current ? 'This browser' : 'Another browser' }), ' ',
          el('span', { class: 'tmeta', textContent: 'signed in ' + when(s.created) + ' · last active ' + when(s.lastSeen) })),
        btn(s.current ? 'Log out' : 'Revoke', async () => {
          $('sErr').textContent = '';
          const d = await api('/api/sessions/' + encodeURIComponent(s.id), { method: 'DELETE' });
          if (!d.ok) { $('sErr').textContent = await errText(d); return; }
          if (s.current) showLogin(); else loadSessions();
        }, 'danger')));
    }
    $('sOthers').hidden = ss.length < 2;
  } catch { /* login redirect handled in api() */ }
}
$('sessions').addEventListener('toggle', () => { if ($('sessions').open) loadSessions(); });

// Single sign-on: shown only when the server has an OIDC provider configured.
const OIDC_MSG = { linked: 'Identity linked: you can now sign in with it.', unlinked: 'This identity is not linked to any account. Log in with your password and link it under Single sign-on.',
  taken: 'This identity is already linked to another account.', denied: 'Sign-in was refused or cancelled.', expired: 'The sign-in took too long or was started in another browser. Try again.',
  unavailable: 'The identity provider cannot be reached right now.', busy: 'Too many attempts, try again later.', error: 'Sign-in failed. Try again.' };
async function loadOIDC() {
  try {
    const r = await api('/api/oidc/links'); if (!r.ok) return;
    const ul = $('oList'); ul.replaceChildren();
    for (const l of await r.json()) {
      ul.append(el('li', {}, el('span', {}, el('b', { textContent: l.email || 'identity' }), ' ', el('span', { class: 'tmeta', textContent: l.issuer })),
        btn('Unlink', async () => {
          const d = await api('/api/oidc/links/' + encodeURIComponent(l.id), { method: 'DELETE' });
          $('oErr').textContent = d.ok ? '' : await errText(d); loadOIDC();
        }, 'danger')));
    }
  } catch { /* login redirect handled in api() */ }
}
$('oidc').addEventListener('toggle', () => { if ($('oidc').open) loadOIDC(); });
$('oLink').onclick = async () => {
  const r = await api('/api/oidc/link', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: $('oCode').value.replace(/\s+/g, '') }) });
  $('oCode').value = '';
  if (!r.ok) { $('oErr').textContent = await errText(r); return; }
  location.href = (await r.json()).url;
};
// Passkeys (WebAuthn): the server sends options with binary fields as base64url; the browser API wants buffers.
const { pkOpts, credJSON } = window.PasteWA;
const pkCancelled = e => e && (e.name === 'NotAllowedError' || e.name === 'AbortError');
const jpost = (path, body) => fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'X-Paste': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
$('pkBtn').onclick = async () => {
  $('lErr').textContent = '';
  try {
    const b = await jpost('/api/passkeys/login/begin', {});
    if (!b.ok) { $('lErr').textContent = await errText(b); return; }
    const { ceremony, publicKey } = await b.json();
    const cred = await navigator.credentials.get({ publicKey: pkOpts(publicKey) });
    const f = await jpost('/api/passkeys/login/finish', { ceremony, credential: credJSON(cred) });
    if (!f.ok) { $('lErr').textContent = await errText(f); return; }
    await boot();
  } catch (e) { if (!pkCancelled(e)) $('lErr').textContent = 'Passkey sign-in failed.'; }
};
async function loadPasskeys() {
  try {
    const r = await api('/api/passkeys'); if (!r.ok) return;
    const ul = $('pkList'); ul.replaceChildren();
    const when = ts => ts ? new Date(ts * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : 'never';
    for (const p of await r.json()) {
      ul.append(el('li', {}, el('span', {}, el('b', { textContent: p.name }), ' ', el('span', { class: 'tmeta', textContent: 'added ' + when(p.created) + ' · last used ' + when(p.lastUsed) })),
        btn('Remove', async () => {
          if (!confirm('Remove passkey "' + p.name + '"?')) return;
          const d = await api('/api/passkeys/' + encodeURIComponent(p.id), { method: 'DELETE' });
          $('pkErr').textContent = d.ok ? '' : await errText(d); loadPasskeys();
        }, 'danger')));
    }
  } catch { /* login redirect handled in api() */ }
}
$('passkeys').addEventListener('toggle', () => { if ($('passkeys').open) loadPasskeys(); });
$('pkAdd').onclick = async () => {
  $('pkErr').textContent = '';
  try {
    const b = await api('/api/passkeys/register/begin', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: $('pkCode').value.replace(/\s+/g, '') }) });
    $('pkCode').value = '';
    if (!b.ok) { $('pkErr').textContent = await errText(b); return; }
    const { ceremony, publicKey } = await b.json();
    const cred = await navigator.credentials.create({ publicKey: pkOpts(publicKey) });
    const f = await api('/api/passkeys/register/finish', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ceremony, name: $('pkName').value, credential: credJSON(cred) }) });
    if (!f.ok) { $('pkErr').textContent = await errText(f); return; }
    $('pkName').value = ''; loadPasskeys();
  } catch (e) { $('pkErr').textContent = pkCancelled(e) ? 'Cancelled.' : (e && e.name === 'InvalidStateError' ? 'This device already has a passkey here.' : 'Could not create the passkey.'); }
};

async function oidcSetup() {
  const res = new URLSearchParams(location.search).get('oidc');
  if (res) { history.replaceState(null, '', '/'); $('lErr').textContent = res === 'linked' ? '' : (OIDC_MSG[res] || OIDC_MSG.error); if (res === 'linked') { $('oidc').hidden = false; $('oErr').textContent = OIDC_MSG.linked; setTimeout(() => window.openSettings && window.openSettings('oidc')); } }
  try {
    const o = await (await fetch('/api/auth-options', { credentials: 'same-origin' })).json();
    if (o.passkeys && window.PublicKeyCredential) { $('pkLogin').hidden = false; $('passkeys').hidden = false; }
    if (o.oidc) { $('ssoBtn').textContent = 'Sign in with ' + o.oidc; $('sso').hidden = false; $('oidc').hidden = false; }
  } catch { /* SSO button stays hidden */ }
}
$('sOthers').onclick = async () => {
  if (!confirm('Sign out every other browser?')) return;
  const r = await api('/api/sessions/revoke-others', { method: 'POST' });
  $('sErr').textContent = r.ok ? '' : await errText(r); loadSessions();
};
$('tokens').addEventListener('toggle', () => { if ($('tokens').open) loadTokens(); });
$('tCreate').onclick = async () => {
  $('tErr').textContent = '';
  const r = await api('/api/tokens', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ label: $('tLabel').value.trim(), readOnly: $('tRo').checked, code: $('tCode').value.replace(/\s+/g, '') }) });
  $('tCode').value = '';
  if (!r.ok) { $('tErr').textContent = await errText(r); return; }
  const t = await r.json();
  $('tVal').textContent = t.token; $('tNew').hidden = false; $('tLabel').value = '';
  $('tCopy').onclick = ev => copy(t.token, ev.target);
  $('tCopyMcp').onclick = ev => copy(`claude mcp add --transport http paste ${location.origin}/mcp --header "Authorization: Bearer ${t.token}"`, ev.target);
  loadTokens();
};

// ---- public links: encrypted here with the WASM core, key only in the URL fragment ----
const LINK_SLICE = 4 * 1024 * 1024; // files are read and encrypted in slices of this size
// sealed size - plain size: 16-byte tag per 64 KiB chunk, plus header, MAC and metadata (generous bound)
const linkOverhead = n => Math.ceil(n / 65536 + 1) * 16 + 70 * 1024;
let wasmCore;
function core() { return wasmCore ??= import('/wasm/paste_wasm.js').then(async m => { await m.default(); return m; }); }
const b64url = u8 => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
// src: Uint8Array (text) or File/Blob (encrypted slice by slice, never read into memory whole)
async function sealLink(m, meta, src, pw) {
  if (!(src instanceof Blob)) { const s = m.link_encrypt(meta, src, pw); return { key: s.key, env: s.envelope }; }
  const s = new m.LinkStreamSealer(meta, pw), sink = new MEDIA.Sink();
  try {
    sink.add(s.prefix);
    for (let off = 0; off < src.size; off += LINK_SLICE) {
      sink.add(s.push(new Uint8Array(await src.slice(off, off + LINK_SLICE).arrayBuffer())));
      if (src.size > LINK_SLICE) setMsg('Encrypting… ' + Math.floor(Math.min(off + LINK_SLICE, src.size) * 100 / src.size) + '%');
    }
    sink.add(s.finish());
    return { key: s.key, env: sink.result('application/octet-stream') };
  } finally { s.free(); }
}
async function sendLink(kind, name, type, src) {
  const pw = $('lnkPass').value;
  if (pw && pw.length < 12) { setMsg('The link password must be at least 12 characters'); return false; }
  try {
    setMsg('Encrypting…');
    const m = await core();
    const size = src instanceof Blob ? src.size : src.length;
    const meta = enc.encode(JSON.stringify({ v: 1, kind, name, type, size }));
    const { key, env } = await sealLink(m, meta, src, pw || undefined);
    const q = new URLSearchParams({ ttl: $('lnkTtl').value, max_reads: $('lnkReads').value });
    const res = await upload(q.toString(), env, '/api/shares');
    const url = location.origin + res.path + '#k=' + b64url(key);
    key.fill(0);
    $('linkVal').textContent = url; $('linkOut').hidden = false;
    $('linkCopy').onclick = async ev => { try { await navigator.clipboard.writeText(url); flashBtn(ev.target); } catch { setMsg('Copy failed: select the link and copy it manually'); } };
    $('lnkPass').value = ''; setMsg('');
    return true;
  } catch (e) { setMsg((name ? name + ': ' : '') + e.message); return false; }
}
async function loadLinks() {
  try {
    const r = await api('/api/shares'); if (!r.ok) return;
    const ls = await r.json(), ul = $('lList'); ul.replaceChildren();
    const when = ts => new Date(ts * 1000).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    if (!ls.length) ul.append(el('li', {}, el('span', { class: 'tmeta', textContent: 'No active links.' })));
    for (const s of ls) {
      ul.append(el('li', {},
        el('span', {}, el('b', { textContent: 'Created ' + when(s.created) }), ' ',
          el('span', { class: 'tmeta', textContent: 'expires ' + when(s.expires) + ' · opened ' + s.reads + (s.maxReads ? ' of ' + s.maxReads : '') + ' times' })),
        btn('Revoke', async () => {
          if (!confirm('Revoke this link? It stops working immediately.')) return;
          $('lkErr').textContent = '';
          const d = await api('/api/shares/' + encodeURIComponent(s.id), { method: 'DELETE' });
          if (!d.ok) $('lkErr').textContent = await errText(d);
          loadLinks(); refresh();
        }, 'danger')));
    }
  } catch { /* login redirect handled in api() */ }
}
$('links').addEventListener('toggle', () => { if ($('links').open) loadLinks(); });
$('asLink').onchange = () => { $('lnkOpts').hidden = !$('asLink').checked; if (!$('asLink').checked) $('linkOut').hidden = true; };

// ---- change password (browser session only) ----
$('pSave').onclick = async () => {
  $('pErr').textContent = '';
  const r = await api('/api/password', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ current: $('pCur').value, new: $('pNew').value, code: $('pCode').value.replace(/\s+/g, '') }) });
  $('pCode').value = '';
  if (!r.ok) { $('pErr').textContent = await errText(r); return; }
  $('pCur').value = ''; $('pNew').value = '';
  flashBtn($('pSave'), '✓ Changed');
};

// ---- export (browser session): encrypted ZIP, passphrase generated by the server and shown once ----
$('xGo').onclick = async () => {
  $('xErr').textContent = ''; $('xNew').hidden = true;
  const r = await api('/api/export', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: $('xCode').value.trim() }) }).catch(() => null);
  $('xCode').value = '';
  if (!r) return;
  if (!r.ok) { $('xErr').textContent = await errText(r); return; }
  const pass = r.headers.get('X-Paste-Passphrase');
  let blob;
  try { blob = await r.blob(); } catch { $('xErr').textContent = 'The export was interrupted. Try again.'; return; }
  const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: 'paste-export.zip' });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  $('xPass').textContent = pass; $('xNew').hidden = false;
  $('xCopy').onclick = ev => navigator.clipboard.writeText(pass).then(() => flashBtn(ev.target), () => { $('xErr').textContent = 'Copy failed: select the passphrase and copy it manually'; });
};


// Local build: nothing but the usual item reads leaves the browser; the passphrase is generated here.
function genPassphrase() {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', b = crypto.getRandomValues(new Uint8Array(20)); // 32 divides 256: no bias
  return [...b].map(x => A[x & 31]).join('').match(/.{5}/g).join('-');
}
$('xLocal').onclick = async () => {
  $('xErr').textContent = ''; $('xNew').hidden = true; $('xLocal').disabled = true;
  try {
    const m = await core(), files = [], man = [], used = new Set(); let skipped = 0, kept = 0;
    for (const it of items.filter(i => !i.burn)) {
      let data, name = it.name, enc1 = false;
      try { ({ data, name } = await plain(it)); }
      catch { if (!it.e2e) throw new Error('could not read an item'); data = new Uint8Array(await fetchItem(it)); name = (it.name || 'item') + '.e2e'; kept++; enc1 = true; setMsg(''); }
      let p = it.id.slice(0, 8) + '-' + (cleanFileName(name) || (it.kind === 'text' ? 'text.txt' : 'file'));
      while (used.has(p)) p = 'x' + p;
      used.add(p);
      files.push({ path: 'items/' + p, file: new Blob([data]) });
      man.push({ id: it.id, path: 'items/' + p, kind: it.kind, size: data.length, created: it.created, expires: it.expires, e2e: it.e2e, kept_encrypted: enc1 });
    }
    skipped = items.filter(i => i.burn).length;
    files.push({ path: 'manifest.json', file: new Blob([JSON.stringify({ version: 1, items: man }, null, 1)]) });
    const zip = new Uint8Array(await (await makeZip(files)).arrayBuffer());
    const pass = genPassphrase();
    await new Promise(r => setTimeout(r, 30)); // let the status paint: Argon2id takes a moment
    const out = m.archive_seal(pass, zip);
    save(new Blob([out], { type: 'application/octet-stream' }), 'paste-export.paste');
    $('xPass').textContent = pass; $('xNew').hidden = false;
    $('xCopy').onclick = ev => navigator.clipboard.writeText(pass).then(() => flashBtn(ev.target), () => { $('xErr').textContent = 'Copy failed: select the passphrase and copy it manually'; });
    if (skipped || kept) $('xErr').textContent = (skipped ? skipped + ' delete-after-reading item(s) skipped. ' : '') + (kept ? kept + ' E2E item(s) kept encrypted (no passphrase entered).' : '');
  } catch (e) { $('xErr').textContent = e.message; }
  $('xLocal').disabled = false;
};
const cleanFileName = s => String(s || '').replace(/[\\/:]/g, '_').replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 120).trim();

// ---- recovery codes (browser session) and account recovery (login screen) ----
function showCodesLeft() { $('cLeft').textContent = me && me.recoveryCodes != null ? me.recoveryCodes + ' unused codes left.' : ''; }
$('codes').addEventListener('toggle', () => { if ($('codes').open) showCodesLeft(); });
$('cMake').onclick = async () => {
  $('cErr').textContent = '';
  const r = await api('/api/recovery-codes', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: $('cPass').value, code: $('cCode').value.replace(/\s+/g, '') }) });
  $('cCode').value = '';
  if (!r.ok) { $('cErr').textContent = await errText(r); return; }
  const { codes } = await r.json();
  $('cPass').value = ''; $('cList').textContent = codes.join('\n'); $('cNew').hidden = false;
  $('cCopy').onclick = ev => navigator.clipboard.writeText(codes.join('\n')).then(() => flashBtn(ev.target), () => { $('cErr').textContent = 'Copy failed: select the codes and copy them manually'; });
  if (me) me.recoveryCodes = codes.length; showCodesLeft();
};
$('recForm').onsubmit = async ev => {
  ev.preventDefault();
  $('rErr').textContent = ''; $('rOk').textContent = '';
  const r = await fetch('/api/recover', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Paste': '1' },
    body: JSON.stringify({ user: $('rUser').value.trim(), code: $('rCode').value.trim(), second: $('rSecond').value.trim(), new_password: $('rNew').value }) });
  $('rSecond').value = '';
  if (!r.ok) { $('rErr').textContent = await errText(r); return; }
  const { remaining } = await r.json();
  $('rCode').value = ''; $('rNew').value = '';
  $('rOk').textContent = 'Password changed. Log in with your new password and authenticator code. Recovery codes left: ' + remaining + '.';
};

// ---- wiring ----
$('login').onsubmit = async ev => {
  ev.preventDefault(); $('lErr').textContent = '';
  const r = await fetch('/api/login', { method: 'POST', credentials: 'same-origin', headers: { 'X-Paste': '1', 'Content-Type': 'application/json' },
    body: JSON.stringify({ user: $('lUser').value, password: $('lPass').value, code: $('lCode').value }) });
  if (!r.ok) { $('lErr').textContent = await errText(r); $('lCode').value = ''; return; }
  $('lPass').value = ''; $('lCode').value = ''; await boot();
};
$('logout').onclick = async () => { await api('/api/logout', { method: 'POST' }).catch(() => {}); $('pass').value = ''; try { sessionStorage.removeItem('paste.pass'); } catch {} showLogin(); };
$('sendText').onclick = () => sendText();
$('text').addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); sendText(); } });
$('text').addEventListener('input', () => store.set('draft', $('text').value));
$('plainSave').onchange = () => store.set('plain', $('plainSave').checked ? '1' : '0');
$('burn').onchange = () => store.set('burn', $('burn').checked ? '1' : '0');
$('ttl').onchange = () => store.set('ttl', $('ttl').value);
$('filter').onchange = () => { store.set('filter', $('filter').value); shown = PAGE; render(); loadPreviews(source().slice(0, shown)); };
$('pass').addEventListener('input', () => { try { sessionStorage.setItem('paste.pass', $('pass').value); } catch {} }); // tab-lifetime only
$('search').oninput = onSearch;
$('more').onclick = () => { shown += PAGE; render(); loadPreviews(source().slice(0, shown)); };
$('file').onchange = async e => { const fs = [...e.target.files]; e.target.value = ''; for (const f of fs) await sendFile(f); };
$('dir').onchange = async e => {
  const fs = [...e.target.files]; e.target.value = ''; if (!fs.length) return;
  await sendFolder(fs[0].webkitRelativePath.split('/')[0], fs.map(f => ({ path: f.webkitRelativePath, file: f })));
};
const drop = $('drop');
['dragenter', 'dragover'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', e => handleDrop(e.dataTransfer));
// Ctrl+V anywhere saves immediately: files/images are uploaded, plain text becomes a text item.
document.addEventListener('paste', e => {
  if ($('app').hidden || !e.clipboardData) return;
  const tgt = e.target;
  if (tgt && (tgt.id === 'search' || tgt.id === 'pass')) return;
  const fs = [...e.clipboardData.files];
  if (fs.length) {
    e.preventDefault();
    fs.forEach(async f => { const ext = (f.type.split('/')[1] || 'png').replace('jpeg', 'jpg'); await sendFile(f.name && f.name !== 'image.png' ? f : new File([f], 'screenshot-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.' + ext, { type: f.type })); });
    return;
  }
  const t = e.clipboardData.getData('text/plain');
  if (t) { e.preventDefault(); sendText(t); }
});

// restore what the user had before the reload
$('text').value = store.get('draft', '');
$('ttl').value = store.get('ttl', '0'); if (!$('ttl').value) $('ttl').value = '0';
$('burn').checked = store.get('burn', '0') === '1';
$('plainSave').checked = store.get('plain', '0') === '1';
try { $('pass').value = sessionStorage.getItem('paste.pass') || ''; } catch {}
$('filter').value = store.get('filter', 'all');

async function boot() {
  oidcSetup();
  const r = await fetch('/api/me', { credentials: 'same-origin' });
  if (r.ok) { me = await r.json(); showApp(); } else showLogin();
}
boot();

// PWA: the worker caches only the static shell; a new release swaps caches and reloads once.
if ('serviceWorker' in navigator) {
  const had = !!navigator.serviceWorker.controller;
  navigator.serviceWorker.register('/sw.js').catch(() => {});
  navigator.serviceWorker.addEventListener('controllerchange', () => { if (had) location.reload(); });
}
