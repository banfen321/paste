// Viewer for a public link: streams the opaque envelope and decrypts it here with the key from the URL fragment.
// Bytes are decrypted as they arrive and collected in a Blob (PasteMedia.Sink), so a large file is never held in the
// JS heap as one array. Everything read before the header MAC and metadata check out is kept, so a wrong password
// can be retried without downloading again.
import init, { LinkStreamOpener, link_needs_password } from '/wasm/paste_wasm.js';

const $ = id => document.getElementById(id);
const say = (t, err) => { const s = $('status'); s.textContent = t; s.className = err ? 'err' : 'muted'; s.hidden = !t; };
const M = window.PasteMedia;

function b64urlDecode(s) {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/')), out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}
// A file name from the sender is untrusted text: keep the last path component, drop control characters.
function safeName(n) { return String(n || 'download').split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 120) || 'download'; }
function fmtSize(n) { return n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB'; }
const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
const msgOf = e => String(e && e.message || e);

let key, reader, total = 0, got = 0, head = new Uint8Array(0);

async function show(metaBytes, sink) {
  let meta = {};
  try { meta = JSON.parse(new TextDecoder().decode(metaBytes)); } catch { /* treat as a plain file */ }
  $('pwForm').hidden = true; say(''); $('result').hidden = false;
  if (meta.kind === 'text') {
    const text = await sink.result().text();
    $('what').textContent = 'Shared text';
    $('text').textContent = text; $('text').hidden = false;
    $('copy').hidden = false;
    $('copy').onclick = async ev => { try { await navigator.clipboard.writeText(text); ev.target.textContent = '✓ Copied'; } catch { ev.target.textContent = 'Copy failed'; } };
    return;
  }
  const name = safeName(meta.name), blob = sink.result();
  $('what').textContent = 'Shared file: ' + name + ' (' + fmtSize(blob.size) + ')';
  // Pictures, songs and videos are shown inline, typed from the name by media.js (never SVG or anything
  // document-like): <img>/<audio>/<video> only decode them, nothing in them can run as a page.
  const m = M.info(name, true);
  if (m && M.playable(name, blob.size, true)) {
    const url = URL.createObjectURL(blob.slice(0, blob.size, m.mime));
    const node = document.createElement(m.kind === 'image' ? 'img' : m.kind);
    node.src = url;
    if (m.kind === 'image') node.alt = name; else { node.controls = true; node.preload = 'metadata'; }
    if (m.kind === 'video') node.playsInline = true;
    node.onerror = () => { $('media').hidden = true; URL.revokeObjectURL(url); }; // a format this browser cannot decode: download only
    $('media').replaceChildren(node); $('media').hidden = false;
  }
  $('download').hidden = false;
  $('download').onclick = () => {
    // The download itself is always an opaque type: the browser must never open it as a page.
    const url = URL.createObjectURL(blob.slice(0, blob.size, 'application/octet-stream'));
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10000);
  };
}

// Decrypts the whole object while it downloads. A wrong password keeps `head`, so the form can simply try again.
async function run(password) {
  let op;
  try { op = new LinkStreamOpener(key, password); } catch { say('This link is incomplete: the key after # is wrong.', true); return; }
  const sink = new M.Sink();
  try {
    sink.add(op.feed(head));
    for (;;) {
      const authed = op.meta() !== undefined;
      if (authed) head = new Uint8Array(0); // header and metadata checked: nothing to keep for a retry
      const { done, value } = await reader.read();
      if (done) break;
      got += value.length;
      if (!authed) head = concat(head, value);
      sink.add(op.feed(value));
      if (total > 4 << 20) say('Decrypting… ' + Math.min(100, Math.floor(got * 100 / total)) + '%');
    }
    const meta = op.meta(); // read before finish(): finishing consumes the opener
    sink.add(op.finish());
    await show(meta, sink);
  } catch (e) {
    const m = msgOf(e);
    if (password !== undefined && /authentication failed/.test(m) && head.length) {
      say('Wrong password.', true); $('pwForm').hidden = false; $('pw').focus(); return;
    }
    say(/authentication failed/.test(m) ? 'The key in this link is wrong, or the file was changed.'
      : /truncated/.test(m) ? 'The download was cut short. The link may now be used up; ask for a new one.'
      : 'This is not a valid paste link.', true);
  } finally {
    try { op.free(); } catch { /* finish() already consumed it */ }
  }
}

async function main() {
  const m = /^#k=([A-Za-z0-9_-]{43})$/.exec(location.hash);
  if (!m) { say('This link is incomplete: the key after # is missing.', true); return; }
  key = b64urlDecode(m[1]);
  const id = location.pathname.split('/').pop();
  let r;
  try { r = await fetch('/api/s/' + encodeURIComponent(id), { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' }); }
  catch { say('Network error. Check your connection and reload.', true); return; }
  if (r.status === 429) { say('Too many requests. Try again later.', true); return; }
  if (!r.ok) { say('This link does not exist, has expired, or has been opened the maximum number of times.', true); return; }
  total = Number(r.headers.get('Content-Length')) || 0;
  reader = r.body.getReader();
  await init();
  let need = -1;
  while (need === -1) { // read just enough of the start to know whether a password is needed
    const { done, value } = await reader.read();
    if (done) break;
    got += value.length; head = concat(head, value); need = link_needs_password(head);
  }
  if (need === -1) { say('This is not a valid paste link.', true); return; }
  if (need === 1) { say(''); $('pwForm').hidden = false; $('pw').focus(); return; }
  run(undefined);
}

$('pwForm').onsubmit = ev => {
  ev.preventDefault();
  const p = $('pw').value; $('pw').value = '';
  say('Checking…'); $('pwForm').hidden = true;
  // Argon2id takes a moment; let the status paint first.
  setTimeout(() => run(p), 30);
};

main();
