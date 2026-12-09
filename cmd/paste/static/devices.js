'use strict';
// Devices, sending to users and the inbox (docs/PROTOCOL.md 7a). Loaded after app.js and uses its helpers.
// The device secret never leaves this browser: it is kept in IndexedDB encrypted under a non-extractable WebCrypto key.
const DV = window.PasteDev;

const idb = (() => {
  let p;
  const db = () => p ??= new Promise((res, rej) => {
    const r = indexedDB.open('paste-devices', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
  const tx = async (mode, f) => {
    const d = await db();
    return new Promise((res, rej) => {
      const t = d.transaction('kv', mode), q = f(t.objectStore('kv'));
      t.oncomplete = () => res(q && q.result); t.onerror = () => rej(t.error);
    });
  };
  return { get: k => tx('readonly', s => s.get(k)), set: (k, v) => tx('readwrite', s => s.put(v, k)), del: k => tx('readwrite', s => s.delete(k)) };
})();

const devKey = () => 'dev:' + me.user, pinKey = name => 'pin:' + me.user + ':' + name;

async function saveDevice(secret, extra) {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, secret);
  secret.fill(0);
  await idb.set(devKey(), Object.assign({ key, iv, ct }, extra));
}
async function withSecret(rec, f) {
  const s = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, rec.key, rec.ct));
  try { return await f(s); } finally { s.fill(0); }
}

// trusted fetches the account's manifest versions after the pinned one, verifies them here and pins the result.
async function trusted(name) {
  const m = await core(), pin = await idb.get(pinKey(name));
  const r = await api('/api/v2/manifest/' + encodeURIComponent(name) + '?since=' + (pin ? pin.counter : 0));
  if (!r.ok) throw new Error(r.status === 404 ? 'no such user: ' + name : await errText(r));
  const j = await r.json();
  let res;
  try { res = DV.verifyChain(m, j.name, pin, j.chain); } catch { throw new Error('the server returned a device list for ' + j.name + ' that does not verify; refusing to use it'); }
  if (!res.body) return { name: j.name, view: null };
  const view = res.view || m.manifest_open(res.body);
  let p = pin;
  if (res.changed) {
    p = { body: res.body, counter: view.counter, verified: res.reset ? false : !!pin?.verified };
    await idb.set(pinKey(j.name), p);
  }
  return { name: j.name, view, body: res.body, reset: res.reset, verified: !!p.verified };
}

async function safetyWith(them) {
  const m = await core(), mine = await trusted(me.user);
  return mine.body && them.body ? m.safety_number(mine.body, them.body) : '';
}

const dvMsg = t => { $('dvErr').textContent = t || ''; };
const when = ts => new Date(ts * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
const field = (ph, attrs = {}) => el('input', Object.assign({ placeholder: ph, autocomplete: 'off' }, attrs));
const codeField = () => field('Authenticator code', { inputmode: 'numeric', maxLength: 7, autocomplete: 'one-time-code' });
const defaultLabel = () => (navigator.userAgentData?.platform || navigator.platform || 'browser').slice(0, 30) + ' browser';

async function putManifest(sm, code, recovery) {
  const r = await api('/api/v2/manifest', { method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: DV.b64u.enc(sm.body), sig: DV.b64u.enc(sm.sig), code: code || '', recovery: recovery || '' }) });
  if (!r.ok) throw new Error(await errText(r));
}

let dvPoll = null;
async function loadDevices() {
  clearTimeout(dvPoll);
  const box = $('dvBody');
  try {
    const m = await core(), local = await idb.get(devKey()), own = await trusted(me.user);
    const state = DV.deviceState(local, own.view);
    box.replaceChildren();
    $('inbox').hidden = state !== 'active';
    if (state === 'setup' || state === 'add' || state === 'stale') {
      const label = field('This device (e.g. Laptop Firefox)', { maxLength: 60, value: defaultLabel() });
      if (state === 'stale') box.append(el('p', { class: 'err', textContent: 'The key stored in this browser is not in your device list any more.' }));
      if (state === 'setup') {
        const code = codeField();
        box.append(el('p', { class: 'muted', textContent: 'Set up this browser as your first device. Its keys stay here; other users can then send you end-to-end encrypted, signed items.' }),
          el('div', { class: 'row' }, label, code, btn('Set up this device', async () => {
            dvMsg('');
            try {
              const secret = m.device_new(), pub = m.device_public(secret);
              const sm = m.manifest_genesis(secret, me.user, label.value.trim() || 'device', Date.now() / 1000);
              await putManifest(sm, code.value.replace(/\s/g, ''));
              await saveDevice(secret, { keyId: DV.hex(pub.key_id), state: 'active' });
              loadDevices();
            } catch (e) { dvMsg(e.message); }
          })));
      } else {
        box.append(el('p', { class: 'muted', textContent: 'Add this browser to your devices: another of your devices approves it after you compare a code.' }),
          el('div', { class: 'row' }, label, btn('Add this browser', async () => {
            dvMsg('');
            try {
              const secret = m.device_new(), pub = m.device_public(secret);
              const r = await api('/api/v2/devices/requests', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ kem_pk: DV.b64u.enc(pub.kem_pk), sig_pk: DV.b64u.enc(pub.sig_pk), label: label.value.trim() }) });
              if (!r.ok) { secret.fill(0); throw new Error(await errText(r)); }
              await saveDevice(secret, { keyId: DV.hex(pub.key_id), state: 'pending', code: m.device_code(pub.key_id) });
              loadDevices();
            } catch (e) { dvMsg(e.message); }
          })));
        if (own.view) resetForm(box, m, own.view, label);
      }
      return;
    }
    if (state === 'pending') {
      box.append(el('p', {}, 'Waiting for approval. On another of your devices open Devices and approve the request showing this code:'),
        el('code', { class: 'devcode', textContent: local.code }),
        el('div', { class: 'row' }, btn('Cancel', async () => { await idb.del(devKey()); loadDevices(); })));
      dvPoll = setTimeout(loadDevices, 5000);
      return;
    }
    if (state === 'revoked') {
      box.append(el('p', { class: 'err', textContent: 'This device was revoked. Items sent to you can no longer be opened here.' }),
        btn('Forget the key in this browser', async () => { await idb.del(devKey()); loadDevices(); }));
      return;
    }
    // active: device list and pairing requests
    if (local.state !== 'active') { local.state = 'active'; delete local.code; await idb.set(devKey(), local); devHint(''); loadInbox(true); loadPreviews(source().slice(0, shown)); }
    const ul = el('ul', { class: 'toklist' });
    for (const e of DV.entries(own.view)) {
      const meta = (e.i === 0 ? 'first device · ' : '') + 'added ' + when(e.created) + (e.revoked ? ' · revoked ' + when(e.revoked) : '') + (e.keyId === local.keyId ? ' · this browser' : '');
      ul.append(el('li', {}, el('span', {}, el('b', { textContent: e.label || 'device' }), ' ', el('span', { class: 'tmeta', textContent: meta })),
        e.revoked || e.keyId === local.keyId ? '' : btn('Revoke', async () => {
          if (!confirm('Revoke device "' + e.label + '"? It will not be able to open items sent from now on.')) return;
          try {
            const sm = await withSecret(local, s => m.manifest_revoke(s, own.body, own.view.key_id(e.i), Date.now() / 1000));
            await putManifest(sm); loadDevices();
          } catch (x) { dvMsg(x.message); }
        }, 'danger')));
    }
    box.append(ul);
    const rq = await api('/api/v2/devices/requests');
    for (const q of rq.ok ? await rq.json() : []) {
      const kid = Uint8Array.from(q.key_id.match(/../g), h => parseInt(h, 16));
      box.append(el('div', { class: 'newtok' },
        el('p', {}, 'New device "', el('b', { textContent: q.label }), '" asks to be added. Approve only if this code is shown on that device:'),
        el('code', { class: 'devcode', textContent: m.device_code(kid) }),
        el('div', { class: 'row' },
          btn('Codes match: approve', async () => {
            try {
              const sm = await withSecret(local, s => m.manifest_add(s, own.body, DV.b64u.dec(q.kem_pk), DV.b64u.dec(q.sig_pk), q.label, Date.now() / 1000));
              await putManifest(sm); loadDevices();
            } catch (x) { dvMsg(x.message); }
          }),
          btn('Reject', async () => { await api('/api/v2/devices/requests/' + q.id, { method: 'DELETE' }); loadDevices(); }, 'danger'))));
    }
    if (rq.ok) dvPoll = setTimeout(() => { if ($('devices').open) loadDevices(); }, 15000);
  } catch (e) { if (e.message !== 'login') dvMsg(e.message); }
}

function resetForm(box, m, view, label) {
  const code = codeField(), rec = field('Recovery code', { autocapitalize: 'characters', spellcheck: false });
  box.append(el('details', {}, el('summary', { textContent: 'Lost all your devices?' }),
    el('p', { class: 'muted', textContent: 'Start over with this browser as the new first device. Needs your authenticator code and one recovery code. Items sent to your old devices stay unreadable, and everyone you exchange items with sees that your keys changed.' }),
    el('div', { class: 'row' }, code, rec, btn('Reset devices', async () => {
      if (!confirm('Replace all your devices with this browser?')) return;
      dvMsg('');
      try {
        const secret = m.device_new(), pub = m.device_public(secret);
        const sm = m.manifest_reset(secret, view.counter, me.user, label.value.trim() || 'device', Date.now() / 1000);
        await putManifest(sm, code.value.replace(/\s/g, ''), rec.value.trim());
        await saveDevice(secret, { keyId: DV.hex(pub.key_id), state: 'active' });
        loadDevices();
      } catch (e) { dvMsg(e.message); }
    }, 'danger'))));
}

// ---- sending ----
const SEND_OVERHEAD = 128 * 1024; // recipients, signature, metadata
async function sendToUser(kind, name, type, src) {
  const to = $('toName').value.trim().toLowerCase();
  if (!to) { setMsg('Enter the user to send to'); return false; }
  try {
    const m = await core(), local = await idb.get(devKey()), own = await trusted(me.user);
    if (DV.deviceState(local, own.view) !== 'active') { setMsg('Set up this browser under Devices first'); return false; }
    const them = await trusted(to);
    if (!them.view) { setMsg(to + ' has not set up a device yet'); return false; }
    if (them.reset && !confirm('Warning: ' + them.name + ' replaced all their devices since you last exchanged items. If you did not expect this, compare the new safety number with them first:\n\n' + await safetyWith(them) + '\n\nSend anyway?')) return false;
    const data = src instanceof Blob ? new Uint8Array(await src.arrayBuffer()) : src;
    if (me.maxFile && data.length > me.maxFile - SEND_OVERHEAD) { setMsg('Sending to users supports up to ' + fmtSize(me.maxFile - SEND_OVERHEAD)); return false; }
    setMsg('Encrypting…');
    const meta = enc.encode(JSON.stringify({ v: 1, kind, name, type, size: data.length, from: me.user, from_key: local.keyId, to: them.name, created: Math.floor(Date.now() / 1000) }));
    const env = await withSecret(local, s => m.seal_to(s, DV.recipients(them.view), meta, data));
    await upload(new URLSearchParams({ to: them.name, from_key: local.keyId }).toString(), env, '/api/v2/send');
    setMsg('Sent to ' + them.name + (them.verified ? '' : ' (not verified yet: compare safety numbers under Devices)'));
    return true;
  } catch (e) { setMsg((name ? name + ': ' : '') + e.message); return false; }
}


// ---- own items: sealed to all of the account's devices (default for everything saved from the browser) ----
const isDevEnv = b => b.length > 4 && b[0] === 0x50 && b[1] === 0x53 && b[2] === 0x54 && b[3] === 0x32; // "PST2"
let ownCache = { at: 0, v: null };
async function ownView() { // verified device list of this account, cached briefly (previews decrypt many items)
  if (ownCache.v && Date.now() - ownCache.at < 30000) return ownCache.v;
  const v = await trusted(me.user); ownCache = { at: Date.now(), v }; return v;
}
async function devSeal(kind, name, type, data) {
  const m = await core(), local = await idb.get(devKey()), own = await ownView();
  if (DV.deviceState(local, own.view) !== 'active') { const e = new Error('Set up this browser first (Settings > Devices): items are encrypted on your devices'); e.nodevice = true; throw e; }
  const meta = enc.encode(JSON.stringify({ v: 1, kind, name, type, size: data.length, from: me.user, from_key: local.keyId, to: me.user, created: Math.floor(Date.now() / 1000) }));
  return withSecret(local, s => m.seal_to(s, DV.recipients(own.view), meta, data));
}
async function devOpen(bytes, it) { // -> {meta, payload}; tries each device of the account as the signer
  const m = await core(), local = await idb.get(devKey());
  if (!local) throw new Error('this browser has no device key: set it up under Settings > Devices');
  const own = await ownView();
  for (const e of DV.entries(own.view)) {
    if (e.revoked && e.revoked <= it.created) continue;
    let o; try { o = await withSecret(local, sec => m.open_from(sec, e.sigPk, bytes)); } catch { continue; }
    let meta = null; try { meta = JSON.parse(dec.decode(o.meta)); } catch { /* rejected below */ }
    if (!DV.checkMeta(meta, { from: me.user, fromKey: e.keyId, to: me.user })) throw new Error('the sealed owner differs from this account; not opening');
    return { meta, payload: o.payload };
  }
  throw new Error('cannot open: saved before this browser was added, or not signed by your devices');
}
async function e2ePreview(it) { // text preview / file name of a device-sealed item, decrypted here
  if (previews.has(it.id) || names.has(it.id) || it.size > (it.kind === 'file' ? 8 << 20 : PREVIEW_MAX)) return;
  try {
    const b = new Uint8Array(await fetchItem(it));
    if (!isDevEnv(b)) return; // passphrase item: opened on demand
    const o = await devOpen(b, it);
    if (it.kind === 'text') { const t = dec.decode(o.payload); previews.set(it.id, makePreview(t)); if (t.length <= FULL_CACHE_MAX) fulls.set(it.id, t); }
    else {
      const n = o.meta.name || 'file'; names.set(it.id, n);
      if (MEDIA.info(n)?.kind === 'image') thumbs.set(it.id, URL.createObjectURL(mediaBlob(o.payload, n)));
    }
    scheduleRender();
  } catch { /* no device here, or an item from before it was added: stays locked */ }
}

// ---- inbox ----
let inboxSig = '';
async function loadInbox(force) {
  if ($('inbox').hidden) return;
  try {
    const r = await api('/api/v2/inbox'); if (!r.ok) return;
    const list = await r.json(), sig = list.map(i => i.id).join();
    $('inCount').textContent = list.length ? '(' + list.length + ')' : '';
    if (sig === inboxSig && !force) return;
    inboxSig = sig;
    const ul = $('inList'); ul.replaceChildren();
    for (const it of list) {
      const out = el('div', { class: 'inbody' });
      ul.append(el('li', {}, el('div', {},
        el('span', {}, el('b', { textContent: it.from }), ' ', el('span', { class: 'tmeta', textContent: fmtSize(it.size) + ' · ' + dayLabel(it.created) + ' ' + hhmm(it.created) + ' · ' + fmtLeft(it.expires) })),
        el('div', { class: 'row' }, btn('Delete', async () => {
          if (!confirm('Delete this item from ' + it.from + '?')) return;
          await api('/api/v2/inbox/' + encodeURIComponent(it.id), { method: 'DELETE' }); loadInbox(true);
        }, 'danger')), out)));
      openInbox(it, out); // decrypted and checked right away: sender device, signature and sealed names must all match
    }
    $('inEmpty').hidden = list.length > 0;
  } catch { /* shown on next poll */ }
}

async function openInbox(it, out) {
  out.replaceChildren(el('span', { class: 'muted', textContent: 'Opening…' }));
  try {
    const m = await core(), local = await idb.get(devKey());
    if (!local) throw new Error('this browser has no device key');
    const sender = await trusted(it.from);
    const dev = sender.view && DV.senderEntry(sender.view, it.from_key, it.created);
    if (!dev) throw new Error('the sending device is not in ' + it.from + "'s device list; not opening");
    const r = await api('/api/v2/inbox/' + encodeURIComponent(it.id));
    if (!r.ok) throw new Error(await errText(r));
    const bytes = new Uint8Array(await r.arrayBuffer());
    let o;
    try { o = await withSecret(local, s => m.open_from(s, dev.sigPk, bytes)); } catch { throw new Error('cannot open: not addressed to this browser (sent before it was added?), or the signature does not verify'); }
    let meta = null;
    try { meta = JSON.parse(dec.decode(o.meta)); } catch { /* checked below */ }
    if (!DV.checkMeta(meta, { from: it.from, fromKey: it.from_key, to: me.user })) throw new Error('the sealed sender or recipient differs from what the server says; not opening');
    const trust = el('p', { class: sender.verified ? 'muted' : 'err' },
      sender.reset ? 'Warning: ' + it.from + ' replaced all their devices. ' : '',
      sender.verified ? 'Signed by ' + it.from + ' (verified).' : 'Signed by ' + it.from + ', not verified yet. ',
      sender.verified ? '' : btn('Compare safety number', () => showSafety(sender, trust)));
    const body = meta.kind === 'text'
      ? el('pre', { class: 'intext', textContent: dec.decode(o.payload) })
      : el('div', { class: 'row' }, el('span', { textContent: (meta.name || 'file') + ' · ' + fmtSize(o.payload.length) }),
        btn('Save', () => save(new Blob([o.payload], { type: 'application/octet-stream' }), cleanFileName(meta.name) || 'file')));
    out.replaceChildren(trust, body);
  } catch (e) { out.replaceChildren(el('span', { class: 'err', textContent: e.message })); }
}

async function showSafety(them, where) {
  const sn = await safetyWith(them);
  where.replaceChildren(el('span', {}, 'Safety number with ' + them.name + ' (compare it with them in person or by phone):'),
    el('code', { class: 'devcode', textContent: sn }),
    btn('It matches: mark verified', async () => {
      const p = await idb.get(pinKey(them.name));
      if (p) { p.verified = true; await idb.set(pinKey(them.name), p); }
      where.replaceChildren(el('span', { class: 'muted', textContent: them.name + ' verified.' }));
    }));
}

$('devices').ontoggle = () => { if ($('devices').open) loadDevices(); };
$('toUser').onchange = () => {
  $('toName').hidden = !$('toUser').checked;
  if ($('toUser').checked && $('asLink').checked) { $('asLink').checked = false; $('asLink').onchange(); }
};
$('asLink').addEventListener('change', () => { if ($('asLink').checked && $('toUser').checked) { $('toUser').checked = false; $('toName').hidden = true; } });
function devHint(text, action) { // the strip under the composer: what this browser needs next
  $('devHint').hidden = !text; $('devMsg').textContent = text || '';
  $('devSetup').hidden = !action; if (action) $('devSetup').textContent = action;
}
// Signing in creates this browser's device key by itself: the first device right away (the sign-in is the proof),
// a further one as a request that an existing device approves with one click after comparing a code.
async function autoDevice(local, own) {
  const m = await core(), state = DV.deviceState(local, own.view), tried = 'paste.autodev:' + me.user;
  if (state === 'setup' || state === 'add') {
    if (sessionStorage.getItem(tried)) return devHint('Items are encrypted on your devices, but this browser is not set up yet.', 'Set up');
    sessionStorage.setItem(tried, '1'); // one automatic attempt per session; after a failure the manual form is the way
    const secret = m.device_new(), pub = m.device_public(secret), label = defaultLabel();
    if (state === 'setup') {
      const sm = m.manifest_genesis(secret, me.user, label, Date.now() / 1000);
      await putManifest(sm, '');
      await saveDevice(secret, { keyId: DV.hex(pub.key_id), state: 'active' });
    } else {
      const r = await api('/api/v2/devices/requests', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ kem_pk: DV.b64u.enc(pub.kem_pk), sig_pk: DV.b64u.enc(pub.sig_pk), label }) });
      if (!r.ok) { secret.fill(0); throw new Error(await errText(r)); }
      await saveDevice(secret, { keyId: DV.hex(pub.key_id), state: 'pending', code: m.device_code(pub.key_id) });
    }
    return true;
  }
  return false;
}
async function devicesBoot() {
  try {
    ownCache = { at: 0, v: null };
    let local = await idb.get(devKey());
    const own = await ownView();
    try { if (await autoDevice(local, own)) { ownCache = { at: 0, v: null }; local = await idb.get(devKey()); } } catch { /* manual form below */ }
    const state = DV.deviceState(local, (await ownView()).view);
    $('inbox').hidden = !(local && local.state === 'active' && state === 'active');
    if (state === 'active') await pairingHint(); else if (state === 'pending') devHint('Waiting for one of your other devices to approve this browser. Code: ' + local.code, '');
    else devHint('Items are encrypted on your devices, but this browser is not set up yet.', 'Set up');
    if (local && local.state !== 'active') loadDevices(); // finish pairing even with the panel closed
    loadInbox(true); loadPreviews(source().slice(0, shown));
  } catch { /* IndexedDB unavailable (private mode): the feature stays off */ }
}
async function pairingHint() { // an active device tells about browsers waiting for its approval
  const rq = await api('/api/v2/devices/requests');
  const list = rq.ok ? await rq.json() : [];
  if (list.length) devHint('A new device "' + list[0].label + '" asks for access to your items.', 'Review'); else devHint('');
}
setInterval(() => { if (me && !document.hidden) { loadInbox(false); if (!$('inbox').hidden) pairingHint().catch(() => {}); } }, 15000);

$('devSetup').onclick = () => window.openSettings && window.openSettings('devices');
