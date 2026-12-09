'use strict';
// Device trust logic of the web client (docs/PROTOCOL.md 7a), kept free of DOM and storage so it can be tested in
// Node with a stand-in for the WASM module. The WASM core does all cryptography; this file decides what to trust.
(function (root) {
  const hex = u8 => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
  const b64u = {
    enc(u8) {
      let s = '';
      for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
      return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    },
    dec: s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0)),
  };

  // verifyChain checks the versions the server returned after the pinned one (pin = {body, counter} or null for a
  // first contact, which must start at version 1). It throws on any break in the chain. Returns the newest body,
  // its view when something new arrived, and whether the root changed after the pin (a reset: hard warning).
  function verifyChain(w, name, pin, chain) {
    let prev = pin ? pin.body : undefined, view = null, reset = false;
    for (const v of chain) {
      view = w.manifest_check(name, prev, b64u.dec(v.body), b64u.dec(v.sig));
      if (view.link === 'reset' && pin) reset = true;
      prev = view.body;
    }
    return { body: prev || null, view, reset, changed: !!view };
  }

  function entries(view) {
    const out = [];
    for (let i = 0; i < view.len; i++) {
      out.push({ i, keyId: hex(view.key_id(i)), label: view.label(i), created: view.created(i), revoked: view.revoked(i), kemPk: view.kem_pk(i), sigPk: view.sig_pk(i) });
    }
    return out;
  }

  // recipients concatenates kem_pk || key_id of every active device of the given views (no duplicates).
  function recipients(...views) {
    const seen = new Set(), parts = [];
    for (const v of views) {
      for (const e of entries(v)) {
        if (e.revoked || seen.has(e.keyId)) continue;
        seen.add(e.keyId);
        parts.push(e.kemPk, v.key_id(e.i));
      }
    }
    if (!parts.length) throw new Error('no active device to send to');
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  // senderEntry: the device that signed an object received at time `at` (it must not have been revoked before that).
  function senderEntry(view, keyIdHex, at) {
    const e = entries(view).find(x => x.keyId === keyIdHex);
    return e && (!e.revoked || e.revoked > at) ? e : null;
  }

  // checkMeta: the sealed metadata must name the same sender, sending device and recipient as the server did.
  function checkMeta(meta, want) {
    return !!meta && meta.v === 1 && (meta.kind === 'text' || meta.kind === 'file') &&
      meta.from === want.from && meta.from_key === want.fromKey && meta.to === want.to;
  }

  // deviceState: what the Devices panel should offer, from the local key record and the account's manifest view.
  function deviceState(local, view) {
    if (!view) return local ? 'stale' : 'setup';
    if (!local) return 'add';
    const e = entries(view).find(x => x.keyId === local.keyId);
    if (!e) return local.state === 'pending' ? 'pending' : 'stale';
    return e.revoked ? 'revoked' : 'active';
  }

  const api = { hex, b64u, verifyChain, entries, recipients, senderEntry, checkMeta, deviceState };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.PasteDev = api;
})(typeof self !== 'undefined' ? self : this);
