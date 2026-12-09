'use strict';
// WebAuthn glue: the server sends ceremony options with binary fields as base64url strings, the browser API wants
// buffers, and the browser's answer goes back as JSON with base64url again.
(function (root) {
  const b64u = {
    dec: s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0)),
    enc: buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  };
  function pkOpts(pk) {
    const o = structuredClone(pk);
    o.challenge = b64u.dec(o.challenge);
    if (o.user) o.user.id = b64u.dec(o.user.id);
    for (const l of [o.excludeCredentials, o.allowCredentials]) for (const c of l || []) c.id = b64u.dec(c.id);
    return o;
  }
  function credJSON(c) {
    const r = c.response, out = { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, response: { clientDataJSON: b64u.enc(r.clientDataJSON) } };
    if (r.attestationObject) {
      out.response.attestationObject = b64u.enc(r.attestationObject);
      if (r.getTransports) out.response.transports = r.getTransports();
    } else {
      out.response.authenticatorData = b64u.enc(r.authenticatorData); out.response.signature = b64u.enc(r.signature);
      if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle);
    }
    return out;
  }

  root.PasteWA = { b64u, pkOpts, credJSON };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.PasteWA;
})(typeof window !== 'undefined' ? window : globalThis);
