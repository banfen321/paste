'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const W = require('../cmd/paste/static/passkey.js');

const bytes = n => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 250) & 255);

test('base64url round-trips every length, no padding, URL alphabet only', () => {
  for (let n = 0; n < 70; n++) {
    const b = bytes(n), s = W.b64u.enc(b.buffer);
    assert.match(s, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual(W.b64u.dec(s), b);
  }
  assert.equal(W.b64u.enc(Uint8Array.of(0xfb, 0xff).buffer), '-_8');
});

test('options: binary fields become buffers, the rest is untouched and the input is not changed', () => {
  const id = W.b64u.enc(bytes(16).buffer);
  const pk = { challenge: 'AAEC', rp: { id: 'paste.test' }, user: { id: 'AAAAAAAAAAE', name: 'alice' },
    excludeCredentials: [{ type: 'public-key', id }], timeout: 300000 };
  const o = W.pkOpts(pk);
  assert.deepEqual(o.challenge, Uint8Array.of(0, 1, 2));
  assert.deepEqual(o.user.id, Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 1));
  assert.deepEqual(o.excludeCredentials[0].id, bytes(16));
  assert.equal(o.user.name, 'alice'); assert.equal(o.timeout, 300000);
  assert.equal(pk.challenge, 'AAEC', 'input object must not be modified');
  const g = W.pkOpts({ challenge: 'AAEC', allowCredentials: [{ id }], userVerification: 'required' });
  assert.deepEqual(g.allowCredentials[0].id, bytes(16));
  assert.equal(g.user, undefined);
});

test('credential JSON for registration and for sign-in', () => {
  const buf = n => bytes(n).buffer;
  const created = W.credJSON({ id: 'x', rawId: buf(16), type: 'public-key',
    response: { clientDataJSON: buf(3), attestationObject: buf(5), getTransports: () => ['internal', 'hybrid'] } });
  assert.deepEqual(created, { id: 'x', rawId: W.b64u.enc(buf(16)), type: 'public-key',
    response: { clientDataJSON: W.b64u.enc(buf(3)), attestationObject: W.b64u.enc(buf(5)), transports: ['internal', 'hybrid'] } });
  const got = W.credJSON({ id: 'x', rawId: buf(16), type: 'public-key',
    response: { clientDataJSON: buf(3), authenticatorData: buf(37), signature: buf(70), userHandle: buf(8) } });
  assert.equal(got.response.userHandle, W.b64u.enc(buf(8)));
  assert.equal(got.response.signature, W.b64u.enc(buf(70)));
  assert.equal(got.response.attestationObject, undefined);
  const noHandle = W.credJSON({ id: 'x', rawId: buf(1), type: 'public-key', response: { clientDataJSON: buf(1), authenticatorData: buf(1), signature: buf(1), userHandle: null } });
  assert.equal('userHandle' in noHandle.response, false);
});
