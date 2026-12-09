'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const D = require('../cmd/paste/static/devlogic.js');

// A stand-in for the WASM module: a "body" is JSON of {counter, root, entries}; manifest_check enforces the counter
// step and reports a root change, like the real one (the real crypto is tested in core/ and core/wasm/test).
const enc = s => new TextEncoder().encode(s);
const kid = n => Uint8Array.from({ length: 16 }, (_, i) => (n + i) & 255);
const view = (m, link) => ({
  link, counter: m.counter, len: m.entries.length, body: enc(JSON.stringify(m)),
  key_id: i => kid(m.entries[i].k), label: i => m.entries[i].label, created: i => m.entries[i].created,
  revoked: i => m.entries[i].revoked, kem_pk: i => Uint8Array.of(m.entries[i].k, 0xaa), sig_pk: i => Uint8Array.of(m.entries[i].k, 0xbb),
});
const fake = {
  calls: [],
  manifest_check(name, prev, body, sig) {
    this.calls.push(name);
    if (sig[0] !== 1) throw new Error('authentication failed');
    const m = JSON.parse(new TextDecoder().decode(body));
    const p = prev && JSON.parse(new TextDecoder().decode(prev));
    if (p ? m.counter !== p.counter + 1 : m.counter !== 1) throw new Error('invalid parameter');
    return view(m, !p ? 'genesis' : p.entries[0].k !== m.entries[0].k ? 'reset' : 'next');
  },
};
const ent = (k, revoked = 0) => ({ k, label: 'd' + k, created: 100, revoked });
const ver = (counter, entries, ok = true) => ({ counter, body: D.b64u.enc(enc(JSON.stringify({ counter, entries }))), sig: D.b64u.enc(Uint8Array.of(ok ? 1 : 0)) });

test('base64url round trip, large inputs, no padding', () => {
  for (const n of [0, 1, 2, 3, 70, 0x8000 + 5, 200000]) {
    const b = Uint8Array.from({ length: n }, (_, i) => (i * 37) & 255), s = D.b64u.enc(b);
    assert.match(s, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual(D.b64u.dec(s), b);
  }
  assert.equal(D.hex(Uint8Array.of(0, 15, 255)), '000fff');
});

test('verifyChain: first contact, then only newer versions, reset only after a pin', () => {
  const c1 = [ver(1, [ent(1)]), ver(2, [ent(1), ent(2)])];
  const r = D.verifyChain(fake, 'alice', null, c1);
  assert.equal(r.view.counter, 2); assert.ok(r.changed); assert.equal(r.reset, false);
  const pin = { body: r.body, counter: 2 };
  const same = D.verifyChain(fake, 'alice', pin, []);
  assert.deepEqual([same.changed, same.view, same.body], [false, null, pin.body]);
  const reset = D.verifyChain(fake, 'alice', pin, [ver(3, [ent(9)])]);
  assert.equal(reset.reset, true);
  // a reset inside the history of a first contact is not a warning (nothing was pinned)
  assert.equal(D.verifyChain(fake, 'alice', null, [ver(1, [ent(1)]), ver(2, [ent(9)])]).reset, false);
  assert.equal(D.verifyChain(fake, 'alice', null, []).body, null);
});

test('verifyChain refuses gaps, forks and bad signatures', () => {
  assert.throws(() => D.verifyChain(fake, 'alice', null, [ver(2, [ent(1)])]), /invalid/);
  assert.throws(() => D.verifyChain(fake, 'alice', null, [ver(1, [ent(1)]), ver(3, [ent(1)])]), /invalid/);
  assert.throws(() => D.verifyChain(fake, 'alice', null, [ver(1, [ent(1)], false)]), /authentication/);
  const pin = { body: enc(JSON.stringify({ counter: 2, entries: [ent(1)] })), counter: 2 };
  assert.throws(() => D.verifyChain(fake, 'alice', pin, [ver(2, [ent(1)])]), /invalid/, 'a replayed old version');
});

test('recipients: active devices only, deduplicated, kem_pk || key_id records', () => {
  const v1 = view({ counter: 1, entries: [ent(1), ent(2, 50), ent(3)] });
  const v2 = view({ counter: 1, entries: [ent(3), ent(4)] });
  const r = D.recipients(v1, v2);
  assert.equal(r.length, 3 * 18);
  assert.deepEqual(Array.from(r.slice(0, 18)), [1, 0xaa, ...kid(1)]);
  assert.deepEqual(Array.from(r.slice(36, 54)), [4, 0xaa, ...kid(4)]);
  assert.throws(() => D.recipients(view({ counter: 1, entries: [ent(1, 5)] })), /no active device/);
});

test('senderEntry: known device, revoked only after the object arrived', () => {
  const v = view({ counter: 1, entries: [ent(1), ent(2, 500)] });
  assert.equal(D.senderEntry(v, D.hex(kid(1)), 1000).label, 'd1');
  assert.equal(D.senderEntry(v, D.hex(kid(2)), 400).label, 'd2');
  assert.equal(D.senderEntry(v, D.hex(kid(2)), 600), null);
  assert.equal(D.senderEntry(v, D.hex(kid(7)), 1), null);
});

test('checkMeta binds sender, sending device and recipient', () => {
  const want = { from: 'alice', fromKey: 'ab', to: 'bob' };
  const ok = { v: 1, kind: 'text', from: 'alice', from_key: 'ab', to: 'bob' };
  assert.ok(D.checkMeta(ok, want));
  for (const bad of [null, { ...ok, v: 2 }, { ...ok, kind: 'html' }, { ...ok, from: 'eve' }, { ...ok, from_key: 'cd' }, { ...ok, to: 'carol' }]) {
    assert.equal(D.checkMeta(bad, want), false, JSON.stringify(bad));
  }
});

test('deviceState covers every combination', () => {
  const v = view({ counter: 2, entries: [ent(1), ent(2, 9)] });
  assert.equal(D.deviceState(null, null), 'setup');
  assert.equal(D.deviceState({ keyId: 'x' }, null), 'stale');
  assert.equal(D.deviceState(null, v), 'add');
  assert.equal(D.deviceState({ keyId: D.hex(kid(1)) }, v), 'active');
  assert.equal(D.deviceState({ keyId: D.hex(kid(2)) }, v), 'revoked');
  assert.equal(D.deviceState({ keyId: D.hex(kid(5)), state: 'pending' }, v), 'pending');
  assert.equal(D.deviceState({ keyId: D.hex(kid(5)), state: 'active' }, v), 'stale');
});
