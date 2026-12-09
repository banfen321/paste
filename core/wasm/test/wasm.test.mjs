// Run: TARGET=nodejs scripts/build-wasm.sh && node --test core/wasm/test/wasm.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const w = createRequire(import.meta.url)(join(here, '../../target/wasm-pkg-nodejs/paste_wasm.js'));
const enc = new TextEncoder();
const hex = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));

test('round trip without a password', () => {
  const s = w.link_encrypt(enc.encode('{"name":"a.txt"}'), enc.encode('hello'), undefined);
  assert.equal(s.key.length, 32);
  const o = w.link_decrypt(s.key, undefined, s.envelope);
  assert.equal(new TextDecoder().decode(o.payload), 'hello');
  assert.equal(new TextDecoder().decode(o.meta), '{"name":"a.txt"}');
});

test('password-protected link needs the password', () => {
  const s = w.link_encrypt(enc.encode('m'), enc.encode('secret'), 'correct horse battery');
  assert.equal(new TextDecoder().decode(w.link_decrypt(s.key, 'correct horse battery', s.envelope).payload), 'secret');
  assert.throws(() => w.link_decrypt(s.key, 'wrong', s.envelope), /authentication failed/);
  assert.throws(() => w.link_decrypt(s.key, undefined, s.envelope), /invalid parameter/);
});

test('wrong key, short key, tampering and truncation fail without leaking details', () => {
  const s = w.link_encrypt(enc.encode('m'), enc.encode('x'), undefined);
  assert.throws(() => w.link_decrypt(new Uint8Array(32), undefined, s.envelope), /authentication failed/);
  assert.throws(() => w.link_decrypt(new Uint8Array(31), undefined, s.envelope), /invalid parameter/);
  const bad = Uint8Array.from(s.envelope);
  bad[bad.length - 1] ^= 1;
  assert.throws(() => w.link_decrypt(s.key, undefined, bad), /authentication failed/);
  assert.throws(() => w.link_decrypt(s.key, undefined, s.envelope.slice(0, 40)), /truncated|invalid/);
  for (const e of [() => w.link_decrypt(new Uint8Array(32), undefined, s.envelope)]) {
    try { e(); } catch (err) { assert.ok(!String(err.message).includes('hello')); }
  }
});

test('the WASM build opens the link object produced by the native Rust core (vectors file)', () => {
  const v = JSON.parse(readFileSync(join(here, '../../../docs/vectors/core-v1.json'), 'utf8')).envelope;
  const o = w.link_decrypt(hex(v.dek), undefined, hex(v.link));
  assert.equal(new TextDecoder().decode(o.meta), v.meta);
  assert.equal(o.payload.length, v.payload_len);
  assert.ok(o.payload.every((b, i) => b === ((i * 31 + 7) & 255)));
});

test('version is exposed', () => {
  assert.match(w.core_version(), /^\d+\.\d+\.\d+$/);
});

test('the WASM build opens the .paste archive produced by the native core, and round-trips its own', () => {
  const v = JSON.parse(readFileSync(join(here, '../../../docs/vectors/core-v1.json'), 'utf8')).archive;
  const pt = w.archive_open(v.passphrase, hex(v.archive));
  assert.equal(pt.length, v.plaintext_len);
  assert.ok(pt.every((b, i) => b === ((i * 31 + 7) & 255)));
  const mine = w.archive_seal('XXXXX-YYYYY-ZZZZZ-77777', enc.encode('zip bytes'));
  assert.equal(new TextDecoder().decode(w.archive_open('XXXXX-YYYYY-ZZZZZ-77777', mine)), 'zip bytes');
  assert.throws(() => w.archive_open('wrong', mine), /authentication failed/);
});

const concat = (parts) => { const n = parts.reduce((s, p) => s + p.length, 0), o = new Uint8Array(n); let off = 0; for (const p of parts) { o.set(p, off); off += p.length; } return o; };

test('streaming sealer output opens with link_decrypt, streaming opener reads link_encrypt output', () => {
  const data = Uint8Array.from({ length: 200_000 }, (_, i) => i % 251);
  const s = new w.LinkStreamSealer(enc.encode('{"name":"big.bin"}'), undefined);
  const parts = [s.prefix];
  for (let off = 0; off < data.length; off += 30_000) parts.push(s.push(data.subarray(off, off + 30_000)));
  parts.push(s.finish());
  assert.throws(() => s.push(new Uint8Array(1)), /finished/);
  const o = w.link_decrypt(s.key, undefined, concat(parts));
  assert.deepEqual(o.payload, data);

  const whole = w.link_encrypt(enc.encode('m'), data, undefined);
  const op = new w.LinkStreamOpener(whole.key, undefined);
  const out = [];
  for (let off = 0; off < whole.envelope.length; off += 9_999) out.push(op.feed(whole.envelope.subarray(off, off + 9_999)));
  assert.equal(new TextDecoder().decode(op.meta()), 'm');
  out.push(op.finish());
  assert.deepEqual(concat(out), data);
});

test('streaming opener: password detection, cut downloads and wrong keys', () => {
  const s = w.link_encrypt(enc.encode('m'), enc.encode('secret'), 'correct horse battery');
  assert.equal(w.link_needs_password(s.envelope.slice(0, 3)), -1);
  assert.equal(w.link_needs_password(s.envelope), 1);
  assert.equal(w.link_needs_password(w.link_encrypt(enc.encode('m'), enc.encode('x'), undefined).envelope), 0);
  assert.throws(() => new w.LinkStreamOpener(s.key, undefined).feed(s.envelope), /invalid parameter/);
  const ok = new w.LinkStreamOpener(s.key, 'correct horse battery');
  const head = ok.feed(s.envelope);
  assert.equal(new TextDecoder().decode(concat([head, ok.finish()])), 'secret');

  const p = w.link_encrypt(enc.encode('m'), new Uint8Array(100_000), undefined);
  const cut = new w.LinkStreamOpener(p.key, undefined);
  cut.feed(p.envelope.slice(0, p.envelope.length - 10));
  assert.throws(() => cut.finish(), /truncated|authentication/);
  assert.throws(() => new w.LinkStreamOpener(new Uint8Array(32), undefined).feed(p.envelope), /authentication failed/);
  assert.throws(() => new w.LinkStreamOpener(new Uint8Array(5), undefined), /invalid parameter/);
});

test('devices: manifest chain, pairing, safety number, object between users', () => {
  const a1 = w.device_new(), a2 = w.device_new(), b1 = w.device_new();
  assert.equal(a1.length, 96);
  const pa2 = w.device_public(a2), pb1 = w.device_public(b1), pa1 = w.device_public(a1);
  assert.equal(pa1.kem_pk.length, 1216);
  assert.equal(pa1.sig_pk.length, 1984);
  const g = w.manifest_genesis(a1, 'alice', 'laptop', 100);
  const v1 = w.manifest_check('alice', undefined, g.body, g.sig);
  assert.equal(v1.link, 'genesis');
  assert.equal(v1.len, 1);
  const s2 = w.manifest_add(a1, v1.body, pa2.kem_pk, pa2.sig_pk, 'phone', 200);
  const v2 = w.manifest_check('alice', v1.body, s2.body, s2.sig);
  assert.deepEqual([v2.link, v2.counter, v2.len, v2.label(1)], ['next', 2, 2, 'phone']);
  assert.deepEqual(Array.from(v2.key_id(1)), Array.from(pa2.key_id));
  assert.throws(() => w.manifest_check('bob', v1.body, s2.body, s2.sig), /invalid/);
  const forged = w.manifest_add(b1, v1.body, pb1.kem_pk, pb1.sig_pk, 'evil', 1);
  assert.throws(() => w.manifest_check('alice', v1.body, forged.body, forged.sig), /authentication/);
  const s3 = w.manifest_revoke(a2, v2.body, pa1.key_id, 300);
  const v3 = w.manifest_check('alice', v2.body, s3.body, s3.sig);
  assert.equal(v3.revoked(0), 300);
  const r = w.manifest_reset(b1, 3, 'alice', 'new', 400);
  assert.equal(w.manifest_check('alice', v3.body, r.body, r.sig).link, 'reset');

  assert.equal(w.manifest_open(v2.body).label(1), 'phone');
  assert.throws(() => w.manifest_open(new Uint8Array(3)), /truncated|invalid/);
  const bg = w.manifest_genesis(b1, 'bob', 'pc', 1);
  const sn = w.safety_number(v1.body, bg.body);
  assert.match(sn, /^(\d{5} ){5}\d{5}$/);
  assert.equal(sn, w.safety_number(bg.body, v1.body));
  assert.match(w.device_code(pa2.key_id), /^(\d{5} ){3}\d{5}$/);

  const rec = new Uint8Array(1232);
  rec.set(pb1.kem_pk, 0);
  rec.set(pb1.key_id, 1216);
  const env = w.seal_to(a1, rec, enc.encode('{"v":1}'), enc.encode('hi bob'));
  const o = w.open_from(b1, pa1.sig_pk, env);
  assert.equal(new TextDecoder().decode(o.payload), 'hi bob');
  assert.throws(() => w.open_from(b1, pa2.sig_pk, env), /authentication/);
  assert.throws(() => w.open_from(a2, pa1.sig_pk, env), /authentication/);
  assert.throws(() => w.seal_to(a1, rec.slice(1), enc.encode(''), enc.encode('')), /invalid/);
});
