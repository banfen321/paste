'use strict';
// Run: node --test web-test/
const test = require('node:test');
const assert = require('node:assert/strict');
const M = require('../cmd/paste/static/media.js');

test('kinds and MIME types come from the extension, case-insensitive', () => {
  assert.deepEqual(M.info('cat.GIF'), { kind: 'image', mime: 'image/gif' });
  assert.deepEqual(M.info('a.b.jpeg'), { kind: 'image', mime: 'image/jpeg' });
  assert.deepEqual(M.info('song.mp3'), { kind: 'audio', mime: 'audio/mpeg' });
  assert.deepEqual(M.info('voice.opus'), { kind: 'audio', mime: 'audio/ogg' });
  assert.deepEqual(M.info('clip.MP4'), { kind: 'video', mime: 'video/mp4' });
  assert.deepEqual(M.info('clip.webm'), { kind: 'video', mime: 'video/webm' });
});

test('anything else is not shown inline', () => {
  for (const n of ['page.html', 'x.htm', 'evil.svgz', 'a.js', 'notes.txt', 'archive.zip', 'noext', '', 'trailingdot.', '.mp4/x', 'dir.mp4/file', null, undefined, 'x.mp4.exe'])
    assert.equal(M.info(n), null, String(n));
});

test('strangers (public links) never get SVG; own items do', () => {
  assert.equal(M.info('logo.svg', true), null);
  assert.equal(M.info('logo.svg').kind, 'image');
  assert.equal(M.info('a.png', true).kind, 'image');
});

test('playable is bounded by size', () => {
  assert.equal(M.playable('a.mp4', 0), true);
  assert.equal(M.playable('a.mp4', M.MAX), true);
  assert.equal(M.playable('a.mp4', M.MAX + 1), false);
  assert.equal(M.playable('a.mp4', -1), false);
  assert.equal(M.playable('a.txt', 10), false);
  assert.equal(M.playable('a.svg', 10, true), false);
});

test('Sink keeps order and size across folds, result carries the requested type', async () => {
  const s = new M.Sink();
  const big = new Uint8Array(M.FOLD + 5).fill(7);
  s.add(new Uint8Array([1, 2])); s.add(new Uint8Array(0)); s.add(undefined); s.add(big); s.add(new Uint8Array([9]));
  assert.equal(s.size, 2 + big.length + 1);
  assert.equal(s.parts.length, 1, 'folded once past FOLD, the tail stays pending');
  const b = s.result('video/mp4');
  assert.equal(b.type, 'video/mp4');
  assert.equal(b.size, s.size);
  const u = new Uint8Array(await b.arrayBuffer());
  assert.deepEqual([u[0], u[1], u[2], u[u.length - 2], u[u.length - 1]], [1, 2, 7, 7, 9]);
  assert.equal(new M.Sink().result().size, 0);
});
