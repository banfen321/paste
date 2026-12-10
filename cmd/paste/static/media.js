'use strict';
// Which files the browser may show inline (image / audio / video) and with what MIME type.
// The type comes from the file name only; bytes are always handed over as a Blob of exactly this type,
// so nothing is sniffed and nothing can turn into a page (no HTML, no scripts).
(function (root) {
  const TYPES = {
    png: ['image', 'image/png'], jpg: ['image', 'image/jpeg'], jpeg: ['image', 'image/jpeg'], gif: ['image', 'image/gif'],
    webp: ['image', 'image/webp'], bmp: ['image', 'image/bmp'], avif: ['image', 'image/avif'], svg: ['image', 'image/svg+xml'],
    mp3: ['audio', 'audio/mpeg'], m4a: ['audio', 'audio/mp4'], aac: ['audio', 'audio/aac'], ogg: ['audio', 'audio/ogg'],
    oga: ['audio', 'audio/ogg'], opus: ['audio', 'audio/ogg'], wav: ['audio', 'audio/wav'], flac: ['audio', 'audio/flac'],
    mp4: ['video', 'video/mp4'], m4v: ['video', 'video/mp4'], webm: ['video', 'video/webm'], ogv: ['video', 'video/ogg'],
    mov: ['video', 'video/quicktime'],
  };
  // Media is decrypted into memory as a whole (no streaming yet), so playback is offered up to this size.
  const MAX = 64 * 1024 * 1024;

  function ext(name) {
    const n = String(name || ''), i = n.lastIndexOf('.');
    return i < 0 || i === n.length - 1 || /[\\/]/.test(n.slice(i)) ? '' : n.slice(i + 1).toLowerCase();
  }
  // -> {kind: 'image'|'audio'|'video', mime} or null. stranger=true (public links): no SVG, which is a document format.
  function info(name, stranger) {
    const t = TYPES[ext(name)];
    if (!t || (stranger && t[1] === 'image/svg+xml')) return null;
    return { kind: t[0], mime: t[1] };
  }
  const playable = (name, size, stranger) => !!info(name, stranger) && size >= 0 && size <= MAX;

  // Collects decrypted/encrypted pieces into one Blob without one giant array: pieces are folded into the Blob
  // every FOLD bytes, which lets the browser move large Blobs out of the JS heap (to disk in Chromium).
  const FOLD = 16 * 1024 * 1024;
  class Sink {
    constructor() { this.blob = new Blob([]); this.parts = []; this.pending = 0; this.size = 0; }
    add(u8) {
      if (!u8 || !u8.length) return;
      this.parts.push(u8); this.pending += u8.length; this.size += u8.length;
      if (this.pending >= FOLD) this.fold();
    }
    fold() { this.blob = new Blob([this.blob, ...this.parts]); this.parts = []; this.pending = 0; }
    result(type) { this.fold(); return this.blob.slice(0, this.blob.size, type || ''); }
  }

  const percent = (n, total) => total > 0 ? Math.min(100, Math.floor(n * 100 / total)) : 0;
  // Reads a fetch Response into an ArrayBuffer, reporting the bytes received so far. total is only a size hint.
  async function readAll(res, total, onprog) {
    if (!res.body) return res.arrayBuffer();
    const rd = res.body.getReader();
    let buf = new Uint8Array(total > 0 ? total : 0), n = 0;
    for (;;) {
      const { done, value } = await rd.read();
      if (done) break;
      if (n + value.length > buf.length) { const g = new Uint8Array(Math.max(n + value.length, buf.length * 2)); g.set(buf.subarray(0, n)); buf = g; }
      buf.set(value, n); n += value.length; onprog(n);
    }
    return n === buf.length ? buf.buffer : buf.slice(0, n).buffer;
  }

  root.PasteMedia = { info, playable, ext, MAX, Sink, FOLD, percent, readAll };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.PasteMedia;
})(typeof window !== 'undefined' ? window : globalThis);
