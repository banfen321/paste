// Package blob implements streaming authenticated encryption (AES-256-GCM in
// 64 KiB chunks) for data at rest. Each chunk is bound to its position and the
// last chunk is flagged, so reordering and truncation are detected.
package blob

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

const (
	// ChunkSize is the plaintext size of every chunk except the last.
	ChunkSize = 64 * 1024
	keyLen    = 32
)

// ErrCorrupt is returned when ciphertext fails authentication, is truncated or reordered.
var ErrCorrupt = errors.New("blob: ciphertext corrupt or wrong key")

// DeriveKey derives an independent 256-bit key for one object (item id, user, ...)
// from the master key. Keys are unique per context, so a counter nonce is safe.
func DeriveKey(master []byte, context string) ([]byte, error) {
	if len(master) != keyLen {
		return nil, errors.New("blob: master key must be 32 bytes")
	}
	return hkdf.Key(sha256.New, master, nil, "paste/v1/"+context, keyLen)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func nonce(counter uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

type writer struct {
	w       io.Writer
	aead    cipher.AEAD
	buf     []byte
	counter uint64
	err     error
	closed  bool
}

// NewWriter returns a WriteCloser that encrypts into w. Close MUST be called:
// it writes the final chunk that marks the end of the stream.
func NewWriter(w io.Writer, key []byte) (io.WriteCloser, error) {
	a, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &writer{w: w, aead: a, buf: make([]byte, 0, ChunkSize)}, nil
}

func (e *writer) flush(final bool) error {
	flag := byte(0)
	if final {
		flag = 1
	}
	out := e.aead.Seal(nil, nonce(e.counter), e.buf, []byte{flag})
	e.counter++
	e.buf = e.buf[:0]
	_, err := e.w.Write(out)
	return err
}

func (e *writer) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	if e.closed {
		return 0, errors.New("blob: write after close")
	}
	n := 0
	for len(p) > 0 {
		// A full buffer is only flushed once more data arrives, so Close can
		// always emit a (possibly empty) final chunk.
		if len(e.buf) == ChunkSize {
			if e.err = e.flush(false); e.err != nil {
				return n, e.err
			}
		}
		c := copy(e.buf[len(e.buf):ChunkSize], p)
		e.buf = e.buf[:len(e.buf)+c]
		p = p[c:]
		n += c
	}
	return n, nil
}

func (e *writer) Close() error {
	if e.closed {
		return e.err
	}
	e.closed = true
	if e.err != nil {
		return e.err
	}
	e.err = e.flush(true)
	return e.err
}

type reader struct {
	r       *bufio.Reader
	aead    cipher.AEAD
	counter uint64
	out     []byte
	done    bool
	err     error
}

// NewReader returns a Reader that decrypts what NewWriter produced.
func NewReader(r io.Reader, key []byte) (io.Reader, error) {
	a, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return &reader{r: bufio.NewReaderSize(r, ChunkSize+a.Overhead()+1), aead: a}, nil
}

func (d *reader) next() error {
	buf := make([]byte, ChunkSize+d.aead.Overhead())
	n, err := io.ReadFull(d.r, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return err
	}
	buf = buf[:n]
	final := byte(0)
	if _, perr := d.r.Peek(1); perr == io.EOF {
		final = 1
	}
	if len(buf) < d.aead.Overhead() {
		return ErrCorrupt
	}
	// A short chunk can only legitimately be the final one.
	if n < ChunkSize+d.aead.Overhead() && final == 0 {
		return ErrCorrupt
	}
	pt, err := d.aead.Open(nil, nonce(d.counter), buf, []byte{final})
	if err != nil {
		return ErrCorrupt
	}
	d.counter++
	d.out = pt
	d.done = final == 1
	return nil
}

func (d *reader) Read(p []byte) (int, error) {
	for len(d.out) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		if d.done {
			return 0, io.EOF
		}
		if d.err = d.next(); d.err != nil {
			return 0, d.err
		}
	}
	n := copy(p, d.out)
	d.out = d.out[n:]
	return n, nil
}

// deriveSealKey derives the key of one sealed value from the master key, the context and a random per-seal salt.
// The salt makes every Seal call use its own key, so the counter nonce (always 0 for a single chunk) never repeats under one key.
func deriveSealKey(master []byte, context string, salt []byte) ([]byte, error) {
	if len(master) != keyLen {
		return nil, errors.New("blob: master key must be 32 bytes")
	}
	return hkdf.Key(sha256.New, master, salt, "paste/v2/seal/"+context, keyLen)
}

// Seal encrypts a small value in one shot (used for TOTP secrets in the DB).
// Format: "PSS2" | salt16 | STREAM ciphertext under a key derived from (master, context, salt).
func Seal(master []byte, context string, plaintext []byte) ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := deriveSealKey(master, context, salt)
	if err != nil {
		return nil, err
	}
	out := sliceWriter(append([]byte(sealMagic), salt...))
	w, err := NewWriter(&out, key)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

// Open reverses Seal. Values written before v2 (no prefix, key from the context only) are still readable.
func Open(master []byte, context string, sealed []byte) ([]byte, error) {
	if hdr := len(sealMagic) + saltLen; len(sealed) >= hdr && string(sealed[:len(sealMagic)]) == sealMagic {
		if key, err := deriveSealKey(master, context, sealed[len(sealMagic):hdr]); err == nil {
			if pt, err := openStream(sealed[hdr:], key); err == nil {
				return pt, nil
			}
		}
	}
	key, err := DeriveKey(master, context)
	if err != nil {
		return nil, err
	}
	return openStream(sealed, key)
}

func openStream(sealed, key []byte) ([]byte, error) {
	r, err := NewReader(bytesReader(sealed), key)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

type sliceWriter []byte

func (s *sliceWriter) Write(p []byte) (int, error) { *s = append(*s, p...); return len(p), nil }

type byteReader struct {
	b []byte
}

func bytesReader(b []byte) io.Reader { return &byteReader{b} }
func (r *byteReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

const (
	sealMagic = "PSS2" // prefix of a v2 sealed value: magic | salt | STREAM
	saltLen   = 16
)

// OpenAny opens a value sealed by Seal under any of the master keys (the first is the current one) and reports which
// key opened it. Used during master-key rotation, when old data still sits under a previous key.
func OpenAny(masters [][]byte, context string, sealed []byte) (pt []byte, idx int, err error) {
	err = ErrCorrupt
	for i, m := range masters {
		if p, e := Open(m, context, sealed); e == nil {
			return p, i, nil
		}
	}
	return nil, -1, err
}

// OpenReaderAny finds the master key under which the stream in f authenticates (first chunk is tried with each key)
// and returns a reader positioned at the start together with the index of that key.
func OpenReaderAny(f io.ReadSeeker, masters [][]byte, context string) (io.Reader, int, error) {
	for i, m := range masters {
		key, err := DeriveKey(m, context)
		if err != nil {
			continue
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, -1, err
		}
		probe, err := NewReader(f, key)
		if err != nil {
			continue
		}
		if _, err := probe.Read(make([]byte, 1)); err != nil && err != io.EOF {
			continue
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, -1, err
		}
		r, err := NewReader(f, key)
		return r, i, err
	}
	return nil, -1, ErrCorrupt
}
