package blob

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

func key(t *testing.T) []byte {
	t.Helper()
	k, err := DeriveKey(bytes.Repeat([]byte{7}, 32), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func encrypt(t *testing.T, k, pt []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewWriter(&buf, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(pt); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decrypt(k, ct []byte) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(ct), k)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestRoundTripBoundaries(t *testing.T) {
	k := key(t)
	for _, n := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 17, 2 * ChunkSize} {
		pt := make([]byte, n)
		rand.Read(pt)
		ct := encrypt(t, k, pt)
		got, err := decrypt(k, ct)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: err=%v equal=%v", n, err, bytes.Equal(got, pt))
		}
		if n >= 32 && bytes.Contains(ct, pt[:32]) {
			t.Fatalf("n=%d: plaintext visible in ciphertext", n)
		}
	}
}

func TestTamperingDetected(t *testing.T) {
	k := key(t)
	pt := make([]byte, 3*ChunkSize)
	rand.Read(pt)
	ct := encrypt(t, k, pt)
	stride := ChunkSize + 16

	flip := append([]byte(nil), ct...)
	flip[100] ^= 1
	truncChunk := ct[:2*stride] // drop the final chunk: must not look like a clean EOF
	truncMid := ct[:stride+50]
	swapped := append(append(append([]byte(nil), ct[stride:2*stride]...), ct[:stride]...), ct[2*stride:]...)
	for name, in := range map[string][]byte{"bitflip": flip, "dropped final chunk": truncChunk, "cut mid chunk": truncMid, "reordered": swapped, "empty": nil, "garbage short": {1, 2, 3}} {
		if _, err := decrypt(k, in); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: want ErrCorrupt, got %v", name, err)
		}
	}
}

func TestWrongKeyAndContextIsolation(t *testing.T) {
	master := bytes.Repeat([]byte{9}, 32)
	k1, _ := DeriveKey(master, "item:a")
	k2, _ := DeriveKey(master, "item:b")
	if bytes.Equal(k1, k2) {
		t.Fatal("different contexts must give different keys")
	}
	ct := encrypt(t, k1, []byte("secret"))
	if _, err := decrypt(k2, ct); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
	if _, err := DeriveKey([]byte("short"), "x"); err == nil {
		t.Fatal("short master key accepted")
	}
	if _, err := NewWriter(io.Discard, []byte("short")); err == nil {
		t.Fatal("short key accepted by writer")
	}
	if _, err := NewReader(bytes.NewReader(nil), []byte("short")); err == nil {
		t.Fatal("short key accepted by reader")
	}
}

type failWriter struct{ n int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.n--; f.n < 0 {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func TestWriterErrorsAndMisuse(t *testing.T) {
	k := key(t)
	w, _ := NewWriter(&failWriter{n: 0}, k)
	big := make([]byte, 2*ChunkSize+1)
	if _, err := w.Write(big); err == nil {
		t.Fatal("write error swallowed")
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("write after failure must fail")
	}
	if err := w.Close(); err == nil {
		t.Fatal("close after failure must report it")
	}
	w2, _ := NewWriter(io.Discard, k)
	w2.Write([]byte("a"))
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal("second close must be a no-op")
	}
	if _, err := w2.Write([]byte("b")); err == nil {
		t.Fatal("write after close accepted")
	}
}

func TestSealOpen(t *testing.T) {
	m := bytes.Repeat([]byte{1}, 32)
	s, err := Seal(m, "totp:bob", []byte("JBSWY3DP"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(m, "totp:bob", s)
	if err != nil || string(got) != "JBSWY3DP" {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := Open(m, "totp:alice", s); err == nil {
		t.Fatal("sealed value opened under another context")
	}
	if _, err := Seal([]byte("x"), "c", nil); err == nil {
		t.Fatal("Seal with bad master accepted")
	}
	if _, err := Open([]byte("x"), "c", s); err == nil {
		t.Fatal("Open with bad master accepted")
	}
}

// legacySeal reproduces the pre-v2 Seal (key from context only, nonce counter from 0) to test compatibility.
func legacySeal(t *testing.T, master []byte, context string, pt []byte) []byte {
	t.Helper()
	k, err := DeriveKey(master, context)
	if err != nil {
		t.Fatal(err)
	}
	return encrypt(t, k, pt)
}

// Regression for F1: sealing twice under one context must not reuse the AES-GCM key and nonce.
// With keystream reuse, ciphertext XOR equals plaintext XOR.
func TestSealSameContextDoesNotReuseKeystream(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 32)
	p1, p2 := bytes.Repeat([]byte("A"), 32), bytes.Repeat([]byte("B"), 32)
	a, err1 := Seal(master, "totp:alice", p1)
	b, err2 := Seal(master, "totp:alice", p2)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if len(a) != len(b) {
		t.Fatalf("lengths differ: %d vs %d", len(a), len(b))
	}
	// Compare the last 32 bytes before the 16-byte tag, where the plaintext of one chunk ends.
	n := len(a) - 16
	same := 0
	for i := n - 32; i < n; i++ {
		if a[i]^b[i] == p1[i-(n-32)]^p2[i-(n-32)] {
			same++
		}
	}
	if same == 32 {
		t.Fatal("ciphertext XOR equals plaintext XOR: key and nonce are reused")
	}
	c, _ := Seal(master, "totp:alice", p1)
	if bytes.Equal(a, c) {
		t.Fatal("sealing the same plaintext twice gave identical output (no per-seal randomness)")
	}
}

func TestSealOpenRoundTripAndBinding(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 32)
	for _, n := range []int{0, 1, 31, ChunkSize, ChunkSize + 5} {
		pt := bytes.Repeat([]byte{0x5a}, n)
		s, err := Seal(master, "totp:bob", pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(master, "totp:bob", s)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: err=%v", n, err)
		}
		if _, err := Open(master, "totp:other", s); err == nil {
			t.Fatalf("n=%d: opened under a different context", n)
		}
		if _, err := Open(bytes.Repeat([]byte{8}, 32), "totp:bob", s); err == nil {
			t.Fatalf("n=%d: opened under a different master key", n)
		}
	}
}

func TestOpenStillReadsLegacySealedBlobs(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 32)
	old := legacySeal(t, master, "totp:carol", []byte("JBSWY3DPEHPK3PXP"))
	got, err := Open(master, "totp:carol", old)
	if err != nil || string(got) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("legacy blob unreadable: %v %q", err, got)
	}
}

func TestOpenRejectsTamperedAndShortInput(t *testing.T) {
	master := bytes.Repeat([]byte{7}, 32)
	s, _ := Seal(master, "totp:dave", []byte("secret"))
	for i := range s {
		bad := append([]byte(nil), s...)
		bad[i] ^= 1
		if got, err := Open(master, "totp:dave", bad); err == nil {
			t.Fatalf("flip at byte %d accepted: %q", i, got)
		}
	}
	for _, in := range [][]byte{nil, {}, {1}, s[:len(sealMagic)], s[:len(sealMagic)+saltLen], s[:len(s)-1]} {
		if _, err := Open(master, "totp:dave", in); err == nil {
			t.Fatalf("short or truncated input accepted (len %d)", len(in))
		}
	}
}

func TestOpenAnyFindsTheSealingKey(t *testing.T) {
	k1, k2, k3 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	sealed, err := Seal(k2, "ctx", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pt, idx, err := OpenAny([][]byte{k1, k2}, "ctx", sealed)
	if err != nil || idx != 1 || string(pt) != "secret" {
		t.Fatalf("%q %d %v", pt, idx, err)
	}
	if _, idx, err := OpenAny([][]byte{k1, k3}, "ctx", sealed); err == nil || idx != -1 {
		t.Errorf("opened without the right key: %d %v", idx, err)
	}
	if _, _, err := OpenAny([][]byte{k2}, "other-context", sealed); err == nil {
		t.Error("opened under a different context")
	}
	if _, _, err := OpenAny(nil, "ctx", sealed); err == nil {
		t.Error("empty keyring opened a value")
	}
}

func TestOpenReaderAnyPicksKeyAndRewinds(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	plain := bytes.Repeat([]byte("0123456789"), 20_000) // several chunks
	key, _ := DeriveKey(k2, "item:x")
	var enc bytes.Buffer
	w, _ := NewWriter(&enc, key)
	w.Write(plain)
	w.Close()
	f := bytes.NewReader(enc.Bytes())
	r, idx, err := OpenReaderAny(f, [][]byte{k1, k2}, "item:x")
	if err != nil || idx != 1 {
		t.Fatalf("%d %v", idx, err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("whole stream must be readable from the start: %v", err)
	}
	if _, _, err := OpenReaderAny(bytes.NewReader(enc.Bytes()), [][]byte{k1}, "item:x"); err == nil {
		t.Error("wrong key accepted")
	}
	if _, _, err := OpenReaderAny(bytes.NewReader(enc.Bytes()), [][]byte{k2}, "item:y"); err == nil {
		t.Error("wrong context accepted")
	}
	if _, _, err := OpenReaderAny(bytes.NewReader(nil), [][]byte{k2}, "item:x"); err == nil {
		t.Error("empty input accepted")
	}
	if _, _, err := OpenReaderAny(bytes.NewReader(enc.Bytes()), [][]byte{{1, 2}}, "item:x"); err == nil {
		t.Error("short key accepted")
	}
	// empty plaintext is a valid object
	var e2 bytes.Buffer
	w2, _ := NewWriter(&e2, key)
	w2.Close()
	r2, _, err := OpenReaderAny(bytes.NewReader(e2.Bytes()), [][]byte{k2}, "item:x")
	if b, _ := io.ReadAll(r2); err != nil || len(b) != 0 {
		t.Errorf("empty object: %v %q", err, b)
	}
}
