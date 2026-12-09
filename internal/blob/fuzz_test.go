package blob

import (
	"bytes"
	"io"
	"testing"
)

// Untrusted bytes (a file on disk, a DB row) must give an error, never a panic, and never more output than input.
func FuzzOpen(f *testing.F) {
	master := bytes.Repeat([]byte{7}, 32)
	good, _ := Seal(master, "totp:bob", []byte("JBSWY3DPEHPK3PXP"))
	f.Add(good)
	f.Add([]byte{})
	f.Add([]byte("PSS2"))
	f.Add(append([]byte("PSS2"), make([]byte, 40)...))
	f.Fuzz(func(t *testing.T, sealed []byte) {
		pt, err := Open(master, "totp:bob", sealed)
		if err == nil && len(pt) > len(sealed) {
			t.Fatalf("plaintext %d bytes from %d sealed bytes", len(pt), len(sealed))
		}
		pt2, idx, err2 := OpenAny([][]byte{bytes.Repeat([]byte{8}, 32), master}, "totp:bob", sealed)
		if (err == nil) != (err2 == nil) || (err == nil && (idx != 1 || !bytes.Equal(pt, pt2))) {
			t.Fatalf("Open and OpenAny disagree: %v / %v idx %d", err, err2, idx)
		}
	})
}

func FuzzSealOpenRoundTrip(f *testing.F) {
	f.Add([]byte("secret"), "totp:a")
	f.Add([]byte{}, "")
	f.Add(bytes.Repeat([]byte{0xff}, 3*ChunkSize+1), "item:x")
	master := bytes.Repeat([]byte{9}, 32)
	f.Fuzz(func(t *testing.T, plain []byte, context string) {
		s, err := Seal(master, context, plain)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(master, context, s)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round trip: %v", err)
		}
		if _, err := Open(master, context+"!", s); err == nil {
			t.Fatal("opened under another context")
		}
	})
}

func FuzzReader(f *testing.F) {
	key := bytes.Repeat([]byte{5}, 32)
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, key)
	w.Write(bytes.Repeat([]byte("x"), 100))
	w.Close()
	f.Add(buf.Bytes())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := NewReader(bytes.NewReader(data), key)
		if err != nil {
			return
		}
		out, _ := io.ReadAll(r)
		if len(out) > len(data) {
			t.Fatalf("%d bytes out of %d", len(out), len(data))
		}
	})
}
