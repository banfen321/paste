// Package vectors checks docs/vectors/core-v1.json, produced by the Rust paste-core, against an independent
// Go implementation of PROTOCOL.md 4.4/4.5 (x/crypto). Both sides must agree byte for byte.
package vectors

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

type file struct {
	HKDF struct {
		IKM  string `json:"ikm"`
		Salt string `json:"salt"`
		Info string `json:"info"`
		OKM  string `json:"okm"`
	} `json:"hkdf_sha256"`
	Strm []struct {
		Key           string `json:"key"`
		PlaintextLen  int    `json:"plaintext_len"`
		CiphertextLen int    `json:"ciphertext_len"`
		CtSHA256      string `json:"ciphertext_sha256"`
		Ciphertext    string `json:"ciphertext"`
	} `json:"stream"`
	Payload struct {
		DEK       string `json:"dek"`
		FileNonce string `json:"file_nonce"`
		Key       string `json:"key"`
	} `json:"payload_key"`
	Link struct {
		DEK      string `json:"dek"`
		Password string `json:"password"`
		Salt     string `json:"salt"`
		Key      string `json:"key"`
		MKiB     uint32 `json:"m_kib"`
		T        uint32 `json:"t"`
		P        uint8  `json:"p"`
	} `json:"link_dek"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hk(t *testing.T, ikm, salt, info []byte, n int) []byte {
	t.Helper()
	out := make([]byte, n)
	if _, err := hkdf.New(sha256.New, ikm, salt, info).Read(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func nonce(i uint64, last bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[3:11], i) // low 8 of the 11 counter bytes
	if last {
		n[11] = 1
	}
	return n
}

// seal is the reference STREAM sealer: 64 KiB chunks, final flag on the last, one empty chunk for empty input.
func seal(t *testing.T, key, pt []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	const chunk = 1 << 16
	n := max((len(pt)+chunk-1)/chunk, 1)
	var out []byte
	for i := range n {
		lo, hi := min(i*chunk, len(pt)), min((i+1)*chunk, len(pt))
		out = aead.Seal(out, nonce(uint64(i), i == n-1), pt[lo:hi], nil)
	}
	return out
}

func load(t *testing.T) file {
	t.Helper()
	raw, err := os.ReadFile("../../docs/vectors/core-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRustVectorsMatchGoReference(t *testing.T) {
	f := load(t)
	if len(f.Strm) < 5 {
		t.Fatalf("vector file looks truncated: %d stream vectors", len(f.Strm))
	}
	if got := hex.EncodeToString(hk(t, unhex(t, f.HKDF.IKM), unhex(t, f.HKDF.Salt), unhex(t, f.HKDF.Info), 42)); got != f.HKDF.OKM {
		t.Errorf("hkdf: %s != %s", got, f.HKDF.OKM)
	}
	for _, v := range f.Strm {
		pt := make([]byte, v.PlaintextLen)
		for i := range pt {
			pt[i] = byte(i*31 + 7)
		}
		ct := seal(t, unhex(t, v.Key), pt)
		sum := sha256.Sum256(ct)
		if len(ct) != v.CiphertextLen || hex.EncodeToString(sum[:]) != v.CtSHA256 {
			t.Errorf("stream n=%d: Go and Rust ciphertexts differ", v.PlaintextLen)
		}
		if v.Ciphertext != "" && hex.EncodeToString(ct) != v.Ciphertext {
			t.Errorf("stream n=%d: full ciphertext differs", v.PlaintextLen)
		}
	}
	pk := hk(t, unhex(t, f.Payload.DEK), unhex(t, f.Payload.FileNonce), []byte("paste/v2/payload"), 32)
	// HKDF(ikm=DEK, salt=file_nonce): argument order in hk is (ikm, salt, info).
	if hex.EncodeToString(pk) != f.Payload.Key {
		t.Errorf("payload key mismatch")
	}
	l := f.Link
	h := argon2.IDKey([]byte(l.Password), unhex(t, l.Salt), l.T, l.MKiB, l.P, 32)
	ikm := append(unhex(t, l.DEK), h...)
	if got := hex.EncodeToString(hk(t, ikm, nil, []byte("paste/v2/link"), 32)); got != l.Key {
		t.Errorf("link dek mismatch: %s != %s", got, l.Key)
	}
}

// A vector test that cannot fail proves nothing: flipping one bit of the reference output must be noticed.
func TestVectorCheckDetectsDifference(t *testing.T) {
	f := load(t)
	v := f.Strm[1]
	ct := seal(t, unhex(t, v.Key), []byte{7})
	ct[0] ^= 1
	if hex.EncodeToString(ct) == v.Ciphertext {
		t.Fatal("tampered ciphertext still equals the vector")
	}
}
