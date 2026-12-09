package vectors

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/argon2"
)

// openArchive is an independent reader of the .paste container (PROTOCOL.md section 9):
// "PSX1" | m u32 BE | t u32 BE | salt16 | STREAM, key = HKDF(Argon2id(pass,salt,m,t,1), info = label || header28).
func openArchive(t *testing.T, pass string, a []byte) ([]byte, bool) {
	t.Helper()
	if len(a) < 28+16 || string(a[:4]) != "PSX1" {
		return nil, false
	}
	m, tt := binary.BigEndian.Uint32(a[4:8]), binary.BigEndian.Uint32(a[8:12])
	if m < 64*1024 || m > 1<<20 || tt < 3 || tt > 16 {
		return nil, false
	}
	ikm := argon2.IDKey([]byte(pass), a[12:28], tt, m, 1, 32)
	key := hk(t, ikm, nil, append([]byte("paste/v2/archive"), a[:28]...), 32)
	return openStream(t, key, a[28:])
}

func TestRustArchiveOpensWithIndependentGoReader(t *testing.T) {
	raw, err := os.ReadFile("../../docs/vectors/core-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Archive struct {
			Passphrase   string `json:"passphrase"`
			PlaintextLen int    `json:"plaintext_len"`
			Archive      string `json:"archive"`
		} `json:"archive"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || f.Archive.Archive == "" {
		t.Fatalf("no archive vector: %v", err)
	}
	a, _ := hex.DecodeString(f.Archive.Archive)
	pt, ok := openArchive(t, f.Archive.Passphrase, a)
	if !ok || len(pt) != f.Archive.PlaintextLen {
		t.Fatalf("Go reader rejected the Rust archive (ok=%v len=%d)", ok, len(pt))
	}
	for i, b := range pt {
		if b != byte(i*31+7) {
			t.Fatalf("plaintext differs at %d", i)
		}
	}
	if _, ok := openArchive(t, f.Archive.Passphrase+"x", a); ok {
		t.Error("wrong passphrase accepted")
	}
	bad := bytes.Clone(a)
	bad[11] ^= 1 // header is bound into the key
	if _, ok := openArchive(t, f.Archive.Passphrase, bad); ok {
		t.Error("modified header accepted")
	}
}
