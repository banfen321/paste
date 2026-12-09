package vectors

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// xwingDecap is an independent X-Wing (draft-ietf-hpke-xwing-06) decapsulation built from the Go standard
// library: seed -> SHAKE256 -> ML-KEM-768 seed and X25519 key; ss = SHA3-256(ssM || ssX || ctX || pkX || label).
func xwingDecap(t *testing.T, seed, ct []byte) (pk, ss []byte) {
	t.Helper()
	if len(seed) != 32 || len(ct) != 1120 {
		t.Fatalf("bad sizes: seed %d ct %d", len(seed), len(ct))
	}
	exp := make([]byte, 96)
	sh := sha3.NewSHAKE256()
	sh.Write(seed)
	sh.Read(exp)
	dk, err := mlkem.NewDecapsulationKey768(exp[:64])
	if err != nil {
		t.Fatal(err)
	}
	skX, err := ecdh.X25519().NewPrivateKey(exp[64:])
	if err != nil {
		t.Fatal(err)
	}
	pkX := skX.PublicKey().Bytes()
	pk = append(dk.EncapsulationKey().Bytes(), pkX...)
	ssM, err := dk.Decapsulate(ct[:1088])
	if err != nil {
		t.Fatal(err)
	}
	ctX, err := ecdh.X25519().NewPublicKey(ct[1088:])
	if err != nil {
		t.Fatal(err)
	}
	ssX, err := skX.ECDH(ctX)
	if err != nil {
		t.Fatal(err)
	}
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ct[1088:])
	h.Write(pkX)
	h.Write([]byte(`\.//^\`))
	return pk, h.Sum(nil)
}

func TestOfficialXWingKATsAgainstGoStdlib(t *testing.T) {
	raw, err := os.ReadFile("../../docs/vectors/xwing-draft06-kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var kats []struct{ Seed, PK, CT, SS string }
	if err := json.Unmarshal(raw, &kats); err != nil {
		t.Fatal(err)
	}
	if len(kats) < 3 {
		t.Fatalf("only %d KATs", len(kats))
	}
	for i, k := range kats {
		pk, ss := xwingDecap(t, unhex(t, k.Seed), unhex(t, k.CT))
		if hex.EncodeToString(pk) != k.PK || hex.EncodeToString(ss) != k.SS {
			t.Errorf("kat %d: Go stdlib X-Wing disagrees with the draft vector", i)
		}
	}
}

func TestRustWrapOpensWithGoReference(t *testing.T) {
	raw, err := os.ReadFile("../../docs/vectors/core-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		W struct {
			Seed      string `json:"seed"`
			PK        string `json:"pk"`
			KeyID     string `json:"key_id"`
			FileNonce string `json:"file_nonce"`
			DEK       string `json:"dek"`
			KemCT     string `json:"kem_ct"`
			Wrapped   string `json:"wrapped"`
		} `json:"wrap_dek"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	w := f.W
	pk, ss := xwingDecap(t, unhex(t, w.Seed), unhex(t, w.KemCT))
	if hex.EncodeToString(pk) != w.PK {
		t.Fatal("public key differs")
	}
	// key_id = SHA-256(kem pk || sig pk)[:16]
	wk := hk(t, ss, nil, append([]byte("paste/v2/wrap"), unhex(t, w.KeyID)...), 32)
	aead, err := chacha20poly1305.New(wk)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := aead.Open(nil, make([]byte, 12), unhex(t, w.Wrapped), unhex(t, w.FileNonce))
	if err != nil {
		t.Fatalf("Go cannot open the Rust-wrapped DEK: %v", err)
	}
	if hex.EncodeToString(dek) != w.DEK {
		t.Error("DEK differs")
	}
	// the wrong file_nonce (AAD) must fail
	if _, err := aead.Open(nil, make([]byte, 12), unhex(t, w.Wrapped), make([]byte, 16)); err == nil {
		t.Error("wrap opened with the wrong AAD")
	}
}
