package vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
)

// compositeMessage is the message both halves sign: "paste/v2/sig" || 0x03 || len(ctx) || ctx || msg.
func compositeMessage(ctx string, msg []byte) []byte {
	m := append([]byte("paste/v2/sig"), 0x03, byte(len(ctx)))
	return append(append(m, ctx...), msg...)
}

// verifyComposite is the independent Go verifier: Ed25519 (64) || ML-DSA-65 (3309), both must verify.
func verifyComposite(pk []byte, ctx string, msg, sig []byte) bool {
	if len(pk) != 32+1952 || len(sig) != 64+3309 {
		return false
	}
	m := compositeMessage(ctx, msg)
	edOK := ed25519.Verify(pk[:32], m, sig[:64])
	mpk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[32:])
	if err != nil {
		return false
	}
	mlOK := mldsa.Verify(mpk, m, sig[64:], nil) == nil
	return edOK && mlOK
}

func TestRustCompositeSignatureVerifiesInGo(t *testing.T) {
	raw, err := os.ReadFile("../../docs/vectors/core-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		S struct {
			Seed      string `json:"seed"`
			PK        string `json:"pk"`
			Context   string `json:"context"`
			Message   string `json:"message"`
			Signature string `json:"signature"`
			Envelope  string `json:"signed_envelope"`
		} `json:"composite_signature"`
		E struct {
			DEK  string `json:"dek"`
			Meta string `json:"meta"`
		} `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	s := f.S
	seed, pk := unhex(t, s.Seed), unhex(t, s.PK)
	// the public key must come from the seeds with Go's own key derivation
	edPub := ed25519.NewKeyFromSeed(seed[:32]).Public().(ed25519.PublicKey)
	mlKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[32:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk, append(append([]byte{}, edPub...), mlKey.PublicKey().Bytes()...)) {
		t.Fatal("composite public key differs between Rust and Go")
	}
	msg, sig := unhex(t, s.Message), unhex(t, s.Signature)
	if !verifyComposite(pk, s.Context, msg, sig) {
		t.Fatal("Go rejects the Rust composite signature")
	}
	// each half is required, and context/message are bound
	for name, mod := range map[string]func(b []byte){
		"ed25519 half": func(b []byte) { b[0] ^= 1 },
		"ml-dsa half":  func(b []byte) { b[64] ^= 1 },
	} {
		c := bytes.Clone(sig)
		mod(c)
		if verifyComposite(pk, s.Context, msg, c) {
			t.Errorf("accepted with a broken %s", name)
		}
	}
	if verifyComposite(pk, "object", msg, sig) || verifyComposite(pk, s.Context, append(msg, 0), sig) {
		t.Error("context or message not bound")
	}

	// the signed envelope: trailer, signature over SHA-256(body), then the usual decoding of the body
	env := unhex(t, s.Envelope)
	tr := 3 + 3373
	body, trailer := env[:len(env)-tr], env[len(env)-tr:]
	if trailer[3373] != 3 || binary.BigEndian.Uint16(trailer[3374:]) != 3373 {
		t.Fatal("bad trailer")
	}
	digest := sha256.Sum256(body)
	if !verifyComposite(pk, "object", digest[:], trailer[:3373]) {
		t.Fatal("Go rejects the envelope signature")
	}
	if body[5]&4 == 0 {
		t.Fatal("signed flag not set")
	}
	body2 := bytes.Clone(body)
	body2[len(body2)-1] ^= 1
	d2 := sha256.Sum256(body2)
	if verifyComposite(pk, "object", d2[:], trailer[:3373]) {
		t.Error("signature accepted over a modified body")
	}
	meta, payload, ok := openEnvelope(t, unhex(t, f.E.DEK), body)
	if !ok || string(meta) != f.E.Meta || len(payload) != 100 {
		t.Errorf("signed body does not decode: ok=%v", ok)
	}
}
