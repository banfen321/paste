package vectors

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// openStream is the reference STREAM opener: it requires the final flag on the last chunk and nothing after it.
func openStream(t *testing.T, key, ct []byte) ([]byte, bool) {
	t.Helper()
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	const full = 1<<16 + 16
	var out []byte
	if len(ct) < 16 {
		return nil, false
	}
	n := (len(ct) + full - 1) / full
	for i := range n {
		part := ct[i*full : min((i+1)*full, len(ct))]
		last := i == n-1
		if !last && len(part) != full {
			return nil, false
		}
		pt, err := aead.Open(nil, nonce(uint64(i), last), part, nil)
		if err != nil {
			return nil, false
		}
		out = append(out, pt...)
	}
	return out, true
}

// openEnvelope is an independent decoder of PROTOCOL.md 4.1 for device and link objects.
func openEnvelope(t *testing.T, dek, env []byte) (meta, payload []byte, ok bool) {
	t.Helper()
	if len(env) < 26 || string(env[:4]) != "PST2" || env[4] != 2 || env[6] != 1 || env[7] != 16 {
		return nil, nil, false
	}
	flags := env[5]
	nonceF := env[8:24]
	n := int(binary.BigEndian.Uint16(env[24:26]))
	end := 26 + n*(1+16+1+1120+48)
	if flags&2 != 0 {
		end += 28
	}
	if len(env) < end+32+4 {
		return nil, nil, false
	}
	mk := hk(t, dek, nil, []byte("paste/v2/header"), 32)
	m := hmac.New(sha256.New, mk)
	m.Write(env[:end])
	if !hmac.Equal(m.Sum(nil), env[end:end+32]) { // verified before anything is decrypted
		return nil, nil, false
	}
	ml := int(binary.BigEndian.Uint32(env[end+32 : end+36]))
	if ml > 64*1024+16 || len(env) < end+36+ml {
		return nil, nil, false
	}
	metaKey := hk(t, dek, nonceF, []byte("paste/v2/meta"), 32)
	payKey := hk(t, dek, nonceF, []byte("paste/v2/payload"), 32)
	meta, ok1 := openStream(t, metaKey, env[end+36:end+36+ml])
	payload, ok2 := openStream(t, payKey, env[end+36+ml:])
	return meta, payload, ok1 && ok2
}

func TestRustEnvelopesOpenWithIndependentGoDecoder(t *testing.T) {
	raw, err := os.ReadFile("../../docs/vectors/core-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		E struct {
			Meta       string `json:"meta"`
			Seed       string `json:"seed"`
			KeyID      string `json:"key_id"`
			DEK        string `json:"dek"`
			Device     string `json:"device"`
			Link       string `json:"link"`
			PayloadLen int    `json:"payload_len"`
		} `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	e := f.E
	want := make([]byte, e.PayloadLen)
	for i := range want {
		want[i] = byte(i*31 + 7)
	}
	// link object: the fragment key opens it directly
	meta, payload, ok := openEnvelope(t, unhex(t, e.DEK), unhex(t, e.Link))
	if !ok || string(meta) != e.Meta || !bytes.Equal(payload, want) {
		t.Fatalf("link envelope: ok=%v meta=%q", ok, meta)
	}
	// device object: unwrap the DEK with the X-Wing seed first
	env := unhex(t, e.Device)
	ct := env[26+18 : 26+18+1120]
	wrapped := env[26+18+1120 : 26+1186]
	_, ss := xwingDecap(t, unhex(t, e.Seed), ct)
	wk := hk(t, ss, nil, append([]byte("paste/v2/wrap"), unhex(t, e.KeyID)...), 32)
	aead, _ := chacha20poly1305.New(wk)
	dek, err := aead.Open(nil, make([]byte, 12), wrapped, env[8:24])
	if err != nil || hex.EncodeToString(dek) != e.DEK {
		t.Fatalf("unwrap: %v", err)
	}
	meta, payload, ok = openEnvelope(t, dek, env)
	if !ok || string(meta) != e.Meta || !bytes.Equal(payload, want) {
		t.Fatalf("device envelope: ok=%v", ok)
	}
	// every single-byte corruption must be rejected by the Go decoder too
	for i := range env {
		c := bytes.Clone(env)
		c[i] ^= 1
		if _, _, ok := openEnvelope(t, dek, c); ok {
			t.Fatalf("Go decoder accepted a flip at byte %d", i)
		}
	}
	// wrong key and truncation
	if _, _, ok := openEnvelope(t, make([]byte, 32), env); ok {
		t.Error("wrong DEK accepted")
	}
	if _, _, ok := openEnvelope(t, dek, env[:len(env)-1]); ok {
		t.Error("truncated envelope accepted")
	}
}
