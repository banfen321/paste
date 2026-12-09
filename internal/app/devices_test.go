package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// goDev is a device made with the Go standard library (Ed25519 + ML-DSA-65; the KEM key is opaque to the server).
type goDev struct {
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
	kem []byte
}

func newGoDev(t testing.TB, seed byte) goDev {
	t.Helper()
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return goDev{ed: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed ^ 0x5a}, 32)), ml: ml, kem: bytes.Repeat([]byte{seed}, kemPKLen)}
}

func (d goDev) sigPK() []byte {
	return append(append([]byte{}, d.ed.Public().(ed25519.PublicKey)...), d.ml.PublicKey().Bytes()...)
}

func (d goDev) kid() [16]byte { return keyID(d.kem, d.sigPK()) }

func (d goDev) hexKid() string { k := d.kid(); return hex.EncodeToString(k[:]) }

func (d goDev) sign(t testing.TB, ctx string, msg []byte) []byte {
	t.Helper()
	m := append([]byte("paste/v2/sig"), 0x03, byte(len(ctx)))
	m = append(append(m, ctx...), msg...)
	ms, err := d.ml.SignDeterministic(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	return append(ed25519.Sign(d.ed, m), ms...)
}

func (d goDev) entry(label string, created uint64) mfEntry {
	return mfEntry{KeyID: d.kid(), Created: created, Label: label, KemPK: d.kem, SigPK: d.sigPK()}
}

// bytes serialises a manifest body (test-only writer; production only parses).
func (m *manifest) bytes() []byte {
	b := append([]byte("PSM1"), binary.BigEndian.AppendUint64(nil, m.Counter)...)
	b = append(append(b, byte(len(m.Name))), m.Name...)
	b = append(b, byte(len(m.Entries)))
	for _, e := range m.Entries {
		b = append(b, e.KeyID[:]...)
		b = binary.BigEndian.AppendUint64(b, e.Created)
		b = binary.BigEndian.AppendUint64(b, e.Revoked)
		b = append(append(b, byte(len(e.Label))), e.Label...)
		b = append(append(b, e.KemPK...), e.SigPK...)
	}
	return append(b, m.Signer[:]...)
}

func (m manifest) clone() *manifest {
	m.Entries = append([]mfEntry(nil), m.Entries...)
	return &m
}

func signMf(t testing.TB, m *manifest, d goDev) ([]byte, []byte) {
	t.Helper()
	m.Signer = d.kid()
	body := m.bytes()
	return body, d.sign(t, "manifest", body)
}

func genesis(name string, d goDev) *manifest {
	return &manifest{Counter: 1, Name: name, Entries: []mfEntry{d.entry("root", 100)}}
}

func next(m *manifest, mod func(*manifest)) *manifest {
	n := m.clone()
	n.Counter++
	if mod != nil {
		mod(n)
	}
	return n
}

func TestManifestVectorsFromRust(t *testing.T) {
	raw, err := os.ReadFile("../../docs/vectors/core-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		M struct {
			Name  string
			Chain []struct{ Body, Sig string }
		} `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &f); err != nil || len(f.M.Chain) != 2 {
		t.Fatalf("vectors: %v", err)
	}
	dec := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	m1, l1, err := checkManifest(f.M.Name, nil, dec(f.M.Chain[0].Body), dec(f.M.Chain[0].Sig))
	if err != nil || l1 != mfGenesis {
		t.Fatalf("v1: %v %v", l1, err)
	}
	m2, l2, err := checkManifest(f.M.Name, m1, dec(f.M.Chain[1].Body), dec(f.M.Chain[1].Sig))
	if err != nil || l2 != mfNext || len(m2.Entries) != 2 || m2.Entries[1].Label != "phone" {
		t.Fatalf("v2: %+v %v %v", m2, l2, err)
	}
	if !bytes.Equal(m2.bytes(), dec(f.M.Chain[1].Body)) {
		t.Error("Go writer differs from the Rust body")
	}
	bad := dec(f.M.Chain[1].Body)
	bad[len(bad)-20] ^= 1
	if _, _, err := checkManifest(f.M.Name, m1, bad, dec(f.M.Chain[1].Sig)); err == nil {
		t.Error("tampered Rust manifest accepted")
	}
}

func TestCheckManifestRules(t *testing.T) {
	a, b, x := newGoDev(t, 1), newGoDev(t, 2), newGoDev(t, 3)
	g := genesis("alice", a)
	gb, gs := signMf(t, g, a)
	m1, _, err := checkManifest("alice", nil, gb, gs)
	if err != nil {
		t.Fatal(err)
	}
	m2 := next(m1, func(m *manifest) { m.Entries = append(m.Entries, b.entry("phone", 200)) })
	b2, s2 := signMf(t, m2, a)
	v2, link, err := checkManifest("alice", m1, b2, s2)
	if err != nil || link != mfNext {
		t.Fatalf("next: %v %v", link, err)
	}
	revoked := next(v2, func(m *manifest) { m.Entries[0].Revoked = 300 })
	rb, rs := signMf(t, revoked, b)
	v3, _, err := checkManifest("alice", v2, rb, rs)
	if err != nil || v3.active(a.kid()) || !v3.active(b.kid()) {
		t.Fatalf("revoke by second device: %v", err)
	}
	reset := &manifest{Counter: 4, Name: "alice", Entries: []mfEntry{x.entry("new", 400)}}
	xb, xs := signMf(t, reset, x)
	if _, link, err := checkManifest("alice", v3, xb, xs); err != nil || link != mfReset {
		t.Fatalf("reset: %v %v", link, err)
	}

	refused := map[string]struct {
		prev    *manifest
		m       *manifest
		signer  goDev
		mutBody func([]byte) []byte
		mutSig  func([]byte) []byte
		name    string
	}{
		"other account name":     {nil, genesis("bob", a), a, nil, nil, ""},
		"genesis counter 2":      {nil, next(genesis("alice", a), nil), a, nil, nil, ""},
		"genesis two entries":    {nil, next(m2, func(m *manifest) { m.Counter = 1 }), a, nil, nil, ""},
		"genesis by non-root":    {nil, genesis("alice", a), b, nil, nil, ""},
		"broken ed25519 half":    {nil, genesis("alice", a), a, nil, func(s []byte) []byte { s[0] ^= 1; return s }, ""},
		"broken ml-dsa half":     {nil, genesis("alice", a), a, nil, func(s []byte) []byte { s[100] ^= 1; return s }, ""},
		"short signature":        {nil, genesis("alice", a), a, nil, func(s []byte) []byte { return s[1:] }, ""},
		"tampered body":          {nil, genesis("alice", a), a, func(b []byte) []byte { b[len(b)-30] ^= 1; return b }, nil, ""},
		"counter skips":          {m1, next(next(m1, nil), func(m *manifest) { m.Entries = append(m.Entries, b.entry("p", 2)) }), a, nil, nil, ""},
		"signer added by itself": {m1, m2.clone(), b, nil, nil, ""},
		"signer is outsider":     {m1, next(m1, func(m *manifest) { m.Entries = append(m.Entries, x.entry("x", 2)) }), x, nil, nil, ""},
		"revoked signer":         {v3, next(v3, func(m *manifest) { m.Entries = append(m.Entries, x.entry("x", 2)) }), a, nil, nil, ""},
		"entry removed":          {v2, next(v2, func(m *manifest) { m.Entries = m.Entries[:1] }), a, nil, nil, ""},
		"entry relabelled":       {v2, next(v2, func(m *manifest) { m.Entries[1].Label = "evil" }), a, nil, nil, ""},
		"entry created changed":  {v2, next(v2, func(m *manifest) { m.Entries[1].Created = 1 }), a, nil, nil, ""},
		"entry key swapped":      {v2, next(v2, func(m *manifest) { m.Entries[1].KemPK = x.kem }), a, nil, nil, ""},
		"revocation undone":      {v3, next(v3, func(m *manifest) { m.Entries[0].Revoked = 0 }), b, nil, nil, ""},
		"revocation changed":     {v3, next(v3, func(m *manifest) { m.Entries[0].Revoked = 9 }), b, nil, nil, ""},
		"key id mismatch":        {m1, next(m2, func(m *manifest) { m.Counter = 2; m.Entries[1].KeyID[0] ^= 1 }), a, nil, nil, ""},
		"duplicate entry":        {m1, next(m1, func(m *manifest) { m.Entries = append(m.Entries, m.Entries[0]) }), a, nil, nil, ""},
		"reset with two entries": {v3, &manifest{Counter: 4, Name: "alice", Entries: []mfEntry{x.entry("n", 1), b.entry("phone", 200)}}, x, nil, nil, ""},
		"reset signed by old":    {v3, &manifest{Counter: 4, Name: "alice", Entries: []mfEntry{x.entry("n", 1)}}, b, nil, nil, ""},
	}
	for name, c := range refused {
		body, sig := signMf(t, c.m, c.signer)
		if c.mutBody != nil {
			body = c.mutBody(bytes.Clone(body))
		}
		if c.mutSig != nil {
			sig = c.mutSig(bytes.Clone(sig))
		}
		if _, _, err := checkManifest("alice", c.prev, body, sig); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseManifestMalformed(t *testing.T) {
	a := newGoDev(t, 1)
	g := genesis("alice", a)
	body, _ := signMf(t, g, a)
	if m, err := parseManifest(body); err != nil || m.Name != "alice" || m.Entries[0].Label != "root" {
		t.Fatalf("parse: %v", err)
	}
	for _, n := range []int{0, 3, 4, 11, 12, 13, 18, 19, 40, len(body) - 1} {
		if _, err := parseManifest(body[:n]); err == nil {
			t.Errorf("cut at %d accepted", n)
		}
	}
	mut := func(i int, v byte) []byte { b := bytes.Clone(body); b[i] = v; return b }
	for name, b := range map[string][]byte{
		"trailing byte": append(bytes.Clone(body), 0),
		"magic":         mut(0, 'X'),
		"empty name":    mut(12, 0),
		"name too long": mut(12, mfMaxName+1),
		"bad utf-8":     mut(13, 0xff),
		"no entries":    mut(18, 0),
		"too many":      mut(18, mfMaxEntries+1),
		"label length":  mut(19+16+16, mfMaxLabel+1),
	} {
		if _, err := parseManifest(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

type devClient struct {
	*client
	t testing.TB
}

func (c devClient) json(method, path string, v any) (int, map[string]any) {
	c.t.Helper()
	var body *bytes.Reader
	if v != nil {
		b, _ := json.Marshal(v)
		body = bytes.NewReader(b)
	} else {
		body = bytes.NewReader(nil)
	}
	r, b := c.do(method, path, body, nil)
	var out map[string]any
	json.Unmarshal(b, &out)
	return r.StatusCode, out
}

func (c devClient) putManifest(body, sig []byte, code, recovery string) int {
	c.t.Helper()
	st, _ := c.json("PUT", "/api/v2/manifest", map[string]string{"body": mfB64.EncodeToString(body), "sig": mfB64.EncodeToString(sig), "code": code, "recovery": recovery})
	return st
}

func codeFor(e *appEnv, user string) string {
	var in struct{ Code string }
	json.Unmarshal([]byte(stepCode(e, user)), &in)
	return in.Code
}

func loggedIn(e *appEnv, user string) devClient {
	e.addUser(user)
	c := &client{e: e}
	c.loginOK(user)
	return devClient{c, e.t}
}

// publish gives the account a genesis manifest with device d.
func publish(t *testing.T, e *appEnv, c devClient, user string, d goDev) *manifest {
	t.Helper()
	m := genesis(user, d)
	body, sig := signMf(t, m, d)
	if st := c.putManifest(body, sig, codeFor(e, user), ""); st != 200 {
		t.Fatalf("genesis %s: %d", user, st)
	}
	return m
}

func TestManifestAPI(t *testing.T) {
	e := newEnv(t, nil)
	alice, bob := loggedIn(e, "alice"), loggedIn(e, "bob")
	a1, a2, x := newGoDev(t, 1), newGoDev(t, 2), newGoDev(t, 3)

	if st, out := bob.json("GET", "/api/v2/manifest/alice", nil); st != 200 || len(out["chain"].([]any)) != 0 {
		t.Fatalf("empty chain: %d %v", st, out)
	}
	if st, _ := bob.json("GET", "/api/v2/manifest/nobody", nil); st != 404 {
		t.Errorf("unknown user: %d", st)
	}
	g := genesis("alice", a1)
	gb, gs := signMf(t, g, a1)
	e.advance(freshLoginWindow + time.Minute) // a recent sign-in would stand in for the code (see TestFirstDeviceRightAfterLogin)
	if st := alice.putManifest(gb, gs, "", ""); st != 403 {
		t.Errorf("genesis without authenticator code: %d", st)
	}
	if st := alice.putManifest(gb, gs, "000000", ""); st != 403 {
		t.Errorf("genesis with wrong code: %d", st)
	}
	if st := bob.putManifest(gb, gs, codeFor(e, "bob"), ""); st != 400 {
		t.Errorf("bob publishing alice's manifest: %d", st)
	}
	if st := alice.putManifest(gb, gs, codeFor(e, "alice"), ""); st != 200 {
		t.Fatalf("genesis: %d", st)
	}
	if st := alice.putManifest([]byte("x"), gs, "", ""); st != 400 {
		t.Errorf("garbage body: %d", st)
	}
	if st, _ := alice.json("PUT", "/api/v2/manifest", map[string]string{"body": "!!", "sig": "!!"}); st != 400 {
		t.Errorf("bad base64: %d", st)
	}
	if r, _ := alice.do("PUT", "/api/v2/manifest", strings.NewReader("{"), nil); r.StatusCode != 400 {
		t.Errorf("bad json: %d", r.StatusCode)
	}
	// next version: signed by the existing device, no code needed
	m2 := next(g, func(m *manifest) { m.Entries = append(m.Entries, a2.entry("phone", 200)) })
	b2, s2 := signMf(t, m2, a1)
	if st := alice.putManifest(b2, s2, "", ""); st != 200 {
		t.Fatalf("next: %d", st)
	}
	// a stolen session cannot add its own key: signer not in the previous version
	forged := next(m2, func(m *manifest) { m.Entries = append(m.Entries, x.entry("evil", 300)) })
	fb, fs := signMf(t, forged, x)
	if st := alice.putManifest(fb, fs, codeFor(e, "alice"), ""); st != 400 {
		t.Errorf("forged next: %d", st)
	}
	// lost race: the store refuses a counter that already exists
	if ok, err := e.a.st.addManifest(mustUser(t, e, "alice").ID, m2, b2, s2, "", e.cfg.Now()); ok || err != nil {
		t.Errorf("duplicate counter stored: %v %v", ok, err)
	}

	if st, out := bob.json("GET", "/api/v2/manifest/Alice?since=1", nil); st != 200 || len(out["chain"].([]any)) != 1 || out["name"] != "alice" {
		t.Errorf("since=1: %d %v", st, out)
	}

	// reset needs the authenticator code and an unused recovery code, which is consumed
	codes, err := e.a.NewRecoveryCodes("alice")
	if err != nil {
		t.Fatal(err)
	}
	reset := &manifest{Counter: 3, Name: "alice", Entries: []mfEntry{x.entry("new", 400)}}
	rb, rs := signMf(t, reset, x)
	if st := alice.putManifest(rb, rs, codeFor(e, "alice"), ""); st != 403 {
		t.Errorf("reset without recovery code: %d", st)
	}
	if st := alice.putManifest(rb, rs, codeFor(e, "alice"), "AAAAA-BBBBB-CCCCC-DDDDD"); st != 403 {
		t.Errorf("reset with wrong recovery code: %d", st)
	}
	if st := alice.putManifest(rb, rs, "", codes[0]); st != 403 {
		t.Errorf("reset without authenticator code: %d", st)
	}
	if st := alice.putManifest(rb, rs, codeFor(e, "alice"), codes[0]); st != 200 {
		t.Fatalf("reset: %d", st)
	}
	if ok, _ := e.a.st.hasUnusedRecoveryCode(mustUser(t, e, "alice").ID, func() string {
		n, _ := normalizeRecovery(codes[0])
		h, _ := e.a.findRecoveryHash(mustUser(t, e, "alice").ID, n)
		return h
	}()); ok {
		t.Error("recovery code not consumed")
	}
	if !strings.Contains(e.logs.String(), "manifest v3 for alice (reset)") {
		t.Error("reset not logged")
	}

	// API tokens cannot touch devices
	tok, err := e.a.AddToken("alice", "cli", false)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := e.bearer(tok, "GET", "/api/v2/manifest/alice", "", nil); r.StatusCode != 401 && r.StatusCode != 403 {
		t.Errorf("bearer token on v2: %d", r.StatusCode)
	}
}

func mustUser(t *testing.T, e *appEnv, name string) *User {
	t.Helper()
	u, err := e.a.st.userByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestDeviceRequests(t *testing.T) {
	e := newEnv(t, nil)
	alice, bob := loggedIn(e, "alice"), loggedIn(e, "bob")
	a1 := newGoDev(t, 1)
	g := publish(t, e, alice, "alice", a1)
	req := func(c devClient, d goDev, label string) (int, map[string]any) {
		return c.json("POST", "/api/v2/devices/requests", map[string]string{
			"kem_pk": mfB64.EncodeToString(d.kem), "sig_pk": mfB64.EncodeToString(d.sigPK()), "label": label})
	}
	if st, _ := alice.json("POST", "/api/v2/devices/requests", map[string]string{"kem_pk": "AA", "sig_pk": "AA"}); st != 400 {
		t.Errorf("short keys: %d", st)
	}
	if r, _ := alice.do("POST", "/api/v2/devices/requests", strings.NewReader("{"), nil); r.StatusCode != 400 {
		t.Errorf("bad json: %d", r.StatusCode)
	}
	if st, _ := req(alice, a1, "again"); st != 409 {
		t.Errorf("request for a device already in the manifest: %d", st)
	}
	d2 := newGoDev(t, 2)
	st, out := req(alice, d2, "  phone\u202e\x00 "+strings.Repeat("\u00e9", 40))
	if st != 200 || out["key_id"] != d2.hexKid() {
		t.Fatalf("request: %d %v", st, out)
	}
	if st, _ := req(alice, d2, "dup"); st != 409 {
		t.Errorf("duplicate request: %d", st)
	}
	r, b := alice.do("GET", "/api/v2/devices/requests", nil, nil)
	var list []devRequest
	json.Unmarshal(b, &list)
	if r.StatusCode != 200 || len(list) != 1 || list[0].KeyID != d2.hexKid() || list[0].SigPK != mfB64.EncodeToString(d2.sigPK()) {
		t.Fatalf("list: %d %s", r.StatusCode, b)
	}
	if l := list[0].Label; len(l) > mfMaxLabel || strings.ContainsAny(l, "\u202e\x00") || !strings.HasPrefix(l, "phone") {
		t.Errorf("label not cleaned: %q (%d bytes)", l, len(l))
	}
	// requests are per account
	if _, b := bob.do("GET", "/api/v2/devices/requests", nil, nil); string(b) != "[]\n" && string(b) != "[]" {
		t.Errorf("bob sees alice's requests: %s", b)
	}
	if st, _ := bob.json("DELETE", "/api/v2/devices/requests/"+jsonNum(list[0].ID), nil); st != 404 {
		t.Errorf("bob deleting alice's request: %d", st)
	}
	// approval (a manifest that adds the key) removes the request
	m2 := next(g, func(m *manifest) { m.Entries = append(m.Entries, d2.entry("phone", 200)) })
	b2, s2 := signMf(t, m2, a1)
	if st := alice.putManifest(b2, s2, "", ""); st != 200 {
		t.Fatal(st)
	}
	if _, b := alice.do("GET", "/api/v2/devices/requests", nil, nil); !strings.HasPrefix(string(b), "[]") {
		t.Errorf("approved request still listed: %s", b)
	}
	// at most five pending, and they expire
	for i := range devRequestMax {
		if st, _ := req(alice, newGoDev(t, byte(10+i)), "d"); st != 200 {
			t.Fatalf("request %d: %d", i, st)
		}
	}
	if st, _ := req(alice, newGoDev(t, 40), "d"); st != 429 {
		t.Errorf("sixth request: %d", st)
	}
	_, b = alice.do("GET", "/api/v2/devices/requests", nil, nil)
	json.Unmarshal(b, &list)
	if st, _ := alice.json("DELETE", "/api/v2/devices/requests/"+jsonNum(list[0].ID), nil); st != 200 {
		t.Errorf("delete own request: %d", st)
	}
	if st, _ := alice.json("DELETE", "/api/v2/devices/requests/"+jsonNum(list[0].ID), nil); st != 404 {
		t.Errorf("delete twice: %d", st)
	}
	e.advance(devRequestTTL + time.Minute)
	if _, b := alice.do("GET", "/api/v2/devices/requests", nil, nil); !strings.HasPrefix(string(b), "[]") {
		t.Errorf("expired requests listed: %s", b)
	}
}

func jsonNum(n int64) string { b, _ := json.Marshal(n); return string(b) }

// envelope builds the start of a user-to-user envelope v2 addressed to kids, followed by an opaque payload.
func envelope(flags byte, kids ...[16]byte) []byte {
	b := []byte{'P', 'S', 'T', '2', 2, flags, 1, 16}
	b = append(b, bytes.Repeat([]byte{7}, 16)...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(kids)))
	for _, k := range kids {
		b = append(b, 1)
		b = append(b, k[:]...)
		b = append(b, 1)
		b = append(b, make([]byte, 1120+48)...)
	}
	return append(b, []byte("sealed payload and signature")...)
}

func TestSendAndInbox(t *testing.T) {
	e := newEnv(t, nil)
	alice, bob, carol := loggedIn(e, "alice"), loggedIn(e, "bob"), loggedIn(e, "carol")
	a1, b1, c1 := newGoDev(t, 1), newGoDev(t, 2), newGoDev(t, 3)
	publish(t, e, alice, "alice", a1)
	send := func(c devClient, q string, body []byte) (int, map[string]any) {
		r, b := c.do("POST", "/api/v2/send?"+q, bytes.NewReader(body), nil)
		var out map[string]any
		json.Unmarshal(b, &out)
		return r.StatusCode, out
	}
	q := "to=bob&from_key=" + a1.hexKid()
	if st, _ := send(alice, q, envelope(4, b1.kid())); st != 409 {
		t.Errorf("recipient without devices: %d", st)
	}
	publish(t, e, bob, "bob", b1)
	if st, _ := send(carol, "to=bob&from_key="+c1.hexKid(), envelope(4, b1.kid())); st != 403 {
		t.Errorf("sender without manifest: %d", st)
	}

	env := envelope(4, b1.kid(), a1.kid()) // bob's device plus the sender's own copy
	st, out := send(alice, q, env)
	if st != 200 {
		t.Fatalf("send: %d %v", st, out)
	}
	id := out["id"].(string)
	r, b := bob.do("GET", "/api/v2/inbox", nil, nil)
	var in []InboxItem
	json.Unmarshal(b, &in)
	if r.StatusCode != 200 || len(in) != 1 || in[0].ID != id || in[0].Sender != "alice" || in[0].SenderKey != a1.hexKid() || in[0].Size != int64(len(env)) {
		t.Fatalf("inbox: %d %s", r.StatusCode, b)
	}
	if in[0].Expires-in[0].Created != int64(inboxTTL.Seconds()) {
		t.Errorf("default ttl: %d", in[0].Expires-in[0].Created)
	}
	if r, got := bob.do("GET", "/api/v2/inbox/"+id, nil, nil); r.StatusCode != 200 || !bytes.Equal(got, env) || r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("read: %d %q", r.StatusCode, r.Header.Get("Content-Type"))
	}
	if raw, _ := os.ReadFile(e.a.blobPath(id)); bytes.Contains(raw, []byte("sealed payload")) {
		t.Error("inbox blob not encrypted at rest")
	}
	// only the recipient sees it
	if r, _ := alice.do("GET", "/api/v2/inbox/"+id, nil, nil); r.StatusCode != 404 {
		t.Errorf("sender reads recipient inbox: %d", r.StatusCode)
	}
	if _, b := carol.do("GET", "/api/v2/inbox", nil, nil); !strings.HasPrefix(string(b), "[]") {
		t.Errorf("carol inbox: %s", b)
	}
	// counts against the recipient's quota
	var me struct{ Used int64 }
	_, mb := bob.do("GET", "/api/me", nil, nil)
	json.Unmarshal(mb, &me)
	if me.Used != int64(len(env)) {
		t.Errorf("bob used %d, want %d", me.Used, len(env))
	}

	for name, c := range map[string]struct {
		q    string
		body []byte
		want int
	}{
		"unknown recipient":          {"to=nobody&from_key=" + a1.hexKid(), env, 404},
		"bad from_key":               {"to=bob&from_key=zz", env, 400},
		"from_key of someone else":   {"to=bob&from_key=" + b1.hexKid(), env, 403},
		"ttl too short":              {q + "&ttl=5", env, 400},
		"ttl not a number":           {q + "&ttl=x", env, 400},
		"ttl too long":               {q + "&ttl=999999999", env, 400},
		"unsigned":                   {q, envelope(0, b1.kid()), 400},
		"link mode":                  {q, envelope(5, b1.kid()), 400},
		"no recipients":              {q, envelope(4), 400},
		"stranger key":               {q, envelope(4, b1.kid(), c1.kid()), 400},
		"only own devices":           {q, envelope(4, a1.kid()), 400},
		"bad magic":                  {q, append([]byte("XXXX"), env[4:]...), 400},
		"truncated header":           {q, env[:100], 400},
		"short fixed part":           {q, env[:10], 400},
		"reserved recipient kind":    {q, func() []byte { b := bytes.Clone(env); b[26] = 2; return b }(), 400},
		"unknown kem id":             {q, func() []byte { b := bytes.Clone(env); b[26+17] = 9; return b }(), 400},
		"too many recipients header": {q, func() []byte { b := bytes.Clone(env); b[24], b[25] = 0xff, 0xff; return b }(), 400},
	} {
		if st, out := send(alice, c.q, c.body); st != c.want {
			t.Errorf("%s: %d %v, want %d", name, st, out, c.want)
		}
	}

	// sending to oneself (between own devices) works; custom ttl
	if st, _ := send(alice, "to=alice&ttl=3600&from_key="+a1.hexKid(), envelope(4, a1.kid())); st != 200 {
		t.Errorf("send to self: %d", st)
	}

	// orphan sweep keeps inbox blobs; expiry removes them
	e.advance(2 * time.Hour)
	e.a.Sweep()
	if r, _ := bob.do("GET", "/api/v2/inbox/"+id, nil, nil); r.StatusCode != 200 {
		t.Fatalf("inbox blob swept as orphan: %d", r.StatusCode)
	}
	if st, _ := bob.json("DELETE", "/api/v2/inbox/"+id, nil); st != 200 {
		t.Errorf("delete: %d", st)
	}
	if st, _ := bob.json("DELETE", "/api/v2/inbox/"+id, nil); st != 404 {
		t.Errorf("delete twice: %d", st)
	}
	if _, err := os.Stat(e.a.blobPath(id)); !os.IsNotExist(err) {
		t.Error("blob left after delete")
	}
	st, out = send(alice, q, env)
	id2, _ := out["id"].(string)
	e.advance(inboxTTL + time.Hour)
	e.a.Sweep()
	bob.loginOK("bob")
	if r, _ := bob.do("GET", "/api/v2/inbox/"+id2, nil, nil); st != 200 || r.StatusCode != 404 {
		t.Errorf("expired inbox item readable: %d", r.StatusCode)
	}
	if _, err := os.Stat(e.a.blobPath(id2)); !os.IsNotExist(err) {
		t.Error("expired inbox blob not removed")
	}
}

func TestSendLimits(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxFile = 8 << 10; c.UserQuota = 7 << 10 })
	alice, bob := loggedIn(e, "alice"), loggedIn(e, "bob")
	a1, b1 := newGoDev(t, 1), newGoDev(t, 2)
	publish(t, e, alice, "alice", a1)
	publish(t, e, bob, "bob", b1)
	q := "/api/v2/send?to=bob&from_key=" + a1.hexKid()
	big := append(envelope(4, b1.kid()), make([]byte, 9<<10)...)
	if r, _ := alice.do("POST", q, bytes.NewReader(big), nil); r.StatusCode != 413 {
		t.Errorf("too large: %d", r.StatusCode)
	}
	// chunked (no Content-Length): the limit still applies while streaming
	if r, _ := alice.do("POST", q, struct{ *bytes.Reader }{bytes.NewReader(big)}, nil); r.StatusCode != 413 {
		t.Errorf("too large, chunked: %d", r.StatusCode)
	}
	over := append(envelope(4, b1.kid()), make([]byte, 5<<10)...)
	if r, _ := alice.do("POST", q, bytes.NewReader(over), nil); r.StatusCode != 200 {
		t.Fatalf("first: %d", r.StatusCode)
	}
	if r, _ := alice.do("POST", q, bytes.NewReader(over), nil); r.StatusCode != 507 {
		t.Errorf("recipient quota: %d", r.StatusCode)
	}
	if r, _ := alice.do("POST", q, struct{ *bytes.Reader }{bytes.NewReader(over)}, nil); r.StatusCode != 507 {
		t.Errorf("recipient quota, chunked: %d", r.StatusCode)
	}
	if entries, _ := os.ReadDir(e.a.blobPath("")); len(entries) != 1 {
		t.Errorf("refused uploads left %d blobs", len(entries))
	}
}

func TestInboxCorruptBlob(t *testing.T) {
	e := newEnv(t, nil)
	alice, bob := loggedIn(e, "alice"), loggedIn(e, "bob")
	a1, b1 := newGoDev(t, 1), newGoDev(t, 2)
	publish(t, e, alice, "alice", a1)
	publish(t, e, bob, "bob", b1)
	_, b := alice.do("POST", "/api/v2/send?to=bob&from_key="+a1.hexKid(), bytes.NewReader(envelope(4, b1.kid())), nil)
	var out struct{ ID string }
	json.Unmarshal(b, &out)
	os.WriteFile(e.a.blobPath(out.ID), []byte("garbage"), 0o600)
	if r, _ := bob.do("GET", "/api/v2/inbox/"+out.ID, nil, nil); r.StatusCode != 500 {
		t.Errorf("corrupt blob: %d", r.StatusCode)
	}
	os.Remove(e.a.blobPath(out.ID))
	if r, _ := bob.do("GET", "/api/v2/inbox/"+out.ID, nil, nil); r.StatusCode != http.StatusNotFound {
		t.Errorf("missing blob: %d", r.StatusCode)
	}
}

func TestDevLabel(t *testing.T) {
	for in, want := range map[string]string{
		" \x00 ":                           "device",
		"Firefox \u2066laptop":             "Firefox laptop",
		strings.Repeat("\u00e9", 40):       strings.Repeat("\u00e9", 30),
		strings.Repeat("a", 59) + "\u00e9": strings.Repeat("a", 59),
	} {
		if got := devLabel(in); got != want {
			t.Errorf("devLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDevicesStoreErrors(t *testing.T) {
	e := newEnv(t, nil)
	alice, bob := loggedIn(e, "alice"), loggedIn(e, "bob")
	a1, b1, a2 := newGoDev(t, 1), newGoDev(t, 2), newGoDev(t, 4)
	g := publish(t, e, alice, "alice", a1)
	publish(t, e, bob, "bob", b1)
	codes, _ := e.a.NewRecoveryCodes("alice")
	reqBody := map[string]string{"kem_pk": mfB64.EncodeToString(a2.kem), "sig_pk": mfB64.EncodeToString(a2.sigPK())}

	e.a.st.db.Exec(`DROP TABLE device_requests`)
	for name, st := range map[string]int{
		"list requests":  func() int { r, _ := alice.do("GET", "/api/v2/devices/requests", nil, nil); return r.StatusCode }(),
		"create request": func() int { s, _ := alice.json("POST", "/api/v2/devices/requests", reqBody); return s }(),
		"delete request": func() int { s, _ := alice.json("DELETE", "/api/v2/devices/requests/1", nil); return s }(),
	} {
		if st != 500 && st != 404 {
			t.Errorf("%s with broken store: %d", name, st)
		}
	}
	// a manifest version that would clear requests fails as a whole
	m2 := next(g, func(m *manifest) { m.Entries = append(m.Entries, a2.entry("p", 2)) })
	b2, s2 := signMf(t, m2, a1)
	if st := alice.putManifest(b2, s2, "", ""); st != 500 {
		t.Errorf("manifest with broken request table: %d", st)
	}
	// a used recovery code fails the reset without storing it
	reset := &manifest{Counter: 2, Name: "alice", Entries: []mfEntry{a2.entry("n", 1)}}
	rb, rs := signMf(t, reset, a2)
	n, _ := normalizeRecovery(codes[0])
	h, _ := e.a.findRecoveryHash(mustUser(t, e, "alice").ID, n)
	if ok, err := e.a.st.addManifest(mustUser(t, e, "alice").ID, reset, rb, rs, h+"x", e.cfg.Now()); ok || err != nil {
		t.Errorf("reset with unknown code hash stored: %v %v", ok, err)
	}

	e.a.st.db.Exec(`DROP TABLE inbox`)
	if r, _ := bob.do("GET", "/api/v2/inbox", nil, nil); r.StatusCode != 500 {
		t.Errorf("inbox list: %d", r.StatusCode)
	}
	if r, _ := alice.do("POST", "/api/v2/send?to=bob&from_key="+a1.hexKid(), bytes.NewReader(envelope(4, b1.kid())), nil); r.StatusCode != 500 {
		t.Errorf("send: %d", r.StatusCode)
	}
	e.a.st.db.Exec(`DROP TABLE recovery_codes`)
	if ok, err := e.a.st.addManifest(mustUser(t, e, "alice").ID, reset, rb, rs, h, e.cfg.Now()); ok || err == nil {
		t.Errorf("reset with broken recovery table: %v %v", ok, err)
	}
	e.a.st.db.Exec(`DROP TABLE manifests`)
	for name, st := range map[string]int{
		"get manifest": func() int { s, _ := bob.json("GET", "/api/v2/manifest/alice", nil); return s }(),
		"put manifest": alice.putManifest(b2, s2, "", ""),
		"send": func() int {
			r, _ := alice.do("POST", "/api/v2/send?to=bob&from_key="+a1.hexKid(), bytes.NewReader(envelope(4, b1.kid())), nil)
			return r.StatusCode
		}(),
		"request": func() int { s, _ := alice.json("POST", "/api/v2/devices/requests", reqBody); return s }(),
	} {
		if st != 500 && st != 409 {
			t.Errorf("%s with broken manifests table: %d", name, st)
		}
	}
	if _, err := e.a.st.addManifest(mustUser(t, e, "alice").ID, m2, b2, s2, "", e.cfg.Now()); err == nil {
		t.Error("addManifest with broken table succeeded")
	}
}

func TestLatestManifestCorrupt(t *testing.T) {
	e := newEnv(t, nil)
	alice := loggedIn(e, "alice")
	publish(t, e, alice, "alice", newGoDev(t, 1))
	e.a.st.db.Exec(`UPDATE manifests SET body=?`, []byte("junk"))
	if m, err := e.a.st.latestManifest(mustUser(t, e, "alice").ID); err == nil || m != nil {
		t.Errorf("corrupt stored manifest parsed: %v", err)
	}
}

// The first device may be created right after signing in without a code; only genesis, and only while the sign-in is fresh.
func TestFirstDeviceRightAfterLogin(t *testing.T) {
	e := newEnv(t, nil)
	carol, dave := loggedIn(e, "carol"), loggedIn(e, "dave")
	c1, d1 := newGoDev(t, 11), newGoDev(t, 12)

	g := genesis("carol", c1)
	gb, gs := signMf(t, g, c1)
	if st := carol.putManifest(gb, gs, "", ""); st != 200 {
		t.Fatalf("genesis right after sign-in without a code: %d", st)
	}
	// adding a device never needs a code, but a reset still does, however fresh the session is
	r := genesis("carol", d1)
	r.Counter = 2
	rb, rs := signMf(t, r, d1)
	if st := carol.putManifest(rb, rs, "", ""); st != 403 {
		t.Errorf("reset without code right after sign-in: %d", st)
	}

	e.advance(freshLoginWindow - time.Second)
	dg := genesis("dave", d1)
	db, ds := signMf(t, dg, d1)
	if st := dave.putManifest(db, ds, "", ""); st != 200 {
		t.Errorf("genesis just inside the window: %d", st)
	}
	erin := loggedIn(e, "erin")
	e.advance(freshLoginWindow + time.Second)
	eg := genesis("erin", c1)
	eb, es := signMf(t, eg, c1)
	if st := erin.putManifest(eb, es, "", ""); st != 403 {
		t.Errorf("genesis with a stale sign-in and no code: %d", st)
	}
	if st := erin.putManifest(eb, es, codeFor(e, "erin"), ""); st != 200 {
		t.Errorf("genesis with a code still works: %d", st)
	}
}
