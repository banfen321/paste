package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const pkOrigin = "https://paste.test"

var b64 = base64.RawURLEncoding

// fakeAuthenticator is a software passkey: ES256, "none" attestation, discoverable, user verification on.
type fakeAuthenticator struct {
	t      testing.TB
	key    *ecdsa.PrivateKey
	credID []byte
	handle []byte // user handle stored at registration
	count  uint32
	origin string
	rpID   string
	flags  byte // assertion flags: UP|UV by default
}

func newAuthenticator(t testing.TB) *fakeAuthenticator {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &fakeAuthenticator{t: t, key: k, credID: id, origin: pkOrigin, rpID: "paste.test", flags: 0x05}
}

type pkOptions struct {
	Ceremony  string `json:"ceremony"`
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		AuthenticatorSelection struct {
			ResidentKey      string `json:"residentKey"`
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`
		UserVerification   string `json:"userVerification"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
	} `json:"publicKey"`
}

func (f *fakeAuthenticator) clientData(typ, challenge string) []byte {
	cd, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": f.origin, "crossOrigin": false})
	return cd
}

func (f *fakeAuthenticator) rpHash() []byte { h := sha256.Sum256([]byte(f.rpID)); return h[:] }

// create answers navigator.credentials.create for these options.
func (f *fakeAuthenticator) create(o pkOptions) json.RawMessage {
	f.t.Helper()
	h, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		f.t.Fatalf("user handle: %v", err)
	}
	f.handle = h
	enc, _ := cbor.CTAP2EncOptions().EncMode()
	cose, err := enc.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: f.key.X.FillBytes(make([]byte, 32)), -3: f.key.Y.FillBytes(make([]byte, 32))})
	if err != nil {
		f.t.Fatal(err)
	}
	ad := append(f.rpHash(), 0x45) // UP | UV | AT
	ad = binary.BigEndian.AppendUint32(ad, f.count)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(f.credID)))
	ad = append(append(ad, f.credID...), cose...)
	att, err := enc.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		f.t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(f.credID), "rawId": b64.EncodeToString(f.credID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64.EncodeToString(f.clientData("webauthn.create", o.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(att)}})
	return out
}

// get answers navigator.credentials.get: signs the challenge with the stored key.
func (f *fakeAuthenticator) get(o pkOptions) json.RawMessage {
	f.t.Helper()
	f.count++
	ad := binary.BigEndian.AppendUint32(append(f.rpHash(), f.flags), f.count)
	cd := f.clientData("webauthn.get", o.PublicKey.Challenge)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, digest[:])
	if err != nil {
		f.t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(f.credID), "rawId": b64.EncodeToString(f.credID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(f.handle)}})
	return out
}

func pkEnv(t *testing.T) *appEnv {
	e := newEnv(t, func(c *Config) { c.PublicURL = pkOrigin })
	e.addUser("alice")
	e.addUser("bob")
	return e
}

func postJSON(c *client, path string, v any) (*http.Response, []byte) {
	b, _ := json.Marshal(v)
	return c.do("POST", path, strings.NewReader(string(b)), map[string]string{"Content-Type": "application/json"})
}

func beginReg(t *testing.T, c *client, user string) pkOptions {
	t.Helper()
	r, body := c.do("POST", "/api/passkeys/register/begin", strings.NewReader(stepCode(c.e, user)), nil)
	if r.StatusCode != 200 {
		t.Fatalf("register begin: %d %s", r.StatusCode, body)
	}
	var o pkOptions
	json.Unmarshal(body, &o)
	return o
}

func register(t *testing.T, c *client, user, name string, f *fakeAuthenticator) {
	t.Helper()
	o := beginReg(t, c, user)
	if r, body := postJSON(c, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "name": name, "credential": f.create(o)}); r.StatusCode != 200 {
		t.Fatalf("register finish: %d %s", r.StatusCode, body)
	}
}

func beginLogin(t *testing.T, c *client) pkOptions {
	t.Helper()
	r, body := c.do("POST", "/api/passkeys/login/begin", nil, nil)
	if r.StatusCode != 200 {
		t.Fatalf("login begin: %d %s", r.StatusCode, body)
	}
	var o pkOptions
	json.Unmarshal(body, &o)
	return o
}

// passkeyLogin runs a whole sign-in in a fresh browser and returns the finish status and the browser.
func passkeyLogin(t *testing.T, e *appEnv, f *fakeAuthenticator) (int, *client) {
	t.Helper()
	c := &client{e: e}
	o := beginLogin(t, c)
	r, _ := postJSON(c, "/api/passkeys/login/finish", map[string]any{"ceremony": o.Ceremony, "credential": f.get(o)})
	return r.StatusCode, c
}

func whoami(c *client) string {
	r, body := c.do("GET", "/api/me", nil, nil)
	if r.StatusCode != 200 {
		return ""
	}
	var me struct{ User string }
	json.Unmarshal(body, &me)
	return me.User
}

func TestPasskeyRegisterAndSignIn(t *testing.T) {
	e := pkEnv(t)
	c := &client{e: e}
	c.loginOK("alice")
	o := beginReg(t, c, "alice")
	sel := o.PublicKey.AuthenticatorSelection
	if o.PublicKey.RP.ID != "paste.test" || sel.ResidentKey != "required" || sel.UserVerification != "required" {
		t.Fatalf("registration options: %+v", o.PublicKey)
	}
	f := newAuthenticator(t)
	if r, body := postJSON(c, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "name": "  Phone\u202e\x01 ", "credential": f.create(o)}); r.StatusCode != 200 {
		t.Fatalf("register: %d %s", r.StatusCode, body)
	}
	// the next registration excludes the existing passkey
	if o2 := beginReg(t, c, "alice"); len(o2.PublicKey.ExcludeCredentials) != 1 || o2.PublicKey.ExcludeCredentials[0].ID != b64.EncodeToString(f.credID) {
		t.Errorf("exclude list: %+v", o2.PublicKey.ExcludeCredentials)
	}

	code, browser := passkeyLogin(t, e, f)
	if code != 200 || whoami(browser) != "alice" {
		t.Fatalf("passkey sign-in: %d as %q", code, whoami(browser))
	}
	if code, _ := passkeyLogin(t, e, f); code != 200 {
		t.Errorf("second sign-in (counter grows): %d", code)
	}
	_, body := c.do("GET", "/api/passkeys", nil, nil)
	var list []Passkey
	json.Unmarshal(body, &list)
	if len(list) != 1 || list[0].Name != "Phone" || list[0].LastUsed == 0 {
		t.Fatalf("list: %s", body)
	}
	if strings.Contains(e.logs.String(), b64.EncodeToString(f.credID)) {
		t.Error("credential id in logs")
	}

	// bob cannot see or remove alice's passkey; alice can, and then it no longer signs in
	bc := &client{e: e}
	bc.loginOK("bob")
	if _, body := bc.do("GET", "/api/passkeys", nil, nil); string(body) != "[]\n" {
		t.Errorf("bob sees: %s", body)
	}
	id := strconvI(list[0].ID)
	if r, _ := bc.do("DELETE", "/api/passkeys/"+id, nil, nil); r.StatusCode != 404 {
		t.Errorf("bob deleted alice's passkey: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/passkeys/x", nil, nil); r.StatusCode != 404 {
		t.Errorf("bad id: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/passkeys/"+id, nil, nil); r.StatusCode != 200 {
		t.Errorf("delete: %d", r.StatusCode)
	}
	if code, b := passkeyLogin(t, e, f); code != 401 || whoami(b) != "" {
		t.Errorf("deleted passkey still signs in: %d", code)
	}
}

func TestPasskeyRefusals(t *testing.T) {
	e := pkEnv(t)
	alice, bob := &client{e: e}, &client{e: e}
	alice.loginOK("alice")
	bob.loginOK("bob")
	fa, fb := newAuthenticator(t), newAuthenticator(t)
	register(t, alice, "alice", "a", fa)
	register(t, bob, "bob", "b", fb)

	// registration: the authenticator code is required; API tokens and anonymous callers are refused
	for _, body := range []string{`{}`, `{"code":"000000"}`} {
		if r, _ := alice.do("POST", "/api/passkeys/register/begin", strings.NewReader(body), nil); r.StatusCode != 403 {
			t.Errorf("register without a valid code %s: %d", body, r.StatusCode)
		}
	}
	if r, _ := (&client{e: e}).do("POST", "/api/passkeys/register/begin", strings.NewReader(`{}`), nil); r.StatusCode != 401 {
		t.Errorf("anonymous register: %d", r.StatusCode)
	}
	if r, _ := e.bearer(e.token("alice", "t", false), "POST", "/api/passkeys/register/begin", `{}`, nil); r.StatusCode != 403 {
		t.Errorf("register with an API token: %d", r.StatusCode)
	}
	// a ceremony belongs to the account that started it and is used once
	o := beginReg(t, bob, "bob")
	if r, _ := postJSON(alice, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "credential": newAuthenticator(t).create(o)}); r.StatusCode != 400 {
		t.Errorf("alice finished bob's ceremony: %d", r.StatusCode)
	}
	if r, _ := postJSON(bob, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "credential": newAuthenticator(t).create(o)}); r.StatusCode != 400 {
		t.Errorf("ceremony reused: %d", r.StatusCode)
	}
	// the same authenticator twice; a phishing origin; malformed input
	o = beginReg(t, alice, "alice")
	if r, _ := postJSON(alice, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "credential": fa.create(o)}); r.StatusCode != 409 {
		t.Errorf("duplicate passkey: %d", r.StatusCode)
	}
	phish := newAuthenticator(t)
	phish.origin = "https://paste.test.evil.example"
	o = beginReg(t, alice, "alice")
	if r, _ := postJSON(alice, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "credential": phish.create(o)}); r.StatusCode != 400 {
		t.Errorf("registration from another origin: %d", r.StatusCode)
	}
	o = beginReg(t, alice, "alice")
	for _, body := range []string{`nope`, `{"ceremony":"` + o.Ceremony + `"}`} {
		if r, _ := alice.do("POST", "/api/passkeys/register/finish", strings.NewReader(body), nil); r.StatusCode != 400 {
			t.Errorf("malformed finish %s: %d", body, r.StatusCode)
		}
	}
	if r, _ := postJSON(alice, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "credential": map[string]string{"id": "x"}}); r.StatusCode != 400 {
		t.Errorf("garbage credential: %d", r.StatusCode)
	}

	// sign-in refusals, each in a fresh browser that ends up with no session
	refuse := func(name string, f *fakeAuthenticator, mutate func(*pkOptions, *fakeAuthenticator) json.RawMessage) {
		t.Helper()
		c := &client{e: e}
		o := beginLogin(t, c)
		if o.PublicKey.UserVerification != "required" {
			t.Fatalf("login options: %+v", o.PublicKey)
		}
		r, _ := postJSON(c, "/api/passkeys/login/finish", map[string]any{"ceremony": o.Ceremony, "credential": mutate(&o, f)})
		if r.StatusCode != 401 || whoami(c) != "" {
			t.Errorf("%s: %d as %q", name, r.StatusCode, whoami(c))
		}
	}
	refuse("other origin", fa, func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		g := *f
		g.origin = "https://evil.example"
		return g.get(*o)
	})
	refuse("challenge from another ceremony", fa, func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		other := beginLogin(t, &client{e: e})
		return f.get(other)
	})
	refuse("no user verification", fa, func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		g := *f
		g.flags = 0x01
		return g.get(*o)
	})
	refuse("alice's credential with bob's user handle", fa, func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		g := *f
		g.handle = fb.handle
		return g.get(*o)
	})
	refuse("signature by another key", fa, func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		g := *f
		g.key = newAuthenticator(t).key
		return g.get(*o)
	})
	refuse("unknown credential", newAuthenticator(t), func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		f.handle = fa.handle
		return f.get(*o)
	})
	refuse("expired ceremony", fa, func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		e.advance(passkeyTTL + time.Second)
		return f.get(*o)
	})
	refuse("cloned authenticator (counter went back)", fa, func(o *pkOptions, f *fakeAuthenticator) json.RawMessage {
		if code, _ := passkeyLogin(t, e, f); code != 200 { // stored counter moves ahead
			t.Fatalf("baseline login: %d", code)
		}
		g := *f
		g.count = 0
		return g.get(*o)
	})
	// a ceremony is used once, even after a success
	c := &client{e: e}
	o = beginLogin(t, c)
	cred := fa.get(o)
	if r, _ := postJSON(c, "/api/passkeys/login/finish", map[string]any{"ceremony": o.Ceremony, "credential": cred}); r.StatusCode != 200 {
		t.Fatalf("login: %d", r.StatusCode)
	}
	if r, _ := postJSON(&client{e: e}, "/api/passkeys/login/finish", map[string]any{"ceremony": o.Ceremony, "credential": cred}); r.StatusCode != 401 {
		t.Errorf("replayed assertion: %d", r.StatusCode)
	}
	for _, body := range []string{`nope`, `{"ceremony":"x"}`} {
		if r, _ := (&client{e: e}).do("POST", "/api/passkeys/login/finish", strings.NewReader(body), nil); r.StatusCode != 400 {
			t.Errorf("malformed login %s: %d", body, r.StatusCode)
		}
	}
	if r, _ := postJSON(&client{e: e}, "/api/passkeys/login/finish", map[string]any{"ceremony": "x", "credential": map[string]string{"id": "x"}}); r.StatusCode != 401 {
		t.Errorf("unknown ceremony: %d", r.StatusCode)
	}
	o = beginLogin(t, &client{e: e})
	if r, _ := postJSON(&client{e: e}, "/api/passkeys/login/finish", map[string]any{"ceremony": o.Ceremony, "credential": map[string]string{"id": "x"}}); r.StatusCode != 401 {
		t.Errorf("garbage assertion: %d", r.StatusCode)
	}
}

func TestPasskeyLimits(t *testing.T) {
	e := pkEnv(t)
	c := &client{e: e}
	c.loginOK("alice")
	for i := 0; i < maxPasskeys; i++ {
		register(t, c, "alice", "k", newAuthenticator(t))
	}
	if r, _ := c.do("POST", "/api/passkeys/register/begin", strings.NewReader(stepCode(e, "alice")), nil); r.StatusCode != 400 {
		t.Errorf("passkey %d accepted: %d", maxPasskeys+1, r.StatusCode)
	}
	// anonymous ceremonies are limited per client address
	anon := &client{e: e}
	var last int
	for i := 0; i < 70; i++ {
		r, _ := anon.do("POST", "/api/passkeys/login/begin", nil, nil)
		last = r.StatusCode
	}
	if last != 429 {
		t.Errorf("login begin not limited: %d", last)
	}
	if r, _ := postJSON(anon, "/api/passkeys/login/finish", map[string]any{"ceremony": "x", "credential": map[string]string{}}); r.StatusCode != 429 {
		t.Errorf("login finish not limited: %d", r.StatusCode)
	}
}

func TestPasskeysDisabled(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	for _, p := range []string{"/api/passkeys/login/begin", "/api/passkeys/login/finish", "/api/passkeys/register/begin", "/api/passkeys/register/finish"} {
		if r, _ := c.do("POST", p, strings.NewReader(`{}`), nil); r.StatusCode != 404 {
			t.Errorf("%s with passkeys off: %d", p, r.StatusCode)
		}
	}
	bad := newEnv(t, func(c *Config) { c.PublicURL = "::not a url" })
	bad.addUser("alice")
	bc := &client{e: bad}
	bc.loginOK("alice")
	if r, _ := bc.do("POST", "/api/passkeys/login/begin", nil, nil); r.StatusCode != 500 {
		t.Errorf("bad public URL, login: %d", r.StatusCode)
	}
	if r, _ := bc.do("POST", "/api/passkeys/register/begin", strings.NewReader(stepCode(bad, "alice")), nil); r.StatusCode != 500 {
		t.Errorf("bad public URL, register: %d", r.StatusCode)
	}
}

func TestPasskeyStoreErrors(t *testing.T) {
	e := pkEnv(t)
	c := &client{e: e}
	c.loginOK("alice")
	f := newAuthenticator(t)
	register(t, c, "alice", "a", f)
	o := beginLogin(t, &client{e: e})
	e.a.st.db.Exec(`DROP TABLE passkeys`)
	if r, _ := c.do("GET", "/api/passkeys", nil, nil); r.StatusCode != 500 {
		t.Errorf("list: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/passkeys/1", nil, nil); r.StatusCode != 500 {
		t.Errorf("delete: %d", r.StatusCode)
	}
	if r, _ := c.do("POST", "/api/passkeys/register/begin", strings.NewReader(stepCode(e, "alice")), nil); r.StatusCode != 500 {
		t.Errorf("register: %d", r.StatusCode)
	}
	lc := &client{e: e}
	if r, _ := postJSON(lc, "/api/passkeys/login/finish", map[string]any{"ceremony": o.Ceremony, "credential": f.get(o)}); r.StatusCode != 401 || whoami(lc) != "" {
		t.Errorf("login with broken store: %d", r.StatusCode)
	}
	e.a.st.db.Exec(`DROP TABLE webauthn_sessions`)
	if r, _ := (&client{e: e}).do("POST", "/api/passkeys/login/begin", nil, nil); r.StatusCode != 500 {
		t.Errorf("login begin with broken store: %d", r.StatusCode)
	}
}

func TestPasskeyCorruptStore(t *testing.T) {
	e := pkEnv(t)
	c := &client{e: e}
	c.loginOK("alice")
	f := newAuthenticator(t)
	register(t, c, "alice", "a", f)

	// a damaged ceremony record is refused, not trusted
	o := beginReg(t, c, "alice")
	e.a.st.db.Exec(`UPDATE webauthn_sessions SET data='{broken'`)
	if r, _ := postJSON(c, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "credential": newAuthenticator(t).create(o)}); r.StatusCode != 400 {
		t.Errorf("corrupt ceremony: %d", r.StatusCode)
	}
	// a damaged credential record: registration and sign-in fail closed
	o = beginReg(t, c, "alice")
	lo := beginLogin(t, &client{e: e})
	e.a.st.db.Exec(`UPDATE passkeys SET cred='{broken'`)
	if r, _ := c.do("POST", "/api/passkeys/register/begin", strings.NewReader(stepCode(e, "alice")), nil); r.StatusCode != 500 {
		t.Errorf("register begin with corrupt credential: %d", r.StatusCode)
	}
	if r, _ := postJSON(c, "/api/passkeys/register/finish", map[string]any{"ceremony": o.Ceremony, "credential": newAuthenticator(t).create(o)}); r.StatusCode != 500 {
		t.Errorf("register finish with corrupt credential: %d", r.StatusCode)
	}
	lc := &client{e: e}
	if r, _ := postJSON(lc, "/api/passkeys/login/finish", map[string]any{"ceremony": lo.Ceremony, "credential": f.get(lo)}); r.StatusCode != 401 || whoami(lc) != "" {
		t.Errorf("sign-in with corrupt credential: %d", r.StatusCode)
	}
}

func TestPasskeyName(t *testing.T) {
	for in, want := range map[string]string{
		"":                      "passkey",
		"  \x00\x1f ":           "passkey",
		"YubiKey 5 / work":      "YubiKey 5 / work",
		"a\u202eb\u2066c":       "abc",
		strings.Repeat("я", 70): strings.Repeat("я", 60),
		"bad\xffutf8":           "badutf8",
	} {
		if got := passkeyName(in); got != want {
			t.Errorf("passkeyName(%q) = %q, want %q", in, got, want)
		}
	}
}
