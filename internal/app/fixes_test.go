package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/totp"
)

// loginFrom posts a login as if it came from the given client IP (the edge proxy appends it to X-Forwarded-For).
func (c *client) loginFrom(ip, user, pw, code string) *http.Response {
	b, _ := json.Marshal(map[string]string{"user": user, "password": pw, "code": code})
	r, _ := c.do("POST", "/api/login", bytes.NewReader(b), map[string]string{"X-Forwarded-For": ip})
	return r
}

func proxyEnv(t *testing.T) *appEnv {
	return newEnv(t, func(c *Config) { c.TrustProxy = true; c.IPLoginLimit = -1 })
}

// F2: one client hammering an account must not lock the real user out from another address.
func TestLoginLockoutIsPerClientAddress(t *testing.T) {
	e := proxyEnv(t)
	e.addUser("alice")
	c := &client{e: e}
	for i := 0; i < 10; i++ {
		if r := c.loginFrom("1.1.1.1", "alice", "bad", "000000"); r.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, r.StatusCode)
		}
	}
	cr := e.creds["alice"]
	code, _ := totp.Code(cr[1], e.now)
	if r := c.loginFrom("1.1.1.1", "alice", cr[0], code); r.StatusCode != 429 {
		t.Fatalf("attacker address not locked: %d", r.StatusCode)
	}
	if r := c.loginFrom("2.2.2.2", "alice", cr[0], code); r.StatusCode != 200 {
		t.Fatalf("legitimate user locked out by another address: %d", r.StatusCode)
	}
}

// F2: guessing spread over many addresses still hits a per-account ceiling (10x the per-address limit).
func TestLoginDistributedGuessingLocksAccount(t *testing.T) {
	e := proxyEnv(t)
	e.addUser("alice")
	c := &client{e: e}
	for ip := 0; ip < 10; ip++ {
		for i := 0; i < 10; i++ {
			c.loginFrom(fmt.Sprintf("10.0.0.%d", ip), "alice", "bad", "000000")
		}
	}
	cr := e.creds["alice"]
	code, _ := totp.Code(cr[1], e.now)
	if r := c.loginFrom("99.9.9.9", "alice", cr[0], code); r.StatusCode != 429 {
		t.Fatalf("account not locked after 100 failures from 10 addresses: %d", r.StatusCode)
	}
	// An unrelated account is unaffected.
	e.addUser("bob")
	bc := e.creds["bob"]
	bcode, _ := totp.Code(bc[1], e.now)
	if r := c.loginFrom("99.9.9.9", "bob", bc[0], bcode); r.StatusCode != 200 {
		t.Fatalf("other account affected: %d", r.StatusCode)
	}
}

// F3: with every Argon2 slot busy a login gets 503 after the wait instead of queueing forever,
// and that refusal is not counted as a failed attempt.
func TestLoginQueueTimesOutWith503(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginQueueWait = time.Millisecond })
	e.addUser("alice")
	c := &client{e: e}
	for i := 0; i < cap(e.a.hashSem); i++ {
		e.a.hashSem <- struct{}{}
	}
	cr := e.creds["alice"]
	code, _ := totp.Code(cr[1], e.now)
	for i := 0; i < 15; i++ { // more than UserLoginLimit: would lock the account if 503s counted as failures
		r, _ := c.login("alice", cr[0], code)
		if r.StatusCode != 503 || len(r.Cookies()) != 0 {
			t.Fatalf("busy login: %d cookies=%v", r.StatusCode, r.Cookies())
		}
	}
	for i := 0; i < cap(e.a.hashSem); i++ {
		<-e.a.hashSem
	}
	if r, b := c.login("alice", cr[0], code); r.StatusCode != 200 {
		t.Fatalf("login after the queue drained: %d %s", r.StatusCode, b)
	}
}

// failWriter is a response writer whose client has gone away.
type failWriter struct{ h http.Header }

func (f *failWriter) Header() http.Header       { return f.h }
func (f *failWriter) WriteHeader(int)           {}
func (f *failWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("client gone") }

// F4: a burn-after-read item whose download did not reach the client must still be readable once.
func TestBurnItemSurvivesAbortedDownload(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	r, body := c.put("kind=text&burn=1&ttl=3600", "one-time secret")
	if r.StatusCode != 200 {
		t.Fatalf("create: %d %s", r.StatusCode, body)
	}
	var it itemJSON
	json.Unmarshal(body, &it)
	u, err := e.a.st.userByName("alice")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/api/items/"+it.ID, nil)
	req.SetPathValue("id", it.ID)
	e.a.handleRead(&failWriter{h: http.Header{}}, req, u) // the connection died while sending

	r, got := c.do("GET", "/api/items/"+it.ID, nil, nil)
	if r.StatusCode != 200 || string(got) != "one-time secret" {
		t.Fatalf("item lost after an aborted download: %d %q", r.StatusCode, got)
	}
	if r, _ := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 404 {
		t.Fatalf("burn item readable twice after a delivered download: %d", r.StatusCode)
	}
}

// F5: with several trusted proxies the client is the Nth entry from the right; a shorter header than the
// number of trusted hops is a misconfiguration and must not be trusted.
func TestClientIPWithSeveralTrustedProxies(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:1234"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7, 172.16.0.2")
	for hops, want := range map[int]string{0: "172.16.0.2", 1: "172.16.0.2", 2: "203.0.113.7", 3: "6.6.6.6", 4: "10.0.0.5"} {
		a := &App{cfg: Config{TrustProxy: true, ProxyHops: hops}}
		if got := a.clientIP(r); got != want {
			t.Errorf("hops=%d: got %s want %s", hops, got, want)
		}
	}
}

func TestTrustProxyEnvParsing(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "PASTE_MASTER_KEY" {
				return "ab" + string(bytes.Repeat([]byte("ab"), 31))
			}
			if k == "PASTE_TRUST_PROXY" {
				return v
			}
			return ""
		}
	}
	for v, want := range map[string]int{"": 0, "0": 0, "1": 1, "2": 2, "8": 8} {
		c, err := ConfigFromEnv(env(v))
		if err != nil || c.ProxyHops != want || c.TrustProxy != (want > 0) {
			t.Errorf("%q: %+v %v", v, c, err)
		}
	}
	for _, v := range []string{"true", "-1", "9", "x"} {
		if _, err := ConfigFromEnv(env(v)); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

// F7: an MCP read of a burn item whose blob cannot be decrypted must give the single read back.
func TestMCPBurnItemSurvivesUnreadableBlob(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	tok := e.token("alice", "m", false)
	_, b := e.bearer(tok, "POST", "/api/items?kind=text&ttl=0&burn=1", "one shot", nil)
	var it itemJSON
	json.Unmarshal(b, &it)
	if it.ID == "" {
		t.Fatalf("create: %s", b)
	}
	good, _ := os.ReadFile(filepath.Join(e.cfg.DataDir, "blobs", it.ID))
	os.WriteFile(filepath.Join(e.cfg.DataDir, "blobs", it.ID), []byte("garbage-garbage-garbage"), 0o600)
	if o := e.call(tok, "paste_get", map[string]any{"id": it.ID, "allow_burn": true}); !o.isErr || o.text != "item unreadable" {
		t.Fatalf("corrupt read: %+v", o)
	}
	os.WriteFile(filepath.Join(e.cfg.DataDir, "blobs", it.ID), good, 0o600)
	if o := e.call(tok, "paste_get", map[string]any{"id": it.ID, "allow_burn": true}); o.isErr || o.text != "one shot" {
		t.Errorf("burn read was consumed by the failed attempt: %+v", o)
	}
}
