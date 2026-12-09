package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/totp"
)

const goodPW = "Tr0ub4dor&3xyz"

// changePW posts a password change with a code from the next TOTP step (so it never replays an earlier one).
func (c *client) changePW(user, current, next string) (*http.Response, []byte) {
	c.e.t.Helper()
	c.e.advance(31 * time.Second)
	code, _ := totp.Code(c.e.creds[user][1], c.e.cfg.Now())
	return c.changePWCode(current, code, next)
}

func (c *client) changePWCode(current, code, next string) (*http.Response, []byte) {
	b, _ := json.Marshal(map[string]string{"current": current, "code": code, "new": next})
	return c.do("POST", "/api/password", bytes.NewReader(b), nil)
}

func (c *client) loginWith(user, pw string) int {
	c.e.t.Helper()
	c.e.advance(31 * time.Second)
	code, _ := totp.Code(c.e.creds[user][1], c.e.cfg.Now())
	r, _ := c.login(user, pw, code)
	return r.StatusCode
}

func TestPasswordChange(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	a, other := &client{e: e}, &client{e: e}
	a.loginOK("alice")
	other.loginOK("alice")
	old := e.creds["alice"][0]

	r, b := a.changePW("alice", old, goodPW)
	if r.StatusCode != 200 {
		t.Fatalf("change: %d %s", r.StatusCode, b)
	}
	var out map[string]int64
	json.Unmarshal(b, &out)
	if out["revoked"] != 1 {
		t.Errorf("revoked = %d, want 1 (the other session)", out["revoked"])
	}
	if r, _ := a.do("GET", "/api/me", nil, nil); r.StatusCode != 200 {
		t.Error("the session that changed the password must stay signed in")
	}
	if r, _ := other.do("GET", "/api/me", nil, nil); r.StatusCode != 401 {
		t.Errorf("the other session survived: %d", r.StatusCode)
	}
	fresh := &client{e: e}
	if got := fresh.loginWith("alice", old); got != 401 {
		t.Errorf("old password still works: %d", got)
	}
	if got := fresh.loginWith("alice", goodPW); got != 200 {
		t.Errorf("new password rejected: %d", got)
	}
	if strings.Contains(e.logs.String(), goodPW) || strings.Contains(e.logs.String(), old) {
		t.Error("a password reached the log")
	}
}

func TestPasswordChangeRefusals(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	old := e.creds["alice"][0]

	if r, _ := c.changePW("alice", "wrong-current-password", goodPW); r.StatusCode != 401 {
		t.Errorf("wrong current password: %d", r.StatusCode)
	}
	if r, _ := c.changePWCode(old, "000000", goodPW); r.StatusCode != 401 {
		t.Errorf("wrong TOTP code: %d", r.StatusCode)
	}
	// nothing changed: the old password still logs in
	if got := (&client{e: e}).loginWith("alice", old); got != 200 {
		t.Fatalf("a refused change altered the password: %d", got)
	}
	for _, weak := range []string{"short1A!", "password12345", "alicealicealice1A", ""} {
		r, b := c.changePW("alice", old, weak)
		if r.StatusCode != 400 {
			t.Errorf("weak %q: %d", weak, r.StatusCode)
		}
		if weak != "" && strings.Contains(string(b)+e.logs.String(), weak) {
			t.Errorf("the response or log echoes %q", weak)
		}
	}
	if r, b := c.changePW("alice", old, old); r.StatusCode != 400 || !strings.Contains(string(b), "differ") {
		t.Errorf("same password: %d %s", r.StatusCode, b)
	}
	if r, _ := c.do("POST", "/api/password", strings.NewReader("{"), nil); r.StatusCode != 400 {
		t.Errorf("bad JSON: %d", r.StatusCode)
	}
}

func TestPasswordChangeRejectsReusedTOTPStep(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	e.advance(31 * time.Second)
	code, _ := totp.Code(e.creds["alice"][1], e.cfg.Now())
	old := e.creds["alice"][0]
	if r, _ := c.changePWCode(old, code, goodPW); r.StatusCode != 200 {
		t.Fatal("first use failed")
	}
	if r, _ := c.changePWCode(goodPW, code, "Another-Good#Pass9"); r.StatusCode != 401 {
		t.Errorf("a TOTP code was accepted twice: %d", r.StatusCode)
	}
}

func TestPasswordChangeIsRateLimited(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	old := e.creds["alice"][0]
	for i := 0; i < e.a.cfg.UserLoginLimit; i++ {
		if r, _ := c.changePW("alice", "wrong-current-password", goodPW); r.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, r.StatusCode)
		}
	}
	// even the right credentials are refused while locked: a hijacked session cannot grind guesses
	if r, _ := c.changePW("alice", old, goodPW); r.StatusCode != 429 {
		t.Errorf("locked: %d", r.StatusCode)
	}
	e.advance(16 * time.Minute)
	if r, _ := c.changePW("alice", old, goodPW); r.StatusCode != 200 {
		t.Errorf("after the window: %d", r.StatusCode)
	}
}

func TestPasswordChangeNeedsASessionNotAToken(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	tok := e.token("alice", "ci", false)
	b, _ := json.Marshal(map[string]string{"current": "x", "code": "000000", "new": goodPW})
	if r, _ := e.bearer(tok, "POST", "/api/password", string(b), nil); r.StatusCode != 403 {
		t.Errorf("API token: %d", r.StatusCode)
	}
	anon := &client{e: e}
	if r, _ := anon.do("POST", "/api/password", bytes.NewReader(b), nil); r.StatusCode != 401 {
		t.Errorf("no session: %d", r.StatusCode)
	}
}

func TestPasswordsAreCompared_AfterNFKC(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	fullWidthT := "Ｔr0ub4dor&3xyz" // full-width capital T
	if r, b := c.changePW("alice", e.creds["alice"][0], fullWidthT); r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	if got := (&client{e: e}).loginWith("alice", goodPW); got != 200 {
		t.Errorf("the ASCII spelling of an NFKC-equal password is rejected: %d", got)
	}
}

func TestPasswordChangeQueueTimesOutWith503(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginQueueWait = 20 * time.Millisecond })
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	for i := 0; i < cap(e.a.hashSem); i++ {
		e.a.hashSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(e.a.hashSem); i++ {
			<-e.a.hashSem
		}
	}()
	if r, _ := c.changePW("alice", e.creds["alice"][0], goodPW); r.StatusCode != 503 {
		t.Errorf("busy server: %d", r.StatusCode)
	}
}
