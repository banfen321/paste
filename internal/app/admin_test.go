package app

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/totp"
)

func (c *client) jpost(path string, v any) (int, map[string]any) {
	c.e.t.Helper()
	b, _ := json.Marshal(v)
	resp, body := c.do("POST", path, bytes.NewReader(b), nil)
	var out map[string]any
	json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func (c *client) jget(method, path string) (int, map[string]any) {
	c.e.t.Helper()
	resp, body := c.do(method, path, nil, nil)
	var out map[string]any
	json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func adminEnv(t *testing.T) (*appEnv, *client) {
	e := newEnv(t, nil)
	e.addUser("nikita") // the first account is the administrator
	e.addUser("bob")
	c := &client{e: e}
	c.loginOK("nikita")
	return e, c
}

func TestFirstUserIsAdminAndLastAdminStays(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("nikita")
	e.addUser("bob")
	for name, want := range map[string]bool{"nikita": true, "bob": false} {
		u, err := e.a.st.userByName(name)
		if err != nil || u.IsAdmin != want {
			t.Errorf("%s admin=%v err=%v, want %v", name, u != nil && u.IsAdmin, err, want)
		}
	}
	if err := e.a.SetAdmin("nikita", false); err == nil || !strings.Contains(err.Error(), "last admin") {
		t.Errorf("removing the last admin: %v", err)
	}
	if err := e.a.SetAdmin("bob", true); err != nil {
		t.Fatal(err)
	}
	if err := e.a.SetAdmin("nikita", false); err != nil {
		t.Errorf("with a second admin: %v", err)
	}
	if err := e.a.SetAdmin("nobody", true); err == nil {
		t.Error("unknown user accepted")
	}
}

func TestAdminEndpointsAreAdminOnly(t *testing.T) {
	e, admin := adminEnv(t)
	bob := &client{e: e}
	bob.loginOK("bob")
	if st, out := admin.jget("GET", "/api/me"); st != 200 || out["admin"] != true {
		t.Errorf("admin /api/me: %d %v", st, out)
	}
	if st, out := bob.jget("GET", "/api/me"); st != 200 || out["admin"] != false {
		t.Errorf("user /api/me: %d %v", st, out)
	}
	if st, out := admin.jget("GET", "/api/admin/overview"); st != 200 || len(out["users"].([]any)) != 2 {
		t.Errorf("overview: %d %v", st, out)
	}
	for _, tc := range []struct{ method, path string }{{"GET", "/api/admin/overview"}, {"DELETE", "/api/admin/invites/0123456789abcdef"}} {
		if st, _ := bob.jget(tc.method, tc.path); st != 403 {
			t.Errorf("user %s %s: %d, want 403", tc.method, tc.path, st)
		}
	}
	if st, _ := bob.jpost("/api/admin/invites", map[string]string{"name": "anna", "code": codeFor(e, "bob")}); st != 403 {
		t.Errorf("user creating an invitation: %d", st)
	}
	if st, _ := (&client{e: e}).jget("GET", "/api/admin/overview"); st != 401 {
		t.Errorf("anonymous: %d", st)
	}
	// an API token of the admin is not enough either: these routes are session-only
	_, b := admin.do("POST", "/api/tokens", strings.NewReader(e.stepBody("nikita", "t", false)), map[string]string{"Content-Type": "application/json"})
	var made struct{ Token string }
	json.Unmarshal(b, &made)
	if rr, _ := e.bearer(made.Token, "GET", "/api/admin/overview", "", nil); rr.StatusCode != 403 {
		t.Errorf("bearer token on an admin route: %d", rr.StatusCode)
	}
}

func TestInviteFlow(t *testing.T) {
	e, admin := adminEnv(t)
	create := func(name, code string) (int, map[string]any) {
		return admin.jpost("/api/admin/invites", map[string]string{"name": name, "code": code})
	}
	if st, _ := create("anna", ""); st != 403 {
		t.Errorf("invitation without an authenticator code: %d", st)
	}
	e.advance(31 * time.Second)
	for _, bad := range []string{"A", "bad name", "bob"} {
		e.advance(31 * time.Second)
		st, _ := create(bad, codeFor(e, "nikita"))
		want := 400
		if bad == "bob" {
			want = 409
		}
		if st != want {
			t.Errorf("invitation for %q: %d, want %d", bad, st, want)
		}
	}
	e.advance(31 * time.Second)
	st, out := create("Anna", codeFor(e, "nikita"))
	if st != 200 || out["name"] != "anna" {
		t.Fatalf("create: %d %v", st, out)
	}
	tok := out["token"].(string)
	stored := 0
	e.a.st.db.QueryRow(`SELECT count(*) FROM invites WHERE token_hash=?`, hashToken(tok)).Scan(&stored)
	if stored != 1 || strings.Contains(string(mustJSON(out["expires"])), tok) {
		t.Errorf("only the token hash is stored: %d", stored)
	}

	guest := &client{e: e}
	if st, _ := guest.jpost("/api/invite/finish", map[string]string{"token": tok, "code": "123456"}); st != 409 {
		t.Errorf("finish before choosing a password: %d", st)
	}
	if st, _ := guest.jpost("/api/invite/start", map[string]string{"token": tok, "password": "short"}); st != 400 {
		t.Errorf("weak password: %d", st)
	}
	if st, _ := guest.jpost("/api/invite/start", map[string]string{"token": tok, "password": "anna-anna-anna-1234"}); st != 400 {
		t.Errorf("password containing the user name: %d", st)
	}
	st, out = guest.jpost("/api/invite/start", map[string]string{"token": tok, "password": "correct horse battery 42"})
	if st != 200 || out["name"] != "anna" {
		t.Fatalf("start: %d %v", st, out)
	}
	u, _ := url.Parse(out["uri"].(string))
	secret := u.Query().Get("secret")
	if secret == "" || out["secret"] != secret {
		t.Fatalf("authenticator secret missing: %v", out)
	}
	if st, _ := guest.jpost("/api/invite/finish", map[string]string{"token": tok, "code": "000000"}); st != 403 {
		t.Errorf("wrong authenticator code: %d", st)
	}
	if _, err := e.a.st.userByName("anna"); err == nil {
		t.Fatal("the account exists before the authenticator was proven")
	}
	code, _ := totp.Code(secret, e.cfg.Now())
	st, out = guest.jpost("/api/invite/finish", map[string]string{"token": tok, "code": code})
	if st != 200 || len(out["codes"].([]any)) != 10 {
		t.Fatalf("finish: %d %v", st, out)
	}
	if st, _ := guest.jpost("/api/invite/finish", map[string]string{"token": tok, "code": code}); st != 404 {
		t.Errorf("an invitation works once: %d", st)
	}
	au, err := e.a.st.userByName("anna")
	if err != nil || au.IsAdmin {
		t.Fatalf("invited user: %v admin=%v", err, au != nil && au.IsAdmin)
	}
	// the new user signs in with the password chosen by them and the enrolled authenticator
	e.addCreds("anna", "correct horse battery 42", secret)
	anna := &client{e: e}
	anna.loginOK("anna")
	if st, _ := anna.jget("GET", "/api/admin/overview"); st != 403 {
		t.Errorf("an invited user is not an admin: %d", st)
	}
}

func (e *appEnv) addCreds(user, pw, secret string) { e.creds[user] = [2]string{pw, secret} }

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestInviteExpiryRevokeAndGuessing(t *testing.T) {
	e, admin := adminEnv(t)
	e.advance(31 * time.Second)
	_, out := admin.jpost("/api/admin/invites", map[string]string{"name": "anna", "code": codeFor(e, "nikita")})
	tok := out["token"].(string)

	_, ov := admin.jget("GET", "/api/admin/overview")
	inv := ov["invites"].([]any)
	if len(inv) != 1 {
		t.Fatalf("pending invitations: %v", ov)
	}
	id := inv[0].(map[string]any)["id"].(string)
	if st, _ := admin.jget("DELETE", "/api/admin/invites/short"); st != 404 {
		t.Errorf("malformed id: %d", st)
	}
	if st, _ := admin.jget("DELETE", "/api/admin/invites/ffffffffffffffff"); st != 404 {
		t.Errorf("unknown id: %d", st)
	}
	if st, _ := admin.jget("DELETE", "/api/admin/invites/"+id); st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	guest := &client{e: e}
	if st, _ := guest.jpost("/api/invite/start", map[string]string{"token": tok, "password": "correct horse battery 42"}); st != 404 {
		t.Errorf("a revoked invitation: %d", st)
	}

	e.advance(31 * time.Second)
	_, out = admin.jpost("/api/admin/invites", map[string]string{"name": "anna", "code": codeFor(e, "nikita")})
	tok = out["token"].(string)
	e.advance(inviteTTL + time.Minute)
	if st, _ := guest.jpost("/api/invite/start", map[string]string{"token": tok, "password": "correct horse battery 42"}); st != 404 {
		t.Errorf("an expired invitation: %d", st)
	}

	// guessing tokens is rate limited per client address
	blocked := false
	for i := 0; i < 200 && !blocked; i++ {
		st, _ := guest.jpost("/api/invite/start", map[string]string{"token": "guess" + string(rune('a'+i%26)) + strings.Repeat("x", i), "password": "x"})
		blocked = st == 429
	}
	if !blocked {
		t.Error("token guessing was never limited")
	}
	if st, _ := guest.jpost("/api/invite/start", map[string]string{}); st != 429 && st != 404 {
		t.Errorf("empty token: %d", st)
	}
	if st, _ := (&client{e: e}).jpost("/api/invite/start", "not an object"); st != 400 {
		t.Errorf("malformed body: %d", st)
	}
}

func TestAdminStoreErrorsAndBadInput(t *testing.T) {
	e, admin := adminEnv(t)
	inv := func(name string) (string, string) { // a started invitation: token and authenticator secret
		t.Helper()
		_, out := admin.jpost("/api/admin/invites", map[string]string{"name": name, "code": codeFor(e, "nikita")})
		tok := out["token"].(string)
		_, st := (&client{e: e}).jpost("/api/invite/start", map[string]string{"token": tok, "password": "correct horse battery 42"})
		return tok, st["secret"].(string)
	}
	guest := &client{e: e}

	// malformed bodies
	for _, p := range []string{"/api/admin/invites", "/api/invite/finish"} {
		c := guest
		if strings.HasPrefix(p, "/api/admin") {
			c = admin
		}
		if st, _ := c.jpost(p, "not an object"); st != 400 {
			t.Errorf("%s with a malformed body: %d", p, st)
		}
	}

	// the sealed authenticator secret cannot be read: refused, nothing created
	tok, _ := inv("carl")
	e.a.st.db.Exec(`UPDATE invites SET totp_sealed=? WHERE name='carl'`, []byte{1, 2, 3})
	if st, _ := guest.jpost("/api/invite/finish", map[string]string{"token": tok, "code": "123456"}); st != 403 {
		t.Errorf("unreadable secret: %d", st)
	}
	if _, err := e.a.st.userByName("carl"); err == nil {
		t.Error("account created from an unreadable invitation")
	}

	// the name was taken between the invitation and its completion
	tok, secret := inv("dina")
	e.addUser("dina")
	code, _ := totp.Code(secret, e.cfg.Now())
	if st, _ := guest.jpost("/api/invite/finish", map[string]string{"token": tok, "code": code}); st != 409 {
		t.Errorf("name taken meanwhile: %d", st)
	}

	// storage failures surface as 500, never as success
	e.a.st.db.Exec(`DROP TABLE invites`)
	if st, _ := admin.jget("GET", "/api/admin/overview"); st != 500 {
		t.Errorf("overview without the invitations table: %d", st)
	}
	if st, _ := admin.jpost("/api/admin/invites", map[string]string{"name": "erin", "code": codeFor(e, "nikita")}); st != 500 {
		t.Errorf("create without the table: %d", st)
	}
	if st, _ := admin.jget("DELETE", "/api/admin/invites/0123456789abcdef"); st != 500 {
		t.Errorf("revoke without the table: %d", st)
	}
	e.a.st.db.Exec(`DROP TABLE admins`)
	if err := e.a.SetAdmin("bob", true); err == nil {
		t.Error("granting admin without the table")
	}
	if err := e.a.SetAdmin("nikita", false); err == nil {
		t.Error("removing admin without the table")
	}
}
