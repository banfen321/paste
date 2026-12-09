package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/totp"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// fakeIdP is a minimal OpenID provider: discovery, JWKS, and a token endpoint that checks PKCE and returns an
// ID token with whatever claims the test queued for the code.
type fakeIdP struct {
	t     testing.TB
	srv   *httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]idpCode
	now   func() time.Time
	down  atomic.Bool
}

type idpCode struct {
	challenge string
	claims    map[string]any
}

func newIdP(t testing.TB, now func() time.Time) *fakeIdP {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{t: t, key: k, codes: map[string]idpCode{}, now: now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/auth", "token_endpoint": p.srv.URL + "/token",
			"jwks_uri": p.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		c, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": p.sign(c.claims)})
	})
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.down.Load() {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeIdP) sign(claims map[string]any) string {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		p.t.Fatal(err)
	}
	out, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	return out
}

// authorize plays the provider's login page: reads the request the app sent and issues a code for these claims.
// mod may change the standard claims (wrong nonce, audience, ...).
func (p *fakeIdP) authorize(authURL, sub string, mod func(map[string]any)) (code, state string) {
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, p.srv.URL+"/auth") {
		p.t.Fatalf("app did not redirect to the provider: %q", authURL)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("client_id") != "paste" {
		p.t.Fatalf("authorization request lacks PKCE/nonce/client: %v", q)
	}
	now := p.now()
	claims := map[string]any{"iss": p.srv.URL, "sub": sub, "aud": "paste", "nonce": q.Get("nonce"),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "email": sub + "@example.org"}
	if mod != nil {
		mod(claims)
	}
	code, _ = randomString(12)
	p.mu.Lock()
	p.codes[code] = idpCode{challenge: q.Get("code_challenge"), claims: claims}
	p.mu.Unlock()
	return code, q.Get("state")
}

var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type oidcBrowser struct {
	e       *appEnv
	cookies map[string]*http.Cookie
}

func (b *oidcBrowser) get(path string, hdr map[string]string) *http.Response {
	b.e.t.Helper()
	return b.req("GET", path, hdr)
}

func (b *oidcBrowser) req(method, path string, hdr map[string]string) *http.Response {
	req, _ := http.NewRequest(method, b.e.srv.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	r, err := noFollow.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	r.Body.Close()
	for _, c := range r.Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return r
}

func oidcEnv(t *testing.T) (*appEnv, *fakeIdP) {
	var e *appEnv
	idp := newIdP(t, func() time.Time { return e.cfg.Now() })
	e = newEnv(t, func(c *Config) {
		c.OIDCIssuer, c.OIDCClientID, c.OIDCClientSecret, c.OIDCName = idp.srv.URL, "paste", "s3cret-client", "Example SSO"
		c.OIDCRedirectURL = "http://placeholder/oidc/callback"
	})
	e.addUser("alice")
	e.addUser("bob")
	return e, idp
}

// signIn runs /oidc/login -> provider -> /oidc/callback and returns the callback response.
func signIn(t *testing.T, b *oidcBrowser, idp *fakeIdP, sub string, mod func(map[string]any)) *http.Response {
	t.Helper()
	r := b.get("/oidc/login", nil)
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("/oidc/login: %d", r.StatusCode)
	}
	code, state := idp.authorize(r.Header.Get("Location"), sub, mod)
	return b.get("/oidc/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), nil)
}

// linkAs signs alice in with password+TOTP in browser b and links provider identity sub to her account.
func linkAs(t *testing.T, e *appEnv, b *oidcBrowser, idp *fakeIdP, user, sub string) *http.Response {
	t.Helper()
	c := &client{e: e}
	c.loginOK(user)
	for _, ck := range c.jar {
		b.cookies[ck.Name] = ck
	}
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/oidc/link", strings.NewReader(stepCode(e, user)))
	req.Header.Set("X-Paste", "1")
	for _, ck := range b.cookies {
		req.AddCookie(ck)
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("link start: %v %v", r.StatusCode, err)
	}
	var out struct{ URL string }
	json.NewDecoder(r.Body).Decode(&out)
	r.Body.Close()
	for _, ck := range r.Cookies() {
		b.cookies[ck.Name] = ck
	}
	code, state := idp.authorize(out.URL, sub, nil)
	return b.get("/oidc/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), nil)
}

// stepCode returns a {"code": ...} body with a fresh authenticator code (the next TOTP step, so it is never a replay).
func stepCode(e *appEnv, user string) string {
	e.advance(31 * time.Second)
	code, _ := totp.Code(e.creds[user][1], e.cfg.Now())
	return `{"code":"` + code + `"}`
}

func meUser(t *testing.T, e *appEnv, b *oidcBrowser) string {
	t.Helper()
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/me", nil)
	if c, ok := b.cookies[e.a.cookieName()]; ok {
		req.AddCookie(c)
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var me struct{ User string }
	json.NewDecoder(r.Body).Decode(&me)
	return me.User
}

func TestOIDCLinkThenSignIn(t *testing.T) {
	e, idp := oidcEnv(t)
	b := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	if r := linkAs(t, e, b, idp, "alice", "sub-alice"); r.StatusCode != 303 || r.Header.Get("Location") != "/?oidc=linked" {
		t.Fatalf("link: %d %s\n%s", r.StatusCode, r.Header.Get("Location"), e.logs.String())
	}

	fresh := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	r := signIn(t, fresh, idp, "sub-alice", nil)
	if r.StatusCode != 303 || r.Header.Get("Location") != "/" {
		t.Fatalf("sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if u := meUser(t, e, fresh); u != "alice" {
		t.Fatalf("signed in as %q", u)
	}
	if _, ok := fresh.cookies[oidcCookie]; ok {
		t.Error("binding cookie must be cleared after the callback")
	}
	// the identity can be listed and unlinked by its owner only
	c := &client{e: e}
	c.loginOK("bob")
	if r, body := c.do("GET", "/api/oidc/links", nil, nil); r.StatusCode != 200 || string(body) != "[]\n" {
		t.Errorf("bob sees alice's links: %s", body)
	}
	c2 := &client{e: e}
	c2.loginOK("alice")
	_, body := c2.do("GET", "/api/oidc/links", nil, nil)
	var links []OIDCLink
	json.Unmarshal(body, &links)
	if len(links) != 1 || links[0].Issuer != idp.srv.URL || links[0].Email != "sub-alice@example.org" {
		t.Fatalf("links: %s", body)
	}
	id := strconvI(links[0].ID)
	if r, _ := c.do("DELETE", "/api/oidc/links/"+id, nil, nil); r.StatusCode != 404 {
		t.Errorf("bob unlinked alice's identity: %d", r.StatusCode)
	}
	if r, _ := c2.do("DELETE", "/api/oidc/links/"+id, nil, nil); r.StatusCode != 200 {
		t.Errorf("unlink: %d", r.StatusCode)
	}
	if r, _ := c2.do("DELETE", "/api/oidc/links/x", nil, nil); r.StatusCode != 404 {
		t.Errorf("bad id: %d", r.StatusCode)
	}
	again := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	if r := signIn(t, again, idp, "sub-alice", nil); r.Header.Get("Location") != "/?oidc=unlinked" || meUser(t, e, again) != "" {
		t.Errorf("sign-in after unlink: %s", r.Header.Get("Location"))
	}
}

func strconvI(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestOIDCRefusals(t *testing.T) {
	e, idp := oidcEnv(t)
	owner := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	linkAs(t, e, owner, idp, "alice", "sub-alice")

	for name, tc := range map[string]struct {
		sub  string
		mod  func(map[string]any)
		want string
	}{
		"unknown identity (no autocreate)": {"sub-stranger", nil, "unlinked"},
		"same e-mail, other subject":       {"sub-other", func(c map[string]any) { c["email"] = "sub-alice@example.org" }, "unlinked"},
		"wrong nonce":                      {"sub-alice", func(c map[string]any) { c["nonce"] = "forged" }, "denied"},
		"wrong audience":                   {"sub-alice", func(c map[string]any) { c["aud"] = "other-app" }, "denied"},
		"other issuer":                     {"sub-alice", func(c map[string]any) { c["iss"] = "https://evil.example" }, "denied"},
		"expired token":                    {"sub-alice", func(c map[string]any) { c["exp"] = e.cfg.Now().Add(-time.Hour).Unix() }, "denied"},
	} {
		b := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
		r := signIn(t, b, idp, tc.sub, tc.mod)
		if got := r.Header.Get("Location"); got != "/?oidc="+tc.want || meUser(t, e, b) != "" {
			t.Errorf("%s: %s", name, got)
		}
	}

	// a state is single use, bound to the browser that started it, and expires
	b := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	r := b.get("/oidc/login", nil)
	code, state := idp.authorize(r.Header.Get("Location"), "sub-alice", nil)
	attacker := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	if r := attacker.get("/oidc/callback?code="+code+"&state="+url.QueryEscape(state), nil); r.Header.Get("Location") != "/?oidc=expired" {
		t.Errorf("callback in another browser (login CSRF): %s", r.Header.Get("Location"))
	}
	if r := b.get("/oidc/callback?code="+code+"&state="+url.QueryEscape(state), nil); r.Header.Get("Location") != "/?oidc=expired" {
		t.Errorf("state reused after a failed attempt: %s", r.Header.Get("Location"))
	}
	r = b.get("/oidc/login", nil)
	code, state = idp.authorize(r.Header.Get("Location"), "sub-alice", nil)
	e.advance(oidcStateTTL + time.Second)
	if r := b.get("/oidc/callback?code="+code+"&state="+url.QueryEscape(state), nil); r.Header.Get("Location") != "/?oidc=expired" {
		t.Errorf("expired state: %s", r.Header.Get("Location"))
	}
	if r := b.get("/oidc/callback?error=access_denied&state=x", nil); r.Header.Get("Location") != "/?oidc=denied" {
		t.Errorf("provider error: %s", r.Header.Get("Location"))
	}
	// PKCE: a code redeemed with another verifier (code injected from another flow) is refused by the provider
	r = b.get("/oidc/login", nil)
	_, state = idp.authorize(r.Header.Get("Location"), "sub-alice", nil)
	other := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	r2 := other.get("/oidc/login", nil)
	code2, _ := idp.authorize(r2.Header.Get("Location"), "sub-alice", nil)
	if r := b.get("/oidc/callback?code="+code2+"&state="+url.QueryEscape(state), nil); r.Header.Get("Location") != "/?oidc=denied" {
		t.Errorf("code from another flow: %s", r.Header.Get("Location"))
	}

	// an identity linked to alice cannot be linked to bob as well
	bb := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}
	if r := linkAs(t, e, bb, idp, "bob", "sub-alice"); r.Header.Get("Location") != "/?oidc=taken" {
		t.Errorf("double link: %s", r.Header.Get("Location"))
	}
	// linking needs a browser session: no session, and API tokens are refused
	if r, _ := (&client{e: e}).do("POST", "/api/oidc/link", nil, nil); r.StatusCode != 401 {
		t.Errorf("link without session: %d", r.StatusCode)
	}
	tok := e.token("alice", "t", false)
	if r, _ := e.bearer(tok, "POST", "/api/oidc/link", "", nil); r.StatusCode != 403 {
		t.Errorf("link with an API token: %d", r.StatusCode)
	}
	// linking needs the authenticator code: a stolen session alone cannot add a sign-in method
	sc := &client{e: e}
	sc.loginOK("bob")
	for _, body := range []string{`{}`, `{"code":"000000"}`, `not json`} {
		if r, _ := sc.do("POST", "/api/oidc/link", strings.NewReader(body), nil); r.StatusCode != 403 && r.StatusCode != 400 {
			t.Errorf("link without a valid code (%s): %d", body, r.StatusCode)
		}
	}
	for i := 0; i < 10; i++ {
		sc.do("POST", "/api/oidc/link", strings.NewReader(`{"code":"000000"}`), nil)
	}
	if r, _ := sc.do("POST", "/api/oidc/link", strings.NewReader(stepCode(e, "bob")), nil); r.StatusCode != 429 {
		t.Errorf("step-up guessing not limited: %d", r.StatusCode)
	}
	// logs carry no codes, states or tokens
	if logs := e.logs.String(); strings.Contains(logs, code) || strings.Contains(logs, state) || strings.Contains(logs, "s3cret-client") {
		t.Error("secrets in logs")
	}
}

func TestOIDCDisabledAndUnavailable(t *testing.T) {
	e := newEnv(t, nil)
	c := &client{e: e}
	if _, body := c.do("GET", "/api/auth-options", nil, nil); string(body) != "{\"oidc\":\"\",\"passkeys\":false}\n" {
		t.Errorf("auth options without OIDC: %s", body)
	}
	for _, p := range []string{"/oidc/login", "/oidc/callback?code=x&state=y"} {
		if r := (&oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}).get(p, nil); r.StatusCode != 404 {
			t.Errorf("%s with OIDC off: %d", p, r.StatusCode)
		}
	}
	e.addUser("alice")
	c.loginOK("alice")
	if r, _ := c.do("POST", "/api/oidc/link", nil, nil); r.StatusCode != 404 {
		t.Errorf("link with OIDC off: %d", r.StatusCode)
	}

	// provider down: the server still runs; sign-in reports "unavailable", linking 502
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	e2 := newEnv(t, func(c *Config) {
		c.OIDCIssuer, c.OIDCClientID, c.OIDCRedirectURL = down.URL, "paste", "http://x/oidc/callback"
	})
	if _, body := (&client{e: e2}).do("GET", "/api/auth-options", nil, nil); string(body) != "{\"oidc\":\"single sign-on\",\"passkeys\":false}\n" {
		t.Errorf("default label: %s", body)
	}
	if r := (&oidcBrowser{e: e2, cookies: map[string]*http.Cookie{}}).get("/oidc/login", nil); r.Header.Get("Location") != "/?oidc=unavailable" {
		t.Errorf("provider down: %s", r.Header.Get("Location"))
	}
	e2.addUser("alice")
	c2 := &client{e: e2}
	c2.loginOK("alice")
	if r, _ := c2.do("POST", "/api/oidc/link", strings.NewReader(stepCode(e2, "alice")), nil); r.StatusCode != 502 {
		t.Errorf("link with provider down: %d", r.StatusCode)
	}
}

func TestOIDCConfigFromEnv(t *testing.T) {
	env := map[string]string{"PASTE_MASTER_KEY": strings.Repeat("ab", 32), "PASTE_OIDC_ISSUER": "https://idp.example"}
	if _, err := ConfigFromEnv(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "PASTE_OIDC_CLIENT_ID") {
		t.Errorf("incomplete OIDC config accepted: %v", err)
	}
	env["PASTE_OIDC_CLIENT_ID"], env["PASTE_OIDC_REDIRECT_URL"], env["PASTE_OIDC_NAME"] = "paste", "https://p.example/oidc/callback", "Google"
	c, err := ConfigFromEnv(func(k string) string { return env[k] })
	if err != nil || c.OIDCIssuer != "https://idp.example" || c.OIDCName != "Google" || c.OIDCRedirectURL == "" {
		t.Errorf("%+v %v", c, err)
	}
}

func TestOIDCErrorPaths(t *testing.T) {
	e, idp := oidcEnv(t)
	b := &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}

	// provider unreachable at callback time (discovery cached from before is dropped)
	r := b.get("/oidc/login", nil)
	code, state := idp.authorize(r.Header.Get("Location"), "sub-alice", nil)
	e.a.oidc.provider = nil
	idp.down.Store(true)
	if r := b.get("/oidc/callback?code="+code+"&state="+url.QueryEscape(state), nil); r.Header.Get("Location") != "/?oidc=unavailable" {
		t.Errorf("provider down at callback: %s", r.Header.Get("Location"))
	}
	idp.down.Store(false)

	c := &client{e: e}
	c.loginOK("alice")
	// storage failures answer 500 / "error" and never sign anyone in
	if _, err := e.a.st.db.Exec(`DROP TABLE oidc_links`); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.do("GET", "/api/oidc/links", nil, nil); r.StatusCode != 500 {
		t.Errorf("list with broken store: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/oidc/links/1", nil, nil); r.StatusCode != 500 {
		t.Errorf("unlink with broken store: %d", r.StatusCode)
	}
	if r := signIn(t, b, idp, "sub-alice", nil); r.Header.Get("Location") != "/?oidc=error" || meUser(t, e, b) != "" {
		t.Errorf("sign-in with broken store: %s", r.Header.Get("Location"))
	}
	if r := linkAs(t, e, &oidcBrowser{e: e, cookies: map[string]*http.Cookie{}}, idp, "bob", "sub-bob"); r.Header.Get("Location") != "/?oidc=error" {
		t.Errorf("link with broken store: %s", r.Header.Get("Location"))
	}
	if _, err := e.a.st.db.Exec(`DROP TABLE oidc_states`); err != nil {
		t.Fatal(err)
	}
	if r := b.get("/oidc/login", nil); r.Header.Get("Location") != "/?oidc=unavailable" {
		t.Errorf("login with broken state store: %s", r.Header.Get("Location"))
	}

	// a client that keeps failing callbacks is slowed down
	for i := 0; i < 70; i++ {
		b.get("/oidc/callback?state=nope", nil)
	}
	if r := b.get("/oidc/callback?state=nope", nil); r.Header.Get("Location") != "/?oidc=busy" {
		t.Errorf("no back-off after repeated failures: %s", r.Header.Get("Location"))
	}
}
