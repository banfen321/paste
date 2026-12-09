package app

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/banfen321/paste/internal/totp"
)

var appT0 = time.Unix(1_800_000_000, 0)

type appEnv struct {
	t     testing.TB
	a     *App
	srv   *httptest.Server
	now   time.Time
	mu    sync.Mutex
	logs  bytes.Buffer
	cfg   Config
	creds map[string][2]string // user -> password, totp secret
}

func newEnv(t testing.TB, mod func(*Config)) *appEnv {
	t.Helper()
	e := &appEnv{t: t, now: appT0, creds: map[string][2]string{}}
	cfg := Config{DataDir: t.TempDir(), MasterKey: bytes.Repeat([]byte{3}, 32), InsecureHTTP: true,
		MaxFile: 1 << 20, MaxText: 1 << 10, UserQuota: 1 << 20, Now: func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }}
	cfg.DatabaseURL = pgTestURL(t, false)
	if mod != nil {
		mod(&cfg)
	}
	static := fstest.MapFS{
		"index.html":           {Data: []byte("<h1>paste</h1>")},
		"sw.js":                {Data: []byte("const CACHE_NAME = 'paste-__VERSION__';")},
		"manifest.webmanifest": {Data: []byte(`{"name":"paste"}`)},
		"share.html":           {Data: []byte("<h1>shared</h1>")},
	}
	a, err := Open(cfg, static, log.New(&e.logs, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	e.a, e.cfg = a, cfg
	e.srv = httptest.NewServer(a.Handler())
	t.Cleanup(func() { e.srv.Close(); a.Close() })
	return e
}

func (e *appEnv) advance(d time.Duration) { e.mu.Lock(); e.now = e.now.Add(d); e.mu.Unlock() }

func (e *appEnv) addUser(name string) {
	e.t.Helper()
	pw, uri, err := e.a.AddUser(name)
	if err != nil {
		e.t.Fatal(err)
	}
	u, _ := url.Parse(uri)
	e.creds[name] = [2]string{pw, u.Query().Get("secret")}
}

type client struct {
	e   *appEnv
	jar []*http.Cookie
}

func (c *client) do(method, path string, body io.Reader, hdr map[string]string) (*http.Response, []byte) {
	c.e.t.Helper()
	req, _ := http.NewRequest(method, c.e.srv.URL+path, body)
	if method != "GET" {
		req.Header.Set("X-Paste", "1")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if cs := resp.Cookies(); len(cs) > 0 {
		c.jar = cs
	}
	return resp, b
}

func (c *client) login(user, pw, code string) (*http.Response, []byte) {
	b, _ := json.Marshal(map[string]string{"user": user, "password": pw, "code": code})
	return c.do("POST", "/api/login", bytes.NewReader(b), nil)
}

// loginOK logs in with a valid code from the next TOTP step, so repeated logins never replay.
func (c *client) loginOK(user string) {
	c.e.t.Helper()
	cr := c.e.creds[user]
	c.e.advance(31 * time.Second)
	code, _ := totp.Code(cr[1], c.e.cfg.Now())
	if r, b := c.login(user, cr[0], code); r.StatusCode != 200 {
		c.e.t.Fatalf("login %s: %d %s", user, r.StatusCode, b)
	}
}

func (c *client) put(query, body string) (*http.Response, []byte) {
	return c.do("POST", "/api/items?"+query, strings.NewReader(body), nil)
}

type itemJSON struct {
	ID, Kind, Name string
	Size           int64
	Burn, E2E      bool
}

func (c *client) list() []itemJSON {
	c.e.t.Helper()
	r, b := c.do("GET", "/api/items", nil, nil)
	if r.StatusCode != 200 {
		c.e.t.Fatalf("list: %d %s", r.StatusCode, b)
	}
	var out []itemJSON
	json.Unmarshal(b, &out)
	return out
}

func TestLoginRequirements(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	cr := e.creds["alice"]
	code, _ := totp.Code(cr[1], e.now)
	badCode, _ := totp.Code(cr[1], e.now.Add(10*time.Minute))
	cases := []struct {
		name, user, pw, code string
		want                 int
	}{
		{"no totp", "alice", cr[0], "", 401},
		{"wrong totp", "alice", cr[0], badCode, 401},
		{"wrong password", "alice", "nope", code, 401},
		{"unknown user", "mallory", cr[0], code, 401},
		{"empty", "", "", "", 401},
		{"ok, case-insensitive name", "ALICE", cr[0], code, 200},
	}
	for _, tc := range cases {
		c := &client{e: e}
		r, body := c.login(tc.user, tc.pw, tc.code)
		if r.StatusCode != tc.want {
			t.Errorf("%s: got %d %s", tc.name, r.StatusCode, body)
		}
		if tc.want == 401 && !strings.Contains(string(body), "invalid credentials") {
			t.Errorf("%s: error must be generic, got %s", tc.name, body)
		}
	}
	for _, secret := range []string{cr[0], cr[1], "alice"} {
		if strings.Contains(e.logs.String(), secret) {
			t.Errorf("log leaks %q: %s", secret, e.logs.String())
		}
	}
}

func TestTOTPReplayRejected(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	cr := e.creds["alice"]
	code, _ := totp.Code(cr[1], e.now)
	if r, _ := (&client{e: e}).login("alice", cr[0], code); r.StatusCode != 200 {
		t.Fatal("first use must work")
	}
	if r, _ := (&client{e: e}).login("alice", cr[0], code); r.StatusCode != 401 {
		t.Fatalf("replayed code accepted: %d", r.StatusCode)
	}
}

func TestWrongPasswordDoesNotBurnTOTPStep(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	cr := e.creds["alice"]
	code, _ := totp.Code(cr[1], e.now)
	(&client{e: e}).login("alice", "wrong", code)
	if r, _ := (&client{e: e}).login("alice", cr[0], code); r.StatusCode != 200 {
		t.Fatalf("attacker with a wrong password burned the user's code: %d", r.StatusCode)
	}
}

func TestLoginLockout(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	cr := e.creds["alice"]
	c := &client{e: e}
	for i := 0; i < 10; i++ {
		c.login("alice", "bad", "000000")
	}
	code, _ := totp.Code(cr[1], e.now)
	if r, _ := c.login("alice", cr[0], code); r.StatusCode != 429 {
		t.Fatalf("locked account still accepts logins: %d", r.StatusCode)
	}
	e.advance(16 * time.Minute)
	code, _ = totp.Code(cr[1], e.now)
	if r, b := c.login("alice", cr[0], code); r.StatusCode != 200 {
		t.Fatalf("lockout must expire: %d %s", r.StatusCode, b)
	}
}

func TestSessionRequiredAndLifetimes(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	anon := &client{e: e}
	for _, p := range [][2]string{{"GET", "/api/me"}, {"GET", "/api/items"}, {"POST", "/api/items?kind=text&ttl=60"}, {"GET", "/api/items/x"}, {"DELETE", "/api/items/x"}, {"POST", "/api/logout"}} {
		if r, _ := anon.do(p[0], p[1], nil, nil); r.StatusCode != 401 {
			t.Errorf("%s %s without session: %d", p[0], p[1], r.StatusCode)
		}
	}
	if r, _ := anon.do("GET", "/api/me", nil, map[string]string{"Cookie": "paste=forged"}); r.StatusCode != 401 {
		t.Error("forged cookie accepted")
	}
	c := &client{e: e}
	c.loginOK("alice")
	if r, _ := c.do("GET", "/api/me", nil, nil); r.StatusCode != 200 {
		t.Fatal("fresh session rejected")
	}
	e.advance(8 * 24 * time.Hour) // beyond idle limit
	if r, _ := c.do("GET", "/api/me", nil, nil); r.StatusCode != 401 {
		t.Fatal("idle session still valid")
	}
	c.loginOK("alice")
	for i := 0; i < 7; i++ { // active use keeps it alive past the idle limit...
		e.advance(5 * 24 * time.Hour)
		c.do("GET", "/api/me", nil, nil)
	}
	if r, _ := c.do("GET", "/api/me", nil, nil); r.StatusCode != 401 { // ...but not past the absolute TTL
		t.Fatal("session outlived the absolute TTL")
	}
}

func TestLogoutInvalidatesSession(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	old := append([]*http.Cookie(nil), c.jar...)
	if r, _ := c.do("POST", "/api/logout", nil, nil); r.StatusCode != 200 {
		t.Fatal("logout failed")
	}
	c.jar = old
	if r, _ := c.do("GET", "/api/me", nil, nil); r.StatusCode != 401 {
		t.Fatal("token still valid after logout")
	}
}

func TestCookieFlags(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.InsecureHTTP = false })
	e.addUser("alice")
	cr := e.creds["alice"]
	code, _ := totp.Code(cr[1], e.now)
	c := &client{e: e}
	r, _ := c.login("alice", cr[0], code)
	ck := r.Cookies()[0]
	if ck.Name != "__Host-paste" || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("weak cookie: %+v", ck)
	}
	if r.Header.Get("Strict-Transport-Security") == "" {
		t.Error("no HSTS over https config")
	}
}

func TestCSRFAndHeaders(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/items?kind=text&ttl=60", strings.NewReader("x"))
	req.AddCookie(c.jar[0])
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Errorf("POST without X-Paste: %d", resp.StatusCode)
	}
	if r, _ := c.do("POST", "/api/items?kind=text&ttl=60", strings.NewReader("x"), map[string]string{"Origin": "https://evil.example"}); r.StatusCode != 403 {
		t.Errorf("cross-origin POST: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/items/x", nil, map[string]string{"Origin": "https://evil.example"}); r.StatusCode != 403 {
		t.Errorf("cross-origin DELETE: %d", r.StatusCode)
	}
	r, _ := c.do("GET", "/", nil, nil)
	for h, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"} {
		if r.Header.Get(h) != want {
			t.Errorf("%s = %q", h, r.Header.Get(h))
		}
	}
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP: %s", csp)
	}
	// inline players get decrypted bytes as blob: URLs only; no remote or same-origin media URLs
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "media-src blob:;") {
		t.Errorf("CSP must allow blob: media (and nothing else): %s", csp)
	}
	if r, _ := c.do("GET", "/api/me", nil, nil); r.Header.Get("Cache-Control") != "no-store" {
		t.Error("API responses must be no-store")
	}
}

func TestItemRoundTripEncryptedAtRest(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	secret := "correct horse battery staple"
	r, b := c.put("kind=text&ttl=3600", secret)
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	var it itemJSON
	json.Unmarshal(b, &it)
	if it.Size != int64(len(secret)) || it.Kind != "text" {
		t.Fatalf("%+v", it)
	}
	raw, err := os.ReadFile(filepath.Join(e.cfg.DataDir, "blobs", it.ID))
	if err != nil || bytes.Contains(raw, []byte("horse")) {
		t.Fatalf("plaintext on disk (err=%v)", err)
	}
	r, got := c.do("GET", "/api/items/"+it.ID, nil, nil)
	if r.StatusCode != 200 || string(got) != secret {
		t.Fatalf("read: %d %q", r.StatusCode, got)
	}
	if r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("content type %q", r.Header.Get("Content-Type"))
	}
	if l := c.list(); len(l) != 1 || l[0].ID != it.ID {
		t.Fatalf("list %+v", l)
	}
}

func TestFileDownloadHeadersAndNameSanitising(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	r, b := c.put("kind=file&ttl=3600&name="+url.QueryEscape("../../etc/pa\nss\"wd.html"), "<script>alert(1)</script>")
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	var it itemJSON
	json.Unmarshal(b, &it)
	if strings.ContainsAny(it.Name, "/\n\\") || strings.Contains(it.Name, "..") && strings.Contains(it.Name, "/") {
		t.Fatalf("unsafe stored name %q", it.Name)
	}
	r, _ = c.do("GET", "/api/items/"+it.ID, nil, nil)
	cd := r.Header.Get("Content-Disposition")
	if !strings.HasPrefix(cd, "attachment;") || strings.ContainsAny(cd, "\n\r") || r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download not forced: %q %q", cd, r.Header.Get("Content-Type"))
	}
	if r, _ := c.put("kind=file&ttl=3600", "data"); r.StatusCode != 400 {
		t.Errorf("nameless file: %d", r.StatusCode)
	}
}

func TestValidation(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	big := strings.Repeat("a", 2<<10) // MaxText is 1 KiB
	for _, tc := range []struct {
		name, q, body string
		want          int
	}{
		{"bad kind", "kind=x&ttl=60", "a", 400},
		{"no ttl", "kind=text", "a", 400},
		{"ttl too short", "kind=text&ttl=5", "a", 400},
		{"ttl too long", "kind=text&ttl=99999999", "a", 400},
		{"ttl not a number", "kind=text&ttl=abc", "a", 400},
		{"empty text", "kind=text&ttl=60", "", 400},
		{"text too big", "kind=text&ttl=60", big, 413},
		{"ok", "kind=text&ttl=60", "a", 200},
	} {
		if r, b := c.put(tc.q, tc.body); r.StatusCode != tc.want {
			t.Errorf("%s: %d %s", tc.name, r.StatusCode, b)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(e.cfg.DataDir, "blobs"))
	if len(entries) != 1 {
		t.Errorf("rejected uploads left %d blob files, want 1", len(entries))
	}
}

func TestChunkedUploadTooBigWithoutContentLength(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	pr, pw := io.Pipe() // unknown length forces the streaming limit path
	go func() { pw.Write(bytes.Repeat([]byte("a"), 3<<10)); pw.Close() }()
	if r, _ := c.do("POST", "/api/items?kind=text&ttl=60", pr, nil); r.StatusCode != 413 {
		t.Fatalf("got %d", r.StatusCode)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.cfg.DataDir, "blobs")); len(entries) != 0 {
		t.Fatal("aborted upload left a blob")
	}
}

func TestQuota(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.UserQuota = 100; c.MaxText = 100 })
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	if r, _ := c.put("kind=text&ttl=60", strings.Repeat("a", 60)); r.StatusCode != 200 {
		t.Fatal("first item must fit")
	}
	if r, _ := c.put("kind=text&ttl=60", strings.Repeat("a", 60)); r.StatusCode != 507 {
		t.Fatalf("over quota: %d", r.StatusCode)
	}
	pr, pw := io.Pipe()
	go func() { pw.Write(bytes.Repeat([]byte("a"), 60)); pw.Close() }()
	if r, _ := c.do("POST", "/api/items?kind=text&ttl=60", pr, nil); r.StatusCode != 507 {
		t.Fatalf("over quota without Content-Length: %d", r.StatusCode)
	}
	if n := len(c.list()); n != 1 {
		t.Fatalf("%d items", n)
	}
}

func TestUsersAreIsolated(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	e.addUser("bob")
	a, b := &client{e: e}, &client{e: e}
	a.loginOK("alice")
	b.loginOK("bob")
	_, body := a.put("kind=text&ttl=3600", "alice's secret")
	var it itemJSON
	json.Unmarshal(body, &it)
	if l := b.list(); len(l) != 0 {
		t.Fatalf("bob sees alice's items: %+v", l)
	}
	if r, _ := b.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 404 {
		t.Errorf("bob read alice's item: %d", r.StatusCode)
	}
	if r, _ := b.do("DELETE", "/api/items/"+it.ID, nil, nil); r.StatusCode != 404 {
		t.Errorf("bob deleted alice's item: %d", r.StatusCode)
	}
	if r, got := a.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 200 || string(got) != "alice's secret" {
		t.Errorf("alice lost her item after bob's attempts: %d", r.StatusCode)
	}
	if r, _ := a.do("GET", "/api/items/..%2F..%2Fpaste.db", nil, nil); r.StatusCode != 404 {
		t.Errorf("path traversal id: %d", r.StatusCode)
	}
}

func TestBurnAfterRead(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	_, body := c.put("kind=text&ttl=3600&burn=1", "once")
	var it itemJSON
	json.Unmarshal(body, &it)
	if r, got := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 200 || string(got) != "once" {
		t.Fatalf("first read: %d %q", r.StatusCode, got)
	}
	if r, _ := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 404 {
		t.Fatalf("second read: %d", r.StatusCode)
	}
	if len(c.list()) != 0 {
		t.Error("burned item still listed")
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "blobs", it.ID)); !os.IsNotExist(err) {
		t.Error("burned blob still on disk")
	}
}

func TestBurnRaceExactlyOneWinner(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	_, body := c.put("kind=text&ttl=3600&burn=1", "once")
	var it itemJSON
	json.Unmarshal(body, &it)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc := &client{e: e, jar: c.jar}
			req, _ := http.NewRequest("GET", e.srv.URL+"/api/items/"+it.ID, nil)
			req.AddCookie(cc.jar[0])
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 200 {
					mu.Lock()
					wins++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent readers got a burn-after-read item", wins)
	}
}

func TestExpiryAndSweep(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	_, body := c.put("kind=text&ttl=600", "short-lived")
	var it itemJSON
	json.Unmarshal(body, &it)
	e.advance(11 * time.Minute)
	c.loginOK("alice") // session also aged by the advance in loginOK
	if r, _ := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 404 {
		t.Errorf("expired item readable: %d", r.StatusCode)
	}
	if len(c.list()) != 0 {
		t.Error("expired item listed")
	}
	// An orphan older than 1h (crash mid-upload) and a young one (maybe in flight).
	blobs := filepath.Join(e.cfg.DataDir, "blobs")
	os.WriteFile(filepath.Join(blobs, "orphan-old"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(blobs, "orphan-new"), []byte("x"), 0o600)
	os.Chtimes(filepath.Join(blobs, "orphan-old"), e.now.Add(-2*time.Hour), e.now.Add(-2*time.Hour))
	os.Chtimes(filepath.Join(blobs, "orphan-new"), e.now, e.now)
	e.a.Sweep()
	if _, err := os.Stat(filepath.Join(blobs, it.ID)); !os.IsNotExist(err) {
		t.Error("expired blob not removed")
	}
	if _, err := os.Stat(filepath.Join(blobs, "orphan-old")); !os.IsNotExist(err) {
		t.Error("old orphan not removed")
	}
	if _, err := os.Stat(filepath.Join(blobs, "orphan-new")); err != nil {
		t.Error("young blob removed: could break an in-flight upload")
	}
}

func TestCorruptBlobIs500NotHalfResponse(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	_, body := c.put("kind=text&ttl=3600", "hello")
	var it itemJSON
	json.Unmarshal(body, &it)
	p := filepath.Join(e.cfg.DataDir, "blobs", it.ID)
	raw, _ := os.ReadFile(p)
	raw[0] ^= 1
	os.WriteFile(p, raw, 0o600)
	if r, _ := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 500 {
		t.Fatalf("tampered blob served: %d", r.StatusCode)
	}
	os.Remove(p)
	if r, _ := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 404 {
		t.Fatalf("missing blob: %d", r.StatusCode)
	}
}

func TestEmptyFileRoundTrip(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	r, b := c.put("kind=file&ttl=60&name=empty.txt", "")
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	var it itemJSON
	json.Unmarshal(b, &it)
	if r, got := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 200 || len(got) != 0 {
		t.Fatalf("%d %q", r.StatusCode, got)
	}
}

func TestMeAndHealth(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	if r, b := c.do("GET", "/healthz", nil, nil); r.StatusCode != 200 || string(b) != "ok" {
		t.Fatal("healthz")
	}
	c.loginOK("alice")
	c.put("kind=text&ttl=60", "abc")
	_, b := c.do("GET", "/api/me", nil, nil)
	var me struct {
		User  string
		Used  int64
		Quota int64
	}
	json.Unmarshal(b, &me)
	if me.User != "alice" || me.Used != 3 || me.Quota != 1<<20 {
		t.Fatalf("%+v", me)
	}
	if r, b := c.do("GET", "/", nil, nil); r.StatusCode != 200 || !strings.Contains(string(b), "paste") {
		t.Fatal("static index")
	}
}

func TestClientIP(t *testing.T) {
	a := &App{}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:1234"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 192.168.1.9")
	if got := a.clientIP(r); got != "10.0.0.5" {
		t.Errorf("untrusted proxy: XFF honoured, got %s", got)
	}
	a.cfg.TrustProxy = true
	if got := a.clientIP(r); got != "192.168.1.9" {
		t.Errorf("must use the last (proxy-appended) hop, got %s", got)
	}
	r.Header.Del("X-Forwarded-For")
	if got := a.clientIP(r); got != "10.0.0.5" {
		t.Errorf("no XFF: %s", got)
	}
	r.RemoteAddr = "weird"
	if got := a.clientIP(r); got != "weird" {
		t.Errorf("unparseable addr: %s", got)
	}
}

func TestUserAdmin(t *testing.T) {
	e := newEnv(t, nil)
	for _, bad := range []string{"", "a", "Bad Name", "../x", strings.Repeat("a", 40), "-x"} {
		if _, _, err := e.a.AddUser(bad); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	e.addUser("alice")
	if _, _, err := e.a.AddUser("ALICE"); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("duplicate (case-insensitive) accepted: %v", err)
	}
	if names, _ := e.a.ListUsers(); len(names) != 1 || names[0] != "alice" {
		t.Errorf("%v", names)
	}
	c := &client{e: e}
	c.loginOK("alice")
	oldPW := e.creds["alice"][0]
	pw, uri, err := e.a.ResetUser("alice")
	if err != nil || pw == oldPW || !strings.HasPrefix(uri, "otpauth://") {
		t.Fatalf("reset: %v %q %q", err, pw, uri)
	}
	if r, _ := c.do("GET", "/api/me", nil, nil); r.StatusCode != 401 {
		t.Error("reset must drop sessions")
	}
	if _, _, err := e.a.ResetUser("nobody"); err == nil {
		t.Error("reset of unknown user succeeded")
	}
	if err := e.a.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if err := e.a.DeleteUser("alice"); err == nil {
		t.Error("double delete succeeded")
	}
}

func TestPasswordHashing(t *testing.T) {
	h, err := hashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := hashPassword("pw")
	if h == h2 {
		t.Error("salt reused")
	}
	if !checkPassword("pw", h) || checkPassword("pW", h) || checkPassword("", h) {
		t.Error("verify wrong")
	}
	for _, bad := range []string{"", "plain", "argon2id$1$2$3$x$y", "bcrypt$a$b$c$d$e", "argon2id$99999999$3$2$AA$AA", "argon2id$32768$3$0$AA$AA"} {
		if checkPassword("pw", bad) {
			t.Errorf("malformed hash %q accepted", bad)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(2, time.Minute)
	n := appT0
	l.fail("k", n)
	if l.blocked("k", n) {
		t.Fatal("blocked too early")
	}
	l.fail("k", n)
	if !l.blocked("k", n) || l.blocked("other", n) {
		t.Fatal("limit not applied per key")
	}
	if l.blocked("k", n.Add(2*time.Minute)) {
		t.Fatal("window did not expire")
	}
	l.fail("k", n)
	l.fail("k", n)
	l.reset("k")
	if l.blocked("k", n) {
		t.Fatal("reset ignored")
	}
	for i := 0; i < 10005; i++ { // memory bound: stale entries get purged
		l.fail(string(rune(i))+"x", n)
	}
	l.fail("trigger", n.Add(5*time.Minute))
	if len(l.m) > 10 {
		t.Errorf("stale entries kept: %d", len(l.m))
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	good := strings.Repeat("ab", 32)
	c, err := ConfigFromEnv(env(map[string]string{"PASTE_MASTER_KEY": good, "PASTE_MAX_FILE_MB": "5", "PASTE_MAX_TEXT_KB": "2", "PASTE_USER_QUOTA_MB": "7", "PASTE_TRUST_PROXY": "1"}))
	if err != nil || c.MaxFile != 5<<20 || c.MaxText != 2<<10 || c.UserQuota != 7<<20 || !c.TrustProxy || c.DataDir != "./data" {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := ConfigFromEnv(env(map[string]string{"PASTE_MASTER_KEY": good, "PASTE_LOGIN_IP_LIMIT": "0"})); err != nil || c.IPLoginLimit != -1 {
		t.Fatalf("PASTE_LOGIN_IP_LIMIT=0 must disable the IP limit: %+v %v", c, err)
	}
	if c, _ := ConfigFromEnv(env(map[string]string{"PASTE_MASTER_KEY": good, "PASTE_LOGIN_IP_LIMIT": "7"})); c.IPLoginLimit != 7 {
		t.Fatal("PASTE_LOGIN_IP_LIMIT=7 ignored")
	}
	c, err = ConfigFromEnv(env(map[string]string{"PASTE_MASTER_KEY": good, "PASTE_MAX_TTL_DAYS": "7", "PASTE_SESSION_DAYS": "3", "PASTE_SESSION_IDLE_DAYS": "1", "PASTE_LOGIN_USER_LIMIT": "4"}))
	if err != nil || c.MaxTTL != 7*24*time.Hour || c.SessionTTL != 72*time.Hour || c.SessionIdle != 24*time.Hour || c.UserLoginLimit != 4 {
		t.Fatalf("duration env ignored: %+v %v", c, err)
	}
	c.defaults()
	if c.MaxFile != 2<<30 || c.UserQuota != 20<<30 {
		t.Fatalf("defaults: %d %d", c.MaxFile, c.UserQuota)
	}
	for name, m := range map[string]map[string]string{
		"bad ttl":      {"PASTE_MASTER_KEY": good, "PASTE_MAX_TTL_DAYS": "0"},
		"bad session":  {"PASTE_MASTER_KEY": good, "PASTE_SESSION_DAYS": "x"},
		"bad user lim": {"PASTE_MASTER_KEY": good, "PASTE_LOGIN_USER_LIMIT": "-2"},
		"bad ip limit": {"PASTE_MASTER_KEY": good, "PASTE_LOGIN_IP_LIMIT": "x"},
		"no key":       {},
		"short key":    {"PASTE_MASTER_KEY": "abcd"},
		"non-hex":      {"PASTE_MASTER_KEY": strings.Repeat("zz", 32)},
		"bad num":      {"PASTE_MASTER_KEY": good, "PASTE_MAX_FILE_MB": "x"},
		"negative":     {"PASTE_MASTER_KEY": good, "PASTE_USER_QUOTA_MB": "-1"},
	} {
		if _, err := ConfigFromEnv(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := func() error {
		_, err := Open(Config{DataDir: t.TempDir(), MasterKey: []byte("x")}, nil, nil)
		return err
	}(); err == nil {
		t.Error("Open accepted a bad master key")
	}
}

func TestJanitorRunsAndStops(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	_, body := c.put("kind=text&ttl=60", "x")
	var it itemJSON
	json.Unmarshal(body, &it)
	e.advance(2 * time.Minute)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { e.a.Janitor(stop, time.Hour); close(done) }()
	deadline := time.After(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "blobs", it.ID)); os.IsNotExist(err) {
			break
		}
		select {
		case <-deadline:
			t.Fatal("janitor did not sweep")
		case <-time.After(10 * time.Millisecond):
		}
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("janitor did not stop")
	}
}

func TestDeleteItem(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	_, body := c.put("kind=text&ttl=60", "x")
	var it itemJSON
	json.Unmarshal(body, &it)
	if r, _ := c.do("DELETE", "/api/items/nope", nil, nil); r.StatusCode != 404 {
		t.Errorf("unknown id: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/items/"+it.ID, nil, nil); r.StatusCode != 200 {
		t.Fatalf("delete: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "blobs", it.ID)); !os.IsNotExist(err) {
		t.Error("blob survived delete")
	}
	if len(c.list()) != 0 {
		t.Error("item survived delete")
	}
}

func TestTTLUpTo30Days(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	if r, b := c.put("kind=text&ttl=2592000", "x"); r.StatusCode != 200 {
		t.Fatalf("30d ttl: %d %s", r.StatusCode, b)
	}
	if r, _ := c.put("kind=text&ttl=2592001", "x"); r.StatusCode != 400 {
		t.Fatalf("ttl > 30d accepted: %d", r.StatusCode)
	}
}

func TestUserLockoutThresholdAndIPLimitDisabled(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.IPLoginLimit = -1 }) // as behind the edge proxy: every client shares one IP
	e.addUser("alice")
	cr := e.creds["alice"]
	c := &client{e: e}
	// Many failures against *other* names must not lock a legitimate user out via a shared IP bucket.
	for i := 0; i < 30; i++ {
		c.login("nobody"+string(rune('a'+i%20))+string(rune('a'+i/20)), "bad", "000000")
	}
	code, _ := totp.Code(cr[1], e.now)
	if r, b := c.login("alice", cr[0], code); r.StatusCode != 200 {
		t.Fatalf("shared-IP failures locked out a different user: %d %s", r.StatusCode, b)
	}
	// ...while a single account still locks after UserLoginLimit (10) failures.
	for i := 0; i < 10; i++ {
		c.login("bob", "bad", "000000")
	}
	e.addUser("bob")
	code, _ = totp.Code(e.creds["bob"][1], e.now)
	if r, _ := c.login("bob", e.creds["bob"][0], code); r.StatusCode != 429 {
		t.Fatalf("account not locked after 10 failures: %d", r.StatusCode)
	}
}

func TestPWAAssets(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Version = "abc1234" })
	c := &client{e: e}
	r, b := c.do("GET", "/sw.js", nil, nil) // public: the browser fetches it before login
	if r.StatusCode != 200 || string(b) != "const CACHE_NAME = 'paste-abc1234';" {
		t.Fatalf("version not injected: %d %q", r.StatusCode, b)
	}
	if r.Header.Get("Cache-Control") != "no-cache" || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/javascript") || r.Header.Get("Service-Worker-Allowed") != "/" {
		t.Errorf("sw headers: %v", r.Header)
	}
	r, _ = c.do("GET", "/manifest.webmanifest", nil, nil)
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/manifest+json" || r.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("manifest: %d %v", r.StatusCode, r.Header)
	}
	if r, _ = c.do("GET", "/", nil, nil); r.Header.Get("Cache-Control") != "no-cache" {
		t.Error("index must be no-cache so deploys reach clients")
	}
	csp := r.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "worker-src 'self'") || !strings.Contains(csp, "manifest-src 'self'") {
		t.Errorf("CSP blocks the PWA: %s", csp)
	}
	if r, _ := c.do("GET", "/api/items", nil, nil); r.StatusCode != 401 {
		t.Error("API must stay private")
	}
}

func TestServiceWorkerDefaultsAndMissing(t *testing.T) {
	e := newEnv(t, nil) // no Version -> "dev"
	if _, b := (&client{e: e}).do("GET", "/sw.js", nil, nil); !strings.Contains(string(b), "paste-dev") {
		t.Errorf("default version: %q", b)
	}
	a, _ := Open(Config{DataDir: t.TempDir(), MasterKey: bytes.Repeat([]byte{1}, 32)}, fstest.MapFS{}, nil)
	defer a.Close()
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/sw.js", nil))
	if rec.Code != 404 {
		t.Errorf("missing sw.js: %d", rec.Code)
	}
}

func TestForeverItemsSurviveSweep(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	r, b := c.put("kind=text&ttl=0", "keep me")
	if r.StatusCode != 200 {
		t.Fatalf("ttl=0: %d %s", r.StatusCode, b)
	}
	var it itemJSON
	json.Unmarshal(b, &it)
	c.put("kind=text&ttl=60", "short")
	e.advance(400 * 24 * time.Hour)
	e.a.Sweep()
	c.loginOK("alice")
	l := c.list()
	if len(l) != 1 || l[0].ID != it.ID {
		t.Fatalf("forever item must outlive the sweep and the short one must go: %+v", l)
	}
	if r, got := c.do("GET", "/api/items/"+it.ID, nil, nil); r.StatusCode != 200 || string(got) != "keep me" {
		t.Fatalf("read after 400 days: %d %q", r.StatusCode, got)
	}
	if r, _ := c.put("kind=text&ttl=-5", "x"); r.StatusCode != 400 {
		t.Errorf("negative ttl accepted: %d", r.StatusCode)
	}
}

func TestSearchNamesAndTextScopedToUser(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	e.addUser("bob")
	a, b := &client{e: e}, &client{e: e}
	a.loginOK("alice")
	b.loginOK("bob")
	a.put("kind=text&ttl=0", "Deploy NGINX config to prod")
	a.put("kind=text&ttl=0", "shopping list: milk")
	a.put("kind=text&ttl=0&burn=1", "one-time nginx token")
	a.put("kind=text&ttl=0&e2e=1", "nginx but opaque ciphertext") // server cannot read E2E text; flagged only
	a.put("kind=file&ttl=0&name=Nginx-Report.PDF", "pdfbytes")
	b.put("kind=text&ttl=0", "bob's nginx note")
	search := func(c *client, q string) []itemJSON {
		_, body := c.do("GET", "/api/items?q="+url.QueryEscape(q), nil, nil)
		var out []itemJSON
		json.Unmarshal(body, &out)
		return out
	}
	got := search(a, "nginx")
	kinds := map[string]int{}
	for _, it := range got {
		kinds[it.Kind]++
	}
	// plain text + file by name; not the burn item, not the E2E item
	if len(got) != 2 || kinds["text"] != 1 || kinds["file"] != 1 {
		t.Fatalf("search nginx: %+v", got)
	}
	if got := search(a, "MILK"); len(got) != 1 {
		t.Fatalf("case-insensitive text search: %+v", got)
	}
	if got := search(a, "nothing-like-this"); len(got) != 0 {
		t.Fatalf("unexpected hits: %+v", got)
	}
	if got := search(b, "nginx"); len(got) != 1 {
		t.Fatalf("bob must only see his own: %+v", got)
	}
	if all := a.list(); len(all) != 5 {
		t.Fatalf("empty query lists everything: %d", len(all))
	}
}

// F1: the sealed TOTP secret is stored in the salted v2 format and ResetUser seals under a fresh salt,
// so two versions of the row (live database plus an old backup) never share an AES-GCM key and nonce.
func TestTOTPSealedValueIsSaltedAndRenewedOnReset(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	before, err := e.a.st.userByName("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(before.TOTPSealed, []byte("PSS2")) {
		t.Fatalf("new user not sealed in v2 format: % x", before.TOTPSealed[:4])
	}
	if _, _, err := e.a.ResetUser("alice"); err != nil {
		t.Fatal(err)
	}
	after, _ := e.a.st.userByName("alice")
	if !bytes.HasPrefix(after.TOTPSealed, []byte("PSS2")) {
		t.Fatal("reset user not sealed in v2 format")
	}
	if bytes.Equal(before.TOTPSealed[4:20], after.TOTPSealed[4:20]) {
		t.Fatal("reset reused the salt of the previous seal")
	}
}
