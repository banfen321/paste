package app

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/export"
	"github.com/banfen321/paste/internal/totp"
)

func (c *client) export(user string) (*http.Response, []byte) {
	c.e.t.Helper()
	c.e.advance(31 * time.Second)
	code, _ := totp.Code(c.e.creds[user][1], c.e.cfg.Now())
	return c.exportCode(code)
}

func (c *client) exportCode(code string) (*http.Response, []byte) {
	b, _ := json.Marshal(map[string]string{"code": code})
	return c.do("POST", "/api/export", bytes.NewReader(b), nil)
}

func unzipAll(t *testing.T, z []byte, pass string) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		r, _ := f.OpenRaw()
		raw, _ := io.ReadAll(r)
		d, err := export.Decrypt(raw, pass)
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		out[f.Name] = d
	}
	return out
}

func TestExportContainsOwnItemsOnlyAndDecryptsWithTheShownPassphrase(t *testing.T) {
	e, c := shareEnv(t)
	e.addUser("bob")
	b := &client{e: e}
	b.loginOK("bob")
	b.put("kind=text&ttl=3600", "bobs secret")

	c.put("kind=text&ttl=3600", "alice note")
	c.put("kind=file&name=../../etc/passwd&ttl=3600", "file body")
	c.put("kind=file&name=a.txt&ttl=3600&e2e=1", "CIPHERTEXT")
	c.share("ttl=3600", linkEnv("link object")) // ephemeral link objects are not part of the export
	c.put("kind=text&ttl=60", "will expire")
	e.advance(2 * time.Minute)

	r, z := c.export("alice")
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/zip" || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", r.StatusCode, r.Header)
	}
	pass := r.Header.Get("X-Paste-Passphrase")
	if !regexp.MustCompile(`^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$`).MatchString(pass) {
		t.Fatalf("passphrase format: %q", pass)
	}
	files := unzipAll(t, z, pass)
	var man struct {
		Items []struct {
			Path, Name, Kind string
			E2E              bool
		}
	}
	if err := json.Unmarshal(files["manifest.json"], &man); err != nil || len(man.Items) != 3 {
		t.Fatalf("manifest: %v %s", err, files["manifest.json"])
	}
	got := map[string]bool{}
	for _, it := range man.Items {
		if strings.Contains(it.Path, "..") || strings.Count(it.Path, "/") != 1 {
			t.Errorf("unsafe path %q", it.Path)
		}
		got[string(files[it.Path])] = true
		if it.E2E != strings.HasSuffix(it.Path, ".e2e") {
			t.Errorf("e2e marker: %+v", it)
		}
	}
	for _, want := range []string{"alice note", "file body", "CIPHERTEXT"} {
		if !got[want] {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"bobs secret", "link object", "will expire"} {
		if got[bad] {
			t.Errorf("must not export %q", bad)
		}
	}
	if _, err := export.Decrypt(mustRaw(t, z, "manifest.json"), "AAAAA-AAAAA-AAAAA-AAAAA"); err == nil {
		t.Error("another passphrase opened the archive")
	}
	// audit line: counts only; never the passphrase, names or contents
	logs := e.logs.String()
	if !strings.Contains(logs, "export user=") || strings.Contains(logs, pass) || strings.Contains(logs, "a.txt") || strings.Contains(logs, "alice note") {
		t.Errorf("log: %s", logs)
	}
	if r2, _ := c.export("alice"); r2.Header.Get("X-Paste-Passphrase") == pass {
		t.Error("passphrase reused between exports")
	}
}

func mustRaw(t *testing.T, z []byte, name string) []byte {
	t.Helper()
	zr, _ := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	for _, f := range zr.File {
		if f.Name == name {
			r, _ := f.OpenRaw()
			b, _ := io.ReadAll(r)
			return b
		}
	}
	t.Fatal("no entry")
	return nil
}

func TestExportNeedsSessionAndFreshCode(t *testing.T) {
	e, c := shareEnv(t)
	c.put("kind=text&ttl=3600", "x")
	anon := &client{e: e}
	if r, _ := anon.exportCode("000000"); r.StatusCode != 401 {
		t.Errorf("anonymous: %d", r.StatusCode)
	}
	tok := e.token("alice", "t", false)
	r, _ := e.bearer(tok, "POST", "/api/export", `{"code":"000000"}`, nil)
	if r.StatusCode != 403 {
		t.Errorf("api token: %d", r.StatusCode)
	}
	if r, b := c.exportCode("000000"); r.StatusCode != 403 || r.Header.Get("X-Paste-Passphrase") != "" {
		t.Errorf("wrong code: %d %s", r.StatusCode, b)
	}
	if r, _ := c.do("POST", "/api/export", strings.NewReader("{"), nil); r.StatusCode != 400 {
		t.Errorf("bad json: %d", r.StatusCode)
	}
	// a code that was just used cannot be used again
	e.advance(31 * time.Second)
	code, _ := totp.Code(e.creds["alice"][1], e.cfg.Now())
	if r, _ := c.exportCode(code); r.StatusCode != 200 {
		t.Fatalf("first use: %d", r.StatusCode)
	}
	if r, _ := c.exportCode(code); r.StatusCode != 403 {
		t.Errorf("replayed code: %d", r.StatusCode)
	}
	// repeated wrong codes lock the step-up out
	for i := 0; i < 20; i++ {
		c.exportCode("111111")
	}
	if r, _ := c.exportCode("111111"); r.StatusCode != 429 {
		t.Errorf("no lockout: %d", r.StatusCode)
	}
}

func TestExportLimitsAndFailures(t *testing.T) {
	e, c := shareEnv(t)
	c.put("kind=text&ttl=3600", "x")
	for e.a.uploads.acquire(1) {
	}
	if r, _ := c.export("alice"); r.StatusCode != 429 {
		t.Errorf("transfer slots exhausted: %d", r.StatusCode)
	}
	for i := 0; i < maxUploadsPerUser; i++ {
		e.a.uploads.release(1)
	}
	// a blob that cannot be read aborts the stream instead of yielding a short but valid-looking archive
	items := c.list()
	os.Remove(filepath.Join(e.cfg.DataDir, "blobs", items[0].ID))
	c.e.advance(31 * time.Second)
	code, _ := totp.Code(e.creds["alice"][1], e.cfg.Now())
	b, _ := json.Marshal(map[string]string{"code": code})
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/export", bytes.NewReader(b))
	req.Header.Set("X-Paste", "1")
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Error("client saw a clean end of stream after a failed export")
	}
	e.a.st.db.Exec(`DROP TABLE shares`) // shares references items: PostgreSQL refuses to drop items first
	if _, err := e.a.st.db.Exec(`DROP TABLE items`); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.export("alice"); r.StatusCode != 500 {
		t.Errorf("list failure: %d", r.StatusCode)
	}
}

func TestExportNamesAreSafeAndUnique(t *testing.T) {
	used := map[string]bool{}
	a := exportName(&Item{ID: "abcdefghij", Kind: "file", Name: `..\..\evil:name`}, used)
	b := exportName(&Item{ID: "abcdefghij", Kind: "file", Name: `..\..\evil:name`}, used)
	c := exportName(&Item{ID: "z", Kind: "text"}, used)
	d := exportName(&Item{ID: "q", Kind: "file", Name: "x", E2E: true}, used)
	if a == b || !strings.HasPrefix(a, "items/abcdefgh-") || strings.ContainsAny(strings.TrimPrefix(a, "items/"), `/\:`) {
		t.Errorf("%q %q", a, b)
	}
	if c != "items/z-text.txt" || d != "items/q-x.e2e" {
		t.Errorf("%q %q", c, d)
	}
}

func TestExportPassphrasesAreRandom(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p := exportPassphrase()
		if len(p) != 23 || seen[p] {
			t.Fatalf("bad or repeated passphrase %q", p)
		}
		seen[p] = true
	}
}

// A blob longer than its recorded size must fail the export, not be silently cut to the recorded size.
func TestExportRefusesBlobLongerThanRecordedSize(t *testing.T) {
	e, c := shareEnv(t)
	c.put("kind=text&ttl=3600", "0123456789")
	e.a.st.db.Exec(`UPDATE items SET size=3`)
	e.advance(31 * time.Second)
	code, _ := totp.Code(e.creds["alice"][1], e.cfg.Now())
	b, _ := json.Marshal(map[string]string{"code": code})
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/export", bytes.NewReader(b))
	req.Header.Set("X-Paste", "1")
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Error("oversized blob exported without error")
	}
}
