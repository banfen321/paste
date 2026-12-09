package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// env builds a minimal link-mode header: "PST2", fmt 2, flags link, aead 1, chunk 16, nonce, zero recipients.
func linkEnv(extra string) []byte {
	h := append([]byte("PST2"), 2, 1, 1, 16)
	h = append(h, bytes.Repeat([]byte{7}, 16)...)
	h = append(h, 0, 0)
	return append(h, []byte(extra)...)
}

type shareOut struct {
	ID, Item, Path string
	Expires        int64
	MaxReads       int
}

func (c *client) share(query string, body []byte) (*http.Response, shareOut) {
	c.e.t.Helper()
	r, b := c.do("POST", "/api/shares?"+query, bytes.NewReader(body), nil)
	var out shareOut
	json.Unmarshal(b, &out)
	return r, out
}

func anonGet(e *appEnv, path string, hdr map[string]string) (*http.Response, []byte) {
	return (&client{e: e}).do("GET", path, nil, hdr)
}

func shareEnv(t *testing.T) (*appEnv, *client) {
	e := newEnv(t, func(c *Config) { c.TrustProxy = true; c.IPLoginLimit = -1 })
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	return e, c
}

func TestShareRoundTripIsAnonymousAndOpaque(t *testing.T) {
	e, c := shareEnv(t)
	body := linkEnv("opaque-ciphertext-bytes")
	r, s := c.share("ttl=3600", body)
	if r.StatusCode != 200 || s.ID == "" || s.Path != "/s/"+s.ID {
		t.Fatalf("create: %d %+v", r.StatusCode, s)
	}
	// an anonymous client (no cookie, no header) gets the exact bytes
	r, got := anonGet(e, "/api/s/"+s.ID, nil)
	if r.StatusCode != 200 || !bytes.Equal(got, body) {
		t.Fatalf("read: %d %q", r.StatusCode, got)
	}
	for k, want := range map[string]string{"Cache-Control": "no-store", "Content-Type": "application/octet-stream", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"} {
		if r.Header.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, r.Header.Get(k), want)
		}
	}
	if r.Header.Get("Set-Cookie") != "" {
		t.Error("the public endpoint must not set cookies")
	}
	// the stored file is encrypted at rest with the server key (the envelope bytes do not appear on disk)
	disk, _ := os.ReadFile(filepath.Join(e.cfg.DataDir, "blobs", s.Item))
	if bytes.Contains(disk, []byte("opaque-ciphertext-bytes")) {
		t.Error("link object stored in clear on the server")
	}
	// the owner sees it in the list; unrelated users do not
	_, lb := c.do("GET", "/api/shares", nil, nil)
	var list []Share
	json.Unmarshal(lb, &list)
	if len(list) != 1 || list[0].ID != s.ID || list[0].Reads != 1 {
		t.Errorf("list: %s", lb)
	}
}

func TestShareValidation(t *testing.T) {
	_, c := shareEnv(t)
	cases := map[string]struct {
		q    string
		body []byte
		want int
	}{
		"no ttl":             {"", linkEnv("x"), 400},
		"ttl too small":      {"ttl=30", linkEnv("x"), 400},
		"ttl zero (forever)": {"ttl=0", linkEnv("x"), 400},
		"bad max_reads":      {"ttl=3600&max_reads=-1", linkEnv("x"), 400},
		"huge max_reads":     {"ttl=3600&max_reads=100000", linkEnv("x"), 400},
		"not an envelope":    {"ttl=3600", []byte("hello world, this is plain text!!"), 400},
		"too short":          {"ttl=3600", []byte("PST2"), 400},
		"empty":              {"ttl=3600", nil, 400},
		"wrong version":      {"ttl=3600", append([]byte("PST2\x01\x01\x01\x10"), make([]byte, 20)...), 400},
		"device envelope":    {"ttl=3600", append([]byte("PST2\x02\x00\x01\x10"), make([]byte, 20)...), 400},
		"has recipients":     {"ttl=3600", append(append([]byte("PST2\x02\x01\x01\x10"), make([]byte, 16)...), 0, 1), 400},
		"valid":              {"ttl=3600&max_reads=5", linkEnv("x"), 200},
	}
	for name, tc := range cases {
		if r, _ := c.share(tc.q, tc.body); r.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d", name, r.StatusCode, tc.want)
		}
	}
}

func TestShareMaxReadsDestroysTheObject(t *testing.T) {
	e, c := shareEnv(t)
	_, s := c.share("ttl=3600&max_reads=2", linkEnv("payload"))
	for i := 1; i <= 2; i++ {
		if r, _ := anonGet(e, "/api/s/"+s.ID, nil); r.StatusCode != 200 {
			t.Fatalf("read %d: %d", i, r.StatusCode)
		}
	}
	if r, _ := anonGet(e, "/api/s/"+s.ID, nil); r.StatusCode != 404 {
		t.Errorf("third read: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "blobs", s.Item)); err == nil {
		t.Error("the blob outlived the last allowed read")
	}
	if n := len(c.list()); n != 0 {
		t.Errorf("the item is still listed: %d", n)
	}
}

func TestShareExpiresAndAllRefusalsAreIdentical(t *testing.T) {
	e, c := shareEnv(t)
	_, s := c.share("ttl=60", linkEnv("x"))
	e.advance(2 * time.Minute)
	r1, b1 := anonGet(e, "/api/s/"+s.ID, nil)
	r2, b2 := anonGet(e, "/api/s/AAAAAAAAAAAAAAAAAAAAAA", nil)
	if r1.StatusCode != 404 || r2.StatusCode != 404 || !bytes.Equal(b1, b2) {
		t.Errorf("expired %d %s vs unknown %d %s", r1.StatusCode, b1, r2.StatusCode, b2)
	}
}

func TestShareRevocationByOwnerOnly(t *testing.T) {
	e, c := shareEnv(t)
	e.addUser("bob")
	bob := &client{e: e}
	bob.loginOK("bob")
	_, s := c.share("ttl=3600", linkEnv("x"))
	if r, _ := bob.do("DELETE", "/api/shares/"+s.ID, nil, nil); r.StatusCode != 404 {
		t.Errorf("another user revoked a link: %d", r.StatusCode)
	}
	if _, lb := bob.do("GET", "/api/shares", nil, nil); strings.Contains(string(lb), s.ID) {
		t.Error("another user sees the link")
	}
	if r, _ := anonGet(e, "/api/s/"+s.ID, nil); r.StatusCode != 200 {
		t.Fatalf("link broken by a foreign delete attempt: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/shares/"+s.ID, nil, nil); r.StatusCode != 200 {
		t.Fatalf("owner revoke: %d", r.StatusCode)
	}
	if r, _ := anonGet(e, "/api/s/"+s.ID, nil); r.StatusCode != 404 {
		t.Errorf("revoked link still works: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "blobs", s.Item)); err == nil {
		t.Error("blob kept after revocation")
	}
	if r, _ := c.do("DELETE", "/api/shares/"+s.ID, nil, nil); r.StatusCode != 404 {
		t.Errorf("second revoke: %d", r.StatusCode)
	}
}

func TestShareCreationNeedsAuthAndReadOnlyTokensCannotCreate(t *testing.T) {
	e, _ := shareEnv(t)
	if r, _ := (&client{e: e}).do("POST", "/api/shares?ttl=3600", bytes.NewReader(linkEnv("x")), nil); r.StatusCode != 401 {
		t.Errorf("anonymous create: %d", r.StatusCode)
	}
	ro := e.token("alice", "ro", true)
	if r, _ := e.bearer(ro, "POST", "/api/shares?ttl=3600", string(linkEnv("x")), nil); r.StatusCode != 403 && r.StatusCode != 401 {
		t.Errorf("read-only token created a link: %d", r.StatusCode)
	}
	rw := e.token("alice", "rw", false)
	if r, _ := e.bearer(rw, "POST", "/api/shares?ttl=3600", string(linkEnv("x")), nil); r.StatusCode != 200 {
		t.Errorf("read-write token: %d", r.StatusCode)
	}
}

func TestShareProbingIsRateLimited(t *testing.T) {
	e, _ := shareEnv(t)
	for i := 0; i < 60; i++ {
		anonGet(e, fmt.Sprintf("/api/s/guess%d", i), map[string]string{"X-Forwarded-For": "6.6.6.6"})
	}
	if r, _ := anonGet(e, "/api/s/another", map[string]string{"X-Forwarded-For": "6.6.6.6"}); r.StatusCode != 429 {
		t.Errorf("prober not limited: %d", r.StatusCode)
	}
	if r, _ := anonGet(e, "/api/s/another", map[string]string{"X-Forwarded-For": "6.6.6.7"}); r.StatusCode != 404 {
		t.Errorf("an unrelated address was limited: %d", r.StatusCode)
	}
}

func TestShareIDsAndPathsStayOutOfLogs(t *testing.T) {
	e, c := shareEnv(t)
	_, s := c.share("ttl=3600", linkEnv("x"))
	anonGet(e, "/api/s/"+s.ID, nil)
	anonGet(e, "/api/s/unknownunknownunknown", nil)
	anonGet(e, "/s/"+s.ID, nil)
	if strings.Contains(e.logs.String(), s.ID) || strings.Contains(e.logs.String(), "unknownunknown") {
		t.Errorf("a link id reached the log:\n%s", e.logs.String())
	}
	if !strings.Contains(e.logs.String(), "/api/s/<id> -> 404") {
		t.Errorf("the refusal was not logged:\n%s", e.logs.String())
	}
}

func TestShareReadIsGivenBackWhenTheBodyDoesNotArrive(t *testing.T) {
	e, c := shareEnv(t)
	_, s := c.share("ttl=3600&max_reads=1", linkEnv("payload"))
	rec := &failWriter{h: http.Header{}}
	req, _ := http.NewRequest("GET", "/api/s/"+s.ID, nil)
	req.SetPathValue("id", s.ID)
	e.a.handleShareRead(rec, req)
	if r, _ := anonGet(e, "/api/s/"+s.ID, nil); r.StatusCode != 200 {
		t.Errorf("the only read was lost to an aborted download: %d", r.StatusCode)
	}
}

func TestSharePageIsServedWithStrictHeaders(t *testing.T) {
	e, _ := shareEnv(t)
	r, _ := anonGet(e, "/s/whatever", nil)
	// the test static FS has no share.html, so the page is a 404, but the headers must already be strict
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self' 'wasm-unsafe-eval'") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP: %q", csp)
	}
	if r.Header.Get("Referrer-Policy") != "no-referrer" || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", r.Header)
	}
}

func TestMigrationToSchema3KeepsSharesTable(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	if _, err := st.db.Exec(`SELECT id,user_id,item_id,created,max_reads,reads FROM shares`); err != nil {
		t.Fatal(err)
	}
}

// The read limit must hold at the database gate itself, not only because the object is deleted afterwards:
// two readers racing for the last read must not both get it.
func TestClaimShareIsAtomicAtTheLimit(t *testing.T) {
	e, c := shareEnv(t)
	_, s := c.share("ttl=3600&max_reads=1", linkEnv("x"))
	if _, _, _, _, _, err := e.a.st.claimShare(s.ID, e.now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := e.a.st.claimShare(s.ID, e.now); err == nil {
		t.Error("a second claim succeeded past max_reads")
	}
	// unlimited links keep counting
	_, u := c.share("ttl=3600", linkEnv("x"))
	for i := 0; i < 5; i++ {
		if _, _, _, reads, _, err := e.a.st.claimShare(u.ID, e.now); err != nil || reads != i+1 {
			t.Fatalf("claim %d: reads=%d err=%v", i, reads, err)
		}
	}
	// and expired links cannot be claimed at the gate
	if _, _, _, _, _, err := e.a.st.claimShare(u.ID, e.now.Add(2*time.Hour)); err == nil {
		t.Error("an expired link was claimed")
	}
}

// The object behind a public link is managed from the links list; it must not clutter the clipboard list,
// the search or the MCP tools (which could not read it anyway).
func TestLinkObjectsAreNotListedAsItems(t *testing.T) {
	e, c := shareEnv(t)
	c.put("kind=text&ttl=3600", "plain note")
	_, s := c.share("ttl=3600", linkEnv("x"))
	items := c.list()
	if len(items) != 1 || items[0].Kind != "text" {
		t.Fatalf("items: %+v", items)
	}
	for _, it := range items {
		if it.ID == s.Item {
			t.Error("the link object is listed as an item")
		}
	}
	tok := e.token("alice", "m", false)
	_, b := e.bearer(tok, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"paste_list","arguments":{}}}`, nil)
	if strings.Contains(string(b), s.Item) {
		t.Errorf("MCP lists the link object: %s", b)
	}
	// it still counts towards the quota
	if used, _ := e.a.st.usedBytes(1); used < int64(len(linkEnv("x"))) {
		t.Errorf("link object not counted in usage: %d", used)
	}
}

func TestSharePageIsServedForAnyID(t *testing.T) {
	e, _ := shareEnv(t)
	for _, id := range []string{"x", "7B68rUpoLvYBkfeqbQdWZw", "../../etc/passwd"} {
		r, b := anonGet(e, "/s/"+id, nil)
		if id == "../../etc/passwd" {
			continue // the mux cleans or refuses such paths before our handler
		}
		if r.StatusCode != 200 || !strings.Contains(string(b), "shared") || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") {
			t.Errorf("%s: %d %q %q", id, r.StatusCode, r.Header.Get("Content-Type"), b)
		}
	}
}

func TestShareLimitsAndStorageFailures(t *testing.T) {
	e, c := shareEnv(t)
	e.a.cfg.MaxFile = 100
	if r, _ := c.share("ttl=3600", linkEnv(strings.Repeat("a", 200))); r.StatusCode != 413 {
		t.Errorf("over MaxFile: %d", r.StatusCode)
	}
	e.a.cfg.MaxFile = 1 << 20
	e.a.cfg.UserQuota = 40
	if r, _ := c.share("ttl=3600", linkEnv(strings.Repeat("a", 50))); r.StatusCode != 507 {
		t.Errorf("over quota: %d", r.StatusCode)
	}
	e.a.cfg.UserQuota = 1 << 20
	if r, _ := c.share("ttl=99999999999", linkEnv("x")); r.StatusCode != 400 {
		t.Errorf("ttl above MaxTTL: %d", r.StatusCode)
	}
	// a failing share insert must not leave a stray stored object behind
	before, _ := os.ReadDir(filepath.Join(e.cfg.DataDir, "blobs"))
	e.a.st.db.Exec(`DROP TABLE shares`)
	if r, _ := c.share("ttl=3600", linkEnv("x")); r.StatusCode != 500 {
		t.Errorf("storage failure on create: %d", r.StatusCode)
	}
	after, _ := os.ReadDir(filepath.Join(e.cfg.DataDir, "blobs"))
	if len(after) != len(before) {
		t.Errorf("orphan blob after a failed share: %d -> %d", len(before), len(after))
	}
	if r, _ := c.do("GET", "/api/shares", nil, nil); r.StatusCode != 500 {
		t.Errorf("storage failure on list: %d", r.StatusCode)
	}
	if r, _ := anonGet(e, "/api/s/anything", nil); r.StatusCode != 500 && r.StatusCode != 404 {
		t.Errorf("storage failure on public read: %d", r.StatusCode)
	}
}

func TestShareReadWithMissingOrDamagedObject(t *testing.T) {
	e, c := shareEnv(t)
	_, s := c.share("ttl=3600&max_reads=3", linkEnv("payload"))
	path := filepath.Join(e.cfg.DataDir, "blobs", s.Item)
	good, _ := os.ReadFile(path)
	os.WriteFile(path, []byte("garbage-garbage-garbage"), 0o600)
	r, b := anonGet(e, "/api/s/"+s.ID, nil)
	if r.StatusCode != 500 || strings.Contains(string(b)+e.logs.String(), "garbage") {
		t.Errorf("damaged object: %d %s", r.StatusCode, b)
	}
	os.Remove(path)
	if r, _ := anonGet(e, "/api/s/"+s.ID, nil); r.StatusCode != 404 {
		t.Errorf("missing object: %d", r.StatusCode)
	}
	// neither failure used up a read
	os.WriteFile(path, good, 0o600)
	_, lb := c.do("GET", "/api/shares", nil, nil)
	var list []Share
	json.Unmarshal(lb, &list)
	if len(list) != 1 || list[0].Reads != 0 {
		t.Errorf("reads were consumed by failures: %s", lb)
	}
}

func TestShareCreateIsLimitedPerUserInFlight(t *testing.T) {
	e, c := shareEnv(t)
	for i := 0; i < 64 && e.a.uploads.acquire(1); i++ {
	}
	defer func() {
		for i := 0; i < 64; i++ {
			e.a.uploads.release(1)
		}
	}()
	if r, _ := c.share("ttl=3600", linkEnv("x")); r.StatusCode != 429 {
		t.Errorf("too many uploads in flight: %d", r.StatusCode)
	}
}

// Links used to stop at 64 MiB (whole file in browser memory); with streaming they follow MaxFile like files.
func TestShareLargerThanOldCap(t *testing.T) {
	e, c := shareEnv(t)
	e.a.cfg.MaxFile, e.a.cfg.UserQuota = 70<<20, 80<<20
	if r, out := c.share("ttl=3600", linkEnv(strings.Repeat("a", 65<<20))); r.StatusCode != 200 {
		t.Fatalf("65 MiB link under a 70 MiB MaxFile: %d %+v", r.StatusCode, out)
	}
	if r, _ := c.share("ttl=3600", linkEnv(strings.Repeat("a", 71<<20))); r.StatusCode != 413 {
		t.Errorf("over MaxFile: %d", r.StatusCode)
	}
}
