package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func chunkInit(t *testing.T, c *client, query string) string {
	t.Helper()
	r, b := c.do("POST", "/api/uploads?"+query, nil, nil)
	if r.StatusCode != 200 {
		t.Fatalf("init: %d %s", r.StatusCode, b)
	}
	var out struct{ ID string }
	json.Unmarshal(b, &out)
	return out.ID
}

func TestChunkedUploadRoundTrip(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	id := chunkInit(t, c, "kind=file&name=big.bin&ttl=3600")
	want := []byte("part-zero|part-one|part-two")
	// parts may arrive out of order and a part may be re-sent
	for _, p := range []struct {
		n string
		b string
	}{{"1", "part-one|"}, {"0", "part-zero-WRONG|"}, {"0", "part-zero|"}, {"2", "part-two"}} {
		if r, b := c.do("PUT", "/api/uploads/"+id+"/"+p.n, strings.NewReader(p.b), nil); r.StatusCode != 200 {
			t.Fatalf("part %s: %d %s", p.n, r.StatusCode, b)
		}
	}
	// a waiting part is sealed on disk
	if raw, err := os.ReadFile(filepath.Join(e.cfg.DataDir, "spool", id, "0")); err != nil || bytes.Contains(raw, []byte("part-zero")) {
		t.Fatalf("spool part must be sealed: %v", err)
	}
	r, b := c.do("POST", "/api/uploads/"+id+"/complete", nil, nil)
	if r.StatusCode != 200 {
		t.Fatalf("complete: %d %s", r.StatusCode, b)
	}
	var it Item
	json.Unmarshal(b, &it)
	if it.Kind != "file" || it.Name != "big.bin" || it.Size != int64(len(want)) {
		t.Fatalf("item %+v", it)
	}
	if _, got := c.do("GET", "/api/items/"+it.ID, nil, nil); !bytes.Equal(got, want) {
		t.Fatalf("content %q", got)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "spool", id)); err == nil {
		t.Fatal("spool not cleaned up")
	}
	if r, _ := c.do("POST", "/api/uploads/"+id+"/complete", nil, nil); r.StatusCode != 404 {
		t.Fatalf("second complete: %d", r.StatusCode)
	}
}

func TestChunkedUploadRules(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxFile = 20; c.UserQuota = 30 })
	e.addUser("alice")
	e.addUser("bob")
	c, b := &client{e: e}, &client{e: e}
	c.loginOK("alice")
	b.loginOK("bob")
	for q, why := range map[string]string{"kind=text&ttl=60": "text is never sent in parts", "kind=file&ttl=5": "ttl too short", "kind=file&ttl=99999999999": "ttl too long"} {
		if r, _ := c.do("POST", "/api/uploads?"+q, nil, nil); r.StatusCode != 400 {
			t.Errorf("%s: %d", why, r.StatusCode)
		}
	}
	if r, _ := (&client{e: e}).do("POST", "/api/uploads?kind=file&name=a&ttl=60", nil, nil); r.StatusCode != 401 {
		t.Errorf("anonymous init: %d", r.StatusCode)
	}
	id := chunkInit(t, c, "kind=file&name=a&ttl=60")
	if r, _ := b.do("PUT", "/api/uploads/"+id+"/0", strings.NewReader("x"), nil); r.StatusCode != 404 {
		t.Errorf("another user's upload: %d", r.StatusCode)
	}
	if r, _ := b.do("POST", "/api/uploads/"+id+"/complete", nil, nil); r.StatusCode != 404 {
		t.Errorf("another user completing: %d", r.StatusCode)
	}
	if r, _ := b.do("DELETE", "/api/uploads/"+id, nil, nil); r.StatusCode != 404 {
		t.Errorf("another user aborting: %d", r.StatusCode)
	}
	for _, n := range []string{"-1", "x", "99999"} {
		if r, _ := c.do("PUT", "/api/uploads/"+id+"/"+n, strings.NewReader("x"), nil); r.StatusCode != 404 {
			t.Errorf("part index %s: %d", n, r.StatusCode)
		}
	}
	if r, _ := c.do("PUT", "/api/uploads/"+id+"/0", strings.NewReader(""), nil); r.StatusCode != 400 {
		t.Errorf("empty part: %d", r.StatusCode)
	}
	if r, _ := c.do("POST", "/api/uploads/"+id+"/complete", nil, nil); r.StatusCode != 400 {
		t.Errorf("complete without parts: %d", r.StatusCode)
	}
	c.do("PUT", "/api/uploads/"+id+"/0", strings.NewReader("0123456789"), nil)
	c.do("PUT", "/api/uploads/"+id+"/2", strings.NewReader("abc"), nil) // part 1 is missing
	if r, _ := c.do("POST", "/api/uploads/"+id+"/complete", nil, nil); r.StatusCode != 400 {
		t.Errorf("complete with a gap: %d", r.StatusCode)
	}
	if r, _ := c.do("PUT", "/api/uploads/"+id+"/1", strings.NewReader(strings.Repeat("z", 20)), nil); r.StatusCode != 413 {
		t.Errorf("over the file limit: %d", r.StatusCode)
	}
	if r, _ := c.do("DELETE", "/api/uploads/"+id, nil, nil); r.StatusCode != 200 {
		t.Errorf("abort: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "spool", id)); err == nil {
		t.Error("abort left the spool")
	}
	// at most chunkPending unfinished uploads per user
	for i := 0; i < chunkPending; i++ {
		chunkInit(t, c, "kind=file&name=a&ttl=60")
	}
	if r, _ := c.do("POST", "/api/uploads?kind=file&name=a&ttl=60", nil, nil); r.StatusCode != 429 {
		t.Errorf("too many unfinished: %d", r.StatusCode)
	}
	// stale uploads are swept on the next init
	e.advance(chunkLifetime + time.Minute)
	c.loginOK("alice")
	chunkInit(t, c, "kind=file&name=a&ttl=60")
}

func TestChunkedUploadQuota(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxFile = 100; c.UserQuota = 30 })
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	id := chunkInit(t, c, "kind=file&name=a&ttl=60")
	if r, _ := c.do("PUT", "/api/uploads/"+id+"/0", strings.NewReader(strings.Repeat("a", 31)), nil); r.StatusCode != 507 {
		t.Errorf("over quota: %d", r.StatusCode)
	}
}

func TestChunkedUploadCorruptPart(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	id := chunkInit(t, c, "kind=file&name=a&ttl=60")
	c.do("PUT", "/api/uploads/"+id+"/0", strings.NewReader("hello"), nil)
	os.WriteFile(filepath.Join(e.cfg.DataDir, "spool", id, "0"), []byte("tampered"), 0o600)
	if r, _ := c.do("POST", "/api/uploads/"+id+"/complete", nil, nil); r.StatusCode == 200 {
		t.Fatal("a tampered spool part was accepted")
	}
	if entries, _ := os.ReadDir(filepath.Join(e.cfg.DataDir, "blobs")); len(entries) != 0 {
		t.Fatal("failed completion left a blob")
	}
}
