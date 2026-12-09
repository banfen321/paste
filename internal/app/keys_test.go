package app

import (
	"bytes"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/totp"
)

func hexKey(b byte) string { return strings.Repeat(string([]byte{"0123456789abcdef"[b%16]}), 64) }

func TestConfigParsesKeyring(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := ConfigFromEnv(env(map[string]string{"PASTE_MASTER_KEYS": hexKey(1) + ", " + hexKey(2) + "," + hexKey(3)}))
	if err != nil || len(c.OldKeys) != 2 || !bytes.Equal(c.MasterKey, bytes.Repeat([]byte{0x11}, 32)) || !bytes.Equal(c.OldKeys[0], bytes.Repeat([]byte{0x22}, 32)) {
		t.Fatalf("%v %+v", err, c)
	}
	for name, m := range map[string]map[string]string{
		"both set":   {"PASTE_MASTER_KEY": hexKey(1), "PASTE_MASTER_KEYS": hexKey(2)},
		"duplicate":  {"PASTE_MASTER_KEYS": hexKey(1) + "," + hexKey(1)},
		"short key":  {"PASTE_MASTER_KEYS": hexKey(1) + ",abcd"},
		"empty list": {"PASTE_MASTER_KEYS": ","},
		"none":       {},
	} {
		if _, err := ConfigFromEnv(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if c, err := ConfigFromEnv(env(map[string]string{"PASTE_MASTER_KEY": hexKey(5)})); err != nil || len(c.OldKeys) != 0 {
		t.Errorf("single key form broke: %v", err)
	}
}

// Data written under the old key stays usable after the key is replaced, as long as the old one is listed.
func TestDataWrittenUnderAnOldKeyStaysReadable(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	c.put("kind=text&ttl=3600", "sealed under the old key")
	codes, err := e.a.NewRecoveryCodes("alice")
	if err != nil {
		t.Fatal(err)
	}
	e.a.Close()
	e.srv.Close()

	open := func(cfgMod func(*Config)) *appEnv {
		cfg := e.cfg
		cfgMod(&cfg)
		n := &appEnv{t: t, cfg: cfg, now: e.now, creds: e.creds}
		n.cfg.Now = func() time.Time { n.mu.Lock(); defer n.mu.Unlock(); return n.now }
		cfg = n.cfg
		a, err := Open(cfg, e.a.static, log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		n.a = a
		n.srv = httptest.NewServer(a.Handler())
		t.Cleanup(func() { n.srv.Close(); a.Close() })
		return n
	}
	newKey := bytes.Repeat([]byte{0x99}, 32)
	withOld := open(func(c *Config) { c.OldKeys = [][]byte{c.MasterKey}; c.MasterKey = newKey })
	c2 := &client{e: withOld}
	c2.loginOK("alice") // TOTP secret opens under the old key
	items := c2.list()
	if len(items) != 1 {
		t.Fatalf("items: %+v", items)
	}
	if r, b := c2.do("GET", "/api/items/"+items[0].ID, nil, nil); r.StatusCode != 200 || string(b) != "sealed under the old key" {
		t.Errorf("read: %d %q", r.StatusCode, b)
	}
	// a recovery code issued under the old key still works
	withOld.advance(31 * time.Second)
	code, _ := totp.Code(withOld.creds["alice"][1], withOld.cfg.Now())
	if r, b := (&client{e: withOld}).recover("203.0.113.9", "alice", codes[0], code, "Tr0ub4dor&3xyz-new"); r.StatusCode != 200 {
		t.Errorf("recovery under old key: %d %s", r.StatusCode, b)
	}
	e.cfg.MasterKey = newKey // new key alone cannot read the old data
	alone := open(func(c *Config) { c.MasterKey = newKey })
	c3 := &client{e: alone}
	if r, _ := c3.do("GET", "/api/items/"+items[0].ID, nil, nil); r.StatusCode != 401 {
		t.Errorf("anonymous: %d", r.StatusCode)
	}
}

func TestRekeyReSealsEverythingAndOldKeyCanBeDropped(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	c.put("kind=text&ttl=3600", "first")
	c.put("kind=file&name=b.bin&ttl=3600", strings.Repeat("x", 200_000)) // several chunks
	oldKey := e.cfg.MasterKey
	e.a.Close()
	e.srv.Close()

	newKey := bytes.Repeat([]byte{0x77}, 32)
	cfg := e.cfg
	cfg.MasterKey, cfg.OldKeys = newKey, [][]byte{oldKey}
	a, err := Open(cfg, e.a.static, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Rekey()
	if err != nil || res.Items != 2 || res.Secrets != 1 || len(res.Failed) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if res2, _ := a.Rekey(); res2.Items != 0 || res2.Secrets != 0 || res2.Current != 3 {
		t.Errorf("second run should change nothing: %+v", res2)
	}
	if left, _ := filepath.Glob(filepath.Join(cfg.DataDir, "blobs", ".rekey-*")); len(left) != 0 {
		t.Errorf("temp files left behind: %v", left)
	}
	a.Close()

	// the old key is no longer needed
	cfg.OldKeys = nil
	a2, err := Open(cfg, e.a.static, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	ids, _ := os.ReadDir(filepath.Join(cfg.DataDir, "blobs"))
	for _, f := range ids {
		if f.IsDir() {
			continue
		}
		fh, _ := os.Open(filepath.Join(cfg.DataDir, "blobs", f.Name()))
		r, err := a2.openItem(fh, f.Name())
		if err != nil {
			t.Errorf("%s unreadable under the new key alone", f.Name())
			continue
		}
		io.Copy(io.Discard, r)
		fh.Close()
	}
	if _, err := a2.Rekey(); err == nil {
		t.Error("Rekey without an old key must refuse")
	}
}

func TestRekeyReportsAnItemItCannotRead(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	c.put("kind=text&ttl=3600", "data")
	id := c.list()[0].ID
	os.WriteFile(filepath.Join(e.cfg.DataDir, "blobs", id), []byte("not a sealed stream at all"), 0o600)
	e.a.cfg.OldKeys = [][]byte{bytes.Repeat([]byte{1}, 32)}
	res, err := e.a.Rekey()
	if err != nil || len(res.Failed) != 1 || !strings.Contains(res.Failed[0], id) {
		t.Fatalf("%+v %v", res, err)
	}
}
