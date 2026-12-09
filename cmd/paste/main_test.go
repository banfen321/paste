package main

import (
	"bytes"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

func mainEnv(t *testing.T, extra map[string]string) func(string) string {
	m := map[string]string{"PASTE_DATA_DIR": t.TempDir(), "PASTE_MASTER_KEY": strings.Repeat("cd", 32)}
	for k, v := range extra {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestRunUserCommands(t *testing.T) {
	env := mainEnv(t, nil)
	var out bytes.Buffer
	if err := run([]string{"adduser", "alice"}, &out, env); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"user:     alice", "password: ", "otpauth://totp/paste:alice"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("adduser output lacks %q: %s", want, out.String())
		}
	}
	out.Reset()
	if err := run([]string{"listusers"}, &out, env); err != nil || strings.TrimSpace(out.String()) != "alice" {
		t.Fatalf("listusers: %v %q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"resetuser", "alice"}, &out, env); err != nil || !strings.Contains(out.String(), "otpauth://") {
		t.Fatalf("resetuser: %v %q", err, out.String())
	}
	if err := run([]string{"admin", "alice"}, &out, env); err != nil {
		t.Errorf("admin on: %v", err)
	}
	if err := run([]string{"admin", "alice", "off"}, &out, env); err == nil || !strings.Contains(err.Error(), "last admin") {
		t.Errorf("the last admin cannot be removed: %v", err)
	}
	if err := run([]string{"deluser", "alice"}, &out, env); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"deluser", "alice"}, &out, env); err == nil {
		t.Error("deleting a missing user must fail")
	}
}

func TestRunErrors(t *testing.T) {
	env := mainEnv(t, nil)
	var out bytes.Buffer
	for name, args := range map[string][]string{
		"no args":          {},
		"unknown command":  {"explode"},
		"adduser no name":  {"adduser"},
		"deluser no name":  {"deluser"},
		"bad user name":    {"adduser", "../x"},
		"newcodes no name": {"newcodes"},
		"newcodes unknown": {"newcodes", "ghost"},
		"admin no name":    {"admin"},
		"admin bad flag":   {"admin", "alice", "maybe"},
		"admin unknown":    {"admin", "ghost"},
	} {
		if err := run(args, &out, env); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if err := run([]string{"listusers"}, &out, func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "PASTE_MASTER_KEY") {
		t.Errorf("missing key: %v", err)
	}
	if err := run([]string{"listusers"}, &out, mainEnv(t, map[string]string{"PASTE_DATA_DIR": "/proc/nope/x"})); err == nil {
		t.Error("unusable data dir accepted")
	}
}

func TestServeAndGracefulShutdown(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	env := mainEnv(t, map[string]string{"PASTE_LISTEN": addr, "PASTE_INSECURE_HTTP": "1"})
	done := make(chan error, 1)
	go func() { done <- run([]string{"serve"}, os.Stdout, env) }()
	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		if resp, err = http.Get("http://" + addr + "/healthz"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("server not up: %v", err)
	}
	if r, err := http.Get("http://" + addr + "/"); err != nil || r.StatusCode != 200 {
		t.Fatalf("embedded UI not served: %v", err)
	}
	syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no graceful shutdown")
	}
}

func TestRunTokenCommands(t *testing.T) {
	env := mainEnv(t, nil)
	var out bytes.Buffer
	if err := run([]string{"adduser", "alice"}, &out, env); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"addtoken", "alice", "laptop"}, &out, env); err != nil || !strings.Contains(out.String(), "token: pst_") {
		t.Fatalf("addtoken: %v %q", err, out.String())
	}
	if err := run([]string{"addtoken", "alice", "agent", "ro"}, &out, env); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"listtokens", "alice"}, &out, env); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "laptop\trw\t") || !strings.Contains(got, "agent\tro\t") || !strings.Contains(got, "last_used=never") || strings.Contains(got, "pst_") {
		t.Errorf("listtokens: %q", got)
	}
	if err := run([]string{"deltoken", "alice", "laptop"}, &out, env); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"deltoken", "alice", "laptop"}, &out, env); err == nil {
		t.Error("revoking twice must fail")
	}
	for name, args := range map[string][]string{
		"addtoken few":       {"addtoken", "alice"},
		"addtoken bad flag":  {"addtoken", "alice", "x", "rw"},
		"addtoken no user":   {"addtoken", "nobody", "x"},
		"listtokens few":     {"listtokens"},
		"listtokens no user": {"listtokens", "nobody"},
		"deltoken few":       {"deltoken", "alice"},
	} {
		if err := run(args, &out, env); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if lastUsed(1_800_000_000) != "2027-01-15T08:00:00Z" {
		t.Errorf("lastUsed: %s", lastUsed(1_800_000_000))
	}
}

var codeLine = regexp.MustCompile(`(?m)^  [A-Z2-7]{5}(-[A-Z2-7]{5}){3}$`)

func TestRunRecoveryCodes(t *testing.T) {
	env := mainEnv(t, nil)
	var out bytes.Buffer
	if err := run([]string{"adduser", "alice"}, &out, env); err != nil {
		t.Fatal(err)
	}
	first := codeLine.FindAllString(out.String(), -1)
	if len(first) != 10 {
		t.Fatalf("adduser printed %d recovery codes:\n%s", len(first), out.String())
	}
	out.Reset()
	if err := run([]string{"newcodes", "alice"}, &out, env); err != nil {
		t.Fatal(err)
	}
	second := codeLine.FindAllString(out.String(), -1)
	if len(second) != 10 || second[0] == first[0] {
		t.Fatalf("newcodes: %v", second)
	}
	out.Reset()
	if err := run([]string{"resetuser", "alice"}, &out, env); err != nil {
		t.Fatal(err)
	}
	third := codeLine.FindAllString(out.String(), -1)
	if len(third) != 10 || third[0] == second[0] {
		t.Fatalf("resetuser must issue a new set: %v", third)
	}
}

func TestRunRekey(t *testing.T) {
	dir := t.TempDir()
	oldK, newK := strings.Repeat("cd", 32), strings.Repeat("ef", 32)
	base := func(keys string) func(string) string {
		return func(k string) string {
			return map[string]string{"PASTE_DATA_DIR": dir, "PASTE_MASTER_KEYS": keys}[k]
		}
	}
	var out bytes.Buffer
	if err := run([]string{"adduser", "alice"}, &out, base(oldK)); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"rekey"}, &out, base(oldK)); err == nil || !strings.Contains(err.Error(), "no old key") {
		t.Errorf("rekey without an old key: %v", err)
	}
	out.Reset()
	if err := run([]string{"rekey"}, &out, base(newK+","+oldK)); err != nil || !strings.Contains(out.String(), "1 TOTP secrets") || !strings.Contains(out.String(), "failed: 0") {
		t.Fatalf("rekey: %v %q", err, out.String())
	}
	// the user is still there and the old key is no longer required
	out.Reset()
	if err := run([]string{"rekey"}, &out, base(newK+","+oldK)); err != nil || !strings.Contains(out.String(), "0 TOTP secrets") {
		t.Errorf("second rekey: %v %q", err, out.String())
	}
	// a TOTP secret sealed under a key that is not in the list is reported, and the command fails
	out.Reset()
	other := strings.Repeat("12", 32)
	if err := run([]string{"rekey"}, &out, base(other+","+newK+"x")); err == nil {
		t.Error("bad key list accepted")
	}
	if err := run([]string{"rekey"}, &out, base(other+","+strings.Repeat("34", 32))); err == nil || !strings.Contains(out.String(), "FAILED user alice") {
		t.Errorf("unreadable secret not reported: %v %q", err, out.String())
	}
}

func TestRunCopyDB(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"copydb", "a", "b"}, &out, mainEnv(t, nil)); err == nil {
		t.Error("extra arguments accepted")
	}
	if err := run([]string{"copydb"}, &out, mainEnv(t, nil)); err == nil || !strings.Contains(err.Error(), "PASTE_DATABASE_URL") {
		t.Errorf("copydb without a PostgreSQL target: %v", err)
	}
	base := os.Getenv("PASTE_TEST_POSTGRES_URL")
	if base == "" {
		t.Skip("PASTE_TEST_POSTGRES_URL not set")
	}
	// a schema of its own, dropped afterwards (the app package's pgTestURL is not importable here)
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("cli_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); admin.Close() })
	u, _ := url.Parse(base)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	pg := u.String()
	dir := t.TempDir()
	if err := run([]string{"adduser", "alice"}, &out, mainEnv(t, map[string]string{"PASTE_DATA_DIR": dir})); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	env := mainEnv(t, map[string]string{"PASTE_DATA_DIR": dir, "PASTE_DATABASE_URL": pg})
	if err := run([]string{"copydb"}, &out, env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "copied: 1 users") {
		t.Errorf("output: %s", out.String())
	}
	out.Reset()
	if err := run([]string{"listusers"}, &out, env); err != nil || strings.TrimSpace(out.String()) != "alice" {
		t.Errorf("listusers on PostgreSQL after copy: %q %v", out.String(), err)
	}
}
