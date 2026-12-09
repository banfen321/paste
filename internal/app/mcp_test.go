package app

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/totp"
)

// bearer performs a request authenticated only by an API token (no cookie, no X-Paste).
func (e *appEnv) bearer(tok, method, path, body string, hdr map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (e *appEnv) token(user, label string, ro bool) string {
	e.t.Helper()
	tok, err := e.a.AddToken(user, label, ro)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// stepBody builds a /api/tokens body with a fresh authenticator code (a code is single-use and
// login already consumed the current step, so move to the next one).
func (e *appEnv) stepBody(user, label string, ro bool) string {
	e.t.Helper()
	e.advance(31 * time.Second)
	code, _ := totp.Code(e.creds[user][1], e.cfg.Now())
	b, _ := json.Marshal(map[string]any{"label": label, "readOnly": ro, "code": code})
	return string(b)
}

type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

func (e *appEnv) rpc(tok, body string) (*http.Response, rpcReply) {
	e.t.Helper()
	r, b := e.bearer(tok, "POST", "/mcp", body, nil)
	var out rpcReply
	if len(b) > 0 && r.StatusCode == 200 {
		if err := json.Unmarshal(b, &out); err != nil {
			e.t.Fatalf("bad json %q: %v", b, err)
		}
	}
	return r, out
}

type toolOut struct {
	text  string
	isErr bool
}

func (e *appEnv) call(tok, name string, args any) toolOut {
	e.t.Helper()
	ab, _ := json.Marshal(args)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + string(ab) + `}}`
	r, rep := e.rpc(tok, body)
	if r.StatusCode != 200 || rep.Error != nil {
		e.t.Fatalf("call %s: %d %+v", name, r.StatusCode, rep.Error)
	}
	var res struct {
		Content []struct{ Text string }
		IsError bool
	}
	json.Unmarshal(rep.Result, &res)
	return toolOut{res.Content[0].Text, res.IsError}
}

func TestTokenAuthRESTAndCSRF(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	tok := e.token("alice", "ci", false)
	if !strings.HasPrefix(tok, "pst_") {
		t.Fatalf("token %q", tok)
	}
	// write + read without cookie and without the X-Paste CSRF header
	r, b := e.bearer(tok, "POST", "/api/items?kind=text&ttl=0", "from api", nil)
	if r.StatusCode != 200 {
		t.Fatalf("create: %d %s", r.StatusCode, b)
	}
	var it itemJSON
	json.Unmarshal(b, &it)
	if r, b := e.bearer(tok, "GET", "/api/items/"+it.ID, "", nil); r.StatusCode != 200 || string(b) != "from api" {
		t.Fatalf("read: %d %q", r.StatusCode, b)
	}
	if r, _ := e.bearer(tok, "GET", "/api/items", "", nil); r.StatusCode != 200 {
		t.Fatalf("list %d", r.StatusCode)
	}
	// a cross-site browser Origin is refused even with a valid token
	if r, _ := e.bearer(tok, "POST", "/api/items?kind=text&ttl=0", "x", map[string]string{"Origin": "https://evil.example"}); r.StatusCode != 403 {
		t.Errorf("cross-origin bearer POST = %d, want 403", r.StatusCode)
	}
	// without a bearer, the CSRF header is still mandatory
	if r, _ := e.bearer("", "POST", "/api/items?kind=text&ttl=0", "x", nil); r.StatusCode != 403 {
		t.Errorf("no credentials POST = %d, want 403", r.StatusCode)
	}
}

func TestTokenRejections(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	good := e.token("alice", "a", false)
	for name, tok := range map[string]string{"empty": "", "garbage": "pst_nope", "truncated": good[:len(good)-2], "no prefix": strings.TrimPrefix(good, "pst_")} {
		if r, _ := e.bearer(tok, "GET", "/api/items", "", nil); r.StatusCode != 401 {
			t.Errorf("%s: %d, want 401", name, r.StatusCode)
		}
	}
	// an invalid bearer must not fall back to a valid cookie session
	c := &client{e: e}
	c.loginOK("alice")
	r, _ := c.do("GET", "/api/items", nil, map[string]string{"Authorization": "Bearer pst_bad"})
	if r.StatusCode != 401 {
		t.Errorf("bad bearer + good cookie = %d, want 401", r.StatusCode)
	}
	// revoked tokens stop working immediately
	if err := e.a.DeleteToken("alice", "a"); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.bearer(good, "GET", "/api/items", "", nil); r.StatusCode != 401 {
		t.Errorf("revoked token = %d", r.StatusCode)
	}
	// deleting the user kills their tokens
	t2 := e.token("alice", "b", false)
	if err := e.a.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.bearer(t2, "GET", "/api/items", "", nil); r.StatusCode != 401 {
		t.Errorf("token of deleted user = %d", r.StatusCode)
	}
}

func TestReadOnlyToken(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	rw, ro := e.token("alice", "rw", false), e.token("alice", "ro", true)
	_, b := e.bearer(rw, "POST", "/api/items?kind=text&ttl=0", "data", nil)
	var it itemJSON
	json.Unmarshal(b, &it)
	if r, got := e.bearer(ro, "GET", "/api/items/"+it.ID, "", nil); r.StatusCode != 200 || string(got) != "data" {
		t.Fatalf("ro read: %d %q", r.StatusCode, got)
	}
	if r, _ := e.bearer(ro, "POST", "/api/items?kind=text&ttl=0", "x", nil); r.StatusCode != 403 {
		t.Errorf("ro create = %d, want 403", r.StatusCode)
	}
	if r, _ := e.bearer(ro, "DELETE", "/api/items/"+it.ID, "", nil); r.StatusCode != 403 {
		t.Errorf("ro delete = %d, want 403", r.StatusCode)
	}
	if o := e.call(ro, "paste_create", map[string]any{"text": "x"}); !o.isErr || !strings.Contains(o.text, "read-only") {
		t.Errorf("ro paste_create: %+v", o)
	}
	if o := e.call(ro, "paste_delete", map[string]any{"id": it.ID}); !o.isErr {
		t.Errorf("ro paste_delete: %+v", o)
	}
	if o := e.call(ro, "paste_get", map[string]any{"id": it.ID}); o.isErr || o.text != "data" {
		t.Errorf("ro paste_get: %+v", o)
	}
}

func TestTokenAdmin(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	if _, err := e.a.AddToken("nobody", "x", false); err == nil {
		t.Error("token for missing user must fail")
	}
	for _, bad := range []string{"", "has space", "../x", strings.Repeat("a", 33)} {
		if _, err := e.a.AddToken("alice", bad, false); err == nil {
			t.Errorf("label %q must be rejected", bad)
		}
	}
	tok := e.token("alice", "laptop", true)
	if _, err := e.a.AddToken("alice", "laptop", false); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("duplicate label: %v", err)
	}
	ts, err := e.a.ListTokens("alice")
	if err != nil || len(ts) != 1 || ts[0].Label != "laptop" || !ts[0].ReadOnly || ts[0].LastUsed != 0 {
		t.Fatalf("list: %+v %v", ts, err)
	}
	e.bearer(tok, "GET", "/api/items", "", nil)
	if ts, _ = e.a.ListTokens("alice"); ts[0].LastUsed == 0 {
		t.Error("last_used not recorded")
	}
	// only a hash is stored
	var n int
	e.a.st.db.QueryRow(`SELECT COUNT(*) FROM api_tokens WHERE token_hash=?`, tok).Scan(&n)
	if n != 0 {
		t.Error("raw token stored in DB")
	}
	if _, err := e.a.ListTokens("nobody"); err == nil {
		t.Error("list for missing user must fail")
	}
	if err := e.a.DeleteToken("nobody", "laptop"); err == nil {
		t.Error("delete for missing user must fail")
	}
	if err := e.a.DeleteToken("alice", "missing"); err == nil {
		t.Error("deleting a missing token must fail")
	}
	if err := e.a.DeleteToken("alice", "laptop"); err != nil {
		t.Fatal(err)
	}
}

func TestMCPAuthAndTransport(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	tok := e.token("alice", "m", false)
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	r, _ := e.rpc("", ping)
	if r.StatusCode != 401 || !strings.Contains(r.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Errorf("no token: %d %q", r.StatusCode, r.Header.Get("WWW-Authenticate"))
	}
	if r, _ := e.rpc("pst_bad", ping); r.StatusCode != 401 {
		t.Errorf("bad token: %d", r.StatusCode)
	}
	// session cookies are not accepted on /mcp
	c := &client{e: e}
	c.loginOK("alice")
	if r, _ := c.do("POST", "/mcp", strings.NewReader(ping), nil); r.StatusCode != 401 {
		t.Errorf("cookie on /mcp = %d, want 401", r.StatusCode)
	}
	if r, _ := e.bearer(tok, "POST", "/mcp", ping, map[string]string{"Origin": "https://evil.example"}); r.StatusCode != 403 {
		t.Errorf("foreign Origin = %d, want 403", r.StatusCode)
	}
	if r, _ := e.bearer(tok, "GET", "/mcp", "", nil); r.StatusCode != 405 || r.Header.Get("Allow") != "POST" {
		t.Errorf("GET /mcp = %d %q", r.StatusCode, r.Header.Get("Allow"))
	}
	if r, _ := e.rpc(tok, ping); r.StatusCode != 200 || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("ping: %d cc=%q", r.StatusCode, r.Header.Get("Cache-Control"))
	}
	// oversized body
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":"` + strings.Repeat("a", int(e.cfg.MaxText)+(64<<10)) + `"}`
	if r, _ := e.rpc(tok, big); r.StatusCode != 413 {
		t.Errorf("oversized = %d, want 413", r.StatusCode)
	}
}

func TestMCPProtocol(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.Version = "abc123" })
	e.addUser("alice")
	tok := e.token("alice", "m", false)

	r, rep := e.rpc(tok, `{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	var init struct {
		ProtocolVersion string
		Capabilities    map[string]any
		ServerInfo      struct{ Name, Version string }
	}
	json.Unmarshal(rep.Result, &init)
	if r.StatusCode != 200 || string(rep.ID) != "7" || init.ProtocolVersion != "2025-03-26" ||
		init.ServerInfo.Name != "paste" || init.ServerInfo.Version != "abc123" || init.Capabilities["tools"] == nil {
		t.Fatalf("initialize: %+v %s", init, rep.Result)
	}
	_, rep = e.rpc(tok, `{"jsonrpc":"2.0","id":"s","method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	json.Unmarshal(rep.Result, &init)
	if init.ProtocolVersion != mcpLatest || string(rep.ID) != `"s"` {
		t.Errorf("unsupported version: %q id=%s", init.ProtocolVersion, rep.ID)
	}

	// notifications and client responses get 202 and no body
	for _, n := range []string{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","id":3,"result":{}}`} {
		rr, b := e.bearer(tok, "POST", "/mcp", n, nil)
		if rr.StatusCode != 202 || len(b) != 0 {
			t.Errorf("%s -> %d %q", n, rr.StatusCode, b)
		}
	}

	_, rep = e.rpc(tok, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var tl struct {
		Tools []struct {
			Name        string
			InputSchema map[string]any
		}
	}
	json.Unmarshal(rep.Result, &tl)
	var names []string
	for _, tt := range tl.Tools {
		names = append(names, tt.Name)
		if tt.InputSchema["type"] != "object" {
			t.Errorf("%s: schema %v", tt.Name, tt.InputSchema)
		}
	}
	if strings.Join(names, ",") != "paste_list,paste_get,paste_create,paste_delete" {
		t.Errorf("tools: %v", names)
	}

	errs := map[string]struct {
		body string
		code int
	}{
		"parse":              {`{not json`, -32700},
		"wrong jsonrpc":      {`{"jsonrpc":"1.0","id":1,"method":"ping"}`, -32600},
		"no id, bad version": {`{"jsonrpc":"1.0","method":"ping"}`, -32600},
		"unknown method":     {`{"jsonrpc":"2.0","id":1,"method":"nope"}`, -32601},
		"call no name":       {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`, -32602},
		"call bad params":    {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"x"}`, -32602},
		"unknown tool":       {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"rm_rf"}}`, -32602},
	}
	for name, tc := range errs {
		r, rep := e.rpc(tok, tc.body)
		if r.StatusCode != 200 || rep.Error == nil || rep.Error.Code != tc.code {
			t.Errorf("%s: %d %+v", name, r.StatusCode, rep.Error)
		}
	}
	if _, rep := e.rpc(tok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); string(rep.Result) != "{}" {
		t.Errorf("ping result %s", rep.Result)
	}
}

func TestMCPToolsRoundTrip(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	tok := e.token("alice", "m", false)

	o := e.call(tok, "paste_create", map[string]any{"text": "kubectl get pods -A"})
	if o.isErr {
		t.Fatal(o.text)
	}
	var made mcpItem
	json.Unmarshal([]byte(o.text), &made)
	if made.Kind != "text" || made.Size != 19 || made.Expires != "" || made.Burn {
		t.Fatalf("created %+v", made)
	}
	// encrypted at rest, same as the REST path
	raw, _ := os.ReadFile(filepath.Join(e.cfg.DataDir, "blobs", made.ID))
	if bytes.Contains(raw, []byte("kubectl")) {
		t.Error("plaintext on disk")
	}
	if g := e.call(tok, "paste_get", map[string]any{"id": made.ID}); g.isErr || g.text != "kubectl get pods -A" {
		t.Fatalf("get: %+v", g)
	}
	// item created via MCP is visible to the REST API and vice versa
	c := &client{e: e}
	c.loginOK("alice")
	_, b := c.put("kind=text&ttl=3600", "from rest")
	var rest itemJSON
	json.Unmarshal(b, &rest)
	var lst struct {
		Total int
		Items []mcpItem
	}
	o = e.call(tok, "paste_list", map[string]any{})
	json.Unmarshal([]byte(o.text), &lst)
	if lst.Total != 2 || len(lst.Items) != 2 || lst.Items[0].ID != rest.ID && lst.Items[1].ID != rest.ID {
		t.Fatalf("list %s", o.text)
	}
	if lst.Items[0].Expires == "" && lst.Items[1].Expires == "" {
		t.Error("ttl item should report an expiry")
	}
	// search by content and limit
	o = e.call(tok, "paste_list", map[string]any{"query": "PODS"})
	json.Unmarshal([]byte(o.text), &lst)
	if lst.Total != 1 || lst.Items[0].ID != made.ID {
		t.Errorf("search: %s", o.text)
	}
	o = e.call(tok, "paste_list", map[string]any{"limit": 1})
	json.Unmarshal([]byte(o.text), &lst)
	if lst.Total != 2 || len(lst.Items) != 1 {
		t.Errorf("limit: %s", o.text)
	}
	if o := e.call(tok, "paste_delete", map[string]any{"id": made.ID}); o.isErr {
		t.Fatal(o.text)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "blobs", made.ID)); !os.IsNotExist(err) {
		t.Error("blob survived delete")
	}
	if g := e.call(tok, "paste_get", map[string]any{"id": made.ID}); !g.isErr || g.text != "not found" {
		t.Errorf("get deleted: %+v", g)
	}
	if o := e.call(tok, "paste_delete", map[string]any{"id": made.ID}); !o.isErr {
		t.Error("double delete must be an error")
	}
}

func TestMCPToolValidation(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxText = 100; c.UserQuota = 150 })
	e.addUser("alice")
	tok := e.token("alice", "m", false)
	for name, tc := range map[string]struct {
		tool string
		args any
		want string
	}{
		"empty text":   {"paste_create", map[string]any{"text": ""}, "empty text"},
		"too large":    {"paste_create", map[string]any{"text": strings.Repeat("a", 101)}, "text too large"},
		"bad ttl":      {"paste_create", map[string]any{"text": "x", "ttl_seconds": 5}, "ttl out of range"},
		"negative ttl": {"paste_create", map[string]any{"text": "x", "ttl_seconds": -1}, "ttl out of range"},
		"bad args":     {"paste_create", map[string]any{"text": 5}, "invalid arguments"},
		"get no id":    {"paste_get", map[string]any{}, "invalid arguments"},
		"get missing":  {"paste_get", map[string]any{"id": "zzz"}, "not found"},
		"delete no id": {"paste_delete", map[string]any{}, "invalid arguments"},
		"list bad":     {"paste_list", map[string]any{"limit": "many"}, "invalid arguments"},
	} {
		if o := e.call(tok, tc.tool, tc.args); !o.isErr || o.text != tc.want {
			t.Errorf("%s: %+v, want error %q", name, o, tc.want)
		}
	}
	// quota
	e.call(tok, "paste_create", map[string]any{"text": strings.Repeat("a", 100)})
	if o := e.call(tok, "paste_create", map[string]any{"text": strings.Repeat("b", 100)}); !o.isErr || o.text != "quota exceeded" {
		t.Errorf("quota: %+v", o)
	}
	// missing arguments object is treated as {}
	_, rep := e.rpc(tok, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"paste_list"}}`)
	if rep.Error != nil {
		t.Errorf("list without arguments: %+v", rep.Error)
	}
}

func TestMCPGetRefusals(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxText = 300 << 10 })
	e.addUser("alice")
	tok := e.token("alice", "m", false)
	mk := func(q, body string) string {
		_, b := e.bearer(tok, "POST", "/api/items?"+q, body, nil)
		var it itemJSON
		json.Unmarshal(b, &it)
		if it.ID == "" {
			t.Fatalf("create %s: %s", q, b)
		}
		return it.ID
	}
	e2e := mk("kind=text&ttl=0&e2e=1", "ciphertext-ish")
	if o := e.call(tok, "paste_get", map[string]any{"id": e2e}); !o.isErr || !strings.Contains(o.text, "end-to-end") {
		t.Errorf("e2e: %+v", o)
	}
	huge := mk("kind=text&ttl=0", strings.Repeat("a", mcpMaxRead+1))
	if o := e.call(tok, "paste_get", map[string]any{"id": huge}); !o.isErr || !strings.Contains(o.text, "256 KiB") {
		t.Errorf("huge: %+v", o)
	}
	bin := mk("kind=file&ttl=0&name=a.bin", "\xff\xfe\x00\x01")
	if o := e.call(tok, "paste_get", map[string]any{"id": bin}); !o.isErr || !strings.Contains(o.text, "binary") {
		t.Errorf("binary: %+v", o)
	}
	txtFile := mk("kind=file&ttl=0&name=a.txt", "plain file")
	if o := e.call(tok, "paste_get", map[string]any{"id": txtFile}); o.isErr || o.text != "plain file" {
		t.Errorf("text file: %+v", o)
	}
	// invalid UTF-8 in a text item is sanitised, not an error
	odd := mk("kind=text&ttl=0", "a\xffb")
	if o := e.call(tok, "paste_get", map[string]any{"id": odd}); o.isErr || o.text != "a�b" {
		t.Errorf("odd text: %+v", o)
	}
	// burn: refused without allow_burn (and NOT consumed), served once with it
	burn := mk("kind=text&ttl=0&burn=1", "one shot")
	if o := e.call(tok, "paste_get", map[string]any{"id": burn}); !o.isErr || !strings.Contains(o.text, "allow_burn") {
		t.Errorf("burn without flag: %+v", o)
	}
	if o := e.call(tok, "paste_get", map[string]any{"id": burn, "allow_burn": true}); o.isErr || o.text != "one shot" {
		t.Errorf("burn read: %+v", o)
	}
	if o := e.call(tok, "paste_get", map[string]any{"id": burn, "allow_burn": true}); !o.isErr {
		t.Error("burn item readable twice")
	}
	burnFile := mk("kind=file&ttl=0&burn=1&name=b.txt", "x")
	if o := e.call(tok, "paste_get", map[string]any{"id": burnFile, "allow_burn": true}); !o.isErr || !strings.Contains(o.text, "/api/items") {
		t.Errorf("burn file: %+v", o)
	}
	if _, err := e.a.st.getItem(1, burnFile, e.cfg.Now()); err != nil {
		t.Error("refused burn file must not be consumed")
	}
	// corrupt blob: generic error, no path or key material leaked
	os.WriteFile(filepath.Join(e.cfg.DataDir, "blobs", txtFile), []byte("garbage-garbage-garbage"), 0o600)
	o := e.call(tok, "paste_get", map[string]any{"id": txtFile})
	if !o.isErr || o.text != "item unreadable" || strings.Contains(e.logs.String(), "garbage") {
		t.Errorf("corrupt: %+v logs=%q", o, e.logs.String())
	}
	os.Remove(filepath.Join(e.cfg.DataDir, "blobs", txtFile))
	if o := e.call(tok, "paste_get", map[string]any{"id": txtFile}); !o.isErr {
		t.Error("missing blob must be an error")
	}
}

func TestMCPUsersAreIsolated(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	e.addUser("bob")
	ta, tb := e.token("alice", "m", false), e.token("bob", "m", false)
	var made mcpItem
	json.Unmarshal([]byte(e.call(ta, "paste_create", map[string]any{"text": "alice secret"}).text), &made)
	if o := e.call(tb, "paste_get", map[string]any{"id": made.ID}); !o.isErr {
		t.Errorf("bob read alice's item: %+v", o)
	}
	if o := e.call(tb, "paste_delete", map[string]any{"id": made.ID}); !o.isErr {
		t.Errorf("bob deleted alice's item: %+v", o)
	}
	if o := e.call(tb, "paste_list", map[string]any{"query": "secret"}); strings.Contains(o.text, made.ID) {
		t.Errorf("bob's search sees alice: %s", o.text)
	}
	if r, _ := e.bearer(tb, "GET", "/api/items/"+made.ID, "", nil); r.StatusCode != 404 {
		t.Errorf("REST cross-user read = %d", r.StatusCode)
	}
}

func TestMCPExpiredItemsNotServed(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	tok := e.token("alice", "m", false)
	var made mcpItem
	json.Unmarshal([]byte(e.call(tok, "paste_create", map[string]any{"text": "short lived", "ttl_seconds": 60}).text), &made)
	e.advance(2 * time.Minute)
	if o := e.call(tok, "paste_get", map[string]any{"id": made.ID}); !o.isErr {
		t.Errorf("expired item served: %+v", o)
	}
}

func TestTokenEndpointsSessionOnly(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	e.addUser("bob")
	c := &client{e: e}
	c.loginOK("alice")

	if r, b := c.do("GET", "/api/tokens", nil, nil); r.StatusCode != 200 || strings.TrimSpace(string(b)) != "[]" {
		t.Fatalf("empty list: %d %q", r.StatusCode, b)
	}
	r, b := c.do("POST", "/api/tokens", strings.NewReader(e.stepBody("alice", "laptop", true)), map[string]string{"Content-Type": "application/json"})
	var made struct {
		Token, Label string
		ReadOnly     bool
	}
	json.Unmarshal(b, &made)
	if r.StatusCode != 200 || !strings.HasPrefix(made.Token, "pst_") || made.Label != "laptop" || !made.ReadOnly {
		t.Fatalf("create: %d %s", r.StatusCode, b)
	}
	// the minted token works immediately and is read-only
	if rr, _ := e.bearer(made.Token, "GET", "/api/items", "", nil); rr.StatusCode != 200 {
		t.Errorf("new token: %d", rr.StatusCode)
	}
	if rr, _ := e.bearer(made.Token, "POST", "/api/items?kind=text&ttl=0", "x", nil); rr.StatusCode != 403 {
		t.Errorf("ro token write: %d", rr.StatusCode)
	}
	// list shows metadata, never the token
	_, b = c.do("GET", "/api/tokens", nil, nil)
	if strings.Contains(string(b), made.Token) || !strings.Contains(string(b), `"label":"laptop"`) || !strings.Contains(string(b), `"readOnly":true`) {
		t.Errorf("list: %s", b)
	}
	if strings.Contains(e.logs.String(), made.Token) {
		t.Error("token leaked into logs")
	}

	// a token can neither list, mint nor revoke tokens
	rw := e.token("alice", "rw", false)
	for _, tc := range [][2]string{{"GET", "/api/tokens"}, {"POST", "/api/tokens"}, {"DELETE", "/api/tokens/laptop"}} {
		if rr, _ := e.bearer(rw, tc[0], tc[1], `{"label":"evil"}`, nil); rr.StatusCode != 403 {
			t.Errorf("%s %s with token = %d, want 403", tc[0], tc[1], rr.StatusCode)
		}
	}
	// unauthenticated and CSRF-less requests are refused
	anon := &client{e: e}
	if rr, _ := anon.do("GET", "/api/tokens", nil, nil); rr.StatusCode != 401 {
		t.Errorf("anon list = %d", rr.StatusCode)
	}
	if rr, _ := c.do("POST", "/api/tokens", strings.NewReader(e.stepBody("alice", "x1", false)), map[string]string{"X-Paste": ""}); rr.StatusCode != 403 {
		t.Errorf("create without CSRF header = %d", rr.StatusCode)
	}

	// validation
	if rr, _ := c.do("POST", "/api/tokens", strings.NewReader(`{`), nil); rr.StatusCode != 400 {
		t.Errorf("bad json = %d, want 400", rr.StatusCode)
	}
	for name, label := range map[string]string{"bad label": "a b", "empty label": "", "duplicate": "laptop"} {
		if rr, _ := c.do("POST", "/api/tokens", strings.NewReader(e.stepBody("alice", label, false)), nil); rr.StatusCode != 400 {
			t.Errorf("%s = %d, want 400", name, rr.StatusCode)
		}
	}

	// another user cannot revoke it; the owner can
	cb := &client{e: e}
	cb.loginOK("bob")
	if rr, _ := cb.do("DELETE", "/api/tokens/laptop", nil, nil); rr.StatusCode != 404 {
		t.Errorf("bob revoking alice's token = %d", rr.StatusCode)
	}
	if rr, _ := e.bearer(made.Token, "GET", "/api/items", "", nil); rr.StatusCode != 200 {
		t.Error("token must survive a foreign revoke attempt")
	}
	if rr, _ := c.do("DELETE", "/api/tokens/laptop", nil, nil); rr.StatusCode != 200 {
		t.Errorf("revoke = %d", rr.StatusCode)
	}
	if rr, _ := e.bearer(made.Token, "GET", "/api/items", "", nil); rr.StatusCode != 401 {
		t.Errorf("revoked token = %d", rr.StatusCode)
	}
	if rr, _ := c.do("DELETE", "/api/tokens/laptop", nil, nil); rr.StatusCode != 404 {
		t.Errorf("second revoke = %d", rr.StatusCode)
	}
}

func TestTokenLimitPerUser(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	for i := 0; i < maxTokens; i++ {
		e.token("alice", "t"+strings.Repeat("x", i%5)+string(rune('a'+i)), false)
	}
	if _, err := e.a.AddToken("alice", "one-more", false); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("limit: %v", err)
	}
	c := &client{e: e}
	c.loginOK("alice")
	if r, _ := c.do("POST", "/api/tokens", strings.NewReader(e.stepBody("alice", "over", false)), nil); r.StatusCode != 400 {
		t.Errorf("over limit via API = %d", r.StatusCode)
	}
}

func TestTokenEndpointsSurviveStorageFailure(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	tok := e.token("alice", "m", false)
	if _, err := e.a.st.db.Exec(`DROP TABLE api_tokens`); err != nil {
		t.Fatal(err)
	}
	if r, b := c.do("GET", "/api/tokens", nil, nil); r.StatusCode != 500 || !strings.Contains(string(b), "internal error") || strings.Contains(string(b), "api_tokens") {
		t.Errorf("list: %d %s", r.StatusCode, b)
	}
	if r, b := c.do("POST", "/api/tokens", strings.NewReader(e.stepBody("alice", "x1", false)), nil); r.StatusCode != 500 || strings.Contains(string(b), "api_tokens") {
		t.Errorf("create: %d %s", r.StatusCode, b)
	}
	if r, _ := c.do("DELETE", "/api/tokens/x1", nil, nil); r.StatusCode != 404 {
		t.Errorf("delete: %d", r.StatusCode)
	}
	// with the token table unreadable, bearer auth fails closed
	if r, _ := e.bearer(tok, "GET", "/api/items", "", nil); r.StatusCode != 401 {
		t.Errorf("bearer: %d", r.StatusCode)
	}
}

func totpCode(secret string, now time.Time) (string, error) { return totp.Code(secret, now) }
