package app

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// File names come from uploads and end up in the list, Content-Disposition and export paths.
func FuzzCleanName(f *testing.F) {
	for _, s := range []string{"a.txt", `..\..\evil:name`, "dir/sub/x.png", " \x00\x1f a \x7f", strings.Repeat("я", 200), "\xff\xfe.bin", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := cleanName(s)
		if strings.ContainsAny(n, `/\`) {
			t.Fatalf("separator survives: %q -> %q", s, n)
		}
		for _, r := range n {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("control character survives: %q -> %q", s, n)
			}
		}
		if utf8.RuneCountInString(n) > 120 || n != strings.TrimSpace(n) {
			t.Fatalf("not bounded/trimmed: %q", n)
		}
		if cleanName(n) != n {
			t.Fatalf("not idempotent: %q -> %q", n, cleanName(n))
		}
		p := exportName(&Item{ID: "abcdefghij", Kind: "file", Name: s}, map[string]bool{})
		if !strings.HasPrefix(p, "items/") || strings.ContainsAny(p[len("items/"):], `/\:`) {
			t.Fatalf("unsafe export path %q for %q", p, s)
		}
	})
}

func FuzzCheckLinkEnvelope(f *testing.F) {
	ok := append([]byte("PST2\x02\x01"), make([]byte, 20)...)
	f.Add(ok)
	f.Add([]byte("PST2"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, h []byte) {
		if checkLinkEnvelope(h) == nil && (len(h) < envHeaderMin || string(h[:4]) != "PST2" || h[5]&1 == 0) {
			t.Fatalf("accepted %x", h)
		}
	})
}

// Any body an API client can send to /mcp gets a JSON answer below 500, never a crash.
func FuzzMCP(f *testing.F) {
	e := newEnv(f, nil)
	e.addUser("alice")
	tok := e.token("alice", "fuzz", false)
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"paste_put","arguments":{"text":"hi"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"paste_list","arguments":{"query":"h","limit":-5}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"paste_get","arguments":{"id":"../../etc"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`[]`, `null`, `{"jsonrpc":"2.0","id":{},"method":1}`, "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		e.t = t // helpers report through the running fuzz input, not the outer F
		r, b := e.bearer(tok, "POST", "/mcp", body, map[string]string{"Content-Type": "application/json"})
		if r.StatusCode >= 500 {
			t.Fatalf("%d for %q: %s", r.StatusCode, body, b)
		}
		if len(b) > 0 && !json.Valid(b) {
			t.Fatalf("not JSON for %q: %s", body, b)
		}
	})
}
