package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

// MCP over Streamable HTTP, stateless: one JSON-RPC request per POST /mcp, a JSON reply, no SSE.
// Authentication is a bearer API token only (no cookies), so browsers cannot be driven through it.

const (
	mcpLatest = "2025-06-18"
	// mcpMaxRead bounds the text an MCP tool call returns into a model's context.
	mcpMaxRead = 256 << 10
)

var mcpVersions = map[string]bool{"2025-06-18": true, "2025-03-26": true, "2024-11-05": true}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (a *App) handleMCP(w http.ResponseWriter, r *http.Request) {
	tok, ok := bearerToken(r)
	var u *User
	var err error
	if ok {
		u, err = a.st.tokenUser(tok, a.cfg.Now())
	}
	if !ok || err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="paste"`)
		jsonErr(w, http.StatusUnauthorized, "bearer token required")
		return
	}
	http.NewResponseController(w).SetReadDeadline(a.cfg.Now().Add(30 * time.Second))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, a.cfg.MaxText+64<<10))
	if err != nil {
		jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPC(w, rpcResponse{ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
		return
	}
	if req.JSONRPC != "2.0" {
		writeRPC(w, rpcResponse{ID: idOrNull(req.ID), Error: &rpcError{-32600, "invalid request"}})
		return
	}
	if len(req.ID) == 0 || req.Method == "" { // notification or a client response: nothing to answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	res := rpcResponse{ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &p)
		ver := mcpLatest
		if mcpVersions[p.ProtocolVersion] {
			ver = p.ProtocolVersion
		}
		v := a.cfg.Version
		if v == "" {
			v = "dev"
		}
		res.Result = map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "paste", "version": v},
			"instructions":    "Private encrypted clipboard. Use paste_list/paste_get to read items, paste_create to save text.",
		}
	case "ping":
		res.Result = map[string]any{}
	case "tools/list":
		res.Result = map[string]any{"tools": mcpTools}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			res.Error = &rpcError{-32602, "invalid params"}
			break
		}
		text, terr := a.callTool(u, p.Name, p.Arguments)
		if errors.Is(terr, errUnknownTool) {
			res.Error = &rpcError{-32602, "unknown tool"}
			break
		}
		out := map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}
		if terr != nil {
			out["content"] = []map[string]string{{"type": "text", "text": terr.Error()}}
			out["isError"] = true
		}
		res.Result = out
	default:
		res.Error = &rpcError{-32601, "method not found"}
	}
	writeRPC(w, res)
}

func idOrNull(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func writeRPC(w http.ResponseWriter, r rpcResponse) {
	r.JSONRPC = "2.0"
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(r)
}

var errUnknownTool = errors.New("unknown tool")

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var mcpTools = []map[string]any{
	{
		"name":        "paste_list",
		"description": "List clipboard items (newest first), optionally filtered by a case-insensitive substring of the file name or text content.",
		"inputSchema": obj(map[string]any{
			"query": map[string]any{"type": "string", "description": "substring to search for"},
			"limit": map[string]any{"type": "integer", "description": "max items, default 20, max 100"},
		}),
		"annotations": map[string]any{"readOnlyHint": true},
	},
	{
		"name":        "paste_get",
		"description": "Read one item as UTF-8 text (up to 256 KiB). Browser-encrypted (E2E) items and binary files cannot be read here. Burn-after-read items are destroyed by reading and need allow_burn=true.",
		"inputSchema": obj(map[string]any{
			"id":         map[string]any{"type": "string"},
			"allow_burn": map[string]any{"type": "boolean", "description": "permit reading (and thereby destroying) a burn-after-read text item"},
		}, "id"),
		"annotations": map[string]any{"readOnlyHint": true},
	},
	{
		"name":        "paste_create",
		"description": "Save a text item to the clipboard.",
		"inputSchema": obj(map[string]any{
			"text":        map[string]any{"type": "string"},
			"ttl_seconds": map[string]any{"type": "integer", "description": "0 (default) keeps it until deleted; otherwise 60 .. 2592000"},
			"burn":        map[string]any{"type": "boolean", "description": "delete after the first read"},
		}, "text"),
		"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false},
	},
	{
		"name":        "paste_delete",
		"description": "Permanently delete an item.",
		"inputSchema": obj(map[string]any{"id": map[string]any{"type": "string"}}, "id"),
		"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true},
	},
}

type mcpItem struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Size    int64  `json:"size"`
	E2E     bool   `json:"e2e"`
	Burn    bool   `json:"burn"`
	Created string `json:"created"`
	Expires string `json:"expires,omitempty"` // empty: never
}

func toMCPItem(it Item) mcpItem {
	m := mcpItem{ID: it.ID, Kind: it.Kind, Name: it.Name, Size: it.Size, E2E: it.E2E, Burn: it.Burn,
		Created: time.Unix(it.Created, 0).UTC().Format(time.RFC3339)}
	if it.Expires != neverExpires {
		m.Expires = time.Unix(it.Expires, 0).UTC().Format(time.RFC3339)
	}
	return m
}

func jsonText(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// callTool runs one tool. A returned error (other than errUnknownTool) is reported to the model as a tool error.
func (a *App) callTool(u *User, name string, raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	switch name {
	case "paste_list":
		var in struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return "", errors.New("invalid arguments")
		}
		items, err := a.st.listItems(u.ID, a.cfg.Now())
		if err != nil {
			return "", errors.New("internal error")
		}
		if q := strings.TrimSpace(in.Query); q != "" {
			var ok bool
			if items, ok = a.searchLimited(items, strings.ToLower(q)); !ok {
				return "", errors.New("search busy, retry shortly")
			}
		}
		n := in.Limit
		if n <= 0 {
			n = 20
		}
		n = min(n, 100, len(items))
		out := make([]mcpItem, 0, n)
		for _, it := range items[:n] {
			out = append(out, toMCPItem(it))
		}
		return jsonText(map[string]any{"total": len(items), "items": out}), nil
	case "paste_get":
		var in struct {
			ID        string `json:"id"`
			AllowBurn bool   `json:"allow_burn"`
		}
		if err := json.Unmarshal(raw, &in); err != nil || in.ID == "" {
			return "", errors.New("invalid arguments")
		}
		return a.mcpGet(u, in.ID, in.AllowBurn)
	case "paste_create":
		if u.ReadOnly {
			return "", errors.New("read-only token")
		}
		var in struct {
			Text       string `json:"text"`
			TTLSeconds int    `json:"ttl_seconds"`
			Burn       bool   `json:"burn"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return "", errors.New("invalid arguments")
		}
		it, err := a.storeItem(u.ID, newItem{Kind: "text", TTL: in.TTLSeconds, Burn: in.Burn},
			strings.NewReader(in.Text), int64(len(in.Text)))
		var br badRequest
		switch {
		case err == nil:
			return jsonText(toMCPItem(it)), nil
		case errors.As(err, &br):
			return "", errors.New(string(br))
		case errors.Is(err, errTooLarge):
			return "", errors.New("text too large")
		case errors.Is(err, errQuota):
			return "", errors.New("quota exceeded")
		case errors.Is(err, errEmpty):
			return "", errors.New("empty text")
		default:
			return "", errors.New("internal error")
		}
	case "paste_delete":
		if u.ReadOnly {
			return "", errors.New("read-only token")
		}
		var in struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil || in.ID == "" {
			return "", errors.New("invalid arguments")
		}
		ok, err := a.st.deleteItem(u.ID, in.ID)
		if err != nil || !ok {
			return "", errors.New("not found")
		}
		os.Remove(a.blobPath(in.ID))
		return "deleted", nil
	}
	return "", errUnknownTool
}

func (a *App) mcpGet(u *User, id string, allowBurn bool) (string, error) {
	it, err := a.st.getItem(u.ID, id, a.cfg.Now())
	if err != nil {
		return "", errors.New("not found")
	}
	switch {
	case it.E2E:
		return "", errors.New("item is end-to-end encrypted in the browser; the server cannot read it")
	case it.Size > mcpMaxRead:
		return "", errors.New("item is larger than 256 KiB; download it via GET /api/items/{id}")
	case it.Burn && it.Kind == "file":
		return "", errors.New("burn-after-read files are not served over MCP; download via GET /api/items/{id}")
	case it.Burn && !allowBurn:
		return "", errors.New("item is burn-after-read; reading destroys it, retry with allow_burn=true")
	}
	if _, err := a.st.claimRead(u.ID, id, a.cfg.Now()); err != nil {
		return "", errors.New("not found")
	}
	data, err := a.readBlob(it)
	if err != nil {
		a.log.Printf("item %s unreadable: %v", it.ID, err)
		if it.Burn {
			a.st.releaseRead(u.ID, it.ID) // the read never reached the caller
		}
		return "", errors.New("item unreadable")
	}
	if it.Burn {
		a.dropItem(u.ID, it.ID)
	}
	if !utf8.Valid(data) {
		if it.Kind == "file" {
			return "", errors.New("binary file; download it via GET /api/items/{id}")
		}
		data = bytes.ToValidUTF8(data, []byte("�"))
	}
	return string(data), nil
}

// readBlob decrypts a whole item into memory (callers bound it by it.Size first).
func (a *App) readBlob(it *Item) ([]byte, error) {
	f, err := os.Open(a.blobPath(it.ID))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec, err := a.openItem(f, it.ID)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(dec, mcpMaxRead+1))
}
