package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAccessLogSelectsAndRedacts(t *testing.T) {
	e := newEnv(t, nil)
	get := func(path string, hdr map[string]string) {
		req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	get("/healthz", nil)      // fast static-ish 200: silent
	get("/nope-missing", nil) // 404 on static: logged
	get("/api/me?token=pst_SECRET", map[string]string{"Authorization": "Bearer pst_SECRET", "Cookie": "__Host-paste=SESSIONSECRET"})
	logs := e.logs.String()
	if strings.Contains(logs, "/healthz") {
		t.Errorf("healthz 200 must not be logged:\n%s", logs)
	}
	if !strings.Contains(logs, "req GET /api/me -> 401") {
		t.Errorf("API call not logged with status:\n%s", logs)
	}
	for _, s := range []string{"SECRET", "SESSIONSECRET", "token="} {
		if strings.Contains(logs, s) {
			t.Errorf("log leaks %q:\n%s", s, logs)
		}
	}
}

func TestAccessLogSlowRequest(t *testing.T) {
	e := newEnv(t, nil)
	h := e.a.accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.advance(2 * time.Second)
		w.Write([]byte("hello")) // implicit 200 on a non-API path
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/index.html", nil))
	if l := e.logs.String(); !strings.Contains(l, "req GET /index.html -> 200 5B 2s") {
		t.Errorf("slow request not logged with duration:\n%s", l)
	}
}
