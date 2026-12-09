package app

import (
	"net/http"
	"strings"
	"time"
)

// slowRequest is the duration above which any request is logged, whatever its path or status.
const slowRequest = 1 * time.Second

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach Flush/deadlines of the real writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs API/MCP calls, errors (status >= 400) and slow requests. It never logs the query
// string, headers, cookies or bodies, so no token or secret can reach the log.
func (a *App) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := a.cfg.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		d := a.cfg.Now().Sub(start)
		api := strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp"
		if !api && sw.status < 400 && d < slowRequest {
			return
		}
		a.log.Printf("req %s %s -> %d %dB %s ip=%s", r.Method, logPath(r.URL.Path), sw.status, sw.bytes, d.Round(time.Millisecond), a.clientIP(r))
	})
}

// logPath hides the id of a public link: it is the capability to fetch the object, so it stays out of logs.
func logPath(p string) string {
	for _, pre := range []string{"/api/s/", "/s/"} {
		if strings.HasPrefix(p, pre) {
			return pre + "<id>"
		}
	}
	return p
}
