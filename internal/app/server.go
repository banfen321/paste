package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/banfen321/paste/internal/blob"
	"github.com/banfen321/paste/internal/policy"
	"github.com/banfen321/paste/internal/totp"
)

const cookieMaxAge = 30 * 24 * 3600

// neverExpires is year 9999 in unix seconds (fits a JS number, unlike 1<<62).
const neverExpires int64 = 253402300799

// App wires the store, config and HTTP handlers together.
type App struct {
	cfg       Config
	st        *store
	byIP      *limiter
	byUser    *limiter      // failed logins per (username, IP): one client cannot lock an account for everyone
	recByIP   *limiter      // recovery attempts per client address: 5 per hour
	recByName *limiter      // recovery attempts per account: 5 per hour
	pubMiss   *limiter      // misses on public links per client address
	byName    *limiter      // failed logins per username across all IPs, 10x the per-IP-pair limit: stops distributed guessing
	hashSem   chan struct{} // bounds concurrent argon2 runs (memory)
	searchSem chan struct{} // bounds concurrent full-history searches (CPU)
	chunks    chunkStore    // unfinished multi-part uploads (a CDN may cap one request, e.g. 100 MB)
	uploads   *slots        // concurrent uploads per user (quota is checked per upload, so parallel ones could overshoot)
	static    fs.FS
	log       *log.Logger
	oidc      oidcClient
	pk        passkeyRP
}

// Open opens (creating if needed) the data directory and returns an App.
func Open(cfg Config, static fs.FS, logger *log.Logger) (*App, error) {
	cfg.defaults()
	if len(cfg.MasterKey) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	st, err := openStoreURL(cfg.DataDir, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &App{
		cfg: cfg, st: st, static: static, log: logger,
		byIP:      newLimiter(cfg.IPLoginLimit, 15*time.Minute),
		byUser:    newLimiter(cfg.UserLoginLimit, 15*time.Minute),
		byName:    newLimiter(cfg.UserLoginLimit*10, 15*time.Minute),
		pubMiss:   newLimiter(60, 10*time.Minute),
		recByIP:   newLimiter(5, time.Hour),
		recByName: newLimiter(5, time.Hour),
		hashSem:   make(chan struct{}, 2),
		searchSem: make(chan struct{}, 2),
		uploads:   newSlots(maxUploadsPerUser),
	}, nil
}

// Close releases the database.
func (a *App) Close() error { return a.st.db.Close() }

func (a *App) blobPath(id string) string { return filepath.Join(a.cfg.DataDir, "blobs", id) }

// Handler returns the full HTTP handler.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if _, err := a.st.usedBytes(0); err != nil {
			http.Error(w, "db", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /api/login", a.handleLogin)
	mux.HandleFunc("POST /api/invite/start", a.handleInviteStart)
	mux.HandleFunc("POST /api/invite/finish", a.handleInviteFinish)
	mux.HandleFunc("GET /api/admin/overview", a.sessionAuth(adminOnly(a.handleAdminOverview)))
	mux.HandleFunc("POST /api/admin/invites", a.sessionAuth(adminOnly(a.handleInviteCreate)))
	mux.HandleFunc("DELETE /api/admin/invites/{id}", a.sessionAuth(adminOnly(a.handleInviteDelete)))
	mux.HandleFunc("GET /api/auth-options", a.handleAuthOptions)
	mux.HandleFunc("GET /oidc/login", a.handleOIDCLogin)
	mux.HandleFunc("GET /oidc/callback", a.handleOIDCCallback)
	mux.HandleFunc("POST /api/oidc/link", a.sessionAuth(a.handleOIDCLink))
	mux.HandleFunc("GET /api/oidc/links", a.sessionAuth(a.handleOIDCLinks))
	mux.HandleFunc("DELETE /api/oidc/links/{id}", a.sessionAuth(a.handleOIDCUnlink))
	mux.HandleFunc("POST /api/passkeys/login/begin", a.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /api/passkeys/login/finish", a.handlePasskeyLoginFinish)
	mux.HandleFunc("POST /api/passkeys/register/begin", a.sessionAuth(a.handlePasskeyRegBegin))
	mux.HandleFunc("POST /api/passkeys/register/finish", a.sessionAuth(a.handlePasskeyRegFinish))
	mux.HandleFunc("GET /api/passkeys", a.sessionAuth(a.handlePasskeys))
	mux.HandleFunc("DELETE /api/passkeys/{id}", a.sessionAuth(a.handlePasskeyDelete))
	mux.HandleFunc("GET /api/v2/manifest/{user}", a.sessionAuth(a.handleManifestGet))
	mux.HandleFunc("PUT /api/v2/manifest", a.sessionAuth(a.handleManifestPut))
	mux.HandleFunc("POST /api/v2/devices/requests", a.sessionAuth(a.handleDevRequestCreate))
	mux.HandleFunc("GET /api/v2/devices/requests", a.sessionAuth(a.handleDevRequests))
	mux.HandleFunc("DELETE /api/v2/devices/requests/{id}", a.sessionAuth(a.handleDevRequestDelete))
	mux.HandleFunc("POST /api/v2/send", a.sessionAuth(a.handleSend))
	mux.HandleFunc("GET /api/v2/inbox", a.sessionAuth(a.handleInbox))
	mux.HandleFunc("GET /api/v2/inbox/{id}", a.sessionAuth(a.handleInboxRead))
	mux.HandleFunc("DELETE /api/v2/inbox/{id}", a.sessionAuth(a.handleInboxDelete))
	mux.HandleFunc("POST /api/logout", a.auth(a.handleLogout))
	mux.HandleFunc("GET /api/me", a.auth(a.handleMe))
	mux.HandleFunc("GET /api/items", a.auth(a.handleList))
	mux.HandleFunc("POST /api/items", a.auth(a.handleCreate))
	mux.HandleFunc("POST /api/uploads", a.auth(a.handleChunkInit))
	mux.HandleFunc("PUT /api/uploads/{id}/{n}", a.auth(a.handleChunkPut))
	mux.HandleFunc("POST /api/uploads/{id}/complete", a.auth(a.handleChunkComplete))
	mux.HandleFunc("DELETE /api/uploads/{id}", a.auth(a.handleChunkAbort))
	mux.HandleFunc("GET /api/items/{id}", a.auth(a.handleRead))
	mux.HandleFunc("DELETE /api/items/{id}", a.auth(a.handleDelete))
	mux.HandleFunc("GET /api/tokens", a.sessionAuth(a.handleTokenList))
	mux.HandleFunc("POST /api/tokens", a.sessionAuth(a.handleTokenCreate))
	mux.HandleFunc("DELETE /api/tokens/{label}", a.sessionAuth(a.handleTokenDelete))
	mux.HandleFunc("GET /api/sessions", a.sessionAuth(a.handleSessions))
	mux.HandleFunc("DELETE /api/sessions/{id}", a.sessionAuth(a.handleSessionDelete))
	mux.HandleFunc("POST /api/shares", a.auth(a.handleShareCreate))
	mux.HandleFunc("GET /api/shares", a.auth(a.handleShareList))
	mux.HandleFunc("DELETE /api/shares/{id}", a.auth(a.handleShareDelete))
	mux.HandleFunc("GET /api/s/{id}", a.handleShareRead)
	mux.HandleFunc("GET /s/{id}", a.handleSharePage)
	mux.HandleFunc("POST /api/recover", a.handleRecover)
	mux.HandleFunc("POST /api/recovery-codes", a.sessionAuth(a.handleRecoveryCodes))
	mux.HandleFunc("POST /api/password", a.sessionAuth(a.handlePassword))
	mux.HandleFunc("POST /api/export", a.sessionAuth(a.handleExport))
	mux.HandleFunc("POST /api/sessions/revoke-others", a.sessionAuth(a.handleSessionsRevokeOthers))
	mux.HandleFunc("POST /mcp", a.handleMCP)
	mux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("GET /sw.js", a.handleSW)
	mux.Handle("GET /", a.staticHandler())
	return a.accessLog(a.secure(mux))
}

// secure sets security headers and rejects cross-site state-changing requests.
func (a *App) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; media-src blob:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if !a.cfg.InsecureHTTP {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/s/") || r.URL.Path == "/mcp" {
			h.Set("Cache-Control", "no-store")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			// A bearer token is not an ambient credential, so it needs no CSRF header; a browser
			// Origin from another site is still refused.
			// /mcp never reads cookies, so it needs no header either; it answers 401 itself.
			_, bearer := bearerToken(r)
			if !sameOrigin(r) || (!bearer && r.URL.Path != "/mcp" && r.Header.Get("X-Paste") != "1") {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true // non-browser client; the X-Paste header + SameSite cookie still apply
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func (a *App) cookieName() string {
	if a.cfg.InsecureHTTP {
		return "paste"
	}
	return "__Host-paste"
}

type ctxHandler func(w http.ResponseWriter, r *http.Request, u *User)

// bearerToken extracts an "Authorization: Bearer" credential.
func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:]), true
	}
	return "", false
}

// authUser resolves the caller from a bearer token if one is sent (no cookie fallback), else from the session cookie.
func (a *App) authUser(r *http.Request) (*User, error) {
	if tok, ok := bearerToken(r); ok {
		return a.st.tokenUser(tok, a.cfg.Now())
	}
	c, err := r.Cookie(a.cookieName())
	if err != nil || c.Value == "" {
		return nil, errNotFound
	}
	return a.st.sessionUser(c.Value, a.cfg.Now(), a.cfg.SessionTTL, a.cfg.SessionIdle)
}

func (a *App) auth(h ctxHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := a.authUser(r)
		if err != nil {
			jsonErr(w, http.StatusUnauthorized, "login required")
			return
		}
		if u.ReadOnly && r.Method != http.MethodGet {
			jsonErr(w, http.StatusForbidden, "read-only token")
			return
		}
		h(w, r, u)
	}
}

// sessionAuth admits browser sessions only: an API token must never mint or revoke tokens.
func (a *App) sessionAuth(h ctxHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := bearerToken(r); ok {
			jsonErr(w, http.StatusForbidden, "tokens are managed from a browser session")
			return
		}
		a.auth(h)(w, r)
	}
}

func (a *App) handleTokenList(w http.ResponseWriter, _ *http.Request, u *User) {
	ts, err := a.st.listTokens(u.ID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if ts == nil {
		ts = []APIToken{}
	}
	jsonOK(w, ts)
}

func (a *App) handleTokenCreate(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Label    string `json:"label"`
		ReadOnly bool   `json:"readOnly"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	// Step-up: a stolen session alone must not be able to mint a long-lived credential.
	now, key := a.cfg.Now(), "stepup:"+u.Name
	if a.byUser.blocked(key, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	full, err := a.st.userByName(u.Name)
	if err != nil || !a.verifyTOTP(full, in.Code, now) {
		a.byUser.fail(key, now)
		jsonErr(w, http.StatusForbidden, "authenticator code invalid or already used; wait for the next code")
		return
	}
	a.byUser.reset(key)
	tok, err := a.AddToken(u.Name, in.Label, in.ReadOnly)
	var br badRequest
	if errors.As(err, &br) {
		jsonErr(w, http.StatusBadRequest, br.Error())
		return
	}
	if err != nil {
		a.log.Printf("token create: %v", err)
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]any{"token": tok, "label": in.Label, "readOnly": in.ReadOnly})
}

func (a *App) currentHash(r *http.Request) string {
	if c, err := r.Cookie(a.cookieName()); err == nil {
		return hashToken(c.Value)
	}
	return ""
}

func (a *App) handleSessions(w http.ResponseWriter, r *http.Request, u *User) {
	ss, err := a.st.listSessions(u.ID, a.currentHash(r), a.cfg.Now(), a.cfg.SessionTTL, a.cfg.SessionIdle)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, ss)
}

func (a *App) handleSessionDelete(w http.ResponseWriter, r *http.Request, u *User) {
	ok, err := a.st.deleteSessionByID(u.ID, r.PathValue("id"))
	if err != nil || !ok {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func (a *App) handleSessionsRevokeOthers(w http.ResponseWriter, r *http.Request, u *User) {
	n, err := a.st.deleteOtherSessions(u.ID, a.currentHash(r))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]int64{"revoked": n})
}

// handlePassword changes the caller's password. It needs the current password and a fresh TOTP code (a stolen
// session alone is not enough), enforces the password policy, and signs out every other session.
func (a *App) handlePassword(w http.ResponseWriter, r *http.Request, u *User) {
	http.NewResponseController(w).SetReadDeadline(a.cfg.Now().Add(10 * time.Second))
	var in struct {
		Current string `json:"current"`
		Code    string `json:"code"`
		New     string `json:"new"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	now := a.cfg.Now()
	key := "pw:" + u.Name
	if a.byUser.blocked(key, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	if err := policy.Check(in.New, u.Name); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if policy.Normalize(in.New) == policy.Normalize(in.Current) {
		jsonErr(w, http.StatusBadRequest, "the new password must differ from the current one")
		return
	}
	if !a.acquireHash(r.Context()) {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again")
		return
	}
	cur, err := a.st.userByName(u.Name)
	passOK := err == nil && checkPassword(in.Current, cur.PassHash)
	var hash string
	if passOK && a.verifyTOTP(cur, in.Code, now) {
		hash, err = hashPassword(in.New)
	} else {
		passOK = false
	}
	<-a.hashSem
	if !passOK {
		a.byUser.fail(key, now)
		a.log.Printf("password change refused ip=%s", a.clientIP(r))
		jsonErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil || a.st.setPassword(u.ID, hash) != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.byUser.reset(key)
	n, _ := a.st.deleteOtherSessions(u.ID, a.currentHash(r))
	jsonOK(w, map[string]int64{"revoked": n})
}

func (a *App) handleTokenDelete(w http.ResponseWriter, r *http.Request, u *User) {
	ok, err := a.st.deleteToken(u.ID, r.PathValue("label"))
	if err != nil || !ok {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (a *App) clientIP(r *http.Request) string {
	if a.cfg.TrustProxy {
		// Each trusted proxy appends the peer it saw; entries further left are client-controlled.
		// With ProxyHops proxies in front, the client is the ProxyHops-th entry from the right.
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			hops := max(a.cfg.ProxyHops, 1)
			parts := strings.Split(xff, ",")
			if len(parts) >= hops {
				return strings.TrimSpace(parts[len(parts)-hops])
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	// Slow-body (slowloris) protection for the only unauthenticated POST.
	http.NewResponseController(w).SetReadDeadline(a.cfg.Now().Add(10 * time.Second))
	var in struct {
		User, Password, Code string
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	now := a.cfg.Now()
	ip, name := a.clientIP(r), strings.ToLower(strings.TrimSpace(in.User))
	pair := name + "|" + ip
	if (a.cfg.IPLoginLimit > 0 && a.byIP.blocked(ip, now)) || a.byUser.blocked(pair, now) || a.byName.blocked(name, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	if !a.acquireHash(r.Context()) {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again")
		return
	}
	u, err := a.st.userByName(name)
	hash := dummyHash
	if err == nil {
		hash = u.PassHash
	}
	passOK := checkPassword(in.Password, hash)
	<-a.hashSem

	ok := false
	if err == nil && passOK {
		// The TOTP step is consumed only after the password matched, so a wrong
		// password never burns the legitimate user's current code.
		ok = a.verifyTOTP(u, in.Code, now)
	}
	if !ok {
		a.byIP.fail(ip, now)
		a.byUser.fail(pair, now)
		a.byName.fail(name, now)
		a.log.Printf("login failed ip=%s", ip) // no username/password in logs
		jsonErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	a.byUser.reset(pair)
	a.byName.reset(name)
	if a.startSession(w, u.ID, now) != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]string{"user": u.Name})
}

// startSession creates a browser session for uid and sets its cookie.
func (a *App) startSession(w http.ResponseWriter, uid int64, now time.Time) error {
	tok, err := randomString(32)
	if err != nil {
		return err
	}
	if err := a.st.createSession(uid, tok, now); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.cookieName(), Value: tok, Path: "/", MaxAge: cookieMaxAge,
		HttpOnly: true, Secure: !a.cfg.InsecureHTTP, SameSite: http.SameSiteStrictMode,
	})
	return nil
}

// acquireHash takes one of the few Argon2 slots, waiting at most LoginQueueWait, so a flood of logins cannot pile up goroutines.
func (a *App) acquireHash(ctx context.Context) bool {
	select {
	case a.hashSem <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(a.cfg.LoginQueueWait)
	defer t.Stop()
	select {
	case a.hashSem <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// verifyTOTP checks a code and burns its step, so a code can be used only once (login and step-up share it).
func (a *App) verifyTOTP(u *User, code string, now time.Time) bool {
	secret, _, err := blob.OpenAny(a.keyring(), "totp:"+u.Name, u.TOTPSealed)
	if err != nil {
		return false
	}
	step, good := totp.Verify(string(secret), code, now)
	if !good {
		return false
	}
	claimed, err := a.st.claimTOTP(u.ID, step)
	return err == nil && claimed
}

// stepUp checks the authenticator code sent in a JSON body {"code": ...} before an action that adds a way to sign in
// (linking an identity, registering a passkey): a stolen session alone must not be able to make itself permanent.
// It writes the error response itself and returns nil when refused; otherwise it returns the decoded body.
func (a *App) stepUp(w http.ResponseWriter, r *http.Request, u *User) map[string]json.RawMessage {
	var in map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return nil
	}
	var code string
	json.Unmarshal(in["code"], &code)
	if !a.stepUpCode(w, r, u, code) {
		return nil
	}
	return in
}

// stepUpCode is the check behind stepUp for handlers that decode their own body. It writes the error response.
func (a *App) stepUpCode(w http.ResponseWriter, r *http.Request, u *User, code string) bool {
	now, key := a.cfg.Now(), "step:"+u.Name
	if a.byUser.blocked(key, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return false
	}
	cur, err := a.st.userByName(u.Name)
	if err != nil || !a.verifyTOTP(cur, code, now) {
		a.byUser.fail(key, now)
		a.log.Printf("step-up refused ip=%s", a.clientIP(r))
		jsonErr(w, http.StatusForbidden, "wrong authenticator code")
		return false
	}
	a.byUser.reset(key)
	return true
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request, _ *User) {
	if c, err := r.Cookie(a.cookieName()); err == nil {
		a.st.deleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !a.cfg.InsecureHTTP, SameSite: http.SameSiteStrictMode})
	jsonOK(w, map[string]bool{"ok": true})
}

func (a *App) handleMe(w http.ResponseWriter, _ *http.Request, u *User) {
	used, _ := a.st.usedBytes(u.ID)
	jsonOK(w, map[string]any{"user": u.Name, "used": used, "quota": a.cfg.UserQuota,
		"maxFile": a.cfg.MaxFile, "maxText": a.cfg.MaxText, "maxTTL": int64(a.cfg.MaxTTL.Seconds()),
		"recoveryCodes": a.st.recoveryRemaining(u.ID), "admin": u.IsAdmin})
}

func (a *App) handleList(w http.ResponseWriter, r *http.Request, u *User) {
	items, err := a.st.listItems(u.ID, a.cfg.Now())
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		var ok bool
		if items, ok = a.searchLimited(items, strings.ToLower(q)); !ok {
			jsonErr(w, http.StatusTooManyRequests, "search busy, try again")
			return
		}
	}
	jsonOK(w, items)
}

// searchLimited runs search unless two others are already running (they decrypt up to searchBudget each).
func (a *App) searchLimited(items []Item, q string) ([]Item, bool) {
	select {
	case a.searchSem <- struct{}{}:
		defer func() { <-a.searchSem }()
		return a.search(items, q), true
	default:
		return nil, false
	}
}

// searchBudget bounds the plaintext decrypted for one search, so a huge history cannot pin the CPU.
const searchBudget = 64 << 20

// search keeps items whose name matches, or whose text matches (text items are decrypted on the
// server; E2E items are opaque and one-time items are never read here).
func (a *App) search(items []Item, q string) []Item {
	out := []Item{}
	var spent int64
	for _, it := range items {
		if strings.Contains(strings.ToLower(it.Name), q) {
			out = append(out, it)
			continue
		}
		if it.Kind != "text" || it.E2E || it.Burn || spent+it.Size > searchBudget {
			continue
		}
		spent += it.Size
		if a.textContains(it, q) {
			out = append(out, it)
		}
	}
	return out
}

func (a *App) textContains(it Item, q string) bool {
	f, err := os.Open(a.blobPath(it.ID))
	if err != nil {
		return false
	}
	defer f.Close()
	dec, err := a.openItem(f, it.ID)
	if err != nil {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(dec, a.cfg.MaxText))
	return err == nil && strings.Contains(strings.ToLower(string(b)), q)
}

// cleanName keeps only the base name and strips control characters.
func cleanName(s string) string {
	s = strings.ReplaceAll(s, "\\", "/")
	s = s[strings.LastIndex(s, "/")+1:]
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120])
	}
	return strings.TrimSpace(s)
}

var (
	errQuota = errors.New("quota")
	errEmpty = errors.New("empty")
	// errUpload covers failures while copying the body (client abort, disk error).
	errUpload = errors.New("upload failed")
)

// badRequest is a validation error whose text is safe to show to the client.
type badRequest string

func (b badRequest) Error() string { return string(b) }

var errTooLarge = errors.New("too large")

// newItem describes an item to store. TTL is in seconds; 0 keeps it until deleted.
type newItem struct {
	Kind, Name string
	TTL        int
	E2E, Burn  bool
}

func (a *App) limitFor(kind string) int64 {
	if kind == "text" {
		return a.cfg.MaxText
	}
	return a.cfg.MaxFile
}

// storeItem validates m, encrypts body into a new blob and records the item.
// contentLength may be -1 when unknown. Errors: badRequest, errTooLarge, errQuota, errEmpty, others are internal.
func (a *App) storeItem(uid int64, m newItem, body io.Reader, contentLength int64) (Item, error) {
	if m.Kind != "text" && m.Kind != "file" {
		return Item{}, badRequest("kind must be text or file")
	}
	limit := a.limitFor(m.Kind)
	// ttl=0 keeps the item until the user deletes it (the per-user quota still bounds disk use).
	if m.TTL < 0 || (m.TTL != 0 && m.TTL < 60) || time.Duration(m.TTL)*time.Second > a.cfg.MaxTTL {
		return Item{}, badRequest("ttl out of range")
	}
	name := cleanName(m.Name)
	if m.Kind == "file" && name == "" {
		return Item{}, badRequest("name required")
	}
	if m.Kind == "text" {
		name = ""
	}
	if contentLength > limit {
		return Item{}, errTooLarge
	}
	used, err := a.st.usedBytes(uid)
	if err != nil {
		return Item{}, err
	}
	if used+max(contentLength, 0) > a.cfg.UserQuota {
		return Item{}, errQuota
	}
	id, err := randomString(18)
	if err != nil {
		return Item{}, err
	}
	path := a.blobPath(id)
	n, err := a.writeBlob(id, body)
	if err == nil && used+n > a.cfg.UserQuota {
		err = errQuota
	}
	if err == nil && m.Kind == "text" && n == 0 {
		err = errEmpty
	}
	if err != nil {
		os.Remove(path)
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return Item{}, errTooLarge
		}
		if errors.Is(err, errQuota) || errors.Is(err, errEmpty) {
			return Item{}, err
		}
		a.log.Printf("upload failed: %v", err)
		return Item{}, errUpload
	}
	now := a.cfg.Now()
	it := Item{ID: id, Kind: m.Kind, Name: name, Size: n, E2E: m.E2E, Burn: m.Burn,
		Created: now.Unix(), Expires: now.Add(time.Duration(m.TTL) * time.Second).Unix()}
	if m.TTL == 0 {
		it.Expires = neverExpires
	}
	if err := a.st.insertItem(uid, it); err != nil {
		os.Remove(path)
		return Item{}, err
	}
	return it, nil
}

// handleCreate stores the raw request body as one item.
// Query: kind=text|file, name, ttl (seconds), burn=1, e2e=1.
func (a *App) handleCreate(w http.ResponseWriter, r *http.Request, u *User) {
	if !a.uploads.acquire(u.ID) {
		jsonErr(w, http.StatusTooManyRequests, "too many uploads in progress, wait for one to finish")
		return
	}
	defer a.uploads.release(u.ID)
	q := r.URL.Query()
	ttl, err := strconv.Atoi(q.Get("ttl"))
	if err != nil {
		ttl = -1
	}
	m := newItem{Kind: q.Get("kind"), Name: q.Get("name"), TTL: ttl, E2E: q.Get("e2e") == "1", Burn: q.Get("burn") == "1"}
	it, err := a.storeItem(u.ID, m, http.MaxBytesReader(w, r.Body, a.limitFor(m.Kind)), r.ContentLength)
	storeResult(w, it, err)
}

// storeResult answers a storeItem outcome: the item, or the error mapped to a status.
func storeResult(w http.ResponseWriter, it Item, err error) {
	var br badRequest
	switch {
	case err == nil:
		jsonOK(w, it)
	case errors.As(err, &br):
		jsonErr(w, http.StatusBadRequest, br.Error())
	case errors.Is(err, errTooLarge):
		jsonErr(w, http.StatusRequestEntityTooLarge, "too large")
	case errors.Is(err, errQuota):
		jsonErr(w, http.StatusInsufficientStorage, "quota exceeded")
	case errors.Is(err, errEmpty):
		jsonErr(w, http.StatusBadRequest, "empty text")
	case errors.Is(err, errUpload):
		jsonErr(w, http.StatusBadRequest, "upload failed")
	default:
		jsonErr(w, http.StatusInternalServerError, "internal error")
	}
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (a *App) handleRead(w http.ResponseWriter, r *http.Request, u *User) {
	it, err := a.st.claimRead(u.ID, r.PathValue("id"), a.cfg.Now())
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	f, err := os.Open(a.blobPath(it.ID))
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	defer f.Close()
	dec, derr := a.openItem(f, it.ID)
	if derr != nil {
		dec = failReader{derr}
	}
	// Decrypt the first byte before sending headers: a corrupt blob must be a 500, not a half-sent 200.
	pr := &peekReader{r: dec}
	if err := pr.prime(); err != nil {
		a.log.Printf("item %s unreadable: %v", it.ID, err)
		jsonErr(w, http.StatusInternalServerError, "item unreadable")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream") // never let the browser interpret uploads
	h.Set("Content-Length", strconv.FormatInt(it.Size, 10))
	if it.Kind == "file" {
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": it.Name}))
	}
	_, cerr := io.Copy(w, pr)
	if it.Burn {
		if cerr == nil {
			a.dropItem(u.ID, it.ID)
		} else {
			// The body did not reach the client: give the one read back so the item is not lost.
			a.st.releaseRead(u.ID, it.ID)
		}
	}
}

func (a *App) dropItem(uid int64, id string) {
	if _, err := a.st.deleteItem(uid, id); err == nil {
		os.Remove(a.blobPath(id))
	}
}

func (a *App) handleDelete(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.PathValue("id")
	ok, err := a.st.deleteItem(u.ID, id)
	if err != nil || !ok {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	os.Remove(a.blobPath(id))
	jsonOK(w, map[string]bool{"ok": true})
}

// peekReader decrypts the first byte eagerly so errors surface before headers are sent.
type peekReader struct {
	r     io.Reader
	first []byte
	err   error
}

func (p *peekReader) prime() error {
	buf := make([]byte, 1)
	n, err := p.r.Read(buf)
	p.first = buf[:n]
	if err != nil && err != io.EOF {
		return err
	}
	p.err = err
	return nil
}

func (p *peekReader) Read(b []byte) (int, error) {
	if len(p.first) > 0 {
		n := copy(b, p.first)
		p.first = p.first[n:]
		return n, nil
	}
	if p.err != nil {
		return 0, p.err
	}
	return p.r.Read(b)
}

// Janitor removes expired items and sessions and orphan blob files until stop is closed.
func (a *App) Janitor(stop <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		a.Sweep()
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// Sweep runs one janitor pass.
func (a *App) Sweep() {
	now := a.cfg.Now()
	ids, err := a.st.expired(now)
	if err != nil {
		a.log.Printf("sweep: %v", err)
		return
	}
	for _, id := range ids {
		os.Remove(a.blobPath(id))
	}
	a.st.purgeSessions(now, a.cfg.SessionTTL, a.cfg.SessionIdle)
	// Blobs without a row (crash mid-upload, deleted user). Young files may belong to an upload in flight.
	entries, _ := os.ReadDir(filepath.Join(a.cfg.DataDir, "blobs"))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < time.Hour || a.st.itemExists(e.Name()) {
			continue
		}
		os.Remove(a.blobPath(e.Name()))
	}
}

func init() {
	mime.AddExtensionType(".webmanifest", "application/manifest+json")
}

// staticHandler serves the embedded UI. Everything is no-cache so a new deploy reaches clients at once
// (the embed FS has no modtime, so there are no validators anyway); offline caching is the service worker's job.
func (a *App) staticHandler() http.Handler {
	fsrv := http.FileServerFS(a.static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		fsrv.ServeHTTP(w, r)
	})
}

// handleSW serves the service worker with the build version substituted into its cache name,
// so every release gets a new cache and the activate step drops the old ones.
func (a *App) handleSW(w http.ResponseWriter, r *http.Request) {
	b, err := fs.ReadFile(a.static, "sw.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	v := a.cfg.Version
	if v == "" {
		v = "dev"
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Service-Worker-Allowed", "/")
	w.Write([]byte(strings.ReplaceAll(string(b), "__VERSION__", v)))
}
