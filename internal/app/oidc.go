package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Optional sign-in with an external OpenID Connect provider (docs/DESIGN.md). Off unless PASTE_OIDC_ISSUER is set.
// Code flow with PKCE (S256), state and nonce; the state is stored server-side (hashed, single use, 10 minutes) and
// bound to the browser that started the flow by a separate cookie. Accounts are linked by issuer + subject, never by
// e-mail, and only from a signed-in session: a provider identity can never claim an existing account by itself.
// The provider is trusted with the second factor: signing in this way does not ask for the paste TOTP code.

const (
	oidcStateTTL = 10 * time.Minute
	oidcCookie   = "paste_oidc"
)

type oidcClient struct {
	mu       sync.Mutex
	provider *oidc.Provider // discovered lazily: the server starts (and makes no outbound call) without the provider
}

func (a *App) oidcEnabled() bool { return a.cfg.OIDCIssuer != "" && a.cfg.OIDCClientID != "" }

func (a *App) oidcProvider(ctx context.Context) (*oidc.Provider, error) {
	a.oidc.mu.Lock()
	defer a.oidc.mu.Unlock()
	if a.oidc.provider != nil {
		return a.oidc.provider, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, a.cfg.OIDCIssuer)
	if err != nil {
		return nil, err
	}
	a.oidc.provider = p
	return p, nil
}

func (a *App) oauthConfig(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     a.cfg.OIDCClientID,
		ClientSecret: a.cfg.OIDCClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  a.cfg.OIDCRedirectURL,
		Scopes:       []string{oidc.ScopeOpenID, "email"},
	}
}

func sha256hex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// handleAuthOptions tells the login page which sign-in methods exist (public, no secrets).
func (a *App) handleAuthOptions(w http.ResponseWriter, _ *http.Request) {
	name := ""
	if a.oidcEnabled() {
		name = a.cfg.OIDCName
		if name == "" {
			name = "single sign-on"
		}
	}
	jsonOK(w, map[string]any{"oidc": name, "passkeys": a.passkeysEnabled()})
}

// oidcStart stores a fresh state and returns the provider URL. uid 0 = sign-in, else linking for that user.
func (a *App) oidcStart(w http.ResponseWriter, r *http.Request, uid int64) (string, error) {
	p, err := a.oidcProvider(r.Context())
	if err != nil {
		a.log.Printf("oidc discovery failed: %v", err)
		return "", err
	}
	state, err1 := randomString(32)
	nonce, err2 := randomString(32)
	binding, err3 := randomString(32)
	if err := errors.Join(err1, err2, err3); err != nil {
		return "", err
	}
	verifier := oauth2.GenerateVerifier()
	now := a.cfg.Now()
	a.st.db.Exec(`DELETE FROM oidc_states WHERE created<?`, now.Add(-oidcStateTTL).Unix())
	if _, err := a.st.db.Exec(`INSERT INTO oidc_states(state_hash,binding_hash,nonce,verifier,user_id,created) VALUES(?,?,?,?,?,?)`,
		sha256hex(state), sha256hex(binding), nonce, verifier, uid, now.Unix()); err != nil {
		return "", err
	}
	// Lax, not Strict: the provider sends the browser back with a cross-site top-level GET.
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: binding, Path: "/oidc/", MaxAge: int(oidcStateTTL.Seconds()),
		HttpOnly: true, Secure: !a.cfg.InsecureHTTP, SameSite: http.SameSiteLaxMode})
	return a.oauthConfig(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// GET /oidc/login: sign in with the provider.
func (a *App) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !a.oidcEnabled() {
		http.NotFound(w, r)
		return
	}
	u, err := a.oidcStart(w, r, 0)
	if err != nil {
		http.Redirect(w, r, "/?oidc=unavailable", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
}

// POST /api/oidc/link: a signed-in user starts linking a provider identity; the page navigates to the returned URL.
func (a *App) handleOIDCLink(w http.ResponseWriter, r *http.Request, u *User) {
	if !a.oidcEnabled() {
		jsonErr(w, http.StatusNotFound, "single sign-on is not configured")
		return
	}
	if a.stepUp(w, r, u) == nil {
		return
	}
	link, err := a.oidcStart(w, r, u.ID)
	if err != nil {
		jsonErr(w, http.StatusBadGateway, "identity provider unavailable")
		return
	}
	jsonOK(w, map[string]string{"url": link})
}

type oidcState struct {
	binding, nonce, verifier string
	uid, created             int64
}

// takeState removes and returns a state: each one can be used once, even if the rest of the callback fails.
func (a *App) takeState(state string) (*oidcState, error) {
	var s oidcState
	h := sha256hex(state)
	err := a.st.db.QueryRow(`SELECT binding_hash,nonce,verifier,user_id,created FROM oidc_states WHERE state_hash=?`, h).
		Scan(&s.binding, &s.nonce, &s.verifier, &s.uid, &s.created)
	if err != nil {
		return nil, errNotFound
	}
	if r, err := a.st.db.Exec(`DELETE FROM oidc_states WHERE state_hash=?`, h); err != nil {
		return nil, err
	} else if n, _ := r.RowsAffected(); n != 1 {
		return nil, errNotFound // a concurrent callback took it first
	}
	return &s, nil
}

// GET /oidc/callback
func (a *App) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !a.oidcEnabled() {
		http.NotFound(w, r)
		return
	}
	now, ip := a.cfg.Now(), a.clientIP(r)
	fail := func(code, logMsg string) {
		a.pubMiss.fail(ip, now)
		if logMsg != "" {
			a.log.Printf("oidc callback refused (%s) ip=%s", logMsg, ip)
		}
		http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/oidc/", MaxAge: -1, HttpOnly: true, Secure: !a.cfg.InsecureHTTP, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/?oidc="+url.QueryEscape(code), http.StatusSeeOther)
	}
	if a.pubMiss.blocked(ip, now) {
		fail("busy", "")
		return
	}
	q := r.URL.Query()
	if q.Get("error") != "" {
		fail("denied", "provider returned an error")
		return
	}
	st, err := a.takeState(q.Get("state"))
	if err != nil {
		fail("expired", "unknown or used state")
		return
	}
	c, err := r.Cookie(oidcCookie)
	if err != nil || sha256hex(c.Value) != st.binding {
		fail("expired", "state not started in this browser")
		return
	}
	if now.Unix() > st.created+int64(oidcStateTTL.Seconds()) {
		fail("expired", "state too old")
		return
	}
	p, err := a.oidcProvider(r.Context())
	if err != nil {
		fail("unavailable", "discovery failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tok, err := a.oauthConfig(p).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.verifier))
	if err != nil {
		fail("denied", "code exchange failed")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: a.cfg.OIDCClientID, Now: a.cfg.Now}).Verify(ctx, raw)
	if err != nil {
		fail("denied", "id token rejected")
		return
	}
	if idt.Nonce != st.nonce {
		fail("denied", "nonce mismatch")
		return
	}
	var claims struct {
		Email string `json:"email"`
	}
	idt.Claims(&claims)
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/oidc/", MaxAge: -1, HttpOnly: true, Secure: !a.cfg.InsecureHTTP, SameSite: http.SameSiteLaxMode})

	if st.uid != 0 { // linking, started from a signed-in session
		_, err := a.st.db.Exec(`INSERT INTO oidc_links(user_id,issuer,subject,email,created) VALUES(?,?,?,?,?)`,
			st.uid, idt.Issuer, idt.Subject, cleanName(claims.Email), now.Unix())
		if isUnique(err) {
			fail("taken", "identity already linked")
			return
		}
		if err != nil {
			fail("error", "link insert failed")
			return
		}
		http.Redirect(w, r, "/?oidc=linked", http.StatusSeeOther)
		return
	}
	var uid int64
	err = a.st.db.QueryRow(`SELECT user_id FROM oidc_links WHERE issuer=? AND subject=?`, idt.Issuer, idt.Subject).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		fail("unlinked", "no account linked to this identity")
		return
	}
	if err != nil || a.startSession(w, uid, now) != nil {
		fail("error", "session")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// OIDCLink is a linked provider identity as its owner sees it.
type OIDCLink struct {
	ID      int64  `json:"id"`
	Issuer  string `json:"issuer"`
	Email   string `json:"email"`
	Created int64  `json:"created"`
}

func (a *App) handleOIDCLinks(w http.ResponseWriter, _ *http.Request, u *User) {
	rows, err := a.st.db.Query(`SELECT id,issuer,email,created FROM oidc_links WHERE user_id=? ORDER BY created`, u.ID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer rows.Close()
	out := []OIDCLink{}
	for rows.Next() {
		var l OIDCLink
		if err := rows.Scan(&l.ID, &l.Issuer, &l.Email, &l.Created); err != nil {
			jsonErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		out = append(out, l)
	}
	if rows.Err() != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, out)
}

func (a *App) handleOIDCUnlink(w http.ResponseWriter, r *http.Request, u *User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	res, err := a.st.db.Exec(`DELETE FROM oidc_links WHERE id=? AND user_id=?`, id, u.ID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}
