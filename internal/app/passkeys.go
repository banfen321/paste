package app

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkeys (WebAuthn) as a full sign-in: a discoverable credential with user verification required, so the
// authenticator itself checks a PIN or biometric and the passkey replaces password + TOTP. Offered only when
// PASTE_PUBLIC_URL is set (the relying party ID and the only accepted origin come from it). Registering one needs a
// browser session plus the authenticator code. Ceremony state lives server-side, single use, 5 minutes.

const (
	passkeyTTL    = 5 * time.Minute
	maxPasskeys   = 10
	passkeyBodyMx = 64 << 10
)

type passkeyRP struct {
	once sync.Once
	wa   *webauthn.WebAuthn
	err  error
}

func (a *App) passkeysEnabled() bool { return a.cfg.PublicURL != "" }

func (a *App) webAuthn() (*webauthn.WebAuthn, error) {
	a.pk.once.Do(func() {
		u, err := url.Parse(a.cfg.PublicURL)
		if err != nil || u.Hostname() == "" {
			a.pk.err = errors.New("PASTE_PUBLIC_URL is not a URL")
			return
		}
		a.pk.wa, a.pk.err = webauthn.New(&webauthn.Config{
			RPID: u.Hostname(), RPDisplayName: "paste", RPOrigins: []string{u.Scheme + "://" + u.Host},
		})
	})
	return a.pk.wa, a.pk.err
}

// waUser adapts a paste account to the library. The user handle is the numeric id: opaque, never a name.
type waUser struct {
	id    int64
	name  string
	creds []webauthn.Credential
}

func userHandle(id int64) []byte { return binary.BigEndian.AppendUint64(nil, uint64(id)) }

func (u *waUser) WebAuthnID() []byte                         { return userHandle(u.id) }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.name }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (a *App) loadWAUser(id int64, name string) (*waUser, error) {
	rows, err := a.st.db.Query(`SELECT cred FROM passkeys WHERE user_id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	u := &waUser{id: id, name: name}
	for rows.Next() {
		var raw string
		var c webauthn.Credential
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, err
		}
		u.creds = append(u.creds, c)
	}
	return u, rows.Err()
}

// putCeremony stores the library's session data and returns the opaque id the browser sends back.
func (a *App) putCeremony(uid int64, s *webauthn.SessionData) (string, error) {
	id, err := randomString(32)
	if err != nil {
		return "", err
	}
	data, _ := json.Marshal(s) // plain struct of strings, bytes and times: cannot fail
	now := a.cfg.Now()
	a.st.db.Exec(`DELETE FROM webauthn_sessions WHERE created<?`, now.Add(-passkeyTTL).Unix())
	_, err = a.st.db.Exec(`INSERT INTO webauthn_sessions(id_hash,user_id,data,created) VALUES(?,?,?,?)`, sha256hex(id), uid, string(data), now.Unix())
	return id, err
}

// takeCeremony removes and returns a ceremony started for uid (0 = sign-in); each one can be used once.
func (a *App) takeCeremony(id string, uid int64) (*webauthn.SessionData, error) {
	var owner, created int64
	var data string
	h := sha256hex(id)
	if err := a.st.db.QueryRow(`SELECT user_id,data,created FROM webauthn_sessions WHERE id_hash=?`, h).Scan(&owner, &data, &created); err != nil {
		return nil, errNotFound
	}
	if r, err := a.st.db.Exec(`DELETE FROM webauthn_sessions WHERE id_hash=?`, h); err != nil {
		return nil, err
	} else if n, _ := r.RowsAffected(); n != 1 {
		return nil, errNotFound
	}
	if owner != uid || a.cfg.Now().Unix() > created+int64(passkeyTTL.Seconds()) {
		return nil, errNotFound
	}
	var s webauthn.SessionData
	if err := json.Unmarshal([]byte(data), &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (a *App) passkeyOff(w http.ResponseWriter) bool {
	if !a.passkeysEnabled() {
		jsonErr(w, http.StatusNotFound, "passkeys are not configured")
		return true
	}
	return false
}

// POST /api/passkeys/register/begin {"code"}: options for navigator.credentials.create.
func (a *App) handlePasskeyRegBegin(w http.ResponseWriter, r *http.Request, u *User) {
	if a.passkeyOff(w) || a.stepUp(w, r, u) == nil {
		return
	}
	wa, err := a.webAuthn()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "passkeys are misconfigured")
		return
	}
	wu, err := a.loadWAUser(u.ID, u.Name)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(wu.creds) >= maxPasskeys {
		jsonErr(w, http.StatusBadRequest, "too many passkeys: remove one first")
		return
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(wu.creds))
	for _, c := range wu.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, sess, err := wa.BeginRegistration(wu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	id, err := a.putCeremony(u.ID, sess)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]any{"ceremony": id, "publicKey": opts.Response})
}

type passkeyFinish struct {
	Ceremony   string          `json:"ceremony"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"`
}

func decodeFinish(w http.ResponseWriter, r *http.Request) (*passkeyFinish, bool) {
	var in passkeyFinish
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, passkeyBodyMx)).Decode(&in); err != nil || len(in.Credential) == 0 {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return nil, false
	}
	return &in, true
}

// POST /api/passkeys/register/finish {"ceremony","name","credential"}
func (a *App) handlePasskeyRegFinish(w http.ResponseWriter, r *http.Request, u *User) {
	if a.passkeyOff(w) {
		return
	}
	in, ok := decodeFinish(w, r)
	if !ok {
		return
	}
	sess, err := a.takeCeremony(in.Ceremony, u.ID)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "this request expired, start again")
		return
	}
	wa, err1 := a.webAuthn()
	wu, err2 := a.loadWAUser(u.ID, u.Name)
	if err := errors.Join(err1, err2); err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "the browser sent an invalid passkey")
		return
	}
	cred, err := wa.CreateCredential(wu, *sess, parsed)
	if err != nil {
		a.log.Printf("passkey registration refused ip=%s", a.clientIP(r))
		jsonErr(w, http.StatusBadRequest, "the passkey was not accepted")
		return
	}
	data, _ := json.Marshal(cred)
	name := passkeyName(in.Name)
	_, err = a.st.db.Exec(`INSERT INTO passkeys(user_id,cred_id,cred,name,created) VALUES(?,?,?,?,?)`,
		u.ID, base64.RawURLEncoding.EncodeToString(cred.ID), string(data), name, a.cfg.Now().Unix())
	if isUnique(err) {
		jsonErr(w, http.StatusConflict, "this passkey is already registered")
		return
	}
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// passkeyName is the owner's label for a passkey: printable, at most 60 characters, "passkey" when empty.
func passkeyName(s string) string {
	s = cleanLabel(s)
	if r := []rune(s); len(r) > 60 {
		s = strings.TrimSpace(string(r[:60]))
	}
	if s == "" {
		return "passkey"
	}
	return s
}

// cleanLabel drops invalid UTF-8, control and bidi-control characters (no spoofed text direction in lists) and trims.
func cleanLabel(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "")))
}

// POST /api/passkeys/login/begin: options for navigator.credentials.get (no user name: discoverable credentials).
func (a *App) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if a.passkeyOff(w) {
		return
	}
	now, ip := a.cfg.Now(), a.clientIP(r)
	if a.pubMiss.blocked(ip, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	// Every unfinished ceremony counts as a miss, so one client cannot fill the table.
	a.pubMiss.fail(ip, now)
	wa, err := a.webAuthn()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "passkeys are misconfigured")
		return
	}
	opts, sess, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	id, err := a.putCeremony(0, sess)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]any{"ceremony": id, "publicKey": opts.Response})
}

// POST /api/passkeys/login/finish {"ceremony","credential"}: starts a session.
func (a *App) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if a.passkeyOff(w) {
		return
	}
	http.NewResponseController(w).SetReadDeadline(a.cfg.Now().Add(10 * time.Second))
	now, ip := a.cfg.Now(), a.clientIP(r)
	refuse := func() {
		a.pubMiss.fail(ip, now)
		a.log.Printf("passkey login failed ip=%s", ip)
		jsonErr(w, http.StatusUnauthorized, "passkey not accepted")
	}
	if a.pubMiss.blocked(ip, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	in, ok := decodeFinish(w, r)
	if !ok {
		return
	}
	sess, err := a.takeCeremony(in.Ceremony, 0)
	if err != nil {
		refuse()
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		refuse()
		return
	}
	wa, err := a.webAuthn()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "passkeys are misconfigured")
		return
	}
	var found *waUser
	_, cred, err := wa.ValidatePasskeyLogin(func(rawID, handle []byte) (webauthn.User, error) {
		var uid int64
		if err := a.st.db.QueryRow(`SELECT user_id FROM passkeys WHERE cred_id=?`, base64.RawURLEncoding.EncodeToString(rawID)).Scan(&uid); err != nil {
			return nil, errNotFound
		}
		if !bytes.Equal(handle, userHandle(uid)) {
			return nil, errNotFound // credential and user handle belong to different accounts
		}
		var name string
		if err := a.st.db.QueryRow(`SELECT name FROM users WHERE id=?`, uid).Scan(&name); err != nil {
			return nil, errNotFound
		}
		u, err := a.loadWAUser(uid, name)
		found = u
		return u, err
	}, *sess, parsed)
	if err != nil || found == nil || cred.Authenticator.CloneWarning {
		refuse()
		return
	}
	data, _ := json.Marshal(cred)
	if _, err := a.st.db.Exec(`UPDATE passkeys SET cred=?, last_used=? WHERE cred_id=? AND user_id=?`,
		string(data), now.Unix(), base64.RawURLEncoding.EncodeToString(cred.ID), found.id); err != nil || a.startSession(w, found.id, now) != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.pubMiss.reset(ip)
	jsonOK(w, map[string]string{"user": found.name})
}

// Passkey is a registered passkey as its owner sees it.
type Passkey struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"lastUsed"`
}

func (a *App) handlePasskeys(w http.ResponseWriter, _ *http.Request, u *User) {
	rows, err := a.st.db.Query(`SELECT id,name,created,last_used FROM passkeys WHERE user_id=? ORDER BY created`, u.ID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		var p Passkey
		if err := rows.Scan(&p.ID, &p.Name, &p.Created, &p.LastUsed); err != nil {
			jsonErr(w, http.StatusInternalServerError, "internal error")
			return
		}
		out = append(out, p)
	}
	if rows.Err() != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, out)
}

func (a *App) handlePasskeyDelete(w http.ResponseWriter, r *http.Request, u *User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	res, err := a.st.db.Exec(`DELETE FROM passkeys WHERE id=? AND user_id=?`, id, u.ID)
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
