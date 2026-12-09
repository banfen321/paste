package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/banfen321/paste/internal/blob"
	"github.com/banfen321/paste/internal/policy"
	"github.com/banfen321/paste/internal/totp"
)

// adminSchema (v7): the set of administrators and invitations. Accounts are created only by an admin, who hands out a one-time
// invitation link; the invited person chooses a password and enrolls an authenticator themselves, so the admin never
// learns either. An invitation holds the half-made account (password hash, sealed TOTP secret) until it is finished.
const adminSchema = `
CREATE TABLE IF NOT EXISTS admins(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS invites(
  token_hash TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  pass_hash TEXT NOT NULL DEFAULT '',
  totp_sealed BLOB
);
`

const inviteTTL = 48 * time.Hour

// SetAdmin (CLI: `paste admin <user> [off]`) grants or removes the admin flag. The last admin cannot be removed.
func (a *App) SetAdmin(name string, on bool) error {
	u, err := a.st.userByName(strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return errors.New("no such user")
	}
	if !on {
		var n int
		if err := a.st.db.QueryRow(`SELECT count(*) FROM admins WHERE user_id<>?`, u.ID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return errors.New("this is the last admin; make another user an admin first")
		}
		_, err = a.st.db.Exec(`DELETE FROM admins WHERE user_id=?`, u.ID)
		return err
	}
	_, err = a.st.db.Exec(`INSERT INTO admins(user_id) VALUES(?) ON CONFLICT DO NOTHING`, u.ID)
	return err
}

// adminOnly wraps a handler so only an admin session reaches it (the route is also session-only: no API tokens).
func adminOnly(h ctxHandler) ctxHandler {
	return func(w http.ResponseWriter, r *http.Request, u *User) {
		if !u.IsAdmin {
			jsonErr(w, http.StatusForbidden, "admin only")
			return
		}
		h(w, r, u)
	}
}

type inviteInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
}
type userInfo struct {
	Name    string `json:"name"`
	Created int64  `json:"created"`
	Admin   bool   `json:"admin"`
}

func (a *App) handleAdminOverview(w http.ResponseWriter, _ *http.Request, _ *User) {
	now := a.cfg.Now().Unix()
	users, invites := []userInfo{}, []inviteInfo{}
	rows, err := a.st.db.Query(`SELECT name,created,EXISTS(SELECT 1 FROM admins a WHERE a.user_id=users.id) FROM users ORDER BY id`)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	for rows.Next() {
		var x userInfo
		if rows.Scan(&x.Name, &x.Created, &x.Admin) == nil {
			users = append(users, x)
		}
	}
	rows.Close()
	rows, err = a.st.db.Query(`SELECT token_hash,name,created,expires FROM invites WHERE expires>? ORDER BY created`, now)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	for rows.Next() {
		var x inviteInfo
		if rows.Scan(&x.ID, &x.Name, &x.Created, &x.Expires) == nil {
			x.ID = x.ID[:sessionIDLen]
			invites = append(invites, x)
		}
	}
	rows.Close()
	jsonOK(w, map[string]any{"users": users, "invites": invites})
}

// handleInviteCreate makes a one-time invitation for a new user name. It needs a fresh authenticator code, like every
// action that can add a way into the system. The token is returned once; only its hash is stored.
func (a *App) handleInviteCreate(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Name string `json:"name"`
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	name := strings.ToLower(strings.TrimSpace(in.Name))
	if !nameRe.MatchString(name) {
		jsonErr(w, http.StatusBadRequest, "name must be 2-32 chars of a-z 0-9 . _ -")
		return
	}
	if !a.stepUpCode(w, r, u, in.Code) {
		return
	}
	if _, err := a.st.userByName(name); err == nil {
		jsonErr(w, http.StatusConflict, "user already exists")
		return
	}
	tok, err := randomString(24)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	now := a.cfg.Now()
	a.st.db.Exec(`DELETE FROM invites WHERE name=?`, name) // a new invitation replaces an older one for the same name
	if _, err := a.st.db.Exec(`INSERT INTO invites(token_hash,name,created,expires) VALUES(?,?,?,?)`,
		hashToken(tok), name, now.Unix(), now.Add(inviteTTL).Unix()); err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.log.Printf("invitation created for a new user by an admin")
	jsonOK(w, map[string]any{"name": name, "token": tok, "expires": now.Add(inviteTTL).Unix()})
}

func (a *App) handleInviteDelete(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.PathValue("id")
	if len(id) != sessionIDLen {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	res, err := a.st.db.Exec(`DELETE FROM invites WHERE substr(token_hash,1,?)=?`, sessionIDLen, id)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		jsonErr(w, http.StatusNotFound, "not found")
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

// inviteByToken finds a live invitation. Attempts are counted per client address so a token cannot be guessed.
func (a *App) inviteByToken(w http.ResponseWriter, r *http.Request, tok string) (name, passHash string, sealed []byte, ok bool) {
	now, ip := a.cfg.Now(), a.clientIP(r)
	if a.cfg.IPLoginLimit > 0 && a.byIP.blocked(ip, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	err := a.st.db.QueryRow(`SELECT name,pass_hash,totp_sealed FROM invites WHERE token_hash=? AND expires>?`, hashToken(tok), now.Unix()).
		Scan(&name, &passHash, &sealed)
	if err != nil {
		a.byIP.fail(ip, now)
		jsonErr(w, http.StatusNotFound, "this invitation is invalid or has expired")
		return "", "", nil, false
	}
	return name, passHash, sealed, true
}

// handleInviteStart: the invited person chooses a password; the server makes the authenticator secret and shows it
// once. Nothing becomes an account until handleInviteFinish proves the authenticator works.
func (a *App) handleInviteStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	name, _, _, ok := a.inviteByToken(w, r, in.Token)
	if !ok {
		return
	}
	if err := policy.Check(in.Password, name); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.acquireHash(r.Context()) {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again")
		return
	}
	hash, err := hashPassword(in.Password)
	<-a.hashSem
	secret, err2 := totp.NewSecret()
	if err != nil || err2 != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	sealed, err := blob.Seal(a.cfg.MasterKey, "totp:"+name, []byte(secret))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if _, err := a.st.db.Exec(`UPDATE invites SET pass_hash=?,totp_sealed=? WHERE token_hash=?`, hash, sealed, hashToken(in.Token)); err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]string{"name": name, "uri": totp.URI("paste", name, secret), "secret": secret})
}

// handleInviteFinish creates the account once the invited person enters a valid authenticator code, and returns the
// recovery codes (shown once). The invitation is consumed in the same transaction.
func (a *App) handleInviteFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
		Code  string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	name, passHash, sealed, ok := a.inviteByToken(w, r, in.Token)
	if !ok {
		return
	}
	now, ip := a.cfg.Now(), a.clientIP(r)
	if passHash == "" || len(sealed) == 0 {
		jsonErr(w, http.StatusConflict, "choose a password first")
		return
	}
	secret, _, err := blob.OpenAny(a.keyring(), "totp:"+name, sealed)
	step, good := int64(0), false
	if err == nil {
		step, good = totp.Verify(string(secret), in.Code, now)
	}
	if !good {
		a.byIP.fail(ip, now)
		jsonErr(w, http.StatusForbidden, "wrong authenticator code")
		return
	}
	tx, err := a.st.db.Begin()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM invites WHERE token_hash=?`, hashToken(in.Token))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		jsonErr(w, http.StatusConflict, "this invitation was already used")
		return
	}
	if _, err := tx.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,totp_last,created) VALUES(?,?,?,?,?)`,
		name, passHash, sealed, step, now.Unix()); err != nil {
		if isUnique(err) {
			jsonErr(w, http.StatusConflict, "user already exists")
			return
		}
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := tx.Commit(); err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	codes, err := a.NewRecoveryCodes(name)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.log.Printf("invited user joined")
	jsonOK(w, map[string]any{"name": name, "codes": codes})
}
