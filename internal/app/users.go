package app

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/banfen321/paste/internal/blob"
	"github.com/banfen321/paste/internal/policy"
	"github.com/banfen321/paste/internal/totp"
)

const (
	argonMem  = 32 * 1024 // KiB
	argonTime = 3
	argonPar  = 2
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := argon2.IDKey([]byte(policy.Normalize(pw)), salt, argonTime, argonMem, argonPar, 32)
	return fmt.Sprintf("argon2id$%d$%d$%d$%s$%s", argonMem, argonTime, argonPar,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(h)), nil
}

func checkPassword(pw, enc string) bool {
	var m, t uint32
	var p uint8
	var saltS, hashS string
	parts := strings.Split(enc, "$")
	if len(parts) != 6 || parts[0] != "argon2id" {
		return false
	}
	if _, err := fmt.Sscanf(strings.Join(parts[1:4], " "), "%d %d %d", &m, &t, &p); err != nil {
		return false
	}
	saltS, hashS = parts[4], parts[5]
	salt, err1 := base64.RawStdEncoding.DecodeString(saltS)
	want, err2 := base64.RawStdEncoding.DecodeString(hashS)
	if err1 != nil || err2 != nil || len(want) == 0 || m > 256*1024 || t > 10 || p == 0 {
		return false
	}
	got := argon2.IDKey([]byte(policy.Normalize(pw)), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash burns the same CPU for unknown users so login timing does not reveal accounts.
var dummyHash, _ = hashPassword("x")

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// AddUser creates an account with a generated password and TOTP secret.
// It returns the password and the otpauth URI; neither is stored in plaintext.
func (a *App) AddUser(name string) (password, otpURI string, err error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRe.MatchString(name) {
		return "", "", errors.New("name must be 2-32 chars of a-z 0-9 . _ -")
	}
	password, err = randomString(18)
	if err != nil {
		return "", "", err
	}
	if err = a.createUser(name, password, &otpURI); err != nil {
		return "", "", err
	}
	return password, otpURI, nil
}

func (a *App) createUser(name, password string, uri *string) error {
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return err
	}
	sealed, err := blob.Seal(a.cfg.MasterKey, "totp:"+name, []byte(secret))
	if err != nil {
		return err
	}
	_, err = a.st.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES(?,?,?,?)`,
		name, hash, sealed, a.cfg.Now().Unix())
	if err != nil {
		if isUnique(err) {
			return errors.New("user already exists")
		}
		return err
	}
	// the first account of a fresh server is its administrator
	if _, err := a.st.db.Exec(`INSERT INTO admins(user_id) SELECT id FROM users WHERE name=? AND (SELECT count(*) FROM users)=1`, name); err != nil {
		return err
	}
	*uri = totp.URI("paste", name, secret)
	return nil
}

// ResetUser issues a new password and a new TOTP secret and drops all sessions.
func (a *App) ResetUser(name string) (password, otpURI string, err error) {
	name = strings.ToLower(strings.TrimSpace(name))
	u, err := a.st.userByName(name)
	if err != nil {
		return "", "", errors.New("no such user")
	}
	password, err = randomString(18)
	if err != nil {
		return "", "", err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return "", "", err
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return "", "", err
	}
	sealed, err := blob.Seal(a.cfg.MasterKey, "totp:"+u.Name, []byte(secret))
	if err != nil {
		return "", "", err
	}
	if _, err = a.st.db.Exec(`UPDATE users SET pass_hash=?,totp_sealed=?,totp_last=0 WHERE id=?`, hash, sealed, u.ID); err != nil {
		return "", "", err
	}
	_, err = a.st.db.Exec(`DELETE FROM sessions WHERE user_id=?`, u.ID)
	return password, totp.URI("paste", u.Name, secret), err
}

var labelRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)

// tokenPrefix marks API tokens so they are recognisable in leak scanners.
const tokenPrefix = "pst_"

// maxTokens bounds the tokens per user (they are listed and revocable one by one).
const maxTokens = 20

// AddToken issues a bearer token for the REST API and /mcp. The token is returned once; only its hash is kept.
func (a *App) AddToken(user, label string, readOnly bool) (string, error) {
	u, err := a.st.userByName(strings.ToLower(strings.TrimSpace(user)))
	if err != nil {
		return "", errors.New("no such user")
	}
	if !labelRe.MatchString(label) {
		return "", badRequest("label must be 1-32 chars of a-z A-Z 0-9 . _ -")
	}
	if ts, err := a.st.listTokens(u.ID); err != nil {
		return "", err
	} else if len(ts) >= maxTokens {
		return "", badRequest("too many tokens; revoke one first")
	}
	r, err := randomString(32)
	if err != nil {
		return "", err
	}
	tok := tokenPrefix + r
	if err := a.st.insertToken(u.ID, tok, label, readOnly, a.cfg.Now()); err != nil {
		if isUnique(err) {
			return "", badRequest("label already used by this user")
		}
		return "", err
	}
	return tok, nil
}

// ListTokens returns the token metadata of a user.
func (a *App) ListTokens(user string) ([]APIToken, error) {
	u, err := a.st.userByName(strings.ToLower(strings.TrimSpace(user)))
	if err != nil {
		return nil, errors.New("no such user")
	}
	return a.st.listTokens(u.ID)
}

// DeleteToken revokes a token by label.
func (a *App) DeleteToken(user, label string) error {
	u, err := a.st.userByName(strings.ToLower(strings.TrimSpace(user)))
	if err != nil {
		return errors.New("no such user")
	}
	if ok, err := a.st.deleteToken(u.ID, label); err != nil || !ok {
		if err == nil {
			err = errors.New("no such token")
		}
		return err
	}
	return nil
}

// DeleteUser removes the account, its sessions and items (rows; blobs are swept by the janitor).
func (a *App) DeleteUser(name string) error {
	r, err := a.st.db.Exec(`DELETE FROM users WHERE name=?`, strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return errors.New("no such user")
	}
	return nil
}

// ListUsers returns account names.
func (a *App) ListUsers() ([]string, error) {
	rows, err := a.st.db.Query(`SELECT name FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
