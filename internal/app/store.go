package app

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass_hash TEXT NOT NULL,
  totp_sealed BLOB NOT NULL,
  totp_last INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS items(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  e2e INTEGER NOT NULL,
  burn INTEGER NOT NULL,
  reads INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  read_only INTEGER NOT NULL,
  created INTEGER NOT NULL,
  last_used INTEGER NOT NULL DEFAULT 0,
  UNIQUE(user_id, label)
);
CREATE INDEX IF NOT EXISTS items_user ON items(user_id, created);
`

// Item is the metadata of one stored clipboard entry.
type Item struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"` // text | file
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	E2E     bool   `json:"e2e"`
	Burn    bool   `json:"burn"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
}

// User is an account row.
type User struct {
	ID         int64
	Name       string
	PassHash   string
	TOTPSealed []byte
	TOTPLast   int64
	IsAdmin    bool
	ReadOnly   bool // set when authenticated by a read-only API token
}

var errNotFound = errors.New("not found")

type store struct{ db *sqlDB }

// openStore opens the SQLite database in dir.
func openStore(dir string) (*store, error) { return openStoreURL(dir, "") }

// openStoreURL keeps blobs in dir/blobs and the metadata in PostgreSQL when dbURL is set, else in dir/paste.db.
func openStoreURL(dir, dbURL string) (*store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return nil, err
	}
	if dbURL != "" {
		db, err := openPG(dbURL)
		if err != nil {
			return nil, err
		}
		return &store{db}, nil
	}
	// DELETE journal: the data dir is an NFS PVC, where WAL's shared memory does not work.
	dsn := "file:" + filepath.Join(dir, "paste.db") +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)&_pragma=foreign_keys(1)"
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	raw.SetMaxOpenConns(1)
	db := &sqlDB{DB: raw}
	if err := migrate(db, dir); err != nil {
		db.Close()
		return nil, err
	}
	return &store{db}, nil
}

// migrations are applied in order, each in its own transaction, and never edited once released:
// a schema change is a new entry. Entry 0 is the baseline (idempotent, so databases created before
// versioning, with user_version 0, simply adopt it).
var migrations = []string{schema, recoverySchema, sharesSchema, oidcSchema, passkeySchema, devicesSchema, adminSchema}

// devicesSchema (v6): signed device manifests (every version kept), pending pairing requests, and objects sent between
// users (docs/PROTOCOL.md 7a). Inbox blobs live next to item blobs under the same at-rest layer.
const devicesSchema = `
CREATE TABLE IF NOT EXISTS manifests(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  counter INTEGER NOT NULL,
  body BLOB NOT NULL,
  sig BLOB NOT NULL,
  created INTEGER NOT NULL,
  PRIMARY KEY(user_id, counter)
);
CREATE TABLE IF NOT EXISTS device_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id TEXT NOT NULL,
  kem_pk BLOB NOT NULL,
  sig_pk BLOB NOT NULL,
  label TEXT NOT NULL,
  created INTEGER NOT NULL,
  UNIQUE(user_id, key_id)
);
CREATE TABLE IF NOT EXISTS inbox(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sender TEXT NOT NULL,
  sender_key TEXT NOT NULL,
  size INTEGER NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS inbox_user ON inbox(user_id);
`

// passkeySchema (v5): WebAuthn credentials (the library's credential record as JSON) and ceremonies in progress.
const passkeySchema = `
CREATE TABLE IF NOT EXISTS passkeys(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cred_id TEXT NOT NULL UNIQUE,
  cred TEXT NOT NULL,
  name TEXT NOT NULL,
  created INTEGER NOT NULL,
  last_used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
CREATE TABLE IF NOT EXISTS webauthn_sessions(
  id_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL DEFAULT 0,
  data TEXT NOT NULL,
  created INTEGER NOT NULL
);
`

// oidcSchema (v4): accounts linked to an external OpenID Connect identity (bound by issuer + subject, never e-mail),
// and the one-time state of sign-ins in progress.
const oidcSchema = `
CREATE TABLE IF NOT EXISTS oidc_links(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  UNIQUE(issuer, subject)
);
CREATE TABLE IF NOT EXISTS oidc_states(
  state_hash TEXT PRIMARY KEY,
  binding_hash TEXT NOT NULL,
  nonce TEXT NOT NULL,
  verifier TEXT NOT NULL,
  user_id INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
`

// sharesSchema (v3): public links. A share points at an item holding an end-to-end encrypted link-mode envelope;
// the share id is separate from the item id and carries no key (the key lives only in the URL fragment).
const sharesSchema = `
CREATE TABLE IF NOT EXISTS shares(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item_id TEXT NOT NULL UNIQUE REFERENCES items(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  max_reads INTEGER NOT NULL DEFAULT 0,
  reads INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS shares_user ON shares(user_id);
`

// recoverySchema (v2): single-use account recovery codes, stored only as keyed hashes (docs/PROTOCOL.md section 8).
const recoverySchema = `
CREATE TABLE IF NOT EXISTS recovery_codes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  hash TEXT NOT NULL,
  used_at INTEGER NOT NULL DEFAULT 0,
  UNIQUE(user_id, hash)
);
`

func migrate(db *sqlDB, dir string) error {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("database schema v%d is newer than this binary (v%d); refusing to start", v, len(migrations))
	}
	if v >= 1 && v < len(migrations) {
		// A database that already holds data is about to change shape: keep a restorable copy (rollback = restore it).
		if err := backupBefore(db, dir, len(migrations)); err != nil {
			return fmt.Errorf("backup before schema v%d: %w", len(migrations), err)
		}
	}
	for i := v; i < len(migrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// backupBefore writes <dir>/backup-pre-v<N>.db with VACUUM INTO (a consistent copy). An existing copy is kept:
// the first one is the state before the upgrade.
func backupBefore(db *sqlDB, dir string, version int) error {
	path := filepath.Join(dir, fmt.Sprintf("backup-pre-v%d.db", version))
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if _, err := db.Exec(`VACUUM INTO '` + strings.ReplaceAll(path, `'`, `''`) + `'`); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func (s *store) userByName(name string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow(`SELECT id,name,pass_hash,totp_sealed,totp_last,EXISTS(SELECT 1 FROM admins a WHERE a.user_id=users.id) FROM users WHERE name=?`, name).
		Scan(&u.ID, &u.Name, &u.PassHash, &u.TOTPSealed, &u.TOTPLast, &u.IsAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	return u, err
}

// claimTOTP atomically advances the last used TOTP step; false means replay.
func (s *store) claimTOTP(uid, step int64) (bool, error) {
	r, err := s.db.Exec(`UPDATE users SET totp_last=? WHERE id=? AND totp_last<?`, step, uid, step)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n == 1, nil
}

func (s *store) createSession(uid int64, token string, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO sessions(token_hash,user_id,created,last_seen) VALUES(?,?,?,?)`,
		hashToken(token), uid, now.Unix(), now.Unix())
	return err
}

// sessionUser resolves a token to a user, enforcing absolute and idle lifetimes.
func (s *store) sessionUser(token string, now time.Time, ttl, idle time.Duration) (*User, error) {
	h := hashToken(token)
	var created, seen int64
	u := &User{}
	err := s.db.QueryRow(`SELECT u.id,u.name,EXISTS(SELECT 1 FROM admins a WHERE a.user_id=u.id),s.created,s.last_seen FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`, h).
		Scan(&u.ID, &u.Name, &u.IsAdmin, &created, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	if now.Unix() > created+int64(ttl.Seconds()) || now.Unix() > seen+int64(idle.Seconds()) {
		s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, h)
		return nil, errNotFound
	}
	if now.Unix()-seen > 3600 {
		s.db.Exec(`UPDATE sessions SET last_seen=? WHERE token_hash=?`, now.Unix(), h)
	}
	return u, nil
}

func (s *store) deleteSession(token string) {
	s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, hashToken(token))
}

func (s *store) usedBytes(uid int64) (int64, error) {
	var n sql.NullInt64
	err := s.db.QueryRow(`SELECT CAST(SUM(size) AS BIGINT) FROM (SELECT size FROM items WHERE user_id=? UNION ALL SELECT size FROM inbox WHERE user_id=?) t`, uid, uid).Scan(&n)
	return n.Int64, err
}

func (s *store) insertItem(uid int64, it Item) error {
	_, err := s.db.Exec(`INSERT INTO items(id,user_id,kind,name,size,e2e,burn,created,expires) VALUES(?,?,?,?,?,?,?,?,?)`,
		it.ID, uid, it.Kind, it.Name, it.Size, b2i(it.E2E), b2i(it.Burn), it.Created, it.Expires)
	return err
}

func (s *store) listItems(uid int64, now time.Time) ([]Item, error) {
	rows, err := s.db.Query(`SELECT id,kind,name,size,e2e,burn,created,expires FROM items WHERE user_id=? AND expires>? AND id NOT IN (SELECT item_id FROM shares) ORDER BY created DESC`, uid, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		var it Item
		var e2e, burn int
		if err := rows.Scan(&it.ID, &it.Kind, &it.Name, &it.Size, &e2e, &burn, &it.Created, &it.Expires); err != nil {
			return nil, err
		}
		it.E2E, it.Burn = e2e == 1, burn == 1
		out = append(out, it)
	}
	return out, rows.Err()
}

// claimRead returns the item if it may be read now. A burn-after-read item can be
// claimed exactly once; the UPDATE is the atomic gate against concurrent readers.
func (s *store) claimRead(uid int64, id string, now time.Time) (*Item, error) {
	r, err := s.db.Exec(`UPDATE items SET reads=reads+1 WHERE id=? AND user_id=? AND expires>? AND (burn=0 OR reads=0)`, id, uid, now.Unix())
	if err != nil {
		return nil, err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return nil, errNotFound
	}
	var it Item
	var e2e, burn int
	err = s.db.QueryRow(`SELECT id,kind,name,size,e2e,burn,created,expires FROM items WHERE id=?`, id).
		Scan(&it.ID, &it.Kind, &it.Name, &it.Size, &e2e, &burn, &it.Created, &it.Expires)
	it.E2E, it.Burn = e2e == 1, burn == 1
	return &it, err
}

// releaseRead undoes claimRead for a burn item whose body was not delivered.
func (s *store) releaseRead(uid int64, id string) {
	s.db.Exec(`UPDATE items SET reads=0 WHERE id=? AND user_id=? AND burn=1 AND reads>0`, id, uid)
}

func (s *store) deleteItem(uid int64, id string) (bool, error) {
	r, err := s.db.Exec(`DELETE FROM items WHERE id=? AND user_id=?`, id, uid)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n == 1, nil
}

// expired removes expired rows and returns their ids so the caller can delete blobs.
func (s *store) expired(now time.Time) ([]string, error) {
	rows, err := s.db.Query(`SELECT id FROM items WHERE expires<=? UNION ALL SELECT id FROM inbox WHERE expires<=?`, now.Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`DELETE FROM items WHERE expires<=?`, now.Unix()); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`DELETE FROM inbox WHERE expires<=?`, now.Unix()); err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *store) itemExists(id string) bool {
	var x int
	return s.db.QueryRow(`SELECT 1 FROM items WHERE id=? UNION ALL SELECT 1 FROM inbox WHERE id=?`, id, id).Scan(&x) == nil
}

func (s *store) purgeSessions(now time.Time, ttl, idle time.Duration) {
	s.db.Exec(`DELETE FROM sessions WHERE created<? OR last_seen<?`,
		now.Add(-ttl).Unix(), now.Add(-idle).Unix())
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// APIToken is the metadata of a bearer token; only its hash is stored.
type APIToken struct {
	Label    string `json:"label"`
	ReadOnly bool   `json:"readOnly"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"lastUsed"`
}

func (s *store) insertToken(uid int64, token, label string, ro bool, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO api_tokens(token_hash,user_id,label,read_only,created) VALUES(?,?,?,?,?)`,
		hashToken(token), uid, label, b2i(ro), now.Unix())
	return err
}

// tokenUser resolves a bearer token to its user. last_used is refreshed at most hourly.
func (s *store) tokenUser(token string, now time.Time) (*User, error) {
	h := hashToken(token)
	u := &User{}
	var ro int
	var used int64
	err := s.db.QueryRow(`SELECT u.id,u.name,t.read_only,t.last_used FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=?`, h).
		Scan(&u.ID, &u.Name, &ro, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	u.ReadOnly = ro == 1
	if now.Unix()-used > 3600 {
		s.db.Exec(`UPDATE api_tokens SET last_used=? WHERE token_hash=?`, now.Unix(), h)
	}
	return u, nil
}

func (s *store) listTokens(uid int64) ([]APIToken, error) {
	rows, err := s.db.Query(`SELECT label,read_only,created,last_used FROM api_tokens WHERE user_id=? ORDER BY created`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		var ro int
		if err := rows.Scan(&t.Label, &ro, &t.Created, &t.LastUsed); err != nil {
			return nil, err
		}
		t.ReadOnly = ro == 1
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *store) deleteToken(uid int64, label string) (bool, error) {
	r, err := s.db.Exec(`DELETE FROM api_tokens WHERE user_id=? AND label=?`, uid, label)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n == 1, nil
}

// getItem returns an unexpired item of the user without consuming a read.
func (s *store) getItem(uid int64, id string, now time.Time) (*Item, error) {
	var it Item
	var e2e, burn int
	err := s.db.QueryRow(`SELECT id,kind,name,size,e2e,burn,created,expires FROM items WHERE id=? AND user_id=? AND expires>?`, id, uid, now.Unix()).
		Scan(&it.ID, &it.Kind, &it.Name, &it.Size, &e2e, &burn, &it.Created, &it.Expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	it.E2E, it.Burn = e2e == 1, burn == 1
	return &it, err
}

// Session is the metadata of a browser login. ID is a prefix of the token hash: enough to address it,
// useless for authenticating.
type Session struct {
	ID       string `json:"id"`
	Created  int64  `json:"created"`
	LastSeen int64  `json:"lastSeen"`
	Current  bool   `json:"current"`
}

const sessionIDLen = 16

// sessionCreated returns when the session with this token was created.
func (s *store) sessionCreated(token string) (int64, bool) {
	var c int64
	if err := s.db.QueryRow(`SELECT created FROM sessions WHERE token_hash=?`, hashToken(token)).Scan(&c); err != nil {
		return 0, false
	}
	return c, true
}

func (s *store) listSessions(uid int64, curHash string, now time.Time, ttl, idle time.Duration) ([]Session, error) {
	rows, err := s.db.Query(`SELECT token_hash,created,last_seen FROM sessions WHERE user_id=? AND created>? AND last_seen>? ORDER BY last_seen DESC`,
		uid, now.Add(-ttl).Unix(), now.Add(-idle).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		var h string
		var x Session
		if err := rows.Scan(&h, &x.Created, &x.LastSeen); err != nil {
			return nil, err
		}
		x.ID, x.Current = h[:sessionIDLen], h == curHash
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *store) deleteSessionByID(uid int64, id string) (bool, error) {
	if len(id) != sessionIDLen {
		return false, nil
	}
	r, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=? AND substr(token_hash,1,?)=?`, uid, sessionIDLen, id)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n >= 1, nil
}

func (s *store) deleteOtherSessions(uid int64, curHash string) (int64, error) {
	r, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=? AND token_hash<>?`, uid, curHash)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// setPassword replaces the Argon2id hash of a user.
func (s *store) setPassword(uid int64, hash string) error {
	_, err := s.db.Exec(`UPDATE users SET pass_hash=? WHERE id=?`, hash, uid)
	return err
}

// replaceRecoveryCodes swaps the whole set atomically: generating new codes invalidates the old ones.
func (s *store) replaceRecoveryCodes(uid int64, hashes []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id=?`, uid); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(`INSERT INTO recovery_codes(user_id,hash) VALUES(?,?)`, uid, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *store) hasUnusedRecoveryCode(uid int64, hash string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM recovery_codes WHERE user_id=? AND hash=? AND used_at=0`, uid, hash).Scan(&n)
	return n == 1, err
}

func (s *store) recoveryRemaining(uid int64) int {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM recovery_codes WHERE user_id=? AND used_at=0`, uid).Scan(&n)
	return n
}

// recoverAccount consumes the given codes, sets the new password hash and revokes every session and API token,
// all in one transaction. ok is false (and nothing changes) if any code was already used.
func (s *store) recoverAccount(uid int64, hashes []string, passHash string, now time.Time) (left int, ok bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	for _, h := range hashes {
		res, err := tx.Exec(`UPDATE recovery_codes SET used_at=? WHERE user_id=? AND hash=? AND used_at=0`, now.Unix(), uid, h)
		if err != nil {
			return 0, false, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return 0, false, nil
		}
	}
	for _, q := range []string{`UPDATE users SET pass_hash=? WHERE id=?`, `DELETE FROM sessions WHERE user_id=?`, `DELETE FROM api_tokens WHERE user_id=?`} {
		args := []any{uid}
		if strings.HasPrefix(q, "UPDATE") {
			args = []any{passHash, uid}
		}
		if _, err := tx.Exec(q, args...); err != nil {
			return 0, false, err
		}
	}
	if err := tx.QueryRow(`SELECT count(*) FROM recovery_codes WHERE user_id=? AND used_at=0`, uid).Scan(&left); err != nil {
		return 0, false, err
	}
	return left, true, tx.Commit()
}

// Share is a public link as its owner sees it.
type Share struct {
	ID       string `json:"id"`
	ItemID   string `json:"item"`
	Created  int64  `json:"created"`
	Expires  int64  `json:"expires"`
	MaxReads int    `json:"maxReads"` // 0: unlimited
	Reads    int    `json:"reads"`
}

func (s *store) insertShare(uid int64, sh Share) error {
	_, err := s.db.Exec(`INSERT INTO shares(id,user_id,item_id,created,max_reads) VALUES(?,?,?,?,?)`,
		sh.ID, uid, sh.ItemID, sh.Created, sh.MaxReads)
	return err
}

func (s *store) listShares(uid int64, now time.Time) ([]Share, error) {
	rows, err := s.db.Query(`SELECT s.id,s.item_id,s.created,i.expires,s.max_reads,s.reads FROM shares s
		JOIN items i ON i.id=s.item_id WHERE s.user_id=? AND i.expires>? ORDER BY s.created DESC`, uid, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Share{}
	for rows.Next() {
		var sh Share
		if err := rows.Scan(&sh.ID, &sh.ItemID, &sh.Created, &sh.Expires, &sh.MaxReads, &sh.Reads); err != nil {
			return nil, err
		}
		out = append(out, sh)
	}
	return out, rows.Err()
}

// shareItem returns the item behind a share the user owns.
func (s *store) shareItem(uid int64, id string) (string, error) {
	var item string
	err := s.db.QueryRow(`SELECT item_id FROM shares WHERE id=? AND user_id=?`, id, uid).Scan(&item)
	if err != nil {
		return "", errNotFound
	}
	return item, nil
}

// claimShare takes one read of a public link. The UPDATE is the atomic gate: it fails for unknown, expired,
// exhausted or deleted links alike, so callers cannot tell those cases apart.
func (s *store) claimShare(id string, now time.Time) (owner int64, item string, size int64, reads, max int, err error) {
	r, err := s.db.Exec(`UPDATE shares SET reads=reads+1 WHERE id=? AND (max_reads=0 OR reads<max_reads)
		AND item_id IN (SELECT id FROM items WHERE expires>?)`, id, now.Unix())
	if err != nil {
		return 0, "", 0, 0, 0, err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return 0, "", 0, 0, 0, errNotFound
	}
	err = s.db.QueryRow(`SELECT s.user_id,s.item_id,i.size,s.reads,s.max_reads FROM shares s JOIN items i ON i.id=s.item_id WHERE s.id=?`, id).
		Scan(&owner, &item, &size, &reads, &max)
	return
}

// releaseShare gives back a read whose body did not reach the client.
func (s *store) releaseShare(id string) {
	s.db.Exec(`UPDATE shares SET reads=reads-1 WHERE id=? AND reads>0`, id)
}
