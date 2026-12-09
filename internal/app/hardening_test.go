package app

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStepUpTOTPRequiredForTokenCreation(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	post := func(body string) int {
		r, _ := c.do("POST", "/api/tokens", strings.NewReader(body), nil)
		return r.StatusCode
	}
	// a valid session alone is not enough
	for name, body := range map[string]string{"no code": `{"label":"a1"}`, "wrong code": `{"label":"a1","code":"000000"}`, "empty code": `{"label":"a1","code":""}`} {
		if got := post(body); got != 403 {
			t.Errorf("%s = %d, want 403", name, got)
		}
	}
	if ts, _ := e.a.ListTokens("alice"); len(ts) != 0 {
		t.Fatalf("token created without step-up: %+v", ts)
	}
	// the code used at login cannot be replayed for step-up
	cr := e.creds["alice"]
	replay, _ := totpCode(cr[1], e.cfg.Now())
	if got := post(`{"label":"a1","code":"` + replay + `"}`); got != 403 {
		t.Errorf("replayed login code = %d, want 403", got)
	}
	// a fresh code works once, then is burnt
	body := e.stepBody("alice", "a1", false)
	if got := post(body); got != 200 {
		t.Fatalf("fresh code = %d", got)
	}
	if got := post(strings.Replace(body, `"a1"`, `"a2"`, 1)); got != 403 {
		t.Errorf("reused code = %d, want 403", got)
	}
}

func TestStepUpFailuresLockStepUpNotLogin(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	for i := 0; i < 10; i++ {
		if r, _ := c.do("POST", "/api/tokens", strings.NewReader(`{"label":"x1","code":"111111"}`), nil); r.StatusCode != 403 {
			t.Fatalf("attempt %d = %d", i, r.StatusCode)
		}
	}
	// brute force is cut off, even with a valid code
	if r, _ := c.do("POST", "/api/tokens", strings.NewReader(e.stepBody("alice", "x1", false)), nil); r.StatusCode != 429 {
		t.Errorf("after 10 failures = %d, want 429", r.StatusCode)
	}
	// but the owner can still log in (different limiter key)
	c2 := &client{e: e}
	c2.loginOK("alice")
}

func TestSessionsListAndRevoke(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	e.addUser("bob")
	a1, a2, b := &client{e: e}, &client{e: e}, &client{e: e}
	a1.loginOK("alice")
	a2.loginOK("alice")
	b.loginOK("bob")

	type sess struct {
		ID                string
		Created, LastSeen int64
		Current           bool
	}
	list := func(c *client) []sess {
		r, body := c.do("GET", "/api/sessions", nil, nil)
		if r.StatusCode != 200 {
			t.Fatalf("list %d %s", r.StatusCode, body)
		}
		var out []sess
		json.Unmarshal(body, &out)
		return out
	}
	l := list(a1)
	if len(l) != 2 {
		t.Fatalf("alice sessions: %+v", l)
	}
	var cur, other sess
	for _, x := range l {
		if x.Current {
			cur = x
		} else {
			other = x
		}
		if len(x.ID) != sessionIDLen {
			t.Errorf("id %q", x.ID)
		}
	}
	if cur.ID == "" || other.ID == "" || cur.ID == other.ID {
		t.Fatalf("current/other: %+v", l)
	}
	// the id is not the credential: it must not authenticate
	if r, _ := (&client{e: e, jar: nil}).do("GET", "/api/items", nil, map[string]string{"Cookie": "paste=" + other.ID}); r.StatusCode != 401 {
		t.Errorf("session id used as cookie = %d", r.StatusCode)
	}
	// bob cannot see or revoke alice's sessions
	if bl := list(b); len(bl) != 1 {
		t.Errorf("bob sees %+v", bl)
	}
	if r, _ := b.do("DELETE", "/api/sessions/"+other.ID, nil, nil); r.StatusCode != 404 {
		t.Errorf("foreign revoke = %d", r.StatusCode)
	}
	for _, bad := range []string{"short", strings.Repeat("z", sessionIDLen), "%25"} {
		if r, _ := a1.do("DELETE", "/api/sessions/"+bad, nil, nil); r.StatusCode != 404 {
			t.Errorf("revoke %q = %d", bad, r.StatusCode)
		}
	}
	// revoke the other one: it is logged out, this one stays
	if r, _ := a1.do("DELETE", "/api/sessions/"+other.ID, nil, nil); r.StatusCode != 200 {
		t.Fatalf("revoke = %d", r.StatusCode)
	}
	if r, _ := a2.do("GET", "/api/items", nil, nil); r.StatusCode != 401 {
		t.Errorf("revoked session still works: %d", r.StatusCode)
	}
	if r, _ := a1.do("GET", "/api/items", nil, nil); r.StatusCode != 200 {
		t.Errorf("current session broken: %d", r.StatusCode)
	}
	// revoke-others
	a3 := &client{e: e}
	a3.loginOK("alice")
	r, body := a1.do("POST", "/api/sessions/revoke-others", nil, nil)
	if r.StatusCode != 200 || !strings.Contains(string(body), `"revoked":1`) {
		t.Errorf("revoke-others: %d %s", r.StatusCode, body)
	}
	if r, _ := a3.do("GET", "/api/items", nil, nil); r.StatusCode != 401 {
		t.Errorf("other session survived revoke-others: %d", r.StatusCode)
	}
	if r, _ := b.do("GET", "/api/items", nil, nil); r.StatusCode != 200 {
		t.Errorf("bob was logged out by alice's revoke-others")
	}
	// tokens cannot touch sessions; anonymous gets 401
	tok := e.token("alice", "t", false)
	for _, tc := range [][2]string{{"GET", "/api/sessions"}, {"POST", "/api/sessions/revoke-others"}, {"DELETE", "/api/sessions/" + cur.ID}} {
		if r, _ := e.bearer(tok, tc[0], tc[1], "", nil); r.StatusCode != 403 {
			t.Errorf("token %s %s = %d, want 403", tc[0], tc[1], r.StatusCode)
		}
	}
	if r, _ := (&client{e: e}).do("GET", "/api/sessions", nil, nil); r.StatusCode != 401 {
		t.Errorf("anon = %d", r.StatusCode)
	}
	// expired sessions are not listed
	e.advance(e.a.cfg.SessionIdle + time.Hour)
	if ss := e.a.listSessionsForTest(t, "alice"); len(ss) != 0 {
		t.Errorf("expired sessions listed: %+v now=%d idle=%v", ss, e.cfg.Now().Unix(), e.a.cfg.SessionIdle)
	}
}

func (a *App) listSessionsForTest(t *testing.T, user string) []Session {
	u, err := a.st.userByName(user)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := a.st.listSessions(u.ID, "", a.cfg.Now(), a.cfg.SessionTTL, a.cfg.SessionIdle)
	if err != nil {
		t.Fatal(err)
	}
	return ss
}

func TestUploadConcurrencyCapPerUser(t *testing.T) {
	s := newSlots(2)
	for i := 0; i < 2; i++ {
		if !s.acquire(1) {
			t.Fatalf("acquire #%d refused below the cap", i+1)
		}
	}
	if s.acquire(1) {
		t.Fatal("cap of 2 not enforced")
	}
	if !s.acquire(2) {
		t.Error("another user must not be affected")
	}
	s.release(1)
	if !s.acquire(1) {
		t.Error("released slot not reusable")
	}
	s.release(1)
	s.release(1)
	s.release(1) // extra release must not go negative
	if len(s.n) != 1 {
		t.Errorf("leaked keys: %v", s.n)
	}

	e := newEnv(t, nil)
	e.addUser("alice")
	e.addUser("bob")
	ca, cb := &client{e: e}, &client{e: e}
	ca.loginOK("alice")
	cb.loginOK("bob")
	u, _ := e.a.st.userByName("alice")
	e.a.uploads.acquire(u.ID)
	e.a.uploads.acquire(u.ID)
	if r, b := ca.put("kind=text&ttl=0", "x"); r.StatusCode != 429 || !strings.Contains(string(b), "uploads in progress") {
		t.Errorf("third upload = %d %s", r.StatusCode, b)
	}
	if r, _ := cb.put("kind=text&ttl=0", "x"); r.StatusCode != 200 {
		t.Errorf("bob blocked by alice's uploads: %d", r.StatusCode)
	}
	e.a.uploads.release(u.ID)
	if r, _ := ca.put("kind=text&ttl=0", "x"); r.StatusCode != 200 {
		t.Errorf("after release = %d", r.StatusCode)
	}
	// the slot is freed after a failed upload too (validation error)
	for i := 0; i < 5; i++ {
		if r, _ := ca.put("kind=bogus", "x"); r.StatusCode != 400 {
			t.Fatalf("bad kind #%d = %d (slot leak?)", i, r.StatusCode)
		}
	}
}

func TestSearchConcurrencyCap(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice")
	c := &client{e: e}
	c.loginOK("alice")
	c.put("kind=text&ttl=0", "needle in haystack")
	tok := e.token("alice", "m", true)

	if r, b := c.do("GET", "/api/items?q=needle", nil, nil); r.StatusCode != 200 || !strings.Contains(string(b), `"kind":"text"`) {
		t.Fatalf("search: %d %s", r.StatusCode, b)
	}
	// both search slots busy: REST and MCP back off instead of piling up CPU work
	e.a.searchSem <- struct{}{}
	e.a.searchSem <- struct{}{}
	if r, _ := c.do("GET", "/api/items?q=needle", nil, nil); r.StatusCode != 429 {
		t.Errorf("REST search while busy = %d", r.StatusCode)
	}
	if o := e.call(tok, "paste_list", map[string]any{"query": "needle"}); !o.isErr || !strings.Contains(o.text, "busy") {
		t.Errorf("MCP search while busy: %+v", o)
	}
	// listing without a query is not a search and is never throttled
	if r, _ := c.do("GET", "/api/items", nil, nil); r.StatusCode != 200 {
		t.Errorf("plain list while busy = %d", r.StatusCode)
	}
	<-e.a.searchSem
	<-e.a.searchSem
	if r, _ := c.do("GET", "/api/items?q=needle", nil, nil); r.StatusCode != 200 {
		t.Errorf("search after slots freed = %d", r.StatusCode)
	}
}

func userVersion(t *testing.T, db interface{ QueryRow(string, ...any) *sql.Row }) int {
	t.Helper()
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMigrations(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, st.db); v != len(migrations) {
		t.Errorf("fresh db user_version = %d, want %d", v, len(migrations))
	}
	st.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES('keep','h','s',1)`)
	st.db.Close()

	// a pre-versioning database (user_version 0) with data adopts the baseline without losing rows
	raw, _ := sql.Open("sqlite", "file:"+filepath.Join(dir, "paste.db"))
	raw.Exec(`PRAGMA user_version=0`)
	raw.Close()
	st, err = openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, st.db); v != len(migrations) {
		t.Errorf("adopted user_version = %d", v)
	}
	if u, err := st.userByName("keep"); err != nil || u.Name != "keep" {
		t.Errorf("data lost on adoption: %v", err)
	}

	// forward migration: applied once, in a transaction, version recorded
	orig := migrations
	t.Cleanup(func() { migrations = orig })
	migrations = append(append([]string{}, orig...), `ALTER TABLE items ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0`)
	if err := migrate(st.db, dir); err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, st.db); v != len(orig)+1 {
		t.Errorf("after new migration: %d", v)
	}
	if _, err := st.db.Exec(`SELECT pinned FROM items`); err != nil {
		t.Errorf("column missing: %v", err)
	}
	if err := migrate(st.db, dir); err != nil { // idempotent: nothing re-applied
		t.Errorf("rerun: %v", err)
	}

	// a failing migration rolls back completely and leaves the version untouched
	before := userVersion(t, st.db)
	migrations = append(append([]string{}, migrations...), `CREATE TABLE half(x); THIS IS NOT SQL`)
	err = migrate(st.db, dir)
	if err == nil || !strings.Contains(err.Error(), "migration") {
		t.Fatalf("bad migration: %v", err)
	}
	if v := userVersion(t, st.db); v != before {
		t.Errorf("version moved to %d after failed migration", v)
	}
	if _, err := st.db.Exec(`SELECT x FROM half`); err == nil {
		t.Error("partial migration was not rolled back")
	}

	// a database from a newer binary is refused, not silently downgraded
	migrations = orig
	if err := migrate(st.db, dir); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("newer schema: %v", err)
	}
	st.db.Close()
	if _, err := openStore(dir); err == nil {
		t.Error("openStore must refuse a newer schema")
	}
}

func TestMigrationBackupBeforeSchemaChange(t *testing.T) {
	dir := t.TempDir()
	bak := filepath.Join(dir, fmt.Sprintf("backup-pre-v%d.db", len(migrations)))

	// a brand-new database has nothing to protect
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bak); err == nil {
		t.Error("a fresh database must not be backed up")
	}
	st.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES('keep','h','s',1)`)

	// simulate an upgrade from the previous schema version: data present, newest table absent, version behind
	st.db.Exec(`DROP TABLE recovery_codes`)
	st.db.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, len(migrations)-1))
	st.db.Close()

	st, err = openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, st.db); v != len(migrations) {
		t.Errorf("not upgraded: v%d", v)
	}
	fi, err := os.Stat(bak)
	if err != nil {
		t.Fatalf("no backup before the upgrade: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v, want 0600", fi.Mode().Perm())
	}
	// the backup is a restorable database in the OLD shape that still holds the data
	old, err := openStoreRaw(bak)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	old.QueryRow(`SELECT count(*) FROM users WHERE name='keep'`).Scan(&n)
	if n != 1 {
		t.Errorf("backup lost data: %d", n)
	}
	if _, err := old.Exec(`SELECT 1 FROM recovery_codes`); err == nil {
		t.Error("the backup must predate the new table")
	}
	old.Close()

	// a later failed or repeated upgrade must not overwrite the first backup
	st.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES('later','h','s',2)`)
	st.db.Exec(`DROP TABLE recovery_codes`)
	st.db.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, len(migrations)-1))
	st.db.Close()
	if st, err = openStore(dir); err != nil {
		t.Fatal(err)
	}
	st.db.Close()
	old, _ = openStoreRaw(bak)
	old.QueryRow(`SELECT count(*) FROM users WHERE name='later'`).Scan(&n)
	old.Close()
	if n != 0 {
		t.Error("the original backup was overwritten")
	}
}

func openStoreRaw(path string) (*sql.DB, error) { return sql.Open("sqlite", "file:"+path) }
