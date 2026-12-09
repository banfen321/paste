package app

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pgTestURL returns a URL to a fresh, empty schema in the PostgreSQL named by PASTE_TEST_POSTGRES_URL, dropped
// after the test. Without that variable it returns "" (the test runs on SQLite) or, if required, skips.
// CI sets it in the test-postgres job, so the whole app suite runs against both backends.
func pgTestURL(t testing.TB, required bool) string {
	t.Helper()
	base := os.Getenv("PASTE_TEST_POSTGRES_URL")
	if base == "" {
		if required {
			t.Skip("PASTE_TEST_POSTGRES_URL not set")
		}
		return ""
	}
	b := make([]byte, 6)
	rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		admin.Close()
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func TestRebind(t *testing.T) {
	for in, want := range map[string]string{
		``:                              ``,
		`SELECT 1`:                      `SELECT 1`,
		`a=? AND b=?`:                   `a=$1 AND b=$2`,
		`VALUES(?,?,?,?,?,?,?,?,?,?,?)`: `VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		`name='ü' AND x=?`:              `name='ü' AND x=$1`,
	} {
		if got := rebind(in); got != want {
			t.Errorf("rebind(%q) = %q, want %q", in, got, want)
		}
	}
	if bind(false, `a=?`) != `a=?` {
		t.Error("SQLite queries must keep '?'")
	}
}

func TestIsUnique(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("constraint failed: UNIQUE constraint failed: users.name (2067)"), true},
		{errors.New(`ERROR: duplicate key value violates unique constraint "users_name_key" (SQLSTATE 23505)`), true},
		{errors.New("connection refused"), false},
	} {
		if got := isUnique(tc.err); got != tc.want {
			t.Errorf("isUnique(%v) = %v", tc.err, got)
		}
	}
}

func TestPGMigrationsMirrorSQLite(t *testing.T) {
	if len(pgMigrations) != len(migrations) {
		t.Fatalf("%d PostgreSQL migrations vs %d SQLite: every schema change needs both", len(pgMigrations), len(migrations))
	}
}

func TestOpenPGBadURLDoesNotLeakPassword(t *testing.T) {
	for _, u := range []string{"postgres://u:s3cretpw@%zz/db", "postgres://u:s3cretpw@127.0.0.1:1/db?connect_timeout=1"} {
		_, err := openStoreURL(t.TempDir(), u)
		if err == nil {
			t.Fatalf("%s: expected an error", u)
		}
		if strings.Contains(err.Error(), "s3cretpw") {
			t.Errorf("error leaks the password: %v", err)
		}
	}
}

func TestPGMigrateIdempotentAndRefusesNewer(t *testing.T) {
	u := pgTestURL(t, true)
	dir := t.TempDir()
	st, err := openStoreURL(dir, u)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES(?,?,?,?)`, "ann", "h", []byte{1}, 1); err != nil {
		t.Fatal(err)
	}
	st.db.Close()
	st, err = openStoreURL(dir, u) // second open: no migration re-applied, data kept
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.userByName("ann"); err != nil {
		t.Fatalf("user lost after reopen: %v", err)
	}
	if _, err := st.db.Exec(`UPDATE paste_schema SET version=?`, len(pgMigrations)+1); err != nil {
		t.Fatal(err)
	}
	st.db.Close()
	if _, err := openStoreURL(dir, u); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("a newer schema must be refused, got %v", err)
	}
}

func TestCopyDB(t *testing.T) {
	u := pgTestURL(t, true)
	src, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer src.db.Close()
	now := time.Unix(1_700_000_000, 0)
	for _, n := range []string{"ann", "bob"} {
		if _, err := src.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES(?,?,?,?)`, n, "h-"+n, []byte{0, 1, 2}, now.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	ann, _ := src.userByName("ann")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(src.createSession(ann.ID, "tok", now))
	must(src.insertItem(ann.ID, Item{ID: "i1", Kind: "file", Name: "a.bin", Size: 5, Burn: true, Created: now.Unix(), Expires: now.Unix() + 60}))
	must(src.insertItem(ann.ID, Item{ID: "i2", Kind: "text", Name: "", Size: 3, E2E: true, Created: now.Unix(), Expires: now.Unix() + 60}))
	must(src.insertToken(ann.ID, "api", "laptop", true, now))
	must(src.replaceRecoveryCodes(ann.ID, []string{"c1", "c2"}))
	must(src.insertShare(ann.ID, Share{ID: "s1", ItemID: "i2", Created: now.Unix(), MaxReads: 3}))
	_, err = src.db.Exec(`INSERT INTO manifests(user_id,counter,body,sig,created) VALUES(?,?,?,?,?)`, ann.ID, 1, []byte("PSM1-body"), []byte{9, 9}, now.Unix())
	must(err)
	_, err = src.db.Exec(`INSERT INTO inbox(id,user_id,sender,sender_key,size,created,expires) VALUES(?,?,?,?,?,?,?)`, "in1", ann.ID, "bob", "00", 4, now.Unix(), now.Unix()+60)
	must(err)

	dst, err := openStoreURL(t.TempDir(), u)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.db.Close()
	counts, err := copyDB(src.db, dst.db)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"users": 2, "sessions": 1, "items": 2, "api_tokens": 1, "recovery_codes": 2, "shares": 1, "manifests": 1, "inbox": 1}
	for k, v := range want {
		if counts[k] != v {
			t.Errorf("%s: copied %d, want %d", k, counts[k], v)
		}
	}

	// The copy behaves like the original through the normal store API.
	got, err := dst.userByName("ann")
	if err != nil || got.ID != ann.ID || got.PassHash != "h-ann" || !bytes.Equal(got.TOTPSealed, []byte{0, 1, 2}) {
		t.Fatalf("user: %+v %v", got, err)
	}
	if u, err := dst.sessionUser("tok", now, time.Hour, time.Hour); err != nil || u.Name != "ann" {
		t.Errorf("session: %v %v", u, err)
	}
	if u, err := dst.tokenUser("api", now); err != nil || !u.ReadOnly {
		t.Errorf("token: %+v %v", u, err)
	}
	items, err := dst.listItems(ann.ID, now)
	if err != nil || len(items) != 1 || items[0].ID != "i1" || !items[0].Burn {
		t.Errorf("items (shared i2 hidden): %+v %v", items, err)
	}
	if ok, _ := dst.hasUnusedRecoveryCode(ann.ID, "c2"); !ok {
		t.Error("recovery code not copied")
	}
	if _, _, _, reads, max, err := dst.claimShare("s1", now); err != nil || reads != 1 || max != 3 {
		t.Errorf("share: %d/%d %v", reads, max, err)
	}
	if n, _ := dst.usedBytes(ann.ID); n != 12 {
		t.Errorf("usedBytes = %d, want 12 (items + inbox)", n)
	}
	if ch, err := dst.manifestChain(ann.ID, 0); err != nil || len(ch) != 1 || ch[0].Sig != "CQk" {
		t.Errorf("manifests: %+v %v", ch, err)
	}
	if in, err := dst.inbox(ann.ID, now); err != nil || len(in) != 1 || in[0].Sender != "bob" {
		t.Errorf("inbox: %+v %v", in, err)
	}
	// Identity sequences moved past the copied ids: new rows do not collide.
	if _, err := dst.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES(?,?,?,?)`, "cid", "h", []byte{1}, 1); err != nil {
		t.Fatalf("insert after copy: %v", err)
	}
	must(dst.replaceRecoveryCodes(ann.ID, []string{"c3"}))

	// A second copy into a non-empty database is refused and changes nothing.
	if _, err := copyDB(src.db, dst.db); err == nil || !strings.Contains(err.Error(), "already has users") {
		t.Fatalf("copy into non-empty db: %v", err)
	}
}

func TestCopyDBRollsBackOnFailure(t *testing.T) {
	u := pgTestURL(t, true)
	src, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer src.db.Close()
	src.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES('ann','h',x'01',1)`)
	src.db.Exec(`PRAGMA foreign_keys=OFF`)
	// An orphan session: PostgreSQL enforces the foreign key, so the copy must fail as a whole.
	if _, err := src.db.Exec(`INSERT INTO sessions(token_hash,user_id,created,last_seen) VALUES('x',999,1,1)`); err != nil {
		t.Fatal(err)
	}
	dst, err := openStoreURL(t.TempDir(), u)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.db.Close()
	if _, err := copyDB(src.db, dst.db); err == nil || !strings.Contains(err.Error(), "write sessions") {
		t.Fatalf("want a write error, got %v", err)
	}
	var n int
	dst.db.QueryRow(`SELECT count(*) FROM users`).Scan(&n)
	if n != 0 {
		t.Errorf("partial copy left %d users", n)
	}
}

func TestCopyFromSQLiteCLIPaths(t *testing.T) {
	u := pgTestURL(t, true)
	dir := t.TempDir()
	src, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	src.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES('ann','h',x'01',1)`)
	src.db.Close()
	a := newEnv(t, func(c *Config) { c.DataDir, c.DatabaseURL = dir, u }).a
	counts, err := a.CopyFromSQLite(filepath.Join(dir, "paste.db"))
	if err != nil || counts["users"] != 1 {
		t.Fatalf("%v %v", counts, err)
	}
	if _, err := a.CopyFromSQLite(filepath.Join(dir, "missing.db")); err == nil {
		t.Error("a missing source file must be an error, not an empty copy")
	}
	sqliteApp := newEnv(t, func(c *Config) { c.DatabaseURL = "" }).a
	if _, err := sqliteApp.CopyFromSQLite(filepath.Join(dir, "paste.db")); err == nil {
		t.Error("copydb without PASTE_DATABASE_URL must be refused")
	}
}

func TestCopyFromSQLiteRefusesUnusableSources(t *testing.T) {
	u := pgTestURL(t, true)
	a := newEnv(t, func(c *Config) { c.DatabaseURL = u }).a
	dir := t.TempDir()

	old := filepath.Join(dir, "old.db")
	raw, _ := sql.Open("sqlite", "file:"+old)
	raw.Exec(`PRAGMA user_version=1`)
	raw.Close()
	if _, err := a.CopyFromSQLite(old); err == nil || !strings.Contains(err.Error(), "start the server on it once") {
		t.Errorf("older schema: %v", err)
	}

	junk := filepath.Join(dir, "junk.db")
	os.WriteFile(junk, bytes.Repeat([]byte("not sqlite "), 200), 0o600)
	if _, err := a.CopyFromSQLite(junk); err == nil {
		t.Error("a file that is not SQLite must be refused")
	}

	// current schema but a table missing: the read error names the table and nothing is written
	src, _ := openStore(dir)
	src.db.Exec(`INSERT INTO users(name,pass_hash,totp_sealed,created) VALUES('ann','h',x'01',1)`)
	src.db.Exec(`DROP TABLE shares`)
	src.db.Close()
	if _, err := a.CopyFromSQLite(filepath.Join(dir, "paste.db")); err == nil || !strings.Contains(err.Error(), "read shares") {
		t.Errorf("missing table: %v", err)
	}
	if names, _ := a.ListUsers(); len(names) != 0 {
		t.Errorf("failed copy left users: %v", names)
	}
}

func TestMigratePGOnClosedDB(t *testing.T) {
	u := pgTestURL(t, true)
	st, err := openStoreURL(t.TempDir(), u)
	if err != nil {
		t.Fatal(err)
	}
	st.db.Close()
	if err := migratePG(st.db); err == nil {
		t.Error("migratePG on a closed pool must fail")
	}
	if _, err := st.db.Begin(); err == nil {
		t.Error("Begin on a closed pool must fail")
	}
}
