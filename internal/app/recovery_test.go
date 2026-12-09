package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/banfen321/paste/internal/totp"
)

var codeRe = regexp.MustCompile(`^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$`)

func recEnv(t *testing.T) (*appEnv, []string) {
	t.Helper()
	e := newEnv(t, func(c *Config) { c.TrustProxy = true; c.IPLoginLimit = -1 })
	e.addUser("alice")
	codes, err := e.a.NewRecoveryCodes("alice")
	if err != nil {
		t.Fatal(err)
	}
	return e, codes
}

func (c *client) recover(ip, user, code, second, pw string) (*http.Response, []byte) {
	b, _ := json.Marshal(map[string]string{"user": user, "code": code, "second": second, "new_password": pw})
	return c.do("POST", "/api/recover", bytes.NewReader(b), map[string]string{"X-Forwarded-For": ip})
}

func (e *appEnv) totpNow() string {
	e.advance(31 * time.Second)
	c, _ := totp.Code(e.creds["alice"][1], e.cfg.Now())
	return c
}

func TestRecoveryCodeFormatAndNormalization(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c, err := newRecoveryCode()
		if err != nil || !codeRe.MatchString(c) {
			t.Fatalf("bad code %q: %v", c, err)
		}
		if seen[c] {
			t.Fatal("duplicate code")
		}
		seen[c] = true
	}
	n, ok := normalizeRecovery(" abcde-fghij-23456-7abcd ")
	if !ok || n != "ABCDEFGHIJ234567ABCD" {
		t.Errorf("normalize: %q %v", n, ok)
	}
	for _, bad := range []string{"", "ABCDE-FGHIJ-23456", "ABCDE-FGHIJ-23456-7ABC1", "ABCDE-FGHIJ-23456-7ABC!", "ABCDE-FGHIJ-23456-7ABCDE"} {
		if _, ok := normalizeRecovery(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRecoveryWithCodeAndTOTP(t *testing.T) {
	e, codes := recEnv(t)
	if len(codes) != 10 {
		t.Fatalf("%d codes", len(codes))
	}
	s, tok := &client{e: e}, e.token("alice", "ci", false)
	s.loginOK("alice") // a session that must be revoked
	c := &client{e: e}
	r, b := c.recover("9.9.9.9", "alice", strings.ToLower(codes[0]), e.totpNow(), goodPW)
	if r.StatusCode != 200 {
		t.Fatalf("recover: %d %s", r.StatusCode, b)
	}
	var out map[string]int
	json.Unmarshal(b, &out)
	if out["remaining"] != 9 {
		t.Errorf("remaining %d", out["remaining"])
	}
	if r, _ := s.do("GET", "/api/me", nil, nil); r.StatusCode != 401 {
		t.Error("old session survived recovery")
	}
	if r, _ := e.bearer(tok, "GET", "/api/items", "", nil); r.StatusCode != 401 {
		t.Error("API token survived recovery")
	}
	if got := (&client{e: e}).loginWith("alice", e.creds["alice"][0]); got != 401 {
		t.Errorf("old password works: %d", got)
	}
	if got := (&client{e: e}).loginWith("alice", goodPW); got != 200 {
		t.Errorf("new password rejected: %d", got)
	}
	// the code is single-use
	if r, _ := c.recover("9.9.9.9", "alice", codes[0], e.totpNow(), "Different#Pass7word"); r.StatusCode != 401 {
		t.Errorf("a used code worked again: %d", r.StatusCode)
	}
}

func TestRecoveryWithTwoDifferentCodes(t *testing.T) {
	e, codes := recEnv(t)
	c := &client{e: e}
	if r, _ := c.recover("9.9.9.9", "alice", codes[0], codes[0], goodPW); r.StatusCode != 401 {
		t.Errorf("the same code as both factors: %d", r.StatusCode)
	}
	r, b := c.recover("9.9.9.9", "alice", codes[1], codes[2], goodPW)
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	var out map[string]int
	json.Unmarshal(b, &out)
	if out["remaining"] != 8 {
		t.Errorf("two codes must be consumed: remaining %d", out["remaining"])
	}
}

func TestOneLeakedCodeIsNotEnoughAndFailuresDoNotBurnIt(t *testing.T) {
	e, codes := recEnv(t)
	c := &client{e: e}
	for name, second := range map[string]string{"no second": "", "wrong totp": "000000", "garbage": "nope", "unknown code": "AAAAA-AAAAA-AAAAA-AAAAA"} {
		if r, _ := c.recover("9.9.9.9", "alice", codes[0], second, goodPW); r.StatusCode != 401 {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
		e.advance(time.Second)
	}
	// none of the failed attempts consumed the first code
	if r, b := c.recover("8.8.8.8", "alice", codes[0], e.totpNow(), goodPW); r.StatusCode != 200 {
		t.Errorf("the code was burnt by failed attempts: %d %s", r.StatusCode, b)
	}
}

func TestRecoveryFailuresAreIndistinguishable(t *testing.T) {
	e, codes := recEnv(t)
	c := &client{e: e}
	r1, b1 := c.recover("1.1.1.1", "nobody", codes[0], e.totpNow(), goodPW)
	r2, b2 := c.recover("1.1.1.2", "alice", "AAAAA-AAAAA-AAAAA-AAAAA", e.totpNow(), goodPW)
	r3, b3 := c.recover("1.1.1.3", "alice", "not a code", e.totpNow(), goodPW)
	if r1.StatusCode != 401 || r1.StatusCode != r2.StatusCode || r2.StatusCode != r3.StatusCode ||
		!bytes.Equal(b1, b2) || !bytes.Equal(b2, b3) {
		t.Errorf("distinguishable: %d %s | %d %s | %d %s", r1.StatusCode, b1, r2.StatusCode, b2, r3.StatusCode, b3)
	}
}

func TestRecoveryPolicyIsEnforcedAndDoesNotConsume(t *testing.T) {
	e, codes := recEnv(t)
	c := &client{e: e}
	for i := 0; i < 8; i++ { // policy refusals must not count towards the lockout
		r, b := c.recover("9.9.9.9", "alice", codes[0], e.totpNow(), "short")
		if r.StatusCode != 400 || strings.Contains(string(b), "short\"") {
			t.Fatalf("weak password: %d %s", r.StatusCode, b)
		}
	}
	if r, _ := c.recover("9.9.9.9", "alice", codes[0], e.totpNow(), "alice-alice-1234!"); r.StatusCode != 400 {
		t.Errorf("password with the user name: %d", r.StatusCode)
	}
	if r, b := c.recover("9.9.9.9", "alice", codes[0], e.totpNow(), goodPW); r.StatusCode != 200 {
		t.Errorf("code consumed or locked by policy refusals: %d %s", r.StatusCode, b)
	}
}

func TestRecoveryRateLimits(t *testing.T) {
	e, codes := recEnv(t)
	c := &client{e: e}
	// per account: 5 failures from five different addresses lock the account for an hour
	for i := 0; i < 5; i++ {
		ip := "7.7.7." + string(rune('1'+i))
		if r, _ := c.recover(ip, "alice", "AAAAA-AAAAA-AAAAA-AAAAA", "000000", goodPW); r.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, r.StatusCode)
		}
	}
	if r, _ := c.recover("6.6.6.6", "alice", codes[0], e.totpNow(), goodPW); r.StatusCode != 429 {
		t.Errorf("account not locked: %d", r.StatusCode)
	}
	e.advance(61 * time.Minute)
	if r, _ := c.recover("6.6.6.6", "alice", codes[0], e.totpNow(), goodPW); r.StatusCode != 200 {
		t.Errorf("still locked after the window: %d", r.StatusCode)
	}

	// per address: one client guessing across many accounts is stopped too
	e2, _ := recEnv(t)
	c2 := &client{e: e2}
	for i := 0; i < 5; i++ {
		c2.recover("5.5.5.5", "ghost"+string(rune('a'+i)), "AAAAA-AAAAA-AAAAA-AAAAA", "000000", goodPW)
	}
	if r, _ := c2.recover("5.5.5.5", "alice", "AAAAA-AAAAA-AAAAA-AAAAA", "000000", goodPW); r.StatusCode != 429 {
		t.Errorf("address not limited: %d", r.StatusCode)
	}
}

func TestRegenerateRecoveryCodes(t *testing.T) {
	e, old := recEnv(t)
	c := &client{e: e}
	c.loginOK("alice")
	post := func(pw, code string) (*http.Response, []byte) {
		b, _ := json.Marshal(map[string]string{"password": pw, "code": code})
		return c.do("POST", "/api/recovery-codes", bytes.NewReader(b), nil)
	}
	if r, _ := post("wrong", e.totpNow()); r.StatusCode != 401 {
		t.Errorf("wrong password: %d", r.StatusCode)
	}
	if r, _ := post(e.creds["alice"][0], "000000"); r.StatusCode != 401 {
		t.Errorf("wrong code: %d", r.StatusCode)
	}
	r, b := post(e.creds["alice"][0], e.totpNow())
	if r.StatusCode != 200 {
		t.Fatalf("%d %s", r.StatusCode, b)
	}
	var out struct{ Codes []string }
	json.Unmarshal(b, &out)
	if len(out.Codes) != 10 || !codeRe.MatchString(out.Codes[0]) {
		t.Fatalf("codes: %v", out.Codes)
	}
	// the previous set no longer works, the new one does
	if r, _ := (&client{e: e}).recover("4.4.4.4", "alice", old[0], e.totpNow(), goodPW); r.StatusCode != 401 {
		t.Errorf("old set still valid: %d", r.StatusCode)
	}
	if r, _ := (&client{e: e}).recover("4.4.4.5", "alice", out.Codes[0], e.totpNow(), goodPW); r.StatusCode != 200 {
		t.Errorf("new set rejected: %d", r.StatusCode)
	}
	// tokens cannot mint codes
	tok := e.token("alice", "x", false)
	if r, _ := e.bearer(tok, "POST", "/api/recovery-codes", `{"password":"x","code":"000000"}`, nil); r.StatusCode != 401 && r.StatusCode != 403 {
		t.Errorf("token: %d", r.StatusCode)
	}
}

func TestMeReportsRemainingCodes(t *testing.T) {
	e, _ := recEnv(t)
	c := &client{e: e}
	c.loginOK("alice")
	get := func() int {
		_, b := c.do("GET", "/api/me", nil, nil)
		var m map[string]any
		json.Unmarshal(b, &m)
		return int(m["recoveryCodes"].(float64))
	}
	if n := get(); n != 10 {
		t.Fatalf("%d", n)
	}
	e.a.st.db.Exec(`UPDATE recovery_codes SET used_at=1 WHERE id IN (SELECT id FROM recovery_codes LIMIT 3)`)
	if n := get(); n != 7 {
		t.Errorf("after using three: %d", n)
	}
}

func TestRecoveryCodesAreNeverStoredOrLoggedInClear(t *testing.T) {
	e, codes := recEnv(t)
	c := &client{e: e}
	c.recover("9.9.9.9", "alice", codes[0], e.totpNow(), goodPW)
	c.recover("9.9.9.9", "alice", codes[1], "000000", goodPW)
	rows, err := e.a.st.db.Query(`SELECT hash FROM recovery_codes`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var h string
		rows.Scan(&h)
		n++
		for _, code := range codes {
			if strings.Contains(h, strings.ReplaceAll(code, "-", "")) || strings.Contains(h, code) {
				t.Fatal("a code is stored in clear")
			}
		}
		if len(h) != 64 {
			t.Errorf("unexpected hash %q", h)
		}
	}
	if n != 10 {
		t.Errorf("%d rows", n)
	}
	for _, code := range codes {
		if strings.Contains(e.logs.String(), strings.ReplaceAll(code, "-", "")) || strings.Contains(e.logs.String(), code) {
			t.Fatal("a code reached the log")
		}
	}
}

func TestRecoverAccountIsAtomic(t *testing.T) {
	e, codes := recEnv(t)
	h := func(i int) string { n, _ := normalizeRecovery(codes[i]); return e.a.recoveryHash(n) }
	if _, ok, err := e.a.st.recoverAccount(1, []string{h(0), "deadbeef"}, "x", e.now); ok || err != nil {
		t.Fatalf("a bad second code must fail the whole claim: ok=%v err=%v", ok, err)
	}
	if present, _ := e.a.st.hasUnusedRecoveryCode(1, h(0)); !present {
		t.Error("the first code was consumed by a failed claim")
	}
	if _, ok, _ := e.a.st.recoverAccount(1, []string{h(0)}, "x", e.now); !ok {
		t.Fatal("first claim failed")
	}
	if _, ok, _ := e.a.st.recoverAccount(1, []string{h(0)}, "y", e.now); ok {
		t.Error("a code was claimed twice")
	}
}

func TestNewRecoveryCodesUnknownUser(t *testing.T) {
	e, _ := recEnv(t)
	if _, err := e.a.NewRecoveryCodes("nobody"); err == nil {
		t.Error("no error for an unknown user")
	}
}

// A wrong recovery code must not burn the user's current TOTP step: the attacker would otherwise be able to
// lock the real user out of the very code they are about to use.
func TestWrongRecoveryCodeDoesNotConsumeTheTOTPStep(t *testing.T) {
	e, codes := recEnv(t)
	c := &client{e: e}
	code := e.totpNow()
	if r, _ := c.recover("3.3.3.3", "alice", "AAAAA-AAAAA-AAAAA-AAAAA", code, goodPW); r.StatusCode != 401 {
		t.Fatalf("%d", r.StatusCode)
	}
	if r, b := c.recover("3.3.3.4", "alice", codes[0], code, goodPW); r.StatusCode != 200 {
		t.Errorf("the TOTP step was burnt by a request with a wrong recovery code: %d %s", r.StatusCode, b)
	}
}

func TestRecoveryEndpointsRefuseBadInputAndBusyServer(t *testing.T) {
	e, codes := recEnv(t)
	e.a.cfg.LoginQueueWait = 20 * time.Millisecond
	anon := &client{e: e}
	if r, _ := anon.do("POST", "/api/recover", strings.NewReader("{"), nil); r.StatusCode != 400 {
		t.Errorf("recover bad JSON: %d", r.StatusCode)
	}
	c := &client{e: e}
	c.loginOK("alice")
	if r, _ := c.do("POST", "/api/recovery-codes", strings.NewReader("{"), nil); r.StatusCode != 400 {
		t.Errorf("regenerate bad JSON: %d", r.StatusCode)
	}
	for i := 0; i < cap(e.a.hashSem); i++ {
		e.a.hashSem <- struct{}{}
	}
	b, _ := json.Marshal(map[string]string{"password": e.creds["alice"][0], "code": "000000"})
	if r, _ := c.do("POST", "/api/recovery-codes", bytes.NewReader(b), nil); r.StatusCode != 503 {
		t.Errorf("regenerate while busy: %d", r.StatusCode)
	}
	if r, _ := anon.recover("2.2.2.2", "alice", codes[0], e.totpNow(), goodPW); r.StatusCode != 503 {
		t.Errorf("recover while busy: %d", r.StatusCode)
	}
	for i := 0; i < cap(e.a.hashSem); i++ {
		<-e.a.hashSem
	}
	// a busy refusal must not have consumed the code
	if r, b := anon.recover("2.2.2.3", "alice", codes[0], e.totpNow(), goodPW); r.StatusCode != 200 {
		t.Errorf("code lost to a busy refusal: %d %s", r.StatusCode, b)
	}
}

func TestRegenerateCodesIsRateLimitedAndSurvivesStorageFailure(t *testing.T) {
	e, _ := recEnv(t)
	c := &client{e: e}
	c.loginOK("alice")
	post := func(pw string) int {
		b, _ := json.Marshal(map[string]string{"password": pw, "code": e.totpNow()})
		r, _ := c.do("POST", "/api/recovery-codes", bytes.NewReader(b), nil)
		return r.StatusCode
	}
	for i := 0; i < e.a.cfg.UserLoginLimit; i++ {
		if got := post("wrong-password-here"); got != 401 {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	if got := post(e.creds["alice"][0]); got != 429 {
		t.Errorf("locked: %d", got)
	}
	e.advance(16 * time.Minute)
	e.a.st.db.Exec(`DROP TABLE recovery_codes`)
	if got := post(e.creds["alice"][0]); got != 500 {
		t.Errorf("storage failure: %d", got)
	}
	if _, err := e.a.NewRecoveryCodes("alice"); err == nil {
		t.Error("NewRecoveryCodes must report the storage failure")
	}
}

func TestMigrationBackupFailureStopsTheUpgrade(t *testing.T) {
	dir := t.TempDir()
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	st.db.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, len(migrations)-1))
	err = migrate(st.db, filepath.Join(dir, "missing", "dir"))
	if err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("an upgrade must not run without its backup: %v", err)
	}
	if v := userVersion(t, st.db); v != len(migrations)-1 {
		t.Errorf("schema moved to v%d despite the failed backup", v)
	}
}
