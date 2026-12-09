package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/banfen321/paste/internal/blob"
	"github.com/banfen321/paste/internal/policy"
)

// Account recovery (docs/PROTOCOL.md section 8). Recovery restores access to the account, never to end-to-end
// encrypted data whose password or device keys are lost.

const (
	recoveryCount = 10
	recoveryChars = 20 // base32, 100 bits
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// newRecoveryCode returns a code as shown to the user: XXXXX-XXXXX-XXXXX-XXXXX.
func newRecoveryCode() (string, error) {
	buf := make([]byte, 13) // 104 random bits; the first 20 base32 characters carry 100 of them
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	s := b32.EncodeToString(buf)[:recoveryChars]
	return s[0:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:20], nil
}

// normalizeRecovery accepts upper/lower case, dashes and spaces, and returns the canonical 20 characters.
func normalizeRecovery(s string) (string, bool) {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
	if len(s) != recoveryChars {
		return "", false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= '2' && r <= '7') {
			return "", false
		}
	}
	return s, true
}

// recoveryHash is HMAC-SHA256 under a key derived from the master key. The codes carry 100 bits, so a slow
// hash adds nothing; the keyed hash additionally makes a leaked database useless for checking guesses offline.
func (a *App) recoveryHash(canonical string) string {
	return recoveryHashUnder(a.cfg.MasterKey, canonical)
}

func recoveryHashUnder(master []byte, canonical string) string {
	k, _ := blob.DeriveKey(master, "recovery-code")
	m := hmac.New(sha256.New, k)
	m.Write([]byte(canonical))
	return hex.EncodeToString(m.Sum(nil))
}

// findRecoveryHash returns the stored hash of an unused code of the user. The code may have been issued under a
// previous master key: a hash cannot be re-keyed, so every key of the ring is tried until the user regenerates codes.
func (a *App) findRecoveryHash(uid int64, canonical string) (string, bool) {
	for _, m := range a.keyring() {
		h := recoveryHashUnder(m, canonical)
		if present, _ := a.st.hasUnusedRecoveryCode(uid, h); present {
			return h, true
		}
	}
	return "", false
}

// issueRecoveryCodes replaces the user's whole set with fresh codes and returns them (shown once).
func (a *App) issueRecoveryCodes(uid int64) ([]string, error) {
	codes := make([]string, recoveryCount)
	hashes := make([]string, recoveryCount)
	for i := range codes {
		c, err := newRecoveryCode()
		if err != nil {
			return nil, err
		}
		n, _ := normalizeRecovery(c)
		codes[i], hashes[i] = c, a.recoveryHash(n)
	}
	if err := a.st.replaceRecoveryCodes(uid, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

// NewRecoveryCodes (CLI: `paste newcodes <user>`) invalidates the old set and returns ten new codes.
func (a *App) NewRecoveryCodes(name string) ([]string, error) {
	u, err := a.st.userByName(strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return nil, errors.New("no such user")
	}
	return a.issueRecoveryCodes(u.ID)
}

// handleRecoveryCodes regenerates the set for the signed-in user. Like changing the password, it needs the
// current password and a fresh TOTP code, so a stolen session cannot mint codes that outlive it.
func (a *App) handleRecoveryCodes(w http.ResponseWriter, r *http.Request, u *User) {
	http.NewResponseController(w).SetReadDeadline(a.cfg.Now().Add(10 * time.Second))
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	now := a.cfg.Now()
	key := "rc:" + u.Name
	if a.byUser.blocked(key, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	if !a.acquireHash(r.Context()) {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again")
		return
	}
	cur, err := a.st.userByName(u.Name)
	ok := err == nil && checkPassword(in.Password, cur.PassHash)
	<-a.hashSem
	if !ok || !a.verifyTOTP(cur, in.Code, now) {
		a.byUser.fail(key, now)
		jsonErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	a.byUser.reset(key)
	codes, err := a.issueRecoveryCodes(u.ID)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	jsonOK(w, map[string]any{"codes": codes})
}

// handleRecover sets a new password from a recovery code plus a second factor: a current TOTP code or a
// second, different recovery code. One leaked sheet of codes alone does not open an account.
func (a *App) handleRecover(w http.ResponseWriter, r *http.Request) {
	http.NewResponseController(w).SetReadDeadline(a.cfg.Now().Add(10 * time.Second))
	var in struct {
		User        string `json:"user"`
		Code        string `json:"code"`
		Second      string `json:"second"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	now := a.cfg.Now()
	ip, name := a.clientIP(r), strings.ToLower(strings.TrimSpace(in.User))
	if a.recByIP.blocked(ip, now) || a.recByName.blocked(name, now) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	// The policy check says nothing about the account, so it runs first and does not count as a failed attempt.
	if err := policy.Check(in.NewPassword, name); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	fail := func() {
		a.recByIP.fail(ip, now)
		a.recByName.fail(name, now)
		a.log.Printf("recovery refused ip=%s", ip)
		jsonErr(w, http.StatusUnauthorized, "invalid recovery details")
	}
	u, uerr := a.st.userByName(name)
	code1, ok1 := normalizeRecovery(in.Code)
	if uerr != nil || !ok1 {
		fail()
		return
	}
	h1, found := a.findRecoveryHash(u.ID, code1)
	if !found {
		fail()
		return
	}
	claim := []string{h1}
	if digits := strings.ReplaceAll(in.Second, " ", ""); len(digits) == 6 && strings.Trim(digits, "0123456789") == "" {
		if !a.verifyTOTP(u, digits, now) {
			fail()
			return
		}
	} else {
		code2, ok2 := normalizeRecovery(in.Second)
		if !ok2 || code2 == code1 {
			fail()
			return
		}
		h2, found2 := a.findRecoveryHash(u.ID, code2)
		if !found2 {
			fail()
			return
		}
		claim = append(claim, h2)
	}
	if !a.acquireHash(r.Context()) {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again")
		return
	}
	hash, herr := hashPassword(in.NewPassword)
	<-a.hashSem
	if herr != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	left, ok, err := a.st.recoverAccount(u.ID, claim, hash, now)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !ok { // a code was used concurrently
		fail()
		return
	}
	a.recByIP.reset(ip)
	a.recByName.reset(name)
	a.log.Printf("account recovered ip=%s codes_left=%d", ip, left)
	jsonOK(w, map[string]int{"remaining": left})
}
