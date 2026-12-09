// Package totp implements RFC 6238 time-based one-time passwords (SHA-1, 6 digits, 30 s).
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default, required by authenticator apps
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const period = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random 160-bit secret, base32 encoded.
func NewSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b32.EncodeToString(b), nil
}

// Code computes the code for a counter value.
func code(secret []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// Verify checks code against t with ±1 step of clock skew. It returns the matched
// counter so callers can reject a replay of the same step (counter <= last used).
func Verify(secret, input string, t time.Time) (int64, bool) {
	raw, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return 0, false
	}
	input = strings.ReplaceAll(input, " ", "")
	if len(input) != 6 {
		return 0, false
	}
	if _, err := strconv.Atoi(input); err != nil {
		return 0, false
	}
	cur := t.Unix() / period
	matched := int64(-1)
	for _, c := range []int64{cur - 1, cur, cur + 1} {
		// Compare all candidates (no early exit) to keep timing flat.
		if subtle.ConstantTimeCompare([]byte(code(raw, c)), []byte(input)) == 1 {
			matched = c
		}
	}
	return matched, matched >= 0
}

// URI is the otpauth:// provisioning URI for authenticator apps.
func URI(issuer, account, secret string) string {
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	return "otpauth://totp/" + url.PathEscape(issuer) + ":" + url.PathEscape(account) + "?" + v.Encode()
}

// Code returns the current code for a base32 secret (used by tests and tooling).
func Code(secret string, t time.Time) (string, error) {
	raw, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return "", err
	}
	return code(raw, t.Unix()/period), nil
}
