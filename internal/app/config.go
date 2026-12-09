// Package app is the paste server: users, sessions, encrypted items, HTTP API.
package app

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime settings. Zero values are replaced by defaults in Open.
type Config struct {
	DataDir        string   // blobs, and paste.db when DatabaseURL is empty
	DatabaseURL    string   // postgres://... : keep metadata in PostgreSQL instead of SQLite
	MasterKey      []byte   // 32 bytes, encrypts every item and TOTP secret at rest
	OldKeys        [][]byte // previous master keys, still accepted for reading until `paste rekey` has re-sealed everything
	MaxFile        int64    // largest single upload
	MaxText        int64    // largest text item
	UserQuota      int64    // total stored bytes per user
	MaxTTL         time.Duration
	TrustProxy     bool // read client IP from X-Forwarded-For
	ProxyHops      int  // trusted proxies in front (default 1): the client is the ProxyHops-th entry from the right
	IPLoginLimit   int  // failed logins per IP per 15 min; <0 disables (real IP unknown behind a proxy chain)
	UserLoginLimit int  // failed logins per username per 15 min
	InsecureHTTP   bool // dev only: no Secure cookie flag
	SessionTTL     time.Duration
	SessionIdle    time.Duration
	LoginQueueWait time.Duration // longest a login waits for an Argon2 slot before getting 503
	Version        string        // build id, injected into the service worker cache name
	// Optional OpenID Connect sign-in (all of issuer, client id and redirect URL needed to enable it).
	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string // empty for a public client (PKCE only)
	OIDCRedirectURL  string // https://<host>/oidc/callback, registered at the provider
	OIDCName         string // label of the sign-in button
	// PublicURL (https://host) is the origin browsers see; passkeys are offered only when it is set.
	PublicURL string
	Now       func() time.Time
}

func (c *Config) defaults() {
	if c.IPLoginLimit == 0 {
		c.IPLoginLimit = 20
	}
	if c.UserLoginLimit == 0 {
		c.UserLoginLimit = 10
	}
	if c.MaxFile == 0 {
		c.MaxFile = 2 << 30
	}
	if c.MaxText == 0 {
		c.MaxText = 1 << 20
	}
	if c.UserQuota == 0 {
		c.UserQuota = 20 << 30
	}
	if c.MaxTTL == 0 {
		c.MaxTTL = 30 * 24 * time.Hour
	}
	if c.SessionTTL == 0 {
		c.SessionTTL = 30 * 24 * time.Hour
	}
	if c.SessionIdle == 0 {
		c.SessionIdle = 7 * 24 * time.Hour
	}
	if c.LoginQueueWait == 0 {
		c.LoginQueueWait = 3 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// ConfigFromEnv reads PASTE_* variables. PASTE_MASTER_KEY is 64 hex chars (openssl rand -hex 32).
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	c := Config{DataDir: getenv("PASTE_DATA_DIR"), DatabaseURL: getenv("PASTE_DATABASE_URL"),
		OIDCIssuer: getenv("PASTE_OIDC_ISSUER"), OIDCClientID: getenv("PASTE_OIDC_CLIENT_ID"),
		OIDCClientSecret: getenv("PASTE_OIDC_CLIENT_SECRET"), OIDCRedirectURL: getenv("PASTE_OIDC_REDIRECT_URL"),
		OIDCName: getenv("PASTE_OIDC_NAME"), PublicURL: strings.TrimRight(getenv("PASTE_PUBLIC_URL"), "/")}
	if c.OIDCIssuer != "" && (c.OIDCClientID == "" || c.OIDCRedirectURL == "") {
		return c, errors.New("PASTE_OIDC_ISSUER needs PASTE_OIDC_CLIENT_ID and PASTE_OIDC_REDIRECT_URL")
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	// PASTE_MASTER_KEYS = "current,old1,old2" (64 hex each) rotates the key; PASTE_MASTER_KEY is the single-key form.
	spec := getenv("PASTE_MASTER_KEY")
	if v := getenv("PASTE_MASTER_KEYS"); v != "" {
		if spec != "" {
			return c, errors.New("set either PASTE_MASTER_KEY or PASTE_MASTER_KEYS, not both")
		}
		spec = v
	}
	for i, part := range strings.Split(spec, ",") {
		key, err := hex.DecodeString(strings.TrimSpace(part))
		if err != nil || len(key) != 32 {
			return c, errors.New("PASTE_MASTER_KEY / PASTE_MASTER_KEYS must be 64 hex characters (32 bytes) each, comma separated")
		}
		for _, other := range append([][]byte{c.MasterKey}, c.OldKeys...) {
			if bytes.Equal(other, key) {
				return c, errors.New("the same master key is listed twice")
			}
		}
		if i == 0 {
			c.MasterKey = key
		} else {
			c.OldKeys = append(c.OldKeys, key)
		}
	}
	if v := getenv("PASTE_TRUST_PROXY"); v != "" && v != "0" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 8 {
			return c, errors.New("PASTE_TRUST_PROXY must be 0, or the number of trusted proxies in front (1-8)")
		}
		c.TrustProxy, c.ProxyHops = true, n
	}
	c.InsecureHTTP = getenv("PASTE_INSECURE_HTTP") == "1"
	if v := getenv("PASTE_LOGIN_IP_LIMIT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < -1 {
			return c, errors.New("PASTE_LOGIN_IP_LIMIT must be an integer (-1 disables)")
		}
		if n == 0 {
			n = -1
		}
		c.IPLoginLimit = n
	}
	for name, dst := range map[string]*int64{
		"PASTE_MAX_FILE_MB":   &c.MaxFile,
		"PASTE_MAX_TEXT_KB":   &c.MaxText,
		"PASTE_USER_QUOTA_MB": &c.UserQuota,
	} {
		v := getenv(name)
		if v == "" {
			continue
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return c, fmt.Errorf("%s must be a positive integer", name)
		}
		if name == "PASTE_MAX_TEXT_KB" {
			*dst = n << 10
		} else {
			*dst = n << 20
		}
	}
	// Durations and counters, all optional; unset keeps the default.
	for name, dst := range map[string]*time.Duration{
		"PASTE_MAX_TTL_DAYS":      &c.MaxTTL,
		"PASTE_SESSION_DAYS":      &c.SessionTTL,
		"PASTE_SESSION_IDLE_DAYS": &c.SessionIdle,
	} {
		if v := getenv(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 || n > 3650 {
				return c, fmt.Errorf("%s must be a number of days (1-3650)", name)
			}
			*dst = time.Duration(n) * 24 * time.Hour
		}
	}
	if v := getenv("PASTE_LOGIN_USER_LIMIT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return c, errors.New("PASTE_LOGIN_USER_LIMIT must be a positive integer")
		}
		c.UserLoginLimit = n
	}
	return c, nil
}

// Getenv is os.Getenv, exposed so main can pass it to ConfigFromEnv.
var Getenv = os.Getenv
