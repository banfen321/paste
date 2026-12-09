package totp

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B, SHA-1, secret "12345678901234567890", 8 digits -> we use the last 6.
func TestRFC6238Vectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		got, err := Code(secret, time.Unix(ts, 0))
		if err != nil || got != want {
			t.Errorf("t=%d: got %s (%v), want %s", ts, got, err, want)
		}
	}
}

func TestVerify(t *testing.T) {
	sec := "JBSWY3DPEHPK3PXP" // fixed: a random secret could collide with the "old" code
	if g, err := NewSecret(); err != nil || len(g) != 32 {
		t.Fatalf("NewSecret: %q %v", g, err)
	}
	now := time.Unix(1_700_000_000, 0)
	c, _ := Code(sec, now)
	prev, _ := Code(sec, now.Add(-30*time.Second))
	old, _ := Code(sec, now.Add(-90*time.Second))

	step, ok := Verify(sec, c, now)
	if !ok || step != now.Unix()/30 {
		t.Fatalf("current code rejected: %d %v", step, ok)
	}
	if _, ok := Verify(sec, prev, now); !ok {
		t.Error("previous step (clock skew) rejected")
	}
	if _, ok := Verify(sec, c[:3]+" "+c[3:], now); !ok {
		t.Error("code with a space rejected")
	}
	for name, in := range map[string]string{"empty": "", "short": "123", "letters": "12345a", "long": c + "1"} {
		if _, ok := Verify(sec, in, now); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := Verify(sec, old, now); ok {
		t.Error("code from 3 steps ago accepted")
	}
	if _, ok := Verify("!!notbase32", c, now); ok {
		t.Error("bad secret accepted")
	}
	if _, err := Code("!!", now); err == nil {
		t.Error("Code accepted bad secret")
	}
}

func TestURI(t *testing.T) {
	u := URI("paste", "a b", "ABC")
	if !strings.HasPrefix(u, "otpauth://totp/paste:a%20b?") || !strings.Contains(u, "secret=ABC") || !strings.Contains(u, "issuer=paste") {
		t.Fatal(u)
	}
}
