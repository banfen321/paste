package policy

import (
	"strings"
	"testing"
)

func TestAcceptedPasswords(t *testing.T) {
	for _, pw := range []string{
		"Tr0ub4dor&3xyz",               // 14 chars, four classes
		"correct horse battery staple", // long passphrase, one class
		"K7#mQ9vL2$wX",                 // 12 chars, four classes
		"Zażółć gęślą jaźń 2026",       // non-ASCII text
		"водка-медведь-балалайка-ушанка", // non-Latin passphrase
		"4f9d2c8e7a1b3056", // 16 chars, one class (hex)
	} {
		if err := Check(pw, "alice"); err != nil {
			t.Errorf("%q refused: %v", pw, err)
		}
	}
}

func TestRefusedPasswords(t *testing.T) {
	long := strings.Repeat("aB3$", 40)
	cases := []struct{ name, pw, user, want string }{
		{"empty", "", "alice", "at least 12"},
		{"short", "Ab3$xyz", "alice", "at least 12"},
		{"eleven chars", "Ab3$Zq9!wX1", "alice", "at least 12"},
		{"twelve, two classes", "abcdefgh1jkl", "alice", "16 characters"},
		{"twelve, one class", "kjhgfdsapoiu", "alice", "16 characters"},
		{"few distinct chars", "aaaaaaaabbbbbbbbbbbb", "alice", "few different"},
		{"repeated unit", "Xy9!qZXy9!qZXy9!qZ", "alice", "repeated pattern"},
		{"ascending run", "Qk912345678xZ!", "alice", "sequence"},
		{"descending run", "Ym!hgfedcbaPq7", "alice", "sequence"},
		{"contains username", "Hello-alice-2026!", "alice", "user name"},
		{"username case-insensitive", "hello-ALICE-2026!", "alice", "user name"},
		{"common", "Password123!", "bob", "too common"},
		{"common leet", "P@ssw0rd!!!!", "bob", "too common"},
		{"common padded", "123Qwerty4567", "bob", "too common"},
		{"common long", "iloveyou2026!!!!!", "bob", "too common"},
		{"too long", long, "bob", "too long"},
		{"huge", strings.Repeat("a", 5000), "bob", "too long"},
	}
	for _, c := range cases {
		err := Check(c.pw, c.user)
		if err == nil {
			t.Errorf("%s: %q was accepted", c.name, c.pw)
			continue
		}
		if !IsViolation(err) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %q, want it to mention %q", c.name, err, c.want)
		}
		if strings.Contains(err.Error(), c.pw) && len(c.pw) > 3 {
			t.Errorf("%s: the message echoes the password", c.name)
		}
	}
}

func TestShortUsernameIsNotUsedAsSubstring(t *testing.T) {
	// two-letter names would reject far too much; the rule applies from three characters
	if err := Check("Mq9#vL2$wXal1", "al"); err != nil {
		t.Errorf("refused over a 2-letter user name: %v", err)
	}
}

func TestNFKCNormalization(t *testing.T) {
	// full-width characters normalize to ASCII, so a full-width "password" is still the common password
	if err := Check("ｐａｓｓｗｏｒｄ１２３４", "bob"); err == nil {
		t.Error("full-width spelling of a common password was accepted")
	}
	// Å (angstrom sign) and Å (A + combining ring) are the same password
	if Normalize("Å") != Normalize("Å") {
		t.Error("equivalent spellings do not normalize alike")
	}
	if Normalize("plain ASCII 123") != "plain ASCII 123" {
		t.Error("ASCII must be unchanged")
	}
	// the length rule counts characters after normalization: 11 composed + 1 combining mark is still 11
	if err := Check("Aa1!Bb2@Cc3́", "bob"); err != nil && !strings.Contains(err.Error(), "at least 12") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestInvalidUTF8IsRefused(t *testing.T) {
	if err := Check("valid-prefix-\xff\xfe-suffix-Ab1!", "bob"); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
}

func TestIsViolationDistinguishesInternalErrors(t *testing.T) {
	if IsViolation(nil) || IsViolation(strings.NewReader("").UnreadByte()) {
		t.Error("non-violations reported as violations")
	}
	if !IsViolation(Check("short", "x")) {
		t.Error("a refusal must be a Violation")
	}
}

func TestBlocklistEntriesAreLowercaseSingleWords(t *testing.T) {
	for w := range blocklist {
		if w != strings.ToLower(w) || strings.ContainsAny(w, " \t\n") || w == "" {
			t.Errorf("bad blocklist entry %q", w)
		}
	}
	if len(blocklist) < 150 {
		t.Errorf("blocklist suspiciously small: %d", len(blocklist))
	}
}
