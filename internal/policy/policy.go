// Package policy is the password policy. It is code, not configuration: no environment variable or setting can
// loosen it (docs/PROTOCOL.md, SECURITY.md "Hard rules"). Raising the bar means editing this file and its tests.
package policy

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// MinRunes is the minimum length in characters after NFKC normalization.
	MinRunes = 12
	// StrongRunes is the length from which character classes are no longer required.
	StrongRunes = 16
	// MaxBytes bounds the input that reaches Argon2 and the checks below.
	MaxBytes = 128
	// minClasses is the number of character classes required below StrongRunes (lower, upper, digit, other).
	minClasses = 3
)

// Violation is the reason a password was refused. Messages never contain the password.
type Violation struct{ msg string }

func (v *Violation) Error() string { return v.msg }

func bad(msg string) error { return &Violation{msg} }

// IsViolation reports whether err is a policy refusal (as opposed to an internal failure).
func IsViolation(err error) bool {
	var v *Violation
	return errors.As(err, &v)
}

// Normalize returns the NFKC form used for hashing and checking, so equivalent Unicode spellings of one
// password are the same password. ASCII passwords are unchanged.
func Normalize(pw string) string { return norm.NFKC.String(pw) }

// Check applies the policy to a new password for the given user name.
func Check(password, username string) error {
	if len(password) > MaxBytes*4 { // refuse absurd input before normalizing it
		return bad("password is too long")
	}
	pw := Normalize(password)
	if len(pw) > MaxBytes {
		return bad("password is too long (at most 128 bytes)")
	}
	if !utf8.ValidString(pw) {
		return bad("password must be valid text")
	}
	n := utf8.RuneCountInString(pw)
	if n < MinRunes {
		return bad("password must be at least 12 characters")
	}
	if n < StrongRunes && classes(pw) < minClasses {
		return bad("use at least 16 characters, or 12 with three of: lower case, upper case, digits, symbols")
	}
	if distinct(pw) < 5 {
		return bad("password uses too few different characters")
	}
	if periodic(pw) || longestRun(pw) >= 8 {
		return bad("password is a repeated pattern or a sequence")
	}
	low := strings.ToLower(pw)
	if u := strings.ToLower(strings.TrimSpace(username)); len(u) >= 3 && strings.Contains(low, u) {
		return bad("password must not contain the user name")
	}
	if common(low) {
		return bad("password is too common")
	}
	return nil
}

func classes(s string) int {
	var lo, up, dg, ot bool
	for _, r := range s {
		switch {
		case unicode.IsLower(r) && r < 128:
			lo = true
		case unicode.IsUpper(r) && r < 128:
			up = true
		case unicode.IsDigit(r) && r < 128:
			dg = true
		default:
			ot = true
		}
	}
	c := 0
	for _, b := range []bool{lo, up, dg, ot} {
		if b {
			c++
		}
	}
	return c
}

func distinct(s string) int {
	seen := map[rune]struct{}{}
	for _, r := range s {
		seen[unicode.ToLower(r)] = struct{}{}
	}
	return len(seen)
}

// periodic reports a string that is one short unit repeated ("abababababab", "xyz123xyz123xyz123").
func periodic(s string) bool {
	r := []rune(strings.ToLower(s))
	for p := 1; p <= len(r)/2 && p <= 6; p++ {
		ok := true
		for i := p; i < len(r); i++ {
			if r[i] != r[i-p] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// longestRun is the longest run of consecutive code points going up or down by one ("12345678", "hgfedcba").
func longestRun(s string) int {
	r := []rune(strings.ToLower(s))
	best, up, down := 1, 1, 1
	for i := 1; i < len(r); i++ {
		if r[i] == r[i-1]+1 {
			up++
		} else {
			up = 1
		}
		if r[i] == r[i-1]-1 {
			down++
		} else {
			down = 1
		}
		best = max(best, up, down)
	}
	return best
}

var leet = strings.NewReplacer("0", "o", "1", "l", "!", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s")

// common reports a password that is, or is a trivial variation of, a blocklisted one: the same with letters
// swapped for look-alike digits or symbols, or with digits and symbols appended or prepended.
func common(low string) bool {
	var letters strings.Builder
	for _, r := range low {
		if unicode.IsLetter(r) {
			letters.WriteRune(r)
		}
	}
	// Trim first: leet maps "!" to "i", which would turn trailing "!!!!" into letters.
	core := strings.TrimFunc(low, func(r rune) bool { return !unicode.IsLetter(r) })
	for _, c := range []string{low, core, leet.Replace(core), letters.String(), leet.Replace(low)} {
		if _, hit := blocklist[c]; hit {
			return true
		}
	}
	return false
}

var blocklist = func() map[string]struct{} {
	m := map[string]struct{}{}
	for _, w := range strings.Fields(blockWords) {
		m[w] = struct{}{}
		m[leet.Replace(w)] = struct{}{}
	}
	return m
}()

// blockWords: very common passwords and keyboard patterns, lower case. Entries shorter than the minimum length
// still matter because digits and symbols around them are stripped before lookup.
const blockWords = `
password passw0rd passwort parola motdepasse contrasena senha wachtwoord
qwerty qwertyuiop qwertz azerty asdfgh asdfghjkl zxcvbn zxcvbnm qazwsx qazwsxedc 1qaz2wsx zaq12wsx
letmein welcome welcome1 admin administrator root toor login master superuser guest default changeme secret
iloveyou monkey dragon football baseball basketball hockey soccer batman superman spiderman starwars pokemon
sunshine princess shadow trustno1 whatever freedom michael jordan hunter ranger buster killer joshua
charlie thomas robert daniel andrew jessica jennifer ashley nicole hannah amanda maggie tigger summer winter
spring autumn january february march april august september october november december
internet computer samsung google facebook twitter youtube netflix amazon microsoft apple iphone android
abc123 abcdef abcdefgh abcd1234 test testing tester user username temp temporary demo example sample
football1 liverpool chelsea arsenal barcelona realmadrid manchester ferrari porsche mercedes corvette mustang
yankees cowboys lakers
qwerty123 qwerty1 password1 password12 password123 passw0rd1 p4ssw0rd
parolparol pass pass123 passpass mypassword mypass newpassword yourpassword thepassword
nikolos paste pastepaste clipboard
lublulublu privet privet123 parol123 qwerty12345 zaqwsx
`
