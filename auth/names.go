package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/devXpro/mcp-gatekeeper/core"
)

// tokenBytes is the entropy of session cookies, setup links and invites.
const tokenBytes = 32

// newToken returns a fresh secret: 32 random bytes as base64url without padding (43 characters).
func newToken() string {
	b := make([]byte, tokenBytes)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashToken is sha256(token), the only form a secret is stored in.
func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// appSessionLabel separates the stored hash of a native client's session token from a browser's (sessionHash).
const appSessionLabel = "app"

// sessionHash is how a session token is stored (core.Session.IDHash): sha256(token) for a browser's cookie value, as
// before v0.5.0, and sha256("app" || 0x00 || token) for a native client's header token. The two never meet: an app
// token presented as a cookie hashes to a row that does not exist, here and in a release that ignores the session
// kind (v0.4.x after a downgrade). The public session id (core.SessionID) is derived from the stored hash either way.
func sessionHash(kind core.SessionKind, token string) []byte {
	if kind != core.SessionApp {
		return hashToken(token)
	}
	h := sha256.New()
	h.Write([]byte(appSessionLabel))
	h.Write([]byte{0})
	h.Write([]byte(token))
	return h.Sum(nil)
}

// wellFormedToken reports whether s can be a token newToken made, so junk never reaches the store.
func wellFormedToken(s string) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil
}

// MaxNameLen is the longest name of a person, an account or a passkey, in characters.
const MaxNameLen = 40

// ErrInvalidName is wrapped by NormalizeName's errors.
var ErrInvalidName = errors.New("invalid name")

// NormalizeName trims a display name (a person, an account, a passkey) and checks it: 1 to 40 characters, at least one
// visible character (hasVisible), no control characters, no line or paragraph separators, no bidirectional controls,
// and no double quotes, backslashes or backticks. Names reach the identity claims modules get and the assistants' answers, where a line break or a quote
// could pass for an instruction of its own. Package people takes the same rule (people.Options.NormalizeName).
func NormalizeName(v string) (string, error) {
	n, problem := checkName(v)
	if problem != "" {
		return "", fmt.Errorf("%w: it %s", ErrInvalidName, problem)
	}
	return n, nil
}

// checkName is NormalizeName with the problem as a phrase ("must be 1 to 40 characters"); "" means the name is fine.
func checkName(v string) (string, string) {
	v = strings.TrimSpace(v)
	if n := utf8.RuneCountInString(v); n < 1 || n > MaxNameLen {
		return "", fmt.Sprintf("must be 1 to %d characters", MaxNameLen)
	}
	if !utf8.ValidString(v) || strings.ContainsFunc(v, badNameRune) {
		return "", "must not contain control characters, line breaks, quotes, backslashes or backticks"
	}
	if !hasVisible(v) {
		return "", "must contain at least one visible character"
	}
	return v, ""
}

// hasVisible reports whether s has a character a reader can see: a rune that is not invisible and not a combining mark
// (a mark with no base draws nothing, and a base makes the name visible anyway). A name without one is drawn empty by
// every module and app that shows it.
func hasVisible(s string) bool {
	for _, r := range s {
		if !invisibleRune(r) && !unicode.IsMark(r) {
			return true
		}
	}
	return false
}

// invisibleRune reports whether r draws nothing: a control, format, surrogate, private-use, space or line or
// paragraph separator character (Unicode categories Cc, Cf, Cs, Co, Zs, Zl, Zp), or a default-ignorable code point:
// the Hangul fillers, U+034F, the Khmer inherent vowels, the variation selectors, the unassigned tag block and the
// like, which are not all in those categories.
func invisibleRune(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Co, unicode.Zs, unicode.Zl, unicode.Zp,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// Code points a name may not hold besides the control characters. They are numbers, not literals, so this file never
// carries a bidirectional control itself.
const (
	lineSeparator      = 0x2028
	paragraphSeparator = 0x2029
	bidiEmbedFirst     = 0x202a // LRE, RLE, PDF, LRO, RLO
	bidiEmbedLast      = 0x202e
	bidiIsolateFirst   = 0x2066 // LRI, RLI, FSI, PDI
	bidiIsolateLast    = 0x2069
	leftToRightMark    = 0x200e
	rightToLeftMark    = 0x200f
	arabicLetterMark   = 0x061c
)

func badNameRune(r rune) bool {
	switch {
	case unicode.IsControl(r), r == '"', r == '\\', r == '`', r == utf8.RuneError:
		return true
	case r == lineSeparator, r == paragraphSeparator, r == leftToRightMark, r == rightToLeftMark, r == arabicLetterMark:
		return true
	case r >= bidiEmbedFirst && r <= bidiEmbedLast, r >= bidiIsolateFirst && r <= bidiIsolateLast:
		return true
	}
	return false
}

// platforms name a passkey after the device that made it, when the client sent no name. Order matters: an iPad may say
// "Macintosh", every iPhone browser says "Mac OS X".
var platforms = []struct{ marker, name string }{
	{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"CrOS", "ChromeOS"},
	{"Macintosh", "Mac"}, {"Mac OS X", "Mac"}, {"Windows", "Windows"}, {"Linux", "Linux"},
}

// defaultPasskeyName is the platform in the User-Agent, or "Passkey".
func defaultPasskeyName(userAgent string) string {
	for _, p := range platforms {
		if strings.Contains(userAgent, p.marker) {
			return p.name
		}
	}
	return "Passkey"
}

// clip cuts s to at most n bytes without splitting a character.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
