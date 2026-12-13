package auth

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Code points are written as numbers or escapes so this file carries no invisible character itself.
func runes(rs ...rune) string { return string(rs) }

func TestHasVisible(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"latin", "Alice", true},
		{"latin with accents", "Zo\u00eb", true},
		{"cyrillic", "\u0410\u043b\u0438\u0441\u0430", true},
		{"cjk", "\u7231\u4e3d\u4e1d", true},
		{"hangul", "\uc568\ub9ac\uc2a4", true},
		{"arabic", "\u0623\u0644\u064a\u0633", true},
		{"devanagari with vowel signs", "\u0905\u0932\u0940\u0938", true},
		{"emoji only", "\U0001F3E0", true},
		{"emoji family with joiners", "\U0001F468\u200d\U0001F469\u200d\U0001F467", true},
		{"emoji with a variation selector", "\u2764\ufe0f", true},
		{"flag", "\U0001F1F5\U0001F1F1", true},
		{"visible next to a zero-width space", "A" + runes(0x200B), true},
		{"a zero-width space before a letter", runes(0x200B) + "A", true},
		{"a letter and its combining mark", "e\u0301", true},
		{"digits", "42", true},
		{"punctuation", "...", true},
		{"a dotted circle with a mark", "\u25cc\u0301", true},

		{"empty", "", false},
		{"spaces only", "   ", false},
		{"a tab", "\t", false},
		{"a no-break space", runes(0x00A0), false},
		{"an ideographic space", runes(0x3000), false},
		{"an em space", runes(0x2003), false},
		{"zero-width space", runes(0x200B), false},
		{"several zero-width characters", runes(0x200B, 0x200C, 0x200D, 0xFEFF), false},
		{"word joiner", runes(0x2060), false},
		{"function application and invisible operators", runes(0x2061, 0x2062, 0x2063, 0x2064), false},
		{"left-to-right mark", runes(0x200E), false},
		{"right-to-left mark", runes(0x200F), false},
		{"arabic letter mark", runes(0x061C), false},
		{"bidi override and isolate", runes(0x202E, 0x2066, 0x2069), false},
		{"soft hyphen", runes(0x00AD), false},
		{"line separator", runes(0x2028), false},
		{"paragraph separator", runes(0x2029), false},
		{"hangul filler", runes(0x3164), false},
		{"hangul choseong filler", runes(0x115F), false},
		{"hangul jungseong filler", runes(0x1160), false},
		{"halfwidth hangul filler", runes(0xFFA0), false},
		{"combining grapheme joiner", runes(0x034F), false},
		{"mongolian free variation selectors", runes(0x180B, 0x180C, 0x180D, 0x180E, 0x180F), false},
		{"variation selector only", runes(0xFE0F), false},
		{"every variation selector 1 to 16", runes(0xFE00, 0xFE01, 0xFE0E, 0xFE0F), false},
		{"a supplementary variation selector", runes(0xE0100), false},
		{"tag characters", runes(0xE0001, 0xE0020, 0xE0041, 0xE007F), false},
		{"unassigned default ignorable in the tag block", runes(0xE0000, 0xE0080, 0xE0FFF), false},
		{"a private-use character", runes(0xE000), false},
		{"a combining mark alone", "\u0301", false},
		{"combining marks after invisible characters", runes(0x200B) + "\u0301\u0302", false},
		{"an enclosing mark alone", runes(0x20DD), false},
		{"a spacing mark alone", runes(0x0903), false},
		{"a control character", runes(0x0000, 0x0007), false},
		{"next line", runes(0x0085), false},
		{"a mix of every invisible kind", " " + runes(0x200B, 0x2060, 0x3164, 0xFE0F, 0xE0041, 0x202E) + "\t", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hasVisible(tc.in), "%+q", tc.in)
		})
	}
}

func TestNormalizeNameRefusesInvisibleNames(t *testing.T) {
	for _, bad := range []string{
		runes(0x200B), runes(0x200B, 0x200B, 0x200B), runes(0x2060), runes(0x200F), runes(0x3164), runes(0xFE0F),
		runes(0xE0041, 0xE0042), "  " + runes(0x200B) + "  ", runes(0x00A0, 0x2003), "\u0301",
		strings.Repeat(runes(0x200B), 40),
	} {
		_, err := NormalizeName(bad)
		require.ErrorIs(t, err, ErrInvalidName, "%+q", bad)
	}
	// Names the other rules do not catch first say what is wrong.
	for _, bad := range []string{runes(0x200B), runes(0x2060), runes(0x3164), runes(0xFE0F), runes(0xE0041), "\u0301"} {
		_, err := NormalizeName(bad)
		assert.EqualError(t, err, "invalid name: it must contain at least one visible character", "%+q", bad)
	}
	got, err := NormalizeName(" \U0001F3E0 ")
	require.NoError(t, err)
	assert.Equal(t, "\U0001F3E0", got)
}
