package checks

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"linumerator/checks/probe"
)

// TestFontCoversName checks that every letter of the name has a glyph whose rows all
// share one width, so the letters cannot drift out of alignment.
func TestFontCoversName(t *testing.T) {
	for _, ch := range bannerName {
		glyph, ok := font[ch]
		if !ok {
			t.Fatalf("no glyph for %q", ch)
		}
		for r, row := range glyph {
			if len(row) != len(glyph[0]) {
				t.Errorf("glyph %q row %d is %d wide, want %d", ch, r, len(row), len(glyph[0]))
			}
		}
	}
}

// TestBannerGeometry checks the rendered banner: six rows (letters + shadow), only
// block, shadow and space characters once colour is stripped, and narrow enough for an
// 80-column terminal.
func TestBannerGeometry(t *testing.T) {
	lines := renderBanner()
	if len(lines) != fontHeight+1 {
		t.Fatalf("banner has %d rows, want %d", len(lines), fontHeight+1)
	}
	for i, line := range lines {
		plain := probe.StripANSI(line)
		if w := utf8.RuneCountInString(plain); w > 80 {
			t.Errorf("row %d is %d columns wide, over 80: %q", i, w, plain)
		}
		for _, r := range plain {
			if r != pixelLit && r != pixelShadow && r != ' ' {
				t.Errorf("row %d has unexpected character %q", i, r)
			}
		}
	}
	// The letter rows must contain lit pixels; the last row is shadow only.
	if !strings.ContainsRune(probe.StripANSI(lines[0]), pixelLit) {
		t.Error("top row has no lit pixels")
	}
	if strings.ContainsRune(probe.StripANSI(lines[fontHeight]), pixelLit) {
		t.Error("shadow row must not contain lit pixels")
	}
}

// TestBannerPlainText checks that stripping colour (as the report file and a
// non-terminal stdout do) leaves no escape codes and keeps the run context.
func TestBannerPlainText(t *testing.T) {
	var buf bytes.Buffer
	printBanner(&buf, 18)
	plain := probe.StripANSI(buf.String())
	if strings.Contains(plain, "\033") {
		t.Fatal("escape codes survive StripANSI")
	}
	for _, want := range []string{"host", "user", "mode", "checks 18", "started", "never exploits"} {
		if !strings.Contains(plain, want) {
			t.Errorf("banner missing %q:\n%s", want, plain)
		}
	}
}
