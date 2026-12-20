package checks

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"linumerator/checks/probe"
)

// bannerName is the word drawn in the banner. Every letter must have a glyph in font.
const bannerName = "LINUMERATOR"

// fontHeight is the number of pixel rows in every glyph.
const fontHeight = 5

// font is a small pixel font: '#' is a lit pixel. Each glyph's rows share one width.
// The banner is built from it at run time (rather than stored as pre-drawn art) so the
// letters, spacing and shadow always line up; TestBannerGeometry guards that.
var font = map[rune][fontHeight]string{
	'L': {"#    ", "#    ", "#    ", "#    ", "#####"},
	'I': {"###", " # ", " # ", " # ", "###"},
	'N': {"#   #", "##  #", "# # #", "#  ##", "#   #"},
	'U': {"#   #", "#   #", "#   #", "#   #", " ### "},
	'M': {"#   #", "## ##", "# # #", "#   #", "#   #"},
	'E': {"#####", "#    ", "#### ", "#    ", "#####"},
	'R': {"#### ", "#   #", "#### ", "#  # ", "#   #"},
	'A': {" ### ", "#   #", "#####", "#   #", "#   #"},
	'T': {"#####", "  #  ", "  #  ", "  #  ", "  #  "},
	'O': {" ### ", "#   #", "#   #", "#   #", " ### "},
}

const (
	pixelLit    = '█'
	pixelShadow = '░'
)

// gradient is the 256-colour ramp the letters are painted with, left to right
// (cyan -> blue -> violet -> magenta).
var gradient = []int{51, 45, 39, 33, 63, 99, 135, 171, 207, 201}

const (
	shadowColour = 238 // dark grey drop shadow
	dimColour    = 245 // tagline and labels
)

func fg(code int) string     { return fmt.Sprintf("\033[38;5;%dm", code) }
func fgBold(code int) string { return fmt.Sprintf("\033[1;38;5;%dm", code) }

const escReset = "\033[0m"

// bannerGrid lays the name out in lit pixels, one blank column between letters, and
// adds a drop shadow one cell down and to the right of every lit pixel. The grid is one
// row and one column larger than the letters, to hold the shadow.
func bannerGrid() [][]rune {
	width := 0
	for i, ch := range []rune(bannerName) {
		if i > 0 {
			width++
		}
		width += len(font[ch][0])
	}

	grid := make([][]rune, fontHeight+1)
	for r := range grid {
		grid[r] = []rune(strings.Repeat(" ", width+1))
	}

	col := 0
	for i, ch := range []rune(bannerName) {
		if i > 0 {
			col++
		}
		glyph := font[ch]
		for r := 0; r < fontHeight; r++ {
			for c, px := range glyph[r] {
				if px == '#' {
					grid[r][col+c] = pixelLit
				}
			}
		}
		col += len(glyph[0])
	}

	// The shadow only fills blank cells, so it never covers a letter.
	for r := 0; r < fontHeight; r++ {
		for c := 0; c < width; c++ {
			if grid[r][c] == pixelLit && grid[r+1][c+1] == ' ' {
				grid[r+1][c+1] = pixelShadow
			}
		}
	}
	return grid
}

// renderBanner paints the grid: each lit pixel takes the gradient colour for its
// column, the shadow is dark grey. Trailing blanks are trimmed from every row.
func renderBanner() []string {
	grid := bannerGrid()
	width := len(grid[0])

	lines := make([]string, 0, len(grid))
	for _, row := range grid {
		end := len(row)
		for end > 0 && row[end-1] == ' ' {
			end--
		}

		var b strings.Builder
		b.WriteString("  ")
		current := ""
		for c, px := range row[:end] {
			esc := current
			switch px {
			case pixelLit:
				esc = fgBold(gradient[c*len(gradient)/width])
			case pixelShadow:
				esc = fg(shadowColour)
			}
			if esc != current {
				b.WriteString(esc)
				current = esc
			}
			b.WriteRune(px)
		}
		b.WriteString(escReset)
		lines = append(lines, b.String())
	}
	return lines
}

// gradientRule is a horizontal line the width of the banner, painted with the same ramp.
func gradientRule() string {
	width := len(bannerGrid()[0])
	var b strings.Builder
	b.WriteString("  ")
	current := ""
	for c := 0; c < width; c++ {
		if esc := fg(gradient[c*len(gradient)/width]); esc != current {
			b.WriteString(esc)
			current = esc
		}
		b.WriteRune('─')
	}
	b.WriteString(escReset)
	return b.String()
}

// printBanner writes the banner and the run context: host, the account the scan runs
// as, whether that is root (full view) or a low-privilege view, and how many checks
// will run. Colour is stripped by the output writer when stdout is not a terminal, when
// NO_COLOR is set, and always in the report file.
func printBanner(out io.Writer, checks int) {
	fmt.Fprintln(out)
	for _, line := range renderBanner() {
		fmt.Fprintln(out, line)
	}
	fmt.Fprintln(out, "  "+fg(dimColour)+"Linux privilege-escalation scanner · confirmed paths · never exploits"+escReset)
	fmt.Fprintln(out, gradientRule())

	label := func(s string) string { return fg(dimColour) + s + escReset }
	value := func(s string) string { return "\033[1m" + s + escReset }

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	uid := os.Geteuid()
	user := probe.System().UserName(uid)
	if user == "" {
		user = "uid " + fmt.Sprint(uid)
	} else {
		user = fmt.Sprintf("%s (uid %d)", user, uid)
	}

	mode := probe.Wrap("root - full view", probe.EscGreen)
	if uid != 0 {
		mode = probe.Wrap("low-privilege - sudoers, cron and SUID results may be incomplete",
			probe.SevEscape(probe.SevMedium))
	}

	fmt.Fprintf(out, "  %s %s   %s %s\n", label("host"), value(host), label("user"), value(user))
	fmt.Fprintf(out, "  %s %s\n", label("mode"), mode)
	fmt.Fprintf(out, "  %s %s   %s %s\n", label("checks"), value(fmt.Sprint(checks)),
		label("started"), value(time.Now().Format("2006-01-02 15:04:05")))
	fmt.Fprintln(out, gradientRule())
}
