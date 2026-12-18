package main

import (
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// Terminal colours for the banner and the text report. Colour is used only
// on a terminal, never with NO_COLOR, TERM=dumb or --no-color, so pipes and
// files get plain text.
const (
	cReset = "\x1b[0m"
	cWhite = "\x1b[1;97m"
	cDim   = "\x1b[2m"
)

// logo is "jsift" in figlet's slant font.
const logo = `       _      _ ______
      (_)____(_) __/ /_
     / / ___/ / /_/ __/
    / (__  ) / __/ /_
 __/ /____/_/_/  \__/
/___/`

// colorOK reports whether w should get colour: only a terminal does, and
// never when the user or the environment asks for plain text.
func colorOK(w io.Writer, noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTerminal(w)
}

// printBanner writes the startup banner — the logo in bold with a dim
// "thelabx.io" right-aligned under it — to w (stderr, on a terminal only).
func printBanner(w io.Writer, color bool) {
	bold, dim, reset := cWhite, cDim, cReset
	if !color {
		bold, dim, reset = "", "", ""
	}
	lines := strings.Split(logo, "\n")
	width := 0
	for _, l := range lines {
		if n := utf8.RuneCountInString(l); n > width {
			width = n
		}
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(bold + l + reset + "\n")
	}
	const footer = "thelabx.io"
	pad := width - utf8.RuneCountInString(footer)
	if pad < 0 {
		pad = 0
	}
	b.WriteString("\n" + strings.Repeat(" ", pad) + dim + footer + reset + "\n\n")
	io.WriteString(w, b.String())
}
