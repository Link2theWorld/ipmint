// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strings"
	"unicode/utf8"
)

// style is an ANSI SGR parameter list; "" means unstyled.
type style string

const (
	stNone   style = ""
	stBold   style = "1"
	stDim    style = "2"
	stRed    style = "31"
	stGreen  style = "32"
	stYellow style = "33"
	stCyan   style = "36"
	stHead   style = "1;36"
	// Badges: bold text on a coloured background.
	stBadgeGreen  style = "1;30;42"
	stBadgeYellow style = "1;30;43"
	stBadgeRed    style = "1;37;41"
	stBadgeDim    style = "1;37;100"
)

type cell struct {
	text string
	st   style
}

func c(text string, st style) cell { return cell{text, st} }
func plain(text string) cell       { return cell{text: text} }

func width(s string) int { return utf8.RuneCountInString(s) }

func truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if width(s) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

func pad(s string, w int) string {
	if n := w - width(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

// wrap breaks s into lines of at most max columns at word boundaries.
func wrap(s string, max int) []string {
	if max < 10 {
		max = 10
	}
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		// Hard-split words longer than a line, except URLs: a broken link
		// cannot be copied, so those are allowed to overflow.
		for width(word) > max && !strings.Contains(word, "://") {
			if line != "" {
				lines = append(lines, line)
				line = ""
			}
			r := []rune(word)
			lines = append(lines, string(r[:max]))
			word = string(r[max:])
		}
		switch {
		case line == "":
			line = word
		case width(line)+1+width(word) <= max:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		lines = []string{""}
	}
	return lines
}

// table is a simple auto-fitting text table.
type table struct {
	head []string
	rows [][]cell
}

func (t *table) add(cells ...cell) { t.rows = append(t.rows, cells) }

// layout computes column widths that fit into avail columns, shrinking the
// widest columns first and never going below a readable minimum.
func (t *table) layout(avail int) []int {
	n := len(t.head)
	w := make([]int, n)
	for i, h := range t.head {
		w[i] = width(h)
	}
	for _, row := range t.rows {
		for i := 0; i < n && i < len(row); i++ {
			if cw := width(row[i].text); cw > w[i] {
				w[i] = cw
			}
		}
	}
	const gap, minCol = 2, 6
	total := func() int {
		sum := gap * (n - 1)
		for _, x := range w {
			sum += x
		}
		return sum
	}
	for total() > avail {
		widest := 0
		for i := range w {
			if w[i] > w[widest] {
				widest = i
			}
		}
		if w[widest] <= minCol {
			break
		}
		w[widest]--
	}
	return w
}
