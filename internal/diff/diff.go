// Package diff computes line diffs (Myers' O(ND) algorithm) and renders them
// as unified-diff hunks. It has no dependencies outside the standard library.
package diff

import (
	"fmt"
	"strings"
)

// Op is the kind of an edit.
type Op int

const (
	Equal Op = iota
	Delete
	Insert
)

// Edit is one line of an edit script. For Equal and Delete, A is the line's
// 0-based index in the old text; for Equal and Insert, B is its index in the
// new text. The unused index is -1.
type Edit struct {
	Op   Op
	A, B int
	Text string
}

// SplitLines splits text into lines without their trailing newline. A final
// newline does not produce an empty last line. Windows line endings are
// normalised so that CRLF and LF versions of the same file compare equal.
func SplitLines(text string) []string {
	if text == "" {
		return nil
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	return strings.Split(text, "\n")
}

// Lines returns the shortest edit script turning a into b.
func Lines(a, b []string) []Edit {
	// Trim the common prefix and suffix first: most real diffs are small
	// changes in large files, and this keeps the O(ND) search short.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}

	edits := make([]Edit, 0, len(a)+len(b))
	for i := 0; i < pre; i++ {
		edits = append(edits, Edit{Equal, i, i, a[i]})
	}
	mid := myers(a[pre:len(a)-suf], b[pre:len(b)-suf])
	for _, e := range mid {
		if e.A >= 0 {
			e.A += pre
		}
		if e.B >= 0 {
			e.B += pre
		}
		edits = append(edits, e)
	}
	for i := 0; i < suf; i++ {
		ai, bi := len(a)-suf+i, len(b)-suf+i
		edits = append(edits, Edit{Equal, ai, bi, a[ai]})
	}
	return edits
}

// MaxWork caps the memory the diff may use, counted in saved trace cells
// (8 bytes each): about 256 MB. Two large, completely different files (for
// example from a hostile or broken node) would otherwise need gigabytes. Past
// the cap the middle part is shown as removed-then-added, which is still a
// correct diff, just not the shortest one.
var MaxWork = 32 << 20

// myers is the classic greedy forward algorithm with a saved trace for
// backtracking. Memory is O(D * (N+M)), bounded by MaxWork.
func myers(a, b []string) []Edit {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}
	max := n + m
	off := max
	v := make([]int, 2*max+2)
	var trace [][]int
	found := false
	work := 0
	for d := 0; d <= max && !found; d++ {
		work += len(v)
		if work > MaxWork {
			return replaceAll(a, b)
		}
		snap := make([]int, len(v))
		copy(snap, v)
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1] // move down: insertion
			} else {
				x = v[off+k-1] + 1 // move right: deletion
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = true
				break
			}
		}
	}

	// Backtrack from (n, m) through the saved V arrays.
	var rev []Edit
	x, y := n, m
	for d := len(trace) - 1; d >= 0; d-- {
		vd := trace[d]
		k := x - y
		var prevK int
		if k == -d || (k != d && vd[off+k-1] < vd[off+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := vd[off+prevK]
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			x--
			y--
			rev = append(rev, Edit{Equal, x, y, a[x]})
		}
		if d > 0 {
			if x == prevX {
				y--
				rev = append(rev, Edit{Insert, -1, y, b[y]})
			} else {
				x--
				rev = append(rev, Edit{Delete, x, -1, a[x]})
			}
		}
	}
	out := make([]Edit, len(rev))
	for i := range rev {
		out[i] = rev[len(rev)-1-i]
	}
	return out
}

// replaceAll is the fallback script: every old line removed, every new line
// added.
func replaceAll(a, b []string) []Edit {
	out := make([]Edit, 0, len(a)+len(b))
	for i, l := range a {
		out = append(out, Edit{Delete, i, -1, l})
	}
	for i, l := range b {
		out = append(out, Edit{Insert, -1, i, l})
	}
	return out
}

// Stats counts inserted and deleted lines.
func Stats(edits []Edit) (added, removed int) {
	for _, e := range edits {
		switch e.Op {
		case Insert:
			added++
		case Delete:
			removed++
		}
	}
	return
}

// Hunk is one block of a unified diff.
type Hunk struct {
	AStart, ALen int // 1-based start line in the old text, line count
	BStart, BLen int
	Edits        []Edit
}

// Header returns the "@@ -a,b +c,d @@" line.
func (h Hunk) Header() string {
	return fmt.Sprintf("@@ -%s +%s @@", rng(h.AStart, h.ALen), rng(h.BStart, h.BLen))
}

func rng(start, n int) string {
	if n == 1 {
		return fmt.Sprintf("%d", start)
	}
	return fmt.Sprintf("%d,%d", start, n)
}

// Hunks groups an edit script into hunks with ctx lines of context around
// each change. Changes closer than 2*ctx lines share a hunk.
func Hunks(edits []Edit, ctx int) []Hunk {
	if ctx < 0 {
		ctx = 0
	}
	var changes []int
	for i, e := range edits {
		if e.Op != Equal {
			changes = append(changes, i)
		}
	}
	if len(changes) == 0 {
		return nil
	}
	var hunks []Hunk
	i := 0
	for i < len(changes) {
		start := changes[i] - ctx
		if start < 0 {
			start = 0
		}
		end := changes[i] + ctx
		j := i + 1
		for j < len(changes) && changes[j]-ctx <= end+1 {
			end = changes[j] + ctx
			j++
		}
		if end >= len(edits) {
			end = len(edits) - 1
		}
		hunks = append(hunks, makeHunk(edits, start, end))
		i = j
	}
	return hunks
}

func makeHunk(edits []Edit, start, end int) Hunk {
	h := Hunk{Edits: edits[start : end+1]}
	// Find where this hunk starts in each text: the first index on each side,
	// or, for a side with no lines in the hunk, the position just after the
	// last earlier line on that side.
	aPos, bPos := 0, 0
	for _, e := range edits[:start] {
		if e.Op != Insert {
			aPos = e.A + 1
		}
		if e.Op != Delete {
			bPos = e.B + 1
		}
	}
	for _, e := range h.Edits {
		if e.Op != Insert {
			h.ALen++
		}
		if e.Op != Delete {
			h.BLen++
		}
	}
	h.AStart, h.BStart = aPos+1, bPos+1
	// Unified-diff convention: an empty range starts at the line before.
	if h.ALen == 0 {
		h.AStart = aPos
	}
	if h.BLen == 0 {
		h.BStart = bPos
	}
	return h
}

// Unified renders a complete unified diff of two texts. It returns "" when
// the texts are equal.
func Unified(oldName, newName, oldText, newText string, ctx int) string {
	return UnifiedEdits(oldName, newName, Lines(SplitLines(oldText), SplitLines(newText)), ctx)
}

// UnifiedEdits renders an edit script already computed with Lines.
func UnifiedEdits(oldName, newName string, edits []Edit, ctx int) string {
	hunks := Hunks(edits, ctx)
	if len(hunks) == 0 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", oldName, newName)
	for _, h := range hunks {
		sb.WriteString(h.Header())
		sb.WriteByte('\n')
		for _, e := range h.Edits {
			switch e.Op {
			case Equal:
				sb.WriteByte(' ')
			case Delete:
				sb.WriteByte('-')
			case Insert:
				sb.WriteByte('+')
			}
			sb.WriteString(e.Text)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}
