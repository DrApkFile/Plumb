package diff

import (
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// lcs returns the length of the longest common subsequence (reference DP).
func lcs(a, b []string) int {
	dp := make([][]int, len(a)+1)
	for i := range dp {
		dp[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] > dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	return dp[0][0]
}

func randLines(r *rand.Rand, n int) []string {
	alpha := []string{"a", "b", "c", "d", "}", "", "return nil"}
	out := make([]string, n)
	for i := range out {
		out[i] = alpha[r.Intn(len(alpha))]
	}
	return out
}

// TestLinesProperties checks, on random inputs, that the script rebuilds both
// texts, that indices are consistent, and that it is minimal (its Equal count
// is the LCS length).
func TestLinesProperties(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for iter := 0; iter < 3000; iter++ {
		a := randLines(r, r.Intn(14))
		b := randLines(r, r.Intn(14))
		edits := Lines(a, b)
		var ga, gb []string
		eq := 0
		for _, e := range edits {
			switch e.Op {
			case Equal:
				eq++
				if a[e.A] != e.Text || b[e.B] != e.Text {
					t.Fatalf("bad equal index %+v", e)
				}
				ga, gb = append(ga, e.Text), append(gb, e.Text)
			case Delete:
				if a[e.A] != e.Text || e.B != -1 {
					t.Fatalf("bad delete %+v", e)
				}
				ga = append(ga, e.Text)
			case Insert:
				if b[e.B] != e.Text || e.A != -1 {
					t.Fatalf("bad insert %+v", e)
				}
				gb = append(gb, e.Text)
			}
		}
		if strings.Join(ga, "\n") != strings.Join(a, "\n") || len(ga) != len(a) {
			t.Fatalf("old side not rebuilt: %q vs %q", ga, a)
		}
		if strings.Join(gb, "\n") != strings.Join(b, "\n") || len(gb) != len(b) {
			t.Fatalf("new side not rebuilt: %q vs %q", gb, b)
		}
		if want := lcs(a, b); eq != want {
			t.Fatalf("not minimal: %d equal lines, LCS is %d (a=%q b=%q)", eq, want, a, b)
		}
	}
}

// joinFile is the inverse of SplitLines: lines plus a final newline.
func joinFile(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestSplitLines(t *testing.T) {
	cases := map[string][]string{
		"":           nil,
		"a":          {"a"},
		"a\n":        {"a"},
		"a\r\nb\r\n": {"a", "b"},
		"a\n\n":      {"a", ""},
	}
	for in, want := range cases {
		got := SplitLines(in)
		if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
			t.Errorf("SplitLines(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUnifiedEqual(t *testing.T) {
	if got := Unified("a", "b", "x\ny\n", "x\ny\n", 3); got != "" {
		t.Fatalf("equal texts gave a diff: %q", got)
	}
}

// applyUnified applies a unified diff produced by Unified to old and returns
// the result, checking every hunk header and context line on the way.
func applyUnified(t *testing.T, old []string, patch string) []string {
	t.Helper()
	lines := SplitLines(patch)
	if len(lines) < 2 {
		t.Fatalf("short patch %q", patch)
	}
	var out []string
	pos := 0 // next unread index in old
	for i := 2; i < len(lines); {
		var as, al, bs, bl int
		hdr := lines[i]
		if !parseHeader(hdr, &as, &al, &bs, &bl) {
			t.Fatalf("bad header %q", hdr)
		}
		start := as - 1
		if al == 0 {
			start = as
		}
		out = append(out, old[pos:start]...)
		if len(out)+1 != bs && !(bl == 0 && len(out) == bs) {
			t.Fatalf("header %q: new start %d but %d lines written", hdr, bs, len(out))
		}
		pos = start
		i++
		gotA, gotB := 0, 0
		for i < len(lines) && !strings.HasPrefix(lines[i], "@@") {
			l := lines[i]
			switch l[0] {
			case ' ':
				if old[pos] != l[1:] {
					t.Fatalf("context mismatch at old %d: %q vs %q", pos, old[pos], l[1:])
				}
				out = append(out, l[1:])
				pos++
				gotA++
				gotB++
			case '-':
				if old[pos] != l[1:] {
					t.Fatalf("delete mismatch at old %d", pos)
				}
				pos++
				gotA++
			case '+':
				out = append(out, l[1:])
				gotB++
			}
			i++
		}
		if gotA != al || gotB != bl {
			t.Fatalf("header %q says -%d +%d, body has -%d +%d", hdr, al, bl, gotA, gotB)
		}
	}
	return append(out, old[pos:]...)
}

func parseHeader(h string, as, al, bs, bl *int) bool {
	h = strings.TrimPrefix(h, "@@ -")
	h = strings.TrimSuffix(h, " @@")
	parts := strings.Split(h, " +")
	if len(parts) != 2 {
		return false
	}
	pr := func(s string, start, n *int) bool {
		f := strings.Split(s, ",")
		*n = 1
		if _, err := sscan(f[0], start); err != nil {
			return false
		}
		if len(f) == 2 {
			if _, err := sscan(f[1], n); err != nil {
				return false
			}
		}
		return true
	}
	return pr(parts[0], as, al) && pr(parts[1], bs, bl)
}

func sscan(s string, v *int) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, os.ErrInvalid
		}
		n = n*10 + int(c-'0')
	}
	*v = n
	return 1, nil
}

// TestUnifiedRoundTrip applies our own patches back onto the old text.
func TestUnifiedRoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for iter := 0; iter < 2000; iter++ {
		// Normalise the way files are read: a trailing empty line is the
		// file's final newline, not a line.
		a := SplitLines(strings.Join(randLines(r, r.Intn(30)), "\n"))
		b := SplitLines(strings.Join(randLines(r, r.Intn(30)), "\n"))
		ctx := r.Intn(4)
		p := Unified("a", "b", joinFile(a), joinFile(b), ctx)
		if p == "" {
			if strings.Join(a, "\n") != strings.Join(b, "\n") {
				t.Fatalf("no diff for different texts")
			}
			continue
		}
		got := applyUnified(t, a, p)
		if strings.Join(got, "\n") != strings.Join(b, "\n") || len(got) != len(b) {
			t.Fatalf("round trip failed (ctx %d)\npatch:\n%s\ngot %q want %q", ctx, p, got, b)
		}
	}
}

// TestAgainstPatch cross-checks with the system's patch(1) when it exists:
// an independent implementation must accept every patch we write.
func TestAgainstPatch(t *testing.T) {
	if _, err := exec.LookPath("patch"); err != nil {
		t.Skip("patch(1) not installed")
	}
	r := rand.New(rand.NewSource(11))
	dir := t.TempDir()
	for iter := 0; iter < 150; iter++ {
		a := randLines(r, 1+r.Intn(40))
		b := randLines(r, 1+r.Intn(40))
		oldText := strings.Join(a, "\n") + "\n"
		newText := strings.Join(b, "\n") + "\n"
		p := Unified("f", "f", oldText, newText, 3)
		if p == "" {
			continue
		}
		f := filepath.Join(dir, "f")
		if err := os.WriteFile(f, []byte(oldText), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("patch", "-s", "--no-backup-if-mismatch", f)
		cmd.Stdin = strings.NewReader(p)
		if outb, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("patch refused our diff: %v %s\n%s", err, outb, p)
		}
		got, _ := os.ReadFile(f)
		if string(got) != newText {
			t.Fatalf("patch produced different text")
		}
	}
}

func TestStats(t *testing.T) {
	e := Lines([]string{"a", "b", "c"}, []string{"a", "x", "c", "d"})
	ad, rm := Stats(e)
	if ad != 2 || rm != 1 {
		t.Fatalf("stats = +%d -%d, want +2 -1", ad, rm)
	}
}

func BenchmarkLargeFile(b *testing.B) {
	r := rand.New(rand.NewSource(3))
	a := randLines(r, 5000)
	c := append([]string(nil), a...)
	for i := 0; i < 50; i++ {
		c[r.Intn(len(c))] = "changed"
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Lines(a, c)
	}
}

// TestWorkCap: two big files with nothing in common must not exhaust memory;
// the result is still a valid (if not minimal) script.
func TestWorkCap(t *testing.T) {
	old := MaxWork
	MaxWork = 1 << 16
	defer func() { MaxWork = old }()
	a := make([]string, 3000)
	b := make([]string, 3000)
	for i := range a {
		a[i] = "a" + strings.Repeat("x", i%7)
		b[i] = "b" + strings.Repeat("y", i%5)
	}
	edits := Lines(a, b)
	ad, rm := Stats(edits)
	if ad != 3000 || rm != 3000 {
		t.Fatalf("fallback stats +%d -%d", ad, rm)
	}
	p := Unified("a", "b", joinFile(a), joinFile(b), 3)
	if got := applyUnified(t, a, p); strings.Join(got, "\n") != strings.Join(b, "\n") {
		t.Fatal("fallback diff does not apply")
	}
}
