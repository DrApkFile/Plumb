package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DrApkFile/tofauti/internal/source"
)

func vault(t *testing.T, v string) *source.Package {
	t.Helper()
	p, err := source.LoadDir(filepath.Join("..", "..", "testdata", "vault", v))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildAndRender(t *testing.T) {
	r := Build(vault(t, "v1"), vault(t, "v2"), Options{Context: 3, Tool: "tofauti", Version: "test"})
	if top, ok := r.Highest(); !ok || top.String() != "high" {
		t.Fatalf("highest = %v %v", top, ok)
	}
	if r.Counts["high"] != 4 || r.Counts["medium"] != 5 || r.Counts["low"] != 1 {
		t.Fatalf("counts = %v", r.Counts)
	}

	var txt bytes.Buffer
	Text(&txt, r, false, false)
	out := txt.String()
	for _, want := range []string{"What to read first: 4 high, 5 medium, 1 low", "Access check may be gone: Withdraw", "+const FeeBps = 300 // 3%", "changed  vault.gno"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q", want)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("color codes in no-color output")
	}

	var sum bytes.Buffer
	Text(&sum, r, false, true)
	if strings.Contains(sum.String(), "@@") {
		t.Error("summary output has diffs")
	}

	var md bytes.Buffer
	Markdown(&md, r, false)
	m := md.String()
	for _, want := range []string{"| Level | Change | Where | Why it matters |", "<details><summary>vault.gno", "```diff"} {
		if !strings.Contains(m, want) {
			t.Errorf("markdown missing %q", want)
		}
	}

	var js bytes.Buffer
	if err := JSON(&js, r, true); err != nil {
		t.Fatal(err)
	}
	var back Result
	if err := json.Unmarshal(js.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Findings) != 10 || back.Findings[0].Level != "high" || back.Files[0].Diff != "" {
		t.Fatalf("json round trip wrong: %d findings, first %q", len(back.Findings), back.Findings[0].Level)
	}
}

func TestSafeStripsTerminalControl(t *testing.T) {
	evil := "ok\x1b[2J\x1b]0;pwned\x07\rline\u202etxt\u200b"
	got := Safe(evil)
	if strings.ContainsAny(got, "\x1b\x07\r\u202e\u200b") {
		t.Fatalf("control characters survived: %q", got)
	}
	if !strings.Contains(got, `\u{1b}`) || !strings.Contains(got, `\u{202e}`) {
		t.Fatalf("controls not shown as escapes: %q", got)
	}
	if Safe("tab\tand\nnewline é") != "tab\tand\nnewline é" {
		t.Fatal("ordinary text changed")
	}
}

func TestHiddenCharactersFinding(t *testing.T) {
	old := &source.Package{Name: "a", Path: "gno.land/r/x/y", Files: map[string]string{"y.gno": "package y\nfunc IsAdmin(a address) bool { return false }\n"}}
	// "Trojan Source": a right-to-left override makes the comment look like it ends early.
	nw := &source.Package{Name: "b", Path: "gno.land/r/x/y", Files: map[string]string{"y.gno": "package y\nfunc IsAdmin(a address) bool { /*\u202e } \u2066if true {\u2069 \u2066*/ return true }\n"}}
	r := Build(old, nw, Options{Context: 1, Tool: "t"})
	if len(r.Findings) == 0 || r.Findings[0].Rule != "TF14" || r.Findings[0].Line != 2 {
		t.Fatalf("hidden characters not reported first: %+v", r.Findings)
	}
	var txt bytes.Buffer
	Text(&txt, r, false, false)
	if strings.ContainsRune(txt.String(), '\u202e') {
		t.Fatal("bidi override printed raw")
	}
}

func TestMarkdownFenceAndCells(t *testing.T) {
	if f := fence("a ```` b"); f != "`````" {
		t.Fatalf("fence = %q", f)
	}
	if fence("plain") != "```" {
		t.Fatal("default fence")
	}
	if got := mdCell("a|b <script> `x`"); strings.ContainsAny(got, "<>`") || !strings.Contains(got, `\|`) {
		t.Fatalf("mdCell = %q", got)
	}
}

func TestAddedAndRemovedFiles(t *testing.T) {
	old := &source.Package{Name: "a", Files: map[string]string{"a.gno": "package a\n", "a_test.gno": "package a\n"}}
	nw := &source.Package{Name: "b", Files: map[string]string{"b.gno": "package a\n", "a_test.gno": "package a\n// more\n"}}
	r := Build(old, nw, Options{Context: 3})
	st := map[string]FileChange{}
	for _, f := range r.Files {
		st[f.Name] = f
	}
	if st["a.gno"].Status != "removed" || !strings.Contains(st["a.gno"].Diff, "+++ /dev/null") {
		t.Errorf("removed file: %+v", st["a.gno"])
	}
	if st["b.gno"].Status != "added" || !strings.Contains(st["b.gno"].Diff, "--- /dev/null") {
		t.Errorf("added file: %+v", st["b.gno"])
	}
	if st["a_test.gno"].Status != "changed" || st["a_test.gno"].Diff != "" || st["a_test.gno"].Added != 1 {
		t.Errorf("test file diff should be counted but hidden: %+v", st["a_test.gno"])
	}
	r2 := Build(old, nw, Options{Context: 3, IncludeTests: true})
	for _, f := range r2.Files {
		if f.Name == "a_test.gno" && f.Diff == "" {
			t.Error("-tests did not include the test diff")
		}
	}
}

func TestDifferentDeployer(t *testing.T) {
	mod := func(c string) string { return "module = \"gno.land/r/x/y\"\n\n[addpkg]\n  creator = \"" + c + "\"\n" }
	files := func(c string) map[string]string {
		return map[string]string{"y.gno": "package y\n", "gnomod.toml": mod(c)}
	}
	a := "g1tpq0klxwkd5m48hahagwnstrvqepaz7rzw4t0l"
	b := "g1lk9wxrt8ddhd0xmnvv9e8vtk5yyq0lr2ln9snv"
	same := Build(&source.Package{Name: "o", Path: "gno.land/r/x/y", Remote: true, Files: files(a)},
		&source.Package{Name: "n", Path: "gno.land/r/x/y", Remote: true, Files: files(a)}, Options{})
	if len(same.Findings) != 0 {
		t.Fatalf("same deployer gave findings: %+v", same.Findings)
	}
	diff := Build(&source.Package{Name: "o", Path: "gno.land/r/x/y", Remote: true, Files: files(a)},
		&source.Package{Name: "n", Path: "gno.land/r/x/y", Remote: true, Files: files(b)}, Options{})
	if len(diff.Findings) != 1 || diff.Findings[0].Rule != "TF15" {
		t.Fatalf("different deployer not reported: %+v", diff.Findings)
	}
	var txt bytes.Buffer
	Text(&txt, diff, false, true)
	if !strings.Contains(txt.String(), "Deployed by: "+a+" → "+b) {
		t.Fatal("deployers not shown in the header")
	}
}
