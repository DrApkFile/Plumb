package analyze

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/DrApkFile/tofauti/internal/source"
)

func load(t *testing.T, dir string) *Shape {
	t.Helper()
	p, err := source.LoadDir(filepath.Join("..", "..", "testdata", dir))
	if err != nil {
		t.Fatal(err)
	}
	return Extract(p.Path, p.Files, source.GnoVersion(p.Files["gnomod.toml"]))
}

func key(f Finding) string { return f.Level + " " + f.Rule + " " + f.Func }

func TestExtractVault(t *testing.T) {
	s := load(t, "vault/v1")
	if !s.IsRealm || s.Path != "gno.land/r/demo/vault" {
		t.Fatalf("path/realm wrong: %q %v", s.Path, s.IsRealm)
	}
	w := s.Funcs["Withdraw"]
	if w == nil || !w.Crossing || !w.Exported || w.Sig != "(realm, int64)" || !w.Calls["SendCoins"] || !w.Calls["b.SendCoins"] {
		t.Fatalf("Withdraw read wrong: %+v", w)
	}
	if b := s.Funcs["Balance"]; b == nil || b.Crossing || b.Sig != "(address) int64" {
		t.Fatalf("Balance read wrong: %+v", b)
	}
	if s.Consts["FeeBps"].Text != "30" {
		t.Fatalf("FeeBps = %q", s.Consts["FeeBps"].Text)
	}
	if _, ok := s.Addrs["g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx"]; !ok {
		t.Fatal("owner address not found")
	}
	if len(s.Unparsed) != 0 {
		t.Fatalf("unexpected unparsed files %v", s.Unparsed)
	}
}

func TestCompareVault(t *testing.T) {
	fs := Compare(load(t, "vault/v1"), load(t, "vault/v2"))
	var got []string
	for _, f := range fs {
		got = append(got, key(f))
	}
	// Exactly these, in this order. Nothing for Deposit (a renamed local and
	// a new call into an imported realm), Balance or Render (unchanged).
	want := []string{
		"high TF06 Withdraw",       // owner check gone
		"high TF01 EmergencySweep", // new function that moves coins
		"high TF08 ",               // new hard-coded address
		"high TF04 Bump",           // stopped crossing
		"medium TF07 ",             // imports a realm
		"medium TF09 ",             // FeeBps 30 -> 300
		"medium TF10 ",             // exported *avl.Tree
		"medium TF01 Use",          // new callable function
		"medium TF11 Use",          // caller-supplied hook
		"low TF07 ",                // imports avl
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	if !sort.SliceIsSorted(fs, func(i, j int) bool { return fs[i].Severity > fs[j].Severity }) {
		t.Error("findings not ordered by severity")
	}
}

func TestCompareSameIsClean(t *testing.T) {
	a := load(t, "vault/v1")
	if fs := Compare(a, a); len(fs) != 0 {
		t.Fatalf("same version gave findings: %+v", fs)
	}
}

func TestPurePackageIsLower(t *testing.T) {
	old := Extract("gno.land/p/demo/math", map[string]string{"m.gno": "package math\nfunc Add(a, b int) int { return a + b }\n"}, "")
	nw := Extract("gno.land/p/demo/math", map[string]string{"m.gno": "package math\nfunc Add(a, b int) int { return a + b }\nfunc SetOwner(x int) {}\nfunc Sub(a, b int) int { return a - b }\n"}, "")
	for _, f := range Compare(old, nw) {
		if f.Severity > Low {
			t.Errorf("pure package should not raise %s: %+v", f.Level, f)
		}
	}
}

func TestSignatureChangeAndRemoval(t *testing.T) {
	old := Extract("gno.land/r/x/y", map[string]string{"y.gno": `package y
func Pay(cur realm, to address, n int64) {}
func Gone(cur realm) {}
func (s *Store) Get(k string) string { return "" }
type Store struct{}
`}, "")
	nw := Extract("gno.land/r/x/y", map[string]string{"y.gno": `package y
func Pay(cur realm, recipient address, n uint64) {}
func (s *Store) Get(k string) string { return "" }
type Store struct{}
`}, "")
	have := map[string]bool{}
	for _, f := range Compare(old, nw) {
		have[key(f)] = true
	}
	for _, m := range []string{"medium TF03 Pay", "medium TF02 Gone"} {
		if !have[m] {
			t.Errorf("missing %q, have %v", m, have)
		}
	}
	if have["medium TF03 Store.Get"] {
		t.Error("unchanged method reported")
	}
}

func TestHelperStartsMovingCoins(t *testing.T) {
	old := Extract("gno.land/r/x/y", map[string]string{"y.gno": "package y\nfunc pay() {}\n"}, "")
	nw := Extract("gno.land/r/x/y", map[string]string{"y.gno": "package y\nimport \"chain/banker\"\nfunc pay() { b := banker.NewBanker(banker.BankerTypeRealmSend); b.SendCoins(a, c, d) }\n"}, "")
	found := false
	for _, f := range Compare(old, nw) {
		if f.Rule == RuleNowMovesCoins && f.Func == "pay" && f.Severity == Medium {
			found = true
		}
	}
	if !found {
		t.Error("internal helper that starts moving coins not reported")
	}
}

// Newer Gno syntax the Go parser rejects still gets compared, approximately.
func TestFallbackScanner(t *testing.T) {
	src0 := "package y\n\nconst Fee = 5\n\nfunc Withdraw(cur realm, mut n int64) {\n\tif caller != owner { panic(\"no\") }\n\tsend(n)\n}\n"
	src1 := "package y\n\nconst Fee = 50\n\nfunc Withdraw(cur realm, mut n int64) {\n\t// owner check removed\n\tb.SendCoins(x, y, z)\n}\n\nfunc Steal(cur realm, mut f func()) { f() }\n"
	old := Extract("gno.land/r/x/y", map[string]string{"y.gno": src0}, "0.10")
	nw := Extract("gno.land/r/x/y", map[string]string{"y.gno": src1}, "0.10")
	if len(nw.Unparsed) != 1 {
		t.Fatalf("expected the fallback to be used, unparsed=%v", nw.Unparsed)
	}
	w := nw.Funcs["Withdraw"]
	if w == nil || !w.Crossing || !w.Approx || w.Line != 5 {
		t.Fatalf("fallback read Withdraw wrong: %+v", w)
	}
	have := map[string]bool{}
	for _, f := range Compare(old, nw) {
		have[key(f)] = true
		if f.Rule != RuleApproximate && f.Func != "" && !f.Approx {
			t.Errorf("finding from fallback not marked approximate: %+v", f)
		}
	}
	for _, m := range []string{"high TF06 Withdraw", "high TF05 Withdraw", "medium TF01 Steal", "medium TF11 Steal", "medium TF09 ", "info TF13 "} {
		if !have[m] {
			t.Errorf("missing %q, have %v", m, have)
		}
	}
}

func TestStripCommentsKeepsLines(t *testing.T) {
	src := "a // x\n/* b\nc */ d \"// not\" `/*raw*/`\n"
	got := stripComments(src)
	if strings.Count(got, "\n") != strings.Count(src, "\n") {
		t.Fatal("line count changed")
	}
	if strings.Contains(got, "x") || strings.Contains(got, "c */") || !strings.Contains(got, `"// not"`) || !strings.Contains(got, "`/*raw*/`") {
		t.Fatalf("stripComments = %q", got)
	}
}

func TestParseSeverity(t *testing.T) {
	if s, on, err := ParseSeverity("high"); s != High || !on || err != nil {
		t.Fatal("high")
	}
	if _, on, err := ParseSeverity("none"); on || err != nil {
		t.Fatal("none")
	}
	if _, _, err := ParseSeverity("urgent"); err == nil {
		t.Fatal("bad level accepted")
	}
}

// Read-only getters stay quiet; exported functions that write realm state
// without crossing are called out (gno.land issue 6654, gap 1).
func TestGettersAndUncrossedWriters(t *testing.T) {
	old := Extract("gno.land/r/x/y", map[string]string{"y.gno": `package y
var count int
var tree = avl.NewTree()
func Count() int { return count }
func Touch() int { return count }
`}, "")
	nw := Extract("gno.land/r/x/y", map[string]string{"y.gno": `package y
var count int
var tree = avl.NewTree()
func Count() int { return count }
func Touch() int { tree.Set("k", 1); return count }
func Total() int { return count * 2 }
func Reset() { count = 0 }
func Withdraw2() int { n := count; return n }
`}, "")
	have := map[string]Severity{}
	for _, f := range Compare(old, nw) {
		have[f.Rule+" "+f.Func] = f.Severity
	}
	if have["TF01 Total"] != Low {
		t.Errorf("new getter should be low, got %v", have["TF01 Total"])
	}
	if have["TF01 Withdraw2"] != Low {
		t.Errorf("admin-sounding getter should stay low, got %v", have["TF01 Withdraw2"])
	}
	if have["TF01 Reset"] != Medium {
		t.Errorf("new uncrossed writer should be medium, got %v", have["TF01 Reset"])
	}
	if have["TF04 Touch"] != High {
		t.Errorf("function that starts writing state without crossing should be high, got %v (all: %v)", have["TF04 Touch"], have)
	}
	if _, ok := have["TF01 Count"]; ok {
		t.Error("unchanged getter reported")
	}
}
