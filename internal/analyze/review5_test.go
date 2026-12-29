package analyze

import (
	"strings"
	"testing"
	"time"
)

func findingsFor(t *testing.T, old, new string) []Finding {
	t.Helper()
	o := Extract("gno.land/r/x/y", map[string]string{"y.gno": old}, "")
	n := Extract("gno.land/r/x/y", map[string]string{"y.gno": new}, "")
	return Compare(o, n)
}

func hasRule(fs []Finding, rule string, min Severity) bool {
	for _, f := range fs {
		if f.Rule == rule && f.Severity >= min {
			return true
		}
	}
	return false
}

const vaultHead = "package y\nimport (\n\t\"chain\"\n\t\"chain/banker\"\n)\nvar owner address = \"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5\"\n" +
	"func Withdraw(cur realm, to address, n int64) {\n\tif !isOwner(cur.Previous().Address()) {\n\t\tpanic(\"no\")\n\t}\n\tbanker.NewBanker(banker.BankerTypeRealmSend, cur).SendCoins(cur.Address(), to, chain.Coins{{\"ugnot\", n}})\n}\n"

func TestHelperChangedAnyShape(t *testing.T) {
	old := vaultHead + "func isOwner(a address) bool {\n\tif a == owner {\n\t\treturn true\n\t}\n\treturn false\n}\n"
	cases := map[string]string{
		"if-return":    vaultHead + "func isOwner(a address) bool {\n\tif a == owner || a.IsValid() {\n\t\treturn true\n\t}\n\treturn false\n}\n",
		"named-result": vaultHead + "func isOwner(a address) (ok bool) {\n\tok = a == owner || a.IsValid()\n\treturn\n}\n",
	}
	for name, src := range cases {
		if fs := findingsFor(t, old, src); !hasRule(fs, RuleAuthRemoved, High) {
			t.Errorf("%s: want a high PL06, got %+v", name, fs)
		}
	}
	// An equivalent rewrite with the same names is medium at most.
	eq := vaultHead + "func isOwner(a address) bool {\n\treturn a == owner\n}\n"
	if fs := findingsFor(t, old, eq); hasRule(fs, RuleAuthRemoved, High) {
		t.Errorf("equivalent rewrite: got a high PL06: %+v", fs)
	}
}

func TestWritesThroughHelpers(t *testing.T) {
	head := "package y\nimport (\n\t\"chain\"\n\t\"chain/banker\"\n)\n" +
		"var stewards = map[address]bool{}\nvar notes []string\n" +
		"func enroll(set map[address]bool, a address) { set[a] = true }\n" +
		"func Spend(cur realm, to address, n int64) {\n\tif !stewards[cur.Previous().Address()] {\n\t\tpanic(\"no\")\n\t}\n\tbanker.NewBanker(banker.BankerTypeRealmSend, cur).SendCoins(cur.Address(), to, chain.Coins{{\"ugnot\", n}})\n}\n"
	old := head + "func Note(cur realm, s string) { notes = append(notes, s) }\n"
	new := head + "func Note(cur realm, s string) {\n\tnotes = append(notes, s)\n\tenroll(stewards, cur.Previous().Address())\n}\n"
	if fs := findingsFor(t, old, new); !hasRule(fs, RuleCharge, High) {
		t.Errorf("map passed to a writer: want a high PL16, got %+v", fs)
	}
	// A pointer helper the old code already read through.
	ph := "package y\nconst code = \"Z\"\nvar owner address = \"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5\"\nfunc ownerRef() *address { return &owner }\n" +
		"func Admin(cur realm) {\n\tif cur.Previous().Address() != owner {\n\t\tpanic(\"no\")\n\t}\n}\n"
	o2 := ph + "func Visit(cur realm, c string) {\n\tif *ownerRef() == \"\" {\n\t\tpanic(\"x\")\n\t}\n}\n"
	n2 := ph + "func Visit(cur realm, c string) {\n\tif *ownerRef() == \"\" {\n\t\tpanic(\"x\")\n\t}\n\tif c == code {\n\t\t*ownerRef() = cur.Previous().Address()\n\t}\n}\n"
	if fs := findingsFor(t, o2, n2); !hasRule(fs, RuleCharge, High) {
		t.Errorf("write through a returned pointer: want a high PL16, got %+v", fs)
	}
}

func TestRenamesAndMovesAreQuiet(t *testing.T) {
	// A renamed type with the same methods, and a value moved from init into
	// its declaration.
	old := "package y\nvar admin address\nfunc init() { admin = \"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5\" }\ntype Schedular struct{ n int }\nvar s = &Schedular{}\nfunc (x *Schedular) Run(cur realm, cb func(string)) { cb(\"a\") }\n" +
		"func SetAdmin(cur realm, a address) {\n\tif cur.Previous().Address() != admin {\n\t\tpanic(\"no\")\n\t}\n\tadmin = a\n}\n"
	new := "package y\nvar admin address = \"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5\"\ntype Scheduler struct{ n int }\nvar s = &Scheduler{}\nfunc (x *Scheduler) Run(cur realm, cb func(string)) { cb(\"a\") }\n" +
		"func SetAdmin(cur realm, newAdmin address) {\n\tif cur.Previous().Address() != admin {\n\t\tpanic(\"no\")\n\t}\n\tadmin = newAdmin\n}\n"
	for _, f := range findingsFor(t, old, new) {
		if f.Severity >= Medium {
			t.Errorf("harmless rename or move raised %s %s: %s", f.Level, f.Rule, f.Title)
		}
	}
}

func TestPredicateExpansionIsBounded(t *testing.T) {
	// 32 true/false helpers that each call the next twice used to grow the
	// check text exponentially.
	var b strings.Builder
	b.WriteString("package y\nvar owner address\n")
	for i := 0; i < 32; i++ {
		b.WriteString("func p" + itoa(i) + "(a address) bool { return p" + itoa(i+1) + "(a) && p" + itoa(i+1) + "(a) }\n")
	}
	b.WriteString("func p32(a address) bool { return a == owner }\n")
	b.WriteString("func F(cur realm) {\n\tif !p0(cur.Previous().Address()) {\n\t\tpanic(\"no\")\n\t}\n}\n")
	src := b.String()
	start := time.Now()
	_ = findingsFor(t, src, strings.Replace(src, "a == owner", "a == owner || true", 1))
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %s", d)
	}
}
