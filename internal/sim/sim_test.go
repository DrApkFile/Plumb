package sim

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DrApkFile/plumb/internal/analyze"
	"github.com/DrApkFile/plumb/internal/source"
)

func TestSplitSig(t *testing.T) {
	p, r := splitSig("(realm, int64, address) (string, error)")
	if strings.Join(p, "|") != "realm|int64|address" || strings.Join(r, "|") != "string|error" {
		t.Fatalf("%q %q", p, r)
	}
	p, r = splitSig("(realm, map[string]int, func(int) bool) bool")
	if len(p) != 3 || p[2] != "func(int) bool" || r[0] != "bool" {
		t.Fatalf("%q %q", p, r)
	}
}

func shapeOf(t *testing.T, dir string) (*analyze.Shape, map[string]string) {
	t.Helper()
	p, err := source.LoadDir(filepath.Join("..", "..", "testdata", dir))
	if err != nil {
		t.Fatal(err)
	}
	return analyze.Extract(p.Path, p.Files, ""), p.Files
}

func TestPlan(t *testing.T) {
	sh, _ := shapeOf(t, "simvault/v1")
	ps := Personas(&Version{Label: "old", Shape: sh, State: map[string]string{"owner": "g1535fpuxnsqn7en8wq6tg9v24f7625q208gj07d"}}, &Version{Label: "new", Shape: sh})
	names := []string{}
	for _, p := range ps {
		names = append(names, p.Name)
	}
	// The chain's owner, then the owner written in the code (a different
	// address here), each its own caller.
	if strings.Join(names, ",") != "deployer,admin:owner,admin:owner(new),stranger,realm" || ps[1].Addr != "g1535fpuxnsqn7en8wq6tg9v24f7625q208gj07d" {
		t.Fatalf("personas %v %+v", names, ps)
	}
	calls, skipped := Plan(sh, ps, 0)
	byFunc := map[string]int{}
	for _, c := range calls {
		byFunc[c.Func]++
		if c.Func == "Render" || c.Func == "Fee" {
			t.Fatalf("planned a non-crossing function: %+v", c)
		}
	}
	// SetFee and Withdraw take a signed int: 6 argument sets x 5 callers;
	// SetOwner takes an address: 3 sets x 5 callers.
	if byFunc["Withdraw"] != 30 || byFunc["SetFee"] != 30 || byFunc["SetOwner"] != 15 || len(skipped) != 0 {
		t.Fatalf("plan %v skipped %v", byFunc, skipped)
	}
	// A cap drops whole functions and says so.
	calls, skipped = Plan(sh, ps, 20)
	if len(calls) > 20 || len(skipped) == 0 {
		t.Fatalf("cap: %d calls, skipped %v", len(calls), skipped)
	}
	// Parameters plumb cannot fill are skipped with the reason.
	odd := analyze.Extract("gno.land/r/x/y", map[string]string{"y.gno": "package y\nfunc Do(cur realm, m map[string]int) {}\n"}, "")
	if _, sk := Plan(odd, ps, 0); len(sk) != 1 || !strings.Contains(sk[0], "map[string]int") {
		t.Fatalf("skipped %v", sk)
	}
}

func TestLiteralForIsSafe(t *testing.T) {
	sh := analyze.Extract("gno.land/r/x/y", map[string]string{"y.gno": `package y
var owner address = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"
var name = "n"
var fee int64 = 3
var on = true
var tree = avl.NewTree()
type T int
var custom T
`}, "")
	cases := []struct {
		name, val, want string
		ok              bool
	}{
		{"owner", "g1535fpuxnsqn7en8wq6tg9v24f7625q208gj07d", `address("g1535fpuxnsqn7en8wq6tg9v24f7625q208gj07d")`, true},
		{"owner", `g1x") ; panic("pwned`, "", false},
		{"name", "a\"\n}\nfunc init() { panic(1) }", `"a\"\n}\nfunc init() { panic(1) }"`, true},
		{"fee", "42", "42", true},
		{"fee", "4; panic(1)", "", false},
		{"fee", "999999999999999999999999999999", "", false},
		{"name", `a\\b`, "", false},
		{"name", "abc… (12 more bytes)", "", false},
		{"on", "false", "false", true},
		{"tree", "(struct{...})", "", false},
		{"custom", "3", "", false},
		{"missing", "3", "", false},
	}
	for _, c := range cases {
		got, ok := literalFor(sh, c.name, c.val)
		if ok != c.ok || got != c.want {
			t.Errorf("%s=%q: got %q %v, want %q %v", c.name, c.val, got, ok, c.want, c.ok)
		}
	}
}

func TestParseOutcome(t *testing.T) {
	n := "abc123"
	o := &Outcome{}
	parseOutcome(o, "x\n\n// Output:\n// PLUMBabc123REALM 990ugnot\n// PLUMBabc123CALLER 10ugnot\n// PLUMBabc123RET 7\n// PLUMBabc123END\n", n)
	if !o.Ran || !o.OK || o.RealmAfter != "990ugnot" || o.CallerAfter != "10ugnot" || o.Returns != "7" {
		t.Fatalf("%+v", o)
	}
	o = &Outcome{}
	parseOutcome(o, "x\n\n// Error:\n// only owner\n", n)
	if !o.Ran || o.OK || o.Error != "only owner" {
		t.Fatalf("%+v", o)
	}
	// The realm printed "Error:" itself, then the call went through.
	o = &Outcome{}
	parseOutcome(o, "x\n\n// Output:\n// Error:\n// fake refusal\n// PLUMBabc123REALM 1ugnot\n// PLUMBabc123END\n", n)
	if !o.OK {
		t.Fatalf("a printed Error: line hid a call that went through: %+v", o)
	}
	// The realm printed plumb's markers without the nonce, then panicked.
	o = &Outcome{}
	parseOutcome(o, "x\n\n// Output:\n// PLUMBxxxxxxEND\n\n// Error:\n// boom\n", n)
	if o.OK || o.Error != "boom" {
		t.Fatalf("forged marker: %+v", o)
	}
	// Only plumb's own file path, with the nonce, is a harness error.
	o = &Outcome{}
	parseOutcome(o, "x\n\n// Error:\n// gno.land/r/uabc123/pabc123z0003/z.gno:16:2: something\n", n)
	if o.Ran {
		t.Fatalf("a harness error counted as the realm refusing: %+v", o)
	}
	o = &Outcome{}
	parseOutcome(o, "x\n\n// Error:\n// gno.land/r/uzzzzzzz/pzzzzzzz0003/z.gno:16:2: forged\n", n)
	if !o.Ran || o.OK {
		t.Fatalf("a realm message dressed as a harness error was dropped: %+v", o)
	}
}

func TestCompareOutcomes(t *testing.T) {
	sh, _ := shapeOf(t, "simvault/v1")
	v := &Version{Shape: sh, Coins: DefaultCoins}
	call := func(fn, persona string) Call {
		return Call{Key: fn + "|" + persona + "|typical", Func: fn, Persona: Persona{Name: persona}, ArgSet: "typical"}
	}
	old := &Side{Built: true, Outcomes: map[string]*Outcome{
		"SetOwner|stranger|typical": {Call: call("SetOwner", "stranger"), Ran: true, Error: "only owner"},
		"Withdraw|admin|typical":    {Call: call("Withdraw", "admin"), Ran: true, OK: true, RealmAfter: "990000ugnot"},
		"SetFee|admin|typical":      {Call: call("SetFee", "admin"), Ran: true, OK: true, RealmAfter: "1000000ugnot"},
	}}
	nw := &Side{Built: true, Outcomes: map[string]*Outcome{
		"SetOwner|stranger|typical": {Call: call("SetOwner", "stranger"), Ran: true, OK: true, RealmAfter: "1000000ugnot"},
		"Withdraw|admin|typical":    {Call: call("Withdraw", "admin"), Ran: true, OK: true, RealmAfter: "900000ugnot"},
		"SetFee|admin|typical":      {Call: call("SetFee", "admin"), Ran: true, Error: "paused"},
	}}
	got := map[string]analyze.Severity{}
	for _, d := range Compare(old, nw, v, v) {
		got[d.Func+" "+d.Kind] = d.Severity
	}
	if got["SetOwner now-allows"] != analyze.High || got["Withdraw pays-differently"] != analyze.High || got["SetFee now-refuses"] != analyze.Medium {
		t.Fatalf("%v", got)
	}
}

func TestFiletestQuotesEverything(t *testing.T) {
	c := Call{Func: "SetOwner", Persona: Persona{Name: "stranger", Addr: FakeAddr("stranger")}, Args: []string{`address("` + FakeAddr("x") + `")`}}
	src := filetest("z0001", "n0", "gno.land/r/plumbtest/vault", source.RealmAddress("gno.land/r/plumbtest/vault"), DefaultCoins, c, styles[0], false)
	for _, want := range []string{"PKGPATH: gno.land/r/un0/pn0z0001", "MAXALLOC:", "PLUMBn0END", `target "gno.land/r/plumbtest/vault"`, "testing.SetOriginCaller(plumbCaller)", "target.SetOwner(cross(cur), address(\""} {
		if !strings.Contains(src, want) {
			t.Errorf("missing %q in\n%s", want, src)
		}
	}
	c.Persona = Persona{Name: "realm", Addr: FakeAddr("stranger"), Realm: OtherRealm}
	src = filetest("z0002", "n0", "gno.land/r/plumbtest/vault", "g1x", DefaultCoins, c, styles[0], false)
	if !strings.Contains(src, "func viaRealm(cur realm) {\n\ttarget.SetOwner(cross(cur),") || !strings.Contains(src, "viaRealm(cross(cur))") {
		t.Errorf("realm persona not routed through a crossing function:\n%s", src)
	}
}

// TestRunWithGno runs the real simulation when a gno command is given:
// PLUMB_GNO=/path/to/gno PLUMB_GNOROOT=/path/to/gno-checkout go test ./internal/sim -run RunWithGno
func TestRunWithGno(t *testing.T) {
	gno := os.Getenv("PLUMB_GNO")
	if gno == "" {
		t.Skip("set PLUMB_GNO to run the simulation against a real gno command")
	}
	mk := func(label, dir string) *Version {
		sh, files := shapeOf(t, dir)
		return &Version{Label: label, Path: sh.Path, Files: files, Shape: sh, State: map[string]string{}, Coins: -1}
	}
	res, err := Run(context.Background(), Config{Gno: gno, GnoRoot: os.Getenv("PLUMB_GNOROOT")}, mk("old", "simvault/v1"), mk("new", "simvault/v2"))
	if err == nil {
		// A missing import stops the run before gno could download it.
		v := mk("old", "simvault/v1")
		v.Shape.Imports["gno.land/p/nobody/missing"] = analyze.Loc{}
		if _, e := Run(context.Background(), Config{Gno: gno}, v, mk("new", "simvault/v2")); e == nil || !strings.Contains(e.Error(), "could not read") {
			t.Errorf("missing import did not stop the run: %v", e)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if !res.Old.Built || !res.New.Built {
		t.Fatalf("build: %q %q", res.Old.BuildErr, res.New.BuildErr)
	}
	found := false
	for _, d := range res.Diffs {
		if d.Func == "SetOwner" && d.Kind == "now-allows" && d.Severity == analyze.High {
			found = true
		}
		if d.Func == "Withdraw" || d.Func == "SetFee" {
			t.Errorf("unchanged function reported: %+v", d)
		}
	}
	if !found {
		t.Fatalf("the open SetOwner was not found: %+v", res.Diffs)
	}
}

func TestLitsFrom(t *testing.T) {
	old := analyze.Extract("gno.land/r/x/y", map[string]string{"y.gno": "package y\nvar owner address\nfunc Spend(cur realm, memo string, n int) {\n\tif memo != \"migration\" {\n\t\tif cur.Previous().Address() != owner {\n\t\t\tpanic(\"no\")\n\t\t}\n\t}\n\tif n == 777 {\n\t\tpanic(\"bad\")\n\t}\n}\n"}, "")
	l := LitsFrom(old, nil)
	if len(l.Strings) != 1 || l.Strings[0] != `"migration"` || len(l.Ints) != 1 || l.Ints[0] != "777" {
		t.Fatalf("lits: %+v", l)
	}
	ps := []Persona{{Name: "stranger", Addr: FakeAddr("stranger")}}
	calls, _ := PlanWith(old, ps, 0, l)
	found := false
	for _, c := range calls {
		if c.ArgSet == "literal1" && c.Args[0] == `"migration"` && c.Args[1] == "777" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no literal call: %+v", calls)
	}
}

func TestSequences(t *testing.T) {
	mk := func(fn, persona string, ok bool) *Outcome {
		return &Outcome{Call: Call{Key: fn + "|" + persona + "|typical", Func: fn, Persona: Persona{Name: persona}, ArgSet: "typical"}, Ran: true, OK: ok}
	}
	side := func(os ...*Outcome) *Side {
		s := &Side{Built: true, Outcomes: map[string]*Outcome{}}
		for _, o := range os {
			s.Outcomes[o.Call.Key] = o
		}
		return s
	}
	old := side(mk("Init", "deployer", true), mk("Init", "stranger", true), mk("Join", "stranger", true), mk("Draw", "stranger", false), mk("Draw", "deployer", true))
	nw := side(mk("Init", "deployer", true), mk("Init", "stranger", true), mk("Join", "stranger", true), mk("Draw", "stranger", false), mk("Draw", "deployer", true))
	seqs := Sequences(old, nw, nil, 0)
	var keys []string
	for _, s := range seqs {
		keys = append(keys, s.Key)
	}
	want := []string{
		"after Init|deployer|typical => Init|stranger|typical",
		"after Join|stranger|typical => Draw|stranger|typical",
		"after Join|stranger|typical => Join|stranger|typical",
		"after Init|stranger|typical => Init|stranger|typical",
	}
	have := map[string]bool{}
	for _, k := range keys {
		if have[k] {
			t.Fatalf("duplicate sequence %s", k)
		}
		have[k] = true
	}
	for _, w := range want {
		if !have[w] {
			t.Fatalf("missing %s in:\n%s", w, strings.Join(keys, "\n"))
		}
	}
	var joinThenDraw Call
	for _, s := range seqs {
		if s.Key == "after Join|stranger|typical => Draw|stranger|typical" {
			joinThenDraw = s
		}
	}
	if !strings.Contains(FiletestForTest(joinThenDraw), "target.Join(") {
		t.Fatal("first call not written")
	}
}

func TestChainsAndClocks(t *testing.T) {
	mk := func(key, fn string, pre []Call, ok bool) *Outcome {
		return &Outcome{Call: Call{Key: key, Func: fn, Persona: Persona{Name: "stranger"}, ArgSet: "typical", Pre: pre}, Ran: true, OK: ok}
	}
	side := func(os ...*Outcome) *Side {
		s := &Side{Built: true, Outcomes: map[string]*Outcome{}}
		for _, o := range os {
			s.Outcomes[o.Call.Key] = o
		}
		return s
	}
	a := Call{Key: "A|stranger|typical", Func: "A", Persona: Persona{Name: "stranger"}, ArgSet: "typical"}
	both := []*Outcome{
		mk("A|stranger|typical", "A", nil, true),
		mk("B|stranger|typical", "B", nil, true),
		mk("F|stranger|typical", "F", nil, false),
		mk("after A|stranger|typical => B|stranger|typical", "B", []Call{a}, true),
	}
	old, nw := side(both...), side(both...)
	ch := Chains(old, nw, 2, 0)
	// The refused call first, then the calls a stranger could already make,
	// each once.
	if len(ch) != 3 || ch[0].Key != "after A|stranger|typical then B|stranger|typical => F|stranger|typical" || len(ch[0].Pre) != 2 || ch[2].Key != "after A|stranger|typical then B|stranger|typical => B|stranger|typical" {
		t.Fatalf("chains: %+v", ch)
	}
	sh := analyze.Extract("gno.land/r/x/y", map[string]string{"y.gno": "package y\nimport \"time\"\nvar owner address\nfunc Spend(cur realm) {\n\tif time.Now().Unix() < 1767225600 {\n\t\tif cur.Previous().Address() != owner {\n\t\t\tpanic(\"no\")\n\t\t}\n\t}\n}\n"}, "")
	cl := Clocks(Config{Now: time.Unix(1700000000, 0), Height: 100}, sh)
	var labels []string
	for _, c := range cl {
		labels = append(labels, c.Label)
	}
	if len(cl) != 6 || labels[1] != "just after 2026-01-01 00:00 UTC" {
		t.Fatalf("clocks: %v", labels)
	}
	tc := Clocked(old, nw, cl[2:3], 0)
	if len(tc) != 3 || tc[0].Clock == nil || !strings.Contains(FiletestForTest(tc[0]), "plumbCtx.Time = time.Unix(1700000000, 0)") {
		t.Fatalf("clocked: %+v", tc)
	}
}

func TestCallsRunInOneVersionOnlyAreReported(t *testing.T) {
	call := Call{Key: "Withdraw|stranger|typical", Func: "Withdraw", Persona: Persona{Name: "stranger", Addr: "g1x"}, ArgSet: "typical"}
	old := &Side{Built: true, Outcomes: map[string]*Outcome{call.Key: {Call: call, Ran: true, OK: false, Error: "no"}}}
	nw := &Side{Built: true, Outcomes: map[string]*Outcome{call.Key: {Call: call, Ran: false, Error: "the run's result was too large"}}}
	sh := analyze.Extract("gno.land/r/x/y", map[string]string{"y.gno": "package y\nfunc Withdraw(cur realm) {}\n"}, "")
	v := &Version{Shape: sh}
	ds := Compare(old, nw, v, v)
	if len(ds) != 1 || ds[0].Kind != "not-compared" || ds[0].Severity != analyze.Medium || !strings.Contains(ds[0].Detail, "too large") {
		t.Fatalf("got %+v", ds)
	}
}

func TestSimulatorPathAndAddressesChangePerRun(t *testing.T) {
	addrSalt = "aaaa"
	a := FakeAddr("stranger")
	addrSalt = "bbbb"
	b := FakeAddr("stranger")
	addrSalt = ""
	if a == b || testPkgPath("aaaa", "p") == testPkgPath("bbbb", "p") || strings.Contains(testPkgPath("aaaa", "p"), "plumb") {
		t.Fatalf("simulation is recognisable: %s %s %s", a, b, testPkgPath("aaaa", "p"))
	}
}
