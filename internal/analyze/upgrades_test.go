package analyze

import (
	"strings"
	"testing"
)

func findings(old, nw *Shape) map[string]Finding {
	have := map[string]Finding{}
	for _, f := range Compare(old, nw) {
		have[f.Rule+" "+f.Func] = f
	}
	return have
}

const feeOld = `package fee
import (
	"chain"
	"chain/banker"
	"chain/runtime"
)
var treasury = address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx")
func Pay(cur realm, amount int64) {
	cut := amount * 1 / 100
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(runtime.CurrentRealm().Address(), treasury, chain.Coins{{"ugnot", cut}})
	b.SendCoins(runtime.CurrentRealm().Address(), cur.Previous().Address(), chain.Coins{{"ugnot", amount - cut}})
}
func Count(n int) int {
	t := 0
	for i := 0; i < n; i++ {
		t += i
	}
	return t
}
`

func TestMathsInMoneyFunction(t *testing.T) {
	old := Extract("gno.land/r/x/fee", map[string]string{"fee.gno": feeOld}, "")
	// Fee from 1% to 10%: flagged, and medium because Pay moves coins.
	nw := Extract("gno.land/r/x/fee", map[string]string{"fee.gno": strings.Replace(feeOld, "amount * 1 / 100", "amount * 10 / 100", 1)}, "")
	f, ok := findings(old, nw)["PL18 Pay"]
	if !ok || f.Severity != Medium || !strings.Contains(f.Detail, "`1` became `10`") {
		t.Fatalf("fee change: %+v", f)
	}
	// A - becoming a + is flagged too.
	nw = Extract("gno.land/r/x/fee", map[string]string{"fee.gno": strings.Replace(feeOld, "amount - cut", "amount + cut", 1)}, "")
	if f := findings(old, nw)["PL18 Pay"]; f.Severity != Medium || !strings.Contains(f.Detail, "`-` became `+`") {
		t.Fatalf("operator swap: %+v", f)
	}
	// A different coin in a function that pays is high.
	nw = Extract("gno.land/r/x/fee", map[string]string{"fee.gno": strings.Replace(feeOld, `{{"ugnot", cut}}`, `{{"ibc/27394FB092D2ECCD56123C74F36E4C1F926001CEADA9CA97EA622B25F41E5EB2", cut}}`, 1)}, "")
	if f := findings(old, nw)["PL18 Pay"]; f.Severity != High {
		t.Fatalf("denomination change: %+v", f)
	}
	// Loop counters and zeros are not amounts; a getter's change stays low.
	nw = Extract("gno.land/r/x/fee", map[string]string{"fee.gno": strings.Replace(feeOld, "for i := 0; i < n; i++", "for i := 0; i <= n; i++", 1)}, "")
	if f, ok := findings(old, nw)["PL18 Count"]; ok {
		t.Fatalf("loop counter reported: %+v", f)
	}
	// Plain new code adds operators without swapping any: not reported.
	nw = Extract("gno.land/r/x/fee", map[string]string{"fee.gno": strings.Replace(feeOld, "return t", "t = t * t\n\treturn t", 1)}, "")
	if f, ok := findings(old, nw)["PL18 Count"]; ok {
		t.Fatalf("added code reported as maths change: %+v", f)
	}
}

func TestStoredMethodWrite(t *testing.T) {
	base := `package bank
type Config struct{ boss address }
var cfg = &Config{}
func GetConfig() *Config { return cfg }
func (c *Config) Boss() address { return c.boss }
`
	old := Extract("gno.land/r/x/bank", map[string]string{"b.gno": base}, "")
	nw := Extract("gno.land/r/x/bank", map[string]string{"b.gno": base + "func (c *Config) SetBoss(a address) { c.boss = a }\n"}, "")
	if f := findings(old, nw)["PL19 Config.SetBoss"]; f.Severity != High {
		t.Fatalf("handed-out type: %+v", f)
	}
	// Kept in state but never handed out: medium.
	kept := strings.Replace(base, "func GetConfig() *Config { return cfg }\n", "", 1)
	old = Extract("gno.land/r/x/bank", map[string]string{"b.gno": kept}, "")
	nw = Extract("gno.land/r/x/bank", map[string]string{"b.gno": kept + "func (c *Config) SetBoss(a address) { c.boss = a }\n"}, "")
	if f := findings(old, nw)["PL19 Config.SetBoss"]; f.Severity != Medium {
		t.Fatalf("stored type: %+v", f)
	}
	// A crossing method, a value receiver or an unexported method is not this rule.
	nw = Extract("gno.land/r/x/bank", map[string]string{"b.gno": kept + "func (c Config) SetBoss(a address) { c.boss = a }\nfunc (c *Config) setBoss(a address) { c.boss = a }\n"}, "")
	if f, ok := findings(old, nw)["PL19 Config.SetBoss"]; ok {
		t.Fatalf("value receiver reported: %+v", f)
	}
	// Pure packages are not realms: no finding.
	old = Extract("gno.land/p/x/bank", map[string]string{"b.gno": base}, "")
	nw = Extract("gno.land/p/x/bank", map[string]string{"b.gno": base + "func (c *Config) SetBoss(a address) { c.boss = a }\n"}, "")
	if _, ok := findings(old, nw)["PL19 Config.SetBoss"]; ok {
		t.Fatal("pure package reported")
	}
}

func TestChargeLearnedFromUse(t *testing.T) {
	src := `package z
import "chain/runtime"
var keeper = address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx")
var limit = 10
func Do(cur realm, n int) {
	who := runtime.PreviousRealm().Address()
	if who != keeper {
		panic("no")
	}
	if n > limit {
		panic("too big")
	}
}
`
	sh := Extract("gno.land/r/x/z", map[string]string{"z.gno": src}, "")
	if w := sh.Charge("keeper"); !strings.Contains(w, "compared with the caller") {
		t.Fatalf("keeper not learned: %q", w)
	}
	if w := sh.Charge("limit"); w != "" {
		t.Fatalf("an ordered comparison made limit a boss: %q", w)
	}
	// A new setter for keeper is high though nothing in its name says admin.
	nw := Extract("gno.land/r/x/z", map[string]string{"z.gno": src + "func Hand(cur realm, a address) { keeper = a }\n"}, "")
	have := findings(sh, nw)
	if f := have["PL01 Hand"]; f.Severity != High || !strings.Contains(f.Detail, "keeper") {
		t.Fatalf("setter: %+v", f)
	}
	if f := have["PL16 Hand"]; f.Severity != High {
		t.Fatalf("in charge: %+v", f)
	}
	// Changing keeper's starting value is high.
	nw = Extract("gno.land/r/x/z", map[string]string{"z.gno": strings.Replace(src, "g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx", "g1us8428u2a5satrlxzagqqa5m6vmuze025anjlj", 1)}, "")
	if f := findings(sh, nw)["PL09 "]; f.Severity != High {
		t.Fatalf("starting value: %+v", f)
	}
	// Removing the comparison with keeper is a check on the caller gone.
	nw = Extract("gno.land/r/x/z", map[string]string{"z.gno": strings.Replace(src, "if who != keeper {\n\t\tpanic(\"no\")\n\t}\n", "", 1)}, "")
	if f := findings(sh, nw)["PL06 Do"]; f.Severity != High {
		t.Fatalf("check gone: %+v", f)
	}
	// A variable that only receives coins is in charge of where money goes.
	pay := Extract("gno.land/r/x/p", map[string]string{"p.gno": `package p
import ("chain"; "chain/banker"; "chain/runtime")
var sink = address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx")
func Pay(cur realm) { banker.NewBanker(banker.BankerTypeRealmSend).SendCoins(runtime.CurrentRealm().Address(), sink, chain.Coins{{"ugnot", 1}}) }
`}, "")
	if w := pay.Charge("sink"); !strings.Contains(w, "receives coins") {
		t.Fatalf("sink not learned: %q", w)
	}
}

func TestFollowIntoImports(t *testing.T) {
	lib := Extract("gno.land/p/x/own", map[string]string{"own.gno": `package own
import "chain/runtime"
type Owner struct{ a address }
func New(a address) *Owner { return &Owner{a} }
func (o *Owner) AssertOwned() {
	if runtime.PreviousRealm().Address() != o.a {
		panic("unauthorized")
	}
}
func Pay(to address) {}
`}, "")
	old := Extract("gno.land/r/x/v", map[string]string{"v.gno": `package v
import "gno.land/p/x/own"
var o = own.New(address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx"))
var n int
func Set(cur realm, x int) {
	if runtime.PreviousRealm().Address() != address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx") {
		panic("unauthorized")
	}
	n = x
}
`}, "")
	// The check moved into the imported package's method.
	newV := `package v
import "gno.land/p/x/own"
var o = own.New(address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx"))
var n int
func Set(cur realm, x int) {
	o.AssertOwned()
	n = x
}
`
	nw := Extract("gno.land/r/x/v", map[string]string{"v.gno": newV}, "")
	// Without the import read, the moved check is still recognised by name
	// (AssertOwned), so nothing is "gone".
	if f := findings(old, nw)["PL06 Set"]; f.Severity == High {
		t.Fatalf("without imports: %+v", f)
	}
	// With it read, plumb walks into AssertOwned and sees the comparison.
	nw = Extract("gno.land/r/x/v", map[string]string{"v.gno": newV}, "")
	nw.Ext = map[string]*Shape{"gno.land/p/x/own": lib}
	old.Ext = map[string]*Shape{"gno.land/p/x/own": lib}
	got := false
	walk(nw, nw.Funcs["Set"], func(f *Func, _ int, in *Shape) {
		if in == lib && f.Key == "Owner.AssertOwned" {
			got = true
		}
	})
	if !got {
		t.Fatal("did not follow o.AssertOwned() into the imported package")
	}
	if f := findings(old, nw)["PL06 Set"]; f.Severity == High {
		t.Fatalf("with imports: %+v", f)
	}
}

// A payment two packages away: the realm calls p/a.Pay, which calls
// p/b.Send, which pays. With both read, the new path to coins is seen.
func TestFollowTwoPackagesDeep(t *testing.T) {
	b := Extract("gno.land/p/x/b", map[string]string{"b.gno": `package b
import "chain/banker"
func Send(r realm, to address, n int64) {
	banker.NewBanker(banker.BankerTypeRealmSend, r).SendCoins(r.Address(), to, nil)
}
`}, "")
	a := Extract("gno.land/p/x/a", map[string]string{"a.gno": `package a
import "gno.land/p/x/b"
func Pay(r realm, to address, n int64) { b.Send(r, to, n) }
func Note(s string) string { return s }
`}, "")
	a.Ext = map[string]*Shape{"gno.land/p/x/b": b}
	src := func(call string) string {
		return "package v\nimport \"gno.land/p/x/a\"\nfunc Do(cur realm, to address) {\n\t" + call + "\n}\n"
	}
	old := Extract("gno.land/r/x/v", map[string]string{"v.gno": src(`_ = a.Note("hi")`)}, "")
	nw := Extract("gno.land/r/x/v", map[string]string{"v.gno": src(`a.Pay(cur, to, 5)`)}, "")
	old.Ext = map[string]*Shape{"gno.land/p/x/a": a}
	nw.Ext = map[string]*Shape{"gno.land/p/x/a": a}
	f := findings(old, nw)["PL05 Do"]
	if f.Severity != High || !strings.Contains(f.Detail, "Send") {
		t.Fatalf("two packages deep: %+v", f)
	}
}

// A limit with a name no rule knows (q) is learned from its use in a check.
func TestSettingLearnedFromUse(t *testing.T) {
	base := `package v
var q int64 = 100
var stop bool
func Take(cur realm, amount int64) {
	if stop {
		panic("stopped")
	}
	if amount > q {
		panic("too much")
	}
}
`
	old := Extract("gno.land/r/x/v", map[string]string{"v.gno": base}, "")
	nw := Extract("gno.land/r/x/v", map[string]string{"v.gno": strings.Replace(base, "q int64 = 100", "q int64 = 100000", 1) + "func Tune(cur realm, v int64) { q = v }\n"}, "")
	if nw.Setting("q") == "" || nw.Setting("stop") == "" {
		t.Fatalf("settings not learned: q=%q stop=%q", nw.Setting("q"), nw.Setting("stop"))
	}
	fs := findings(old, nw)
	if f := fs["PL01 Tune"]; f.Severity != High || !strings.Contains(f.Detail, "a limit compared in Take") {
		t.Fatalf("Tune: %+v", f)
	}
	found := false
	for _, f := range Compare(old, nw) {
		if f.Rule == RuleConstChanged && strings.Contains(f.Title, "q") && f.Severity == Medium {
			found = true
		}
	}
	if !found {
		t.Fatal("changed starting value of q not flagged")
	}
}
