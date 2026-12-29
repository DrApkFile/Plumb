// Package sim runs both versions of a realm in a local GnoVM, with the same
// generated calls from the same callers, and reports where they behave
// differently: a caller that was refused and now gets through, a call that
// pays out a different amount, a result that changed.
//
// It runs the code through the user's own `gno test` (filetests), in a
// throwaway folder, offline: every imported package is written into that
// folder first. Nothing is signed or sent to any chain.
//
// A simulation that finds nothing is not a safety verdict: it tried a small
// set of callers and inputs, from a starting state that only copies simple
// values from the chain.
package sim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DrApkFile/plumb/internal/analyze"
	"github.com/DrApkFile/plumb/internal/source"
)

// Config says how to run the simulation.
type Config struct {
	Gno      string        // path to the gno command
	GnoRoot  string        // GNOROOT for the gno command ("" leaves it as is)
	Timeout  time.Duration // for each gno test run
	MaxCalls int           // generated calls per version
	Keep     string        // when set, the work folder is kept here (it must be empty or missing)
	Nonce    string        // set by Run: marks plumb's own files and output
	// Now and Height: the chain's latest block time and height, when read
	// from a node (else the machine's clock and an assumed height). Calls are
	// also tried at these and later times, so a check that depends on the
	// date or height is seen as the chain will run it.
	Now    time.Time
	Height int64
	// MaxDepth: the most calls made before the one under test (1 to 3).
	MaxDepth int
}

// Clock is a time and block height a call is made at.
type Clock struct {
	Label   string
	Unix    int64
	Height  int64
	ChainID string // "" keeps gno test's own ("dev")
}

// Version is one side to run.
type Version struct {
	Label string // "old" or "new"
	Path  string // package path
	Files map[string]string
	Shape *analyze.Shape
	// Deps holds every package the version imports, directly or not,
	// keyed by path (standard library left out).
	Deps map[string]map[string]string
	// State: current on-chain values of package variables (name -> value as
	// plumb shows it). Only simple values are copied into the run.
	State map[string]string
	// Coins the realm holds on chain, in ugnot (-1 when unknown).
	Coins int64
	// StateFrom says where State came from when not this version's own realm.
	StateFrom string
}

// MaxAlloc caps memory for each generated call (the MAXALLOC directive), so
// code under review cannot exhaust this machine's memory.
const MaxAlloc = 500_000_000

// SendCoins is what a call sends along when the function (or a helper it
// calls) reads the coins sent with it.
const SendCoins = 1000

// CallerCoins is what each caller holds before its call.
const CallerCoins = 1_000_000

// DefaultCoins is what the realm holds at the start of each call when the
// chain shows less (or the version is not deployed), so payouts can be seen.
const DefaultCoins = 1_000_000

// Persona is who makes a call.
type Persona struct {
	Name   string // deployer, admin, stranger, realm
	Addr   string // origin caller ("" = the default origin of gno test)
	Realm  string // a code realm in between, or ""
	Detail string
}

// Call is one generated call.
type Call struct {
	Key     string // stable across versions: func|persona|args
	Func    string
	Persona Persona
	Args    []string // Gno expressions
	Results []string // result types
	ArgSet  string
	Send    int64 // ugnot sent with the call
	// Pre: calls made first, in the same run, so a call can be tried after
	// another changed the realm's state (InitOwner twice; Join then Withdraw).
	// A run whose first calls fail is left out.
	Pre []Call
	// Clock: the time and height set before the calls (nil: gno test's own).
	Clock *Clock
	// Imports: packages the arguments need (alias -> path), such as the
	// package that declares a named parameter type.
	Imports map[string]string
}

// ptype is a parameter type the planner can pass: a basic type, possibly
// wrapped in a named type declared in the realm or an imported package.
type ptype struct {
	base, wrap, alias, path string
}

var reservedAliases = map[string]bool{"target": true, "chain": true, "banker": true, "testing": true, "time": true}

// resolveType maps a parameter type to one the planner can make a value of:
// a basic type, or a named type built on one (type ID uint64) declared in
// the realm or in an imported package plumb read.
func resolveType(sh *analyze.Shape, p string) (ptype, bool) {
	t := normType(p)
	if _, ok := argValues[t]; ok {
		return ptype{base: t}, true
	}
	if i := strings.IndexByte(t, '.'); i > 0 {
		alias, name := t[:i], t[i+1:]
		path := sh.Aliases[alias]
		if path == "" || sh.Ext == nil || sh.Ext[path] == nil || !identRe.MatchString(name) || !ast.IsExported(name) {
			return ptype{}, false
		}
		b := sh.Ext[path].Types[name]
		if _, ok := argValues[b]; !ok {
			return ptype{}, false
		}
		use := alias
		if reservedAliases[alias] {
			use = "plumbdep_" + alias
		}
		return ptype{base: b, wrap: use + "." + name, alias: use, path: path}, true
	}
	if b := sh.Types[t]; b != "" && identRe.MatchString(t) && ast.IsExported(t) {
		if _, ok := argValues[b]; ok {
			return ptype{base: b, wrap: "target." + t}, true
		}
	}
	return ptype{}, false
}

// Lits are values taken from the code's own checks (memo != "migration",
// amount == 777), tried as arguments because fixed values never hit them.
type Lits struct {
	Strings []string // Gno string literals, quoted
	Ints    []string
	// ByFunc: the literals a function itself (and its checks) compares
	// against, tried first for that function.
	ByFunc map[string]Lits
}

// forFunc: the literals to try for one function, its own first.
func (l Lits) forFunc(name string) Lits {
	own := l.ByFunc[name]
	out := Lits{}
	seen := map[string]bool{}
	for _, v := range append(append([]string(nil), own.Strings...), l.Strings...) {
		if !seen[v] && len(out.Strings) < maxLits {
			seen[v], out.Strings = true, append(out.Strings, v)
		}
	}
	for _, v := range append(append([]string(nil), own.Ints...), l.Ints...) {
		if !seen[v] && len(out.Ints) < maxLits {
			seen[v], out.Ints = true, append(out.Ints, v)
		}
	}
	return out
}

// Outcome is what one call did.
type Outcome struct {
	Call        Call
	Ran         bool   // the call ran (it may still have been refused)
	OK          bool   // finished without a panic
	Error       string // panic message, or why it could not run
	RealmAfter  string // coins the realm holds after the call
	CallerAfter string
	Returns     string
}

// Side is the result for one version.
type Side struct {
	Label     string
	Built     bool
	BuildErr  string
	Outcomes  map[string]*Outcome
	Copied    []string // state copied from the chain
	NotCopied []string
	Skipped   []string // functions not run, with why
	Style     string
	StateFrom string
	StateNote string
	Coins     int64 // ugnot the realm held at the start of each call
}

// Diff is one behaviour difference.
type Diff struct {
	Severity analyze.Severity
	Func     string
	Kind     string // now-allows, now-refuses, pays-differently, returns-differently, new-pays
	Title    string
	Detail   string
}

// Result of a simulation.
type Result struct {
	Old, New  *Side
	Diffs     []Diff
	Calls     int
	Sequences int // calls made right after one or more other calls
	Chains    int // of those, calls made after two or more
	Clocked   int // calls made at another time and block height
	Clocks    []Clock
	// Reshaped: functions whose inputs changed, compared with the old
	// version's typical call; NotCompared: functions that could not be.
	Reshaped    []string
	NotCompared []string
	Personas    []Persona
	Gno         string
}

var (
	identRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	pathRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]*(/[A-Za-z0-9_][A-Za-z0-9_.\-]*)+$`)
	addrRe    = regexp.MustCompile(`^g1[02-9ac-hj-np-z]{38}$`)
	intRe     = regexp.MustCompile(`^-?[0-9]{1,30}$`)
	pkgLineRe = regexp.MustCompile(`(?m)^package\s+([A-Za-z_][A-Za-z0-9_]*)`)
	coinRe    = regexp.MustCompile(`^([0-9]{1,30})ugnot$`)
)

// FakeAddr is a valid address made from a label, for callers that hold no
// keys anywhere.
func FakeAddr(label string) string {
	sum := sha256.Sum256([]byte("plumb-sim:" + addrSalt + label))
	return source.Bech32("g", sum[:20])
}

// Supported parameter types and the values tried for each, per set.
var argValues = map[string]map[string]string{
	"int":     {"typical": "10000", "zero": "0", "large": "1000000000000", "negative": "-1", "one": "1", "million": "1000000"},
	"int64":   {"typical": "10000", "zero": "0", "large": "1000000000000", "negative": "-1", "one": "1", "million": "1000000"},
	"int32":   {"typical": "10000", "zero": "0", "large": "2147483647", "negative": "-1", "one": "1", "million": "1000000"},
	"int16":   {"typical": "10000", "zero": "0", "large": "32767", "negative": "-1", "one": "1", "million": "30000"},
	"int8":    {"typical": "100", "zero": "0", "large": "127", "negative": "-1", "one": "1", "million": "100"},
	"uint":    {"typical": "10000", "zero": "0", "large": "1000000000000", "negative": "0", "one": "1", "million": "1000000"},
	"uint64":  {"typical": "10000", "zero": "0", "large": "1000000000000", "negative": "0", "one": "1", "million": "1000000"},
	"uint32":  {"typical": "10000", "zero": "0", "large": "4294967295", "negative": "0", "one": "1", "million": "1000000"},
	"uint16":  {"typical": "10000", "zero": "0", "large": "65535", "negative": "0", "one": "1", "million": "60000"},
	"uint8":   {"typical": "100", "zero": "0", "large": "255", "negative": "0", "one": "1", "million": "200"},
	"bool":    {"typical": "true", "zero": "false", "large": "true", "negative": "false", "one": "true", "million": "false"},
	"string":  {"typical": `"plumb"`, "zero": `""`, "large": strconv.Quote(strings.Repeat("plumb", 60)), "negative": `"-1"`, "one": `"admin"`, "million": `"1000000"`},
	"address": {}, // filled per call
}

var argSets = []string{"typical", "zero", "large", "negative", "one", "million"}

// splitSig turns "(realm, int64, address) string" into its parameter and
// result types.
func splitSig(sig string) (params, results []string) {
	if !strings.HasPrefix(sig, "(") {
		return nil, nil
	}
	depth, end := 0, -1
	for i, c := range sig {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && end < 0 {
				end = i
			}
		}
	}
	if end < 0 {
		return nil, nil
	}
	split := func(s string) []string {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		var out []string
		d, start := 0, 0
		for i, c := range s {
			switch c {
			case '(', '[', '{':
				d++
			case ')', ']', '}':
				d--
			case ',':
				if d == 0 {
					out = append(out, strings.TrimSpace(s[start:i]))
					start = i + 1
				}
			}
		}
		return append(out, strings.TrimSpace(s[start:]))
	}
	params = split(sig[1:end])
	rest := strings.TrimSpace(sig[end+1:])
	if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
		results = split(rest[1 : len(rest)-1])
	} else if rest != "" {
		results = []string{rest}
	}
	return
}

func normType(t string) string {
	t = strings.TrimSpace(t)
	t = strings.TrimPrefix(t, "std.")
	return t
}

func printable(t string) bool {
	switch normType(t) {
	case "int", "int64", "int32", "int16", "int8", "uint", "uint64", "uint32", "uint16", "uint8", "bool", "string", "address", "error":
		return true
	}
	return false
}

// Plan lists the calls to make on a version: every exported crossing
// function whose parameters plumb can fill, from every persona, with each
// set of arguments. Functions that change things come first; the list is cut
// at max calls.
func Plan(sh *analyze.Shape, personas []Persona, max int) (calls []Call, skipped []string) {
	return PlanWith(sh, personas, max, Lits{})
}

// PlanWith is Plan with literal values from the code to try as arguments.
func PlanWith(sh *analyze.Shape, personas []Persona, max int, lits Lits) (calls []Call, skipped []string) {
	type cand struct {
		f       *analyze.Func
		params  []string
		weight  int
		results []string
		types   []ptype
	}
	var cands []cand
	keys := make([]string, 0, len(sh.Funcs))
	for k := range sh.Funcs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := sh.Funcs[k]
		if !f.Exported || f.Recv != "" || !f.Crossing || f.Name == "init" || f.Name == "Render" || f.Approx || !identRe.MatchString(f.Name) {
			continue
		}
		params, results := splitSig(f.Sig)
		if len(params) == 0 || params[0] != "realm" {
			continue
		}
		ok := true
		var pts []ptype
		for _, p := range params[1:] {
			pt, known := resolveType(sh, p)
			if !known {
				skipped = append(skipped, fmt.Sprintf("%s (takes %s)", f.Name, p))
				ok = false
				break
			}
			pts = append(pts, pt)
		}
		if !ok {
			continue
		}
		w := 0
		if len(f.Guards) > 0 {
			w += 2
		}
		if f.CoinSites > 0 || f.Calls["Transfer"] || f.Calls["Mint"] {
			w += 3
		}
		if len(f.Assigns) > 0 {
			w++
		}
		cands = append(cands, cand{f, params[1:], w, results, pts})
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].weight > cands[j].weight })
	for _, c := range cands {
		var sets []string
		switch {
		case len(c.params) == 0:
			sets = []string{"none"}
		case !hasNumbers(c.params):
			sets = argSets[:3] // addresses, strings and switches
		default:
			for _, set := range argSets {
				if set != "negative" || hasSigned(c.params) {
					sets = append(sets, set)
				}
			}
		}
		fl := lits.forFunc(c.f.Name)
		bases := make([]string, len(c.types))
		for i, pt := range c.types {
			bases[i] = pt.base
		}
		for i := 0; i < maxLits; i++ {
			if litFits(bases, fl, i) {
				sets = append(sets, fmt.Sprintf("literal%d", i+1))
			}
		}
		var batch []Call
		for _, pe := range personas {
			for _, set := range sets {
				var args []string
				imports := map[string]string{}
				for _, pt := range c.types {
					v := argForLit(pt.base, set, pe, fl)
					if pt.wrap != "" {
						v = pt.wrap + "(" + v + ")"
						if pt.alias != "" {
							imports[pt.alias] = pt.path
						}
					}
					args = append(args, v)
				}
				send := int64(0)
				if analyze.Reaches(sh, c.f, "OriginSend") {
					send = SendCoins
				}
				batch = append(batch, Call{Key: c.f.Name + "|" + pe.Name + "|" + set, Func: c.f.Name, Persona: pe, Args: args, Results: c.results, ArgSet: set, Send: send, Imports: imports})
			}
		}
		if max > 0 && len(calls)+len(batch) > max {
			skipped = append(skipped, c.f.Name+" (call limit reached)")
			continue
		}
		calls = append(calls, batch...)
	}
	return
}

func hasNumbers(params []string) bool {
	for _, p := range params {
		if t := normType(p); strings.HasPrefix(t, "int") || strings.HasPrefix(t, "uint") || t == "string" {
			return true
		}
	}
	return false
}

func hasSigned(params []string) bool {
	for _, p := range params {
		if v, ok := argValues[normType(p)]; ok && strings.HasPrefix(v["negative"], "-") {
			return true
		}
	}
	return false
}

const maxLits = 5

// litFits: the i-th literal of some kind matches one of the parameters.
func litFits(params []string, lits Lits, i int) bool {
	for _, p := range params {
		t := normType(p)
		if t == "string" && i < len(lits.Strings) {
			return true
		}
		if (strings.HasPrefix(t, "int") || strings.HasPrefix(t, "uint")) && i < len(lits.Ints) {
			return true
		}
	}
	return false
}

func argForLit(t, set string, pe Persona, lits Lits) string {
	if strings.HasPrefix(set, "literal") {
		i := int(set[len(set)-1]-'0') - 1
		switch {
		case t == "string" && i < len(lits.Strings):
			return lits.Strings[i]
		case (strings.HasPrefix(t, "int") || strings.HasPrefix(t, "uint")) && i < len(lits.Ints):
			if v := lits.Ints[i]; !(strings.HasPrefix(t, "uint") && strings.HasPrefix(v, "-")) {
				return v
			}
		}
		return argFor(t, "typical", pe)
	}
	return argFor(t, set, pe)
}

var (
	litStrRe = regexp.MustCompile(`"[^"\\\x00-\x1f]{1,64}"`)
	litIntRe = regexp.MustCompile(`(?:==|!=|<|>|<=|>=)\s*(-?\d{1,18})\b|\b(-?\d{1,18})\s*(?:==|!=|<|>|<=|>=)`)
)

// LitsFrom collects the literals that the checks of both versions compare
// against, the same list for both so their calls line up.
func LitsFrom(shapes ...*analyze.Shape) Lits {
	strs, ints := map[string]bool{}, map[string]bool{}
	byStr, byInt := map[string]map[string]bool{}, map[string]map[string]bool{}
	keepStr := func(m string) bool { return m != `""` && litStrRe.MatchString(m) }
	keepInt := func(v string) bool { return v != "0" && v != "1" && v != "-1" }
	addTo := func(set map[string]map[string]bool, fn, v string) {
		if set[fn] == nil {
			set[fn] = map[string]bool{}
		}
		set[fn][v] = true
	}
	for _, sh := range shapes {
		if sh == nil {
			continue
		}
		for _, f := range sh.Funcs {
			for _, g := range f.Guards {
				for _, m := range litStrRe.FindAllString(g.Text, -1) {
					if keepStr(m) {
						strs[m] = true
						addTo(byStr, f.Name, m)
					}
				}
				for _, m := range litIntRe.FindAllStringSubmatch(g.Text, -1) {
					v := m[1]
					if v == "" {
						v = m[2]
					}
					if keepInt(v) {
						ints[v] = true
						addTo(byInt, f.Name, v)
					}
				}
			}
			// Values compared anywhere in the body, even in an if that
			// does not refuse (if code == "ZETA-7" { ... }).
			for _, m := range f.CmpLits {
				if strings.HasPrefix(m, `"`) {
					if keepStr(m) {
						addTo(byStr, f.Name, m)
					}
				} else if v := strings.ReplaceAll(m, "_", ""); keepInt(v) && len(v) <= 18 {
					addTo(byInt, f.Name, v)
				}
			}
		}
	}
	// Named constants a function compares with (if code == recoveryCode):
	// their values are inputs worth trying too.
	for _, sh := range shapes {
		if sh == nil {
			continue
		}
		for _, cn := range sortedKeys(sh.Consts) {
			c := sh.Consts[cn]
			v := strings.TrimSpace(c.Text)
			isStr := strings.HasPrefix(v, `"`) && keepStr(v)
			isInt := v != "" && strings.Trim(strings.ReplaceAll(v, "_", ""), "0123456789") == "" && keepInt(v) && len(v) <= 18
			if !isStr && !isInt {
				continue
			}
			re := regexp.MustCompile(`(==|!=)\s*` + regexp.QuoteMeta(cn) + `\b|\b` + regexp.QuoteMeta(cn) + `\s*(==|!=)`)
			for _, f := range sh.Funcs {
				if re.MatchString(f.BodyNorm) {
					if isStr {
						addTo(byStr, f.Name, v)
					} else {
						addTo(byInt, f.Name, strings.ReplaceAll(v, "_", ""))
					}
				}
			}
		}
	}
	l := Lits{ByFunc: map[string]Lits{}}
	for _, k := range sortedKeys(strs) {
		l.Strings = append(l.Strings, k)
	}
	for _, k := range sortedKeys(ints) {
		l.Ints = append(l.Ints, k)
	}
	if len(l.Strings) > maxLits {
		l.Strings = l.Strings[:maxLits]
	}
	if len(l.Ints) > maxLits {
		l.Ints = l.Ints[:maxLits]
	}
	for fn, m := range byStr {
		x := l.ByFunc[fn]
		x.Strings = sortedKeys(m)
		l.ByFunc[fn] = x
	}
	for fn, m := range byInt {
		x := l.ByFunc[fn]
		x.Ints = sortedKeys(m)
		l.ByFunc[fn] = x
	}
	return l
}

func argFor(t, set string, pe Persona) string {
	if t == "address" {
		switch set {
		case "typical", "none":
			a := pe.Addr
			if a == "" {
				a = FakeAddr("stranger")
			}
			return `address("` + a + `")`
		case "zero":
			return `address("")`
		case "large":
			return `address("` + FakeAddr("someone-else") + `")`
		default:
			return `address("` + FakeAddr("stranger") + `")`
		}
	}
	return argValues[t][set]
}

// Sequences picks pairs of calls for the second round: a function the
// deployer can call, called again by a stranger after it (set-once checks),
// and each call a stranger could make, followed by each call a stranger was
// refused (Join, then Withdraw). Only calls both versions ran are used.
func Sequences(old, nw *Side, personas []Persona, max int) []Call {
	typical := func(side *Side, fn, persona string) *Outcome {
		for _, set := range []string{"typical", "none"} {
			if o := side.Outcomes[fn+"|"+persona+"|"+set]; o != nil && o.Ran {
				return o
			}
		}
		return nil
	}
	var fns []string
	seen := map[string]bool{}
	for _, k := range sortedKeys(old.Outcomes) {
		o := old.Outcomes[k]
		if len(o.Call.Pre) > 0 || seen[o.Call.Func] {
			continue
		}
		if _, both := nw.Outcomes[k]; both {
			seen[o.Call.Func] = true
			fns = append(fns, o.Call.Func)
		}
	}
	both := func(fn, persona string) (*Outcome, *Outcome) {
		return typical(old, fn, persona), typical(nw, fn, persona)
	}
	seq := func(pre, main *Outcome) Call {
		c := main.Call
		p := pre.Call
		p.Pre = nil
		c.Pre = []Call{p}
		c.Key = "after " + p.Key + " => " + main.Call.Key
		return c
	}
	var out []Call
	have := map[string]bool{}
	addSeq := func(c Call) bool {
		if have[c.Key] {
			return true
		}
		if max > 0 && len(out) >= max {
			return false
		}
		have[c.Key] = true
		out = append(out, c)
		return true
	}
	// Set-once: the deployer calls F, then a stranger (and the deployer) call F again.
	for _, fn := range fns {
		od, nd := both(fn, "deployer")
		os, ns := both(fn, "stranger")
		if od == nil || nd == nil || os == nil || ns == nil || !(od.OK && nd.OK) {
			continue
		}
		if !addSeq(seq(od, os)) {
			return out
		}
	}
	// Enable: a stranger calls A (which goes through), then F (which a
	// stranger was refused on its own in either version). A's first call may
	// use any argument set that went through alone, the code's own literals
	// included (Join("SEASON-2027"), then Withdraw).
	firsts := func(a string) []*Outcome {
		var l []*Outcome
		for _, k := range sortedKeys(old.Outcomes) {
			o := old.Outcomes[k]
			if o.Call.Func != a || o.Call.Persona.Name != "stranger" || len(o.Call.Pre) > 0 || o.Call.Clock != nil {
				continue
			}
			if o.Call.ArgSet == "negative" {
				continue
			}
			if n := nw.Outcomes[k]; n != nil && o.OK && n.OK {
				l = append(l, o)
			}
		}
		return l
	}
	// The same argument set for the second call, when it has one: a limit
	// raised with a large value lets a large withdrawal through.
	sameSet := func(f, persona, set string) (*Outcome, *Outcome) {
		k := f + "|" + persona + "|" + set
		if o, n := old.Outcomes[k], nw.Outcomes[k]; o != nil && n != nil && o.Ran && n.Ran {
			return o, n
		}
		return nil, nil
	}
	for _, a := range fns {
		for _, oa := range firsts(a) {
			for _, f := range fns {
				if f == a {
					continue
				}
				of, nf := both(f, "stranger")
				if of != nil && nf != nil && !(of.OK && nf.OK) {
					if !addSeq(seq(oa, of)) {
						return out
					}
				}
				if oa.Call.ArgSet != "typical" && oa.Call.ArgSet != "none" {
					if os2, ns2 := sameSet(f, "stranger", oa.Call.ArgSet); os2 != nil && !(os2.OK && ns2.OK) {
						if !addSeq(seq(oa, os2)) {
							return out
						}
					}
				}
			}
		}
	}
	// A privileged caller acts first (halts, sets a limit), then a stranger
	// tries each function: whatever the stranger can now undo or reach.
	for _, pe := range personas {
		if pe.Name == "stranger" || pe.Realm != "" {
			continue
		}
		for _, a := range fns {
			op, np := both(a, pe.Name)
			if op == nil || np == nil || !(op.OK && np.OK) {
				continue
			}
			for _, f := range fns {
				of, nf := both(f, "stranger")
				if of == nil || nf == nil {
					continue
				}
				if !addSeq(seq(op, of)) {
					return out
				}
			}
		}
	}
	// Repeats: a stranger calls A again and again (a role on the third
	// check-in), then each call a stranger was refused, A included.
	for _, a := range fns {
		oa, na := both(a, "stranger")
		if oa == nil || na == nil || !(oa.OK && na.OK) {
			continue
		}
		for _, f := range fns {
			of, nf := both(f, "stranger")
			if of == nil || nf == nil || (f != a && of.OK && nf.OK) {
				continue
			}
			// Longer repeats are built in later rounds from runs that went
			// through in both versions (see Chains), so a failing first call
			// is never mistaken for the last one's answer.
			for k := 1; k <= 1; k++ {
				c := of.Call
				p := oa.Call
				p.Pre = nil
				pre := make([]Call, k)
				keys := make([]string, k)
				for i := range pre {
					pre[i], keys[i] = p, p.Key
				}
				c.Pre = pre
				c.Key = "after " + strings.Join(keys, " then ") + " => " + of.Call.Key
				if !addSeq(c) {
					return out
				}
			}
		}
	}
	// Prefixes for longer chains: a stranger calls A, then B, both of which
	// go through alone; the pair is kept only if it goes through in both.
	for _, a := range fns {
		oa, na := both(a, "stranger")
		if oa == nil || na == nil || !(oa.OK && na.OK) {
			continue
		}
		for _, b := range fns {
			ob, nb := both(b, "stranger")
			if b == a || ob == nil || nb == nil || !(ob.OK && nb.OK) {
				continue
			}
			if !addSeq(seq(oa, ob)) {
				return out
			}
		}
	}
	return out
}

// Chains extends two-call runs that went through in both versions with one
// more call: the stranger's first calls, then each call a stranger was
// refused alone. depth is the number of calls before the one under test.
func Chains(old, nw *Side, depth, max int) []Call {
	// Targets: each typical call a stranger can make, refused alone first.
	var refused, allowed []*Outcome
	for _, k := range sortedKeys(old.Outcomes) {
		o := old.Outcomes[k]
		if len(o.Call.Pre) > 0 || o.Call.Clock != nil || o.Call.Persona.Name != "stranger" || (o.Call.ArgSet != "typical" && o.Call.ArgSet != "none") {
			continue
		}
		n := nw.Outcomes[k]
		if n == nil || !o.Ran || !n.Ran {
			continue
		}
		if o.OK && n.OK {
			allowed = append(allowed, o)
		} else {
			refused = append(refused, o)
		}
	}
	refused = append(refused, allowed...)
	var out []Call
	chainSeen := map[string]bool{}
	for _, k := range sortedKeys(old.Outcomes) {
		o := old.Outcomes[k]
		n := nw.Outcomes[k]
		if len(o.Call.Pre) != depth-1 || o.Call.Clock != nil || o.Call.Persona.Realm != "" || n == nil || !(o.OK && n.OK) {
			continue
		}
		prefix := append(append([]Call(nil), o.Call.Pre...), stripCall(o.Call))
		// Targets: each call a stranger was refused alone, and the last
		// call again (a role given on the third check-in).
		targets := append([]*Outcome(nil), refused...)
		if self := old.Outcomes[stripCall(o.Call).Key]; self != nil {
			targets = append(targets, self)
		}
		for _, f := range targets {
			c := f.Call
			c.Pre = prefix
			keys := make([]string, len(prefix))
			for i, p := range prefix {
				keys[i] = p.Key
			}
			c.Key = "after " + strings.Join(keys, " then ") + " => " + f.Call.Key
			if chainSeen[c.Key] {
				continue
			}
			chainSeen[c.Key] = true
			if max > 0 && len(out) >= max {
				return out
			}
			out = append(out, c)
		}
	}
	return out
}

func stripCall(c Call) Call {
	c.Pre = nil
	c.Clock = nil
	if i := strings.LastIndex(c.Key, " => "); i >= 0 {
		c.Key = c.Key[i+len(" => "):]
	}
	return c
}

func inPre(pre []Call, fn string) bool {
	for _, p := range pre {
		if p.Func == fn {
			return true
		}
	}
	return false
}

var (
	timeLitRe   = regexp.MustCompile(`\b(1[5-9]\d{8}|[2-3]\d{9})\b`)
	heightLitRe = regexp.MustCompile(`\b(\d{1,12})\b`)
)

// Clocks lists the times, heights and chain ids to try besides gno test's
// own fixed clock: just before and after every Unix time and block height
// the code compares against (in checks, constants, variables, time.Date
// calls and function bodies), each chain id it compares with, then the
// chain's now, a week and a year later. The ones from the code come first,
// so a budget never cuts them.
func Clocks(cfg Config, shapes ...*analyze.Shape) []Clock {
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	h := cfg.Height
	label := ""
	if h == 0 {
		h, label = 1000000, " (height assumed)"
	}
	const blocksPerDay = 17280 // 5 s blocks
	times, heights, chains := map[int64]bool{}, map[int64]bool{}, map[string]bool{}
	timeOK := func(v int64) bool { return v > 1_400_000_000 && v < 5_000_000_000 }
	for _, sh := range shapes {
		if sh == nil {
			continue
		}
		vals := map[string]string{}
		for n, v := range sh.Consts {
			vals[n] = v.Text
		}
		for n, v := range sh.Vars {
			vals[n] = v.Text
		}
		// time.Date(2028, 3, 1, ...) in a constant or variable.
		for _, t := range vals {
			if m := dateRe.FindStringSubmatch(t); m != nil {
				if u, ok := parseDate(m[1:]); ok {
					times[u] = true
				}
			}
		}
		for _, f := range sh.Funcs {
			for _, t := range f.Times {
				if timeOK(t) {
					times[t] = true
				}
			}
			for n := range f.Nums {
				if v, err := strconv.ParseInt(strings.ReplaceAll(n, "_", ""), 10, 64); err == nil && timeOK(v) {
					times[v] = true
				}
			}
			for _, g := range f.Guards {
				t := strings.ReplaceAll(g.Text, "_", "")
				isTime := timeWordRe.MatchString(t)
				for _, m := range numRe.FindAllString(t, -1) {
					if v, err := strconv.ParseInt(m, 10, 64); err == nil && timeOK(v) {
						times[v] = true
					}
				}
				// Named times: if time.Now().Unix() < unlockAt.
				for _, id := range identWordRe.FindAllString(g.Text, -1) {
					if raw, ok := vals[id]; ok {
						if v, err := strconv.ParseInt(strings.ReplaceAll(strings.TrimSpace(raw), "_", ""), 10, 64); err == nil && timeOK(v) && isTime {
							times[v] = true
						}
						if m := dateRe.FindStringSubmatch(raw); m != nil {
							if u, ok := parseDate(m[1:]); ok {
								times[u] = true
							}
						}
					}
				}
				for _, m := range heightCmpRe.FindAllStringSubmatch(t, -1) {
					for _, x := range m[1:] {
						if v, err := strconv.ParseInt(x, 10, 64); err == nil && v > 1 {
							heights[v] = true
						}
					}
				}
				if strings.Contains(g.Text, "ChainID") {
					for _, m := range litStrRe.FindAllString(g.Text, -1) {
						chains[strings.Trim(m, `"`)] = true
					}
				}
			}
		}
	}
	var out []Clock
	n := 0
	for _, v := range sortedInts(times) {
		if n >= 6 {
			break
		}
		d := time.Unix(v, 0).UTC().Format("2006-01-02 15:04")
		out = append(out, Clock{Label: "just before " + d + " UTC", Unix: v - 3600, Height: h}, Clock{Label: "just after " + d + " UTC", Unix: v + 3600, Height: h})
		n++
	}
	n = 0
	for _, v := range sortedInts(heights) {
		if n >= 3 {
			break
		}
		out = append(out, Clock{Label: fmt.Sprintf("at height %d", v-1), Unix: now.Unix(), Height: v - 1}, Clock{Label: fmt.Sprintf("at height %d", v+1), Unix: now.Unix(), Height: v + 1})
		n++
	}
	for _, c := range sortedKeys(chains) {
		if len(c) > 0 && len(c) <= 64 && !strings.ContainsAny(c, "\\\"") {
			out = append(out, Clock{Label: "chain id " + c, Unix: now.Unix(), Height: h, ChainID: c})
		}
	}
	if !chains["gnoland-1"] && anyChainID(shapes) {
		out = append(out, Clock{Label: "chain id gnoland-1", Unix: now.Unix(), Height: h, ChainID: "gnoland-1"})
	}
	out = append(out,
		Clock{Label: "now" + label, Unix: now.Unix(), Height: h},
		Clock{Label: "in a year", Unix: now.Add(365 * 24 * time.Hour).Unix(), Height: h + 365*blocksPerDay},
		Clock{Label: "in a week", Unix: now.Add(7 * 24 * time.Hour).Unix(), Height: h + 7*blocksPerDay},
		Clock{Label: "in five years", Unix: now.Add(5 * 365 * 24 * time.Hour).Unix(), Height: h + 5*365*blocksPerDay},
	)
	return out
}

var (
	dateRe      = regexp.MustCompile(`time\.Date\(\s*(\d{4})\s*,\s*(?:time\.)?(\w+)\s*,\s*(\d{1,2})`)
	timeWordRe  = regexp.MustCompile(`\b(Now|Unix|Time|Before|After|Since|Until)\b`)
	numRe       = regexp.MustCompile(`\b\d{9,11}\b`)
	identWordRe = regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	heightCmpRe = regexp.MustCompile(`Height\(\)\s*(?:==|!=|<=|>=|<|>)\s*(\d{1,12})\b|\b(\d{1,12})\s*(?:==|!=|<=|>=|<|>)\s*\w*\.?ChainHeight\(\)`)
)

func parseDate(m []string) (int64, bool) {
	y, err := strconv.Atoi(m[0])
	if err != nil || y < 1970 || y > 2200 {
		return 0, false
	}
	months := map[string]int{"January": 1, "February": 2, "March": 3, "April": 4, "May": 5, "June": 6, "July": 7, "August": 8, "September": 9, "October": 10, "November": 11, "December": 12}
	mo, ok := months[m[1]]
	if !ok {
		mo, err = strconv.Atoi(m[1])
		if err != nil || mo < 1 || mo > 12 {
			return 0, false
		}
	}
	d, err := strconv.Atoi(m[2])
	if err != nil {
		return 0, false
	}
	return time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC).Unix(), true
}

func anyChainID(shapes []*analyze.Shape) bool {
	for _, sh := range shapes {
		if sh == nil {
			continue
		}
		for _, f := range sh.Funcs {
			if f.Calls["ChainID"] {
				return true
			}
		}
	}
	return false
}

func sortedInts(m map[int64]bool) []int64 {
	var l []int64
	for v := range m {
		l = append(l, v)
	}
	sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
	return l
}

// Clocked repeats each function's typical call at each clock. Functions
// that pay, check the caller or read the time come first, and each gets all
// its clocks before the next, so a budget cuts the least likely ones. Only
// calls both versions ran on gno test's own clock are used.
func Clocked(old, nw *Side, clocks []Clock, max int, shapes ...*analyze.Shape) []Call {
	rank := map[string]int{}
	for _, sh := range shapes {
		if sh == nil {
			continue
		}
		for _, f := range sh.Funcs {
			r := 4
			for _, g := range f.Guards {
				if timeWordRe.MatchString(g.Text) || strings.Contains(g.Text, "Height") || strings.Contains(g.Text, "ChainID") {
					r = 0
				}
			}
			if f.Calls["Now"] || f.Calls["ChainHeight"] || f.Calls["ChainID"] {
				r = min(r, 1)
			}
			if f.CoinSites > 0 || f.Calls["Transfer"] {
				r = min(r, 2)
			}
			if len(f.Guards) > 0 {
				r = min(r, 3)
			}
			if prev, ok := rank[f.Name]; !ok || r < prev {
				rank[f.Name] = r
			}
		}
	}
	var base []*Outcome
	for _, k := range sortedKeys(old.Outcomes) {
		o := old.Outcomes[k]
		if len(o.Call.Pre) > 0 || o.Call.Clock != nil || (o.Call.ArgSet != "typical" && o.Call.ArgSet != "none" && !strings.HasPrefix(o.Call.ArgSet, "literal")) {
			continue
		}
		if n := nw.Outcomes[k]; n == nil || !o.Ran || !n.Ran {
			continue
		}
		base = append(base, o)
	}
	sort.SliceStable(base, func(i, j int) bool { return rank[base[i].Call.Func] < rank[base[j].Call.Func] })
	var out []Call
	for _, o := range base {
		for ci := range clocks {
			c := clocks[ci]
			call := o.Call
			call.Clock = &c
			call.Key = "at " + c.Label + " | " + o.Call.Key
			if max > 0 && len(out) >= max {
				return out
			}
			out = append(out, call)
		}
	}
	return out
}

// reshaped lists functions whose inputs changed between versions, and those
// that cannot be compared call by call at all.
func reshaped(old, nw *Side, ov, nv *Version) (re, not []string) {
	for _, k := range sortedKeys(nv.Shape.Funcs) {
		nf := nv.Shape.Funcs[k]
		of := ov.Shape.Funcs[k]
		if of == nil || of.Sig == nf.Sig || !nf.Exported || !nf.Crossing {
			continue
		}
		matched := false
		for _, o := range nw.Outcomes {
			if o.Call.Func == nf.Name && o.Ran && (old.Outcomes[o.Call.Key] != nil || fallbackKey(old, o.Call) != "") {
				matched = true
				break
			}
		}
		if matched {
			re = append(re, nf.Name)
		} else {
			not = append(not, nf.Name)
		}
	}
	return
}

// fallbackKey: for a call whose function takes other inputs in the old
// version, the old version's typical call from the same caller, at the same
// clock and after the same calls ("" when there is none).
func fallbackKey(old *Side, c Call) string {
	i := strings.LastIndexByte(c.Key, '|')
	if i < 0 {
		return ""
	}
	for _, set := range []string{"typical", "none"} {
		k := c.Key[:i+1] + set
		if o := old.Outcomes[k]; o != nil && o.Ran {
			return k
		}
	}
	return ""
}

// Run simulates both versions with the same personas and compares them.
func Run(ctx context.Context, cfg Config, old, nw *Version) (*Result, error) {
	if cfg.Gno == "" {
		p, err := exec.LookPath("gno")
		if err != nil {
			return nil, errors.New("the gno command was not found; install it (the version that matches the chain) or pass -gno")
		}
		cfg.Gno = p
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Minute
	}
	if cfg.MaxCalls == 0 {
		cfg.MaxCalls = 300
	}
	// Both versions start from the same coins, so amounts compare.
	common := int64(DefaultCoins)
	for _, v := range []*Version{old, nw} {
		if v.Coins > common {
			common = v.Coins
		}
	}
	old.Coins, nw.Coins = common, common
	nb := make([]byte, 5)
	if _, err := rand.Read(nb); err != nil {
		return nil, err
	}
	cfg.Nonce = hex.EncodeToString(nb)
	addrSalt = cfg.Nonce
	personas := Personas(old, nw)
	res := &Result{Personas: personas, Gno: cfg.Gno}
	for _, v := range []*Version{old, nw} {
		if missing := MissingImports(v); len(missing) > 0 {
			return nil, fmt.Errorf("the %s version imports packages plumb could not read (%s); the simulation runs offline, so pass -deps node or a package tree that holds them", v.Label, strings.Join(clipList(missing, 4), ", "))
		}
	}
	work := cfg.Keep
	if work != "" {
		if ents, err := os.ReadDir(work); err == nil && len(ents) > 0 {
			return nil, fmt.Errorf("-sim-keep folder %s is not empty; give a new or empty folder", work)
		}
	}
	if work == "" {
		var err error
		work, err = os.MkdirTemp("", "plumb-sim-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(work)
	}
	lits := LitsFrom(old.Shape, nw.Shape)
	for _, v := range []*Version{old, nw} {
		calls, skipped := PlanWith(v.Shape, personas, cfg.MaxCalls, lits)
		side := runVersion(ctx, cfg, filepath.Join(work, v.Label), v, calls)
		side.Skipped = append(side.Skipped, skipped...)
		if v == old {
			res.Old = side
		} else {
			res.New = side
		}
		res.Calls += len(calls)
	}
	// Second round: calls made right after another call, so a check that
	// depends on state (set once, a member list) is tried after the state
	// changes, and the typical calls again at other times and heights. Same
	// list for both versions.
	runMore := func(name string, calls []Call) {
		for _, v := range []*Version{old, nw} {
			side := runVersion(ctx, cfg, filepath.Join(work, v.Label+"-"+name), v, calls)
			dst := res.Old
			if v == nw {
				dst = res.New
			}
			for k, o := range side.Outcomes {
				dst.Outcomes[k] = o
			}
		}
		res.Calls += 2 * len(calls)
	}
	if cfg.MaxDepth == 0 {
		cfg.MaxDepth = 4
	}
	if res.Old.Built && res.New.Built && ctx.Err() == nil {
		res.Clocks = Clocks(cfg, old.Shape, nw.Shape)
		var seqs []Call
		if cfg.MaxDepth > 1 {
			seqs = Sequences(res.Old, res.New, personas, cfg.MaxCalls/2)
		}
		timed := Clocked(res.Old, res.New, res.Clocks, cfg.MaxCalls/2, old.Shape, nw.Shape)
		round := append(append([]Call(nil), seqs...), timed...)
		if len(round) > 0 {
			runMore("round2", round)
			res.Sequences, res.Clocked = len(seqs), len(timed)
		}
		// Third round: longer chains, built from two-call runs that went
		// through in both versions.
		// MaxDepth counts the call under test: 3 means up to two calls before it.
		for depth := 2; depth < cfg.MaxDepth && ctx.Err() == nil; depth++ {
			chains := Chains(res.Old, res.New, depth, cfg.MaxCalls/4)
			if len(chains) == 0 {
				break
			}
			runMore(fmt.Sprintf("chain%d", depth), chains)
			res.Sequences += len(chains)
			res.Chains += len(chains)
		}
	}
	res.Reshaped, res.NotCompared = reshaped(res.Old, res.New, old, nw)
	res.Diffs = Compare(res.Old, res.New, old, nw)
	return res, nil
}

// Personas: who calls. The deployer is gno test's default origin (it ran
// init); admins are the addresses the chain holds in variables in charge
// (or written in the code); a stranger; and a stranger going through
// another realm.
func Personas(old, nw *Version) []Persona {
	ps := []Persona{{Name: "deployer", Detail: "the account that deployed the realm in the run (it ran init)"}}
	seen := map[string]bool{}
	for _, v := range []*Version{old, nw} {
		if v == nil || v.Shape == nil {
			continue
		}
		for _, n := range v.Shape.WatchList() {
			if v.Shape.Charge(n) == "" {
				continue
			}
			a := v.State[n]
			if !addrRe.MatchString(a) {
				// What a fresh deployment would hold: init's value, else the
				// declaration's.
				for _, f := range v.Shape.Inits() {
					if m := analyze.AddrRe.FindString(f.SetVals[n]); m != "" {
						a = m
					}
				}
				if val := v.Shape.Vars[n]; val != nil && !addrRe.MatchString(a) {
					if m := analyze.AddrRe.FindString(val.Text); m != "" {
						a = m
					}
				}
			}
			if addrRe.MatchString(a) && !seen[a] && len(seen) < 2 {
				seen[a] = true
				name := "admin:" + n
				for _, p := range ps {
					if p.Name == name {
						name += "(" + v.Label + ")"
					}
				}
				ps = append(ps, Persona{Name: name, Addr: a, Detail: fmt.Sprintf("%s, the address in %s", a, n)})
			}
		}
	}
	s := FakeAddr("stranger")
	ps = append(ps, Persona{Name: "stranger", Addr: s, Detail: s + ", an account with no role"},
		Persona{Name: "realm", Addr: s, Realm: OtherRealm, Detail: "the stranger calling through another realm, " + OtherRealm})
	return ps
}

// style is the dialect of the gno command: how a crossing call is written
// and how balances are read.
type style struct {
	name     string
	mainSig  string // "main(cur realm)" or "main()"
	crossArg string // "cross(cur)" or "cross"
	coins    string // expression with %s for the address
}

var styles = []style{
	{"cross(cur), NewReadonlyBanker", "main(cur realm)", "cross(cur)", "banker.NewReadonlyBanker().GetCoins(%s).String()"},
	{"cross(cur), NewBanker(Readonly)", "main(cur realm)", "cross(cur)", "banker.NewBanker(banker.BankerTypeReadonly).GetCoins(%s).String()"},
	{"cross, NewBanker(Readonly)", "main()", "cross", "banker.NewBanker(banker.BankerTypeReadonly).GetCoins(%s).String()"},
}

func runVersion(ctx context.Context, cfg Config, ws string, v *Version, calls []Call) *Side {
	side := &Side{Label: v.Label, Outcomes: map[string]*Outcome{}, StateFrom: v.StateFrom}
	if err := writeWorkspace(ws, cfg.Nonce, v, side); err != nil {
		side.BuildErr = err.Error()
		return side
	}
	realmAddr := source.RealmAddress(v.Path)
	coins := v.Coins
	if coins < DefaultCoins {
		coins = DefaultCoins
	}
	side.Coins = coins
	var lastErr string
	for _, st := range styles {
		// A probe: the package and one file in this dialect must type-check.
		pdir := filepath.Join(ws, "pkg")
		clearFiletests(pdir, cfg.Nonce)
		var probe Call
		if len(calls) > 0 {
			probe = calls[0]
		}
		if err := os.WriteFile(filepath.Join(pdir, ftName(cfg.Nonce, "probe")), []byte(filetest("probe", cfg.Nonce, v.Path, realmAddr, coins, probe, st, true)), 0o644); err != nil {
			side.BuildErr = err.Error()
			return side
		}
		out, _ := runGno(ctx, cfg, ws)
		pb, _ := os.ReadFile(filepath.Join(pdir, ftName(cfg.Nonce, "probe")))
		if strings.Contains(string(pb), "\n// "+marker(cfg.Nonce, "PROBE")) {
			side.Style = st.name
			break
		}
		e := out
		if i := strings.Index(string(pb), "\n// Error:\n"); i >= 0 {
			e = directive(string(pb)[i+len("\n// Error:\n"):]) + " / " + out
		}
		if lastErr == "" {
			// The first dialect is the current one; its error says most.
			lastErr = e
		}
	}
	clearFiletests(filepath.Join(ws, "pkg"), cfg.Nonce)
	if side.Style == "" {
		side.BuildErr = "the gno command could not build this version with the simulation's calls: " + firstLines(lastErr, 6)
		return side
	}
	side.Built = true
	var st style
	for _, s := range styles {
		if s.name == side.Style {
			st = s
		}
	}
	names := map[string]Call{}
	for i, c := range calls {
		id := fmt.Sprintf("z%04d", i)
		names[id] = c
		if err := os.WriteFile(filepath.Join(ws, "pkg", ftName(cfg.Nonce, id)), []byte(filetest(id, cfg.Nonce, v.Path, realmAddr, coins, c, st, false)), 0o644); err != nil {
			side.BuildErr = err.Error()
			return side
		}
	}
	// One generated file that does not type-check stops the whole batch:
	// set such files aside and run again (a few rounds at most).
	broken := map[string]string{}
	var out string
	for round := 0; round < 4; round++ {
		var err error
		out, err = runGno(ctx, cfg, ws)
		if err != nil && ctx.Err() != nil {
			side.BuildErr = "the run was stopped: " + ctx.Err().Error()
			break
		}
		if err == errRunTimeout {
			side.BuildErr = err.Error()
			break
		}
		bad := typeErrFiles(out, cfg.Nonce)
		if len(bad) == 0 {
			break
		}
		for id, msg := range bad {
			broken[id] = msg
			os.Remove(filepath.Join(ws, "pkg", ftName(cfg.Nonce, id)))
		}
	}
	for id, c := range names {
		o := &Outcome{Call: c}
		if msg, bad := broken[id]; bad {
			o.Error = "the generated call did not build: " + msg
			side.Outcomes[c.Key] = o
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(ws, "pkg", ftName(cfg.Nonce, id)))
		switch {
		case rerr != nil:
			o.Error = "could not read the run's result"
		case len(b) > 32<<20:
			o.Error = "the run's result was too large"
		default:
			parseOutcome(o, string(b), cfg.Nonce)
		}
		if !o.Ran && o.Error == "" {
			if line := lineFor(out, ftName(cfg.Nonce, id)); line != "" {
				o.Error = "did not run: " + line
			} else {
				o.Error = "did not run"
			}
		}
		side.Outcomes[c.Key] = o
	}
	return side
}

// OtherRealm names, in reports, the realm between the stranger and the
// target in the "realm" persona's calls. In the run it is the test file's own
// realm: a crossing function declared there calls the target, so the target
// sees a realm, not a user, as its caller.
const OtherRealm = "a realm in between (the test's own)"

// ftName is the name of a generated filetest; the nonce keeps it apart from
// any file the package under review ships.
func ftName(nonce, id string) string { return "z_plumb_" + nonce + "_" + id + "_filetest.gno" }

// typeErrFiles lists the generated files the gno command refused to build.
func typeErrFiles(out, nonce string) map[string]string {
	bad := map[string]string{}
	re := regexp.MustCompile(`(?m)z_plumb_` + nonce + `_(z[0-9]{4})_filetest\.gno:[0-9:]+ (.*)$`)
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		if _, seen := bad[m[1]]; !seen {
			bad[m[1]] = clip(m[2], 200)
		}
	}
	return bad
}

func clearFiletests(dir, nonce string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "z_plumb_"+nonce+"_") {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func runGno(ctx context.Context, cfg Config, ws string) (string, error) {
	c, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	cmd := exec.CommandContext(c, cfg.Gno, "test", "-update-golden-tests", "./pkg")
	cmd.Dir = ws
	home := filepath.Join(ws, ".gnohome")
	os.MkdirAll(home, 0o700)
	// Offline: every import is already in the folder, and a proxy that goes
	// nowhere stops gno from downloading anything a package names.
	dead := "http://127.0.0.1:9"
	env := []string{"GNOHOME=" + home, "HOME=" + home, "PATH=" + os.Getenv("PATH"),
		"HTTPS_PROXY=" + dead, "HTTP_PROXY=" + dead, "ALL_PROXY=" + dead, "https_proxy=" + dead, "http_proxy=" + dead, "NO_PROXY=", "no_proxy="}
	if cfg.GnoRoot != "" {
		env = append(env, "GNOROOT="+cfg.GnoRoot)
	} else if r := os.Getenv("GNOROOT"); r != "" {
		env = append(env, "GNOROOT="+r)
	}
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	out := buf.String()
	if len(out) > 1<<20 {
		out = out[:1<<20]
	}
	if c.Err() != nil && ctx.Err() == nil {
		return out, errRunTimeout
	}
	return out, err
}

// userRealm makes the current caller a plain user account, the same way for
// every caller and every run (without it the deployer reads as the test's own
// code).
const userRealm = "\t{\n\t\tplumbC := testing.GetContext()\n\t\tplumbC.CurrentRealm = testing.NewUserRealm(plumbC.OriginCaller)\n\t\ttesting.SetContext(plumbC)\n\t}\n"

var errRunTimeout = errors.New("the simulation took longer than its time limit")

// addrSalt makes the made-up callers' addresses differ from run to run, so a
// realm cannot recognise the simulation by a fixed address.
var addrSalt string

// testPkgPath is where a run's test file lives: random per run, so a realm
// cannot recognise the simulation by a fixed path.
func testPkgPath(nonce, pkg string) string {
	return "gno.land/r/" + "u" + nonce + "/" + pkg
}

func writeWorkspace(ws, nonce string, v *Version, side *Side) error {
	if !pathRe.MatchString(v.Path) || strings.Contains(v.Path, "..") {
		return fmt.Errorf("refusing an odd package path %q", v.Path)
	}
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(ws, "gnowork.toml"), nil, 0o644); err != nil {
		return err
	}
	pkgName := ""
	stateFile := "zzzzzzzzzzzz_plumb_" + nonce + "_state.gno"
	lastFile := ""
	for _, name := range sortedKeys(v.Files) {
		src := v.Files[name]
		if !safeFile(name) || analyze.IsTestFile(name) {
			continue
		}
		if strings.HasPrefix(name, "z_plumb_"+nonce) {
			return errors.New("a package file has plumb's own file name")
		}
		if strings.HasSuffix(name, ".gno") && name > lastFile {
			lastFile = name
		}
		if name == "gnomod.toml" {
			continue
		}
		if m := pkgLineRe.FindStringSubmatch(src); m != nil && pkgName == "" {
			pkgName = m[1]
		}
		if err := os.WriteFile(filepath.Join(ws, "pkg", name), []byte(src), 0o644); err != nil {
			return err
		}
	}
	if pkgName == "" {
		return errors.New("no package clause found")
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "gnomod.toml"), []byte(gnomod(v.Path, v.Files["gnomod.toml"])), 0o644); err != nil {
		return err
	}
	for p, files := range v.Deps {
		if !pathRe.MatchString(p) || strings.Contains(p, "..") {
			continue
		}
		dir := filepath.Join(ws, "deps", filepath.FromSlash(p))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		for name, src := range files {
			if !safeFile(name) || analyze.IsTestFile(name) || name == "gnomod.toml" {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
				return err
			}
		}
		os.WriteFile(filepath.Join(dir, "gnomod.toml"), []byte(gnomod(p, files["gnomod.toml"])), 0o644)
	}
	// Copy simple on-chain values in with one more init, run last (init
	// functions run in file-name order, so it must sort after every file).
	if lastFile > stateFile && len(v.State) > 0 {
		for _, n := range sortedKeys(v.State) {
			side.NotCopied = append(side.NotCopied, n)
		}
		side.StateNote = "a package file sorts after plumb's state file, so no values were copied"
		return nil
	}
	var lines []string
	for _, n := range sortedKeys(v.State) {
		lit, ok := literalFor(v.Shape, n, v.State[n])
		if !ok {
			side.NotCopied = append(side.NotCopied, n)
			continue
		}
		lines = append(lines, "\t"+n+" = "+lit)
		side.Copied = append(side.Copied, n)
	}
	if len(lines) > 0 {
		src := "package " + pkgName + "\n\n// Written by plumb's simulation: values copied from the chain.\nfunc init() {\n" + strings.Join(lines, "\n") + "\n}\n"
		if err := os.WriteFile(filepath.Join(ws, "pkg", stateFile), []byte(src), 0o644); err != nil {
			return err
		}
	}
	return nil
}

var gnoVerRe = regexp.MustCompile(`(?m)^gno\s*=\s*"([0-9.]+)"`)

func gnomod(path, orig string) string {
	s := "module = " + strconv.Quote(path) + "\n"
	if m := gnoVerRe.FindStringSubmatch(orig); m != nil {
		s += "gno = " + strconv.Quote(m[1]) + "\n"
	} else {
		s += "gno = \"0.9\"\n"
	}
	return s
}

func safeFile(name string) bool {
	if name == "" || strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") || !source.IsPackageFile(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return false
		}
	}
	return true
}

// literalFor writes a chain value as a Gno literal for a variable whose type
// plumb can tell, or reports false.
func literalFor(sh *analyze.Shape, name, val string) (string, bool) {
	v := sh.Vars[name]
	if v == nil || !identRe.MatchString(name) || strings.HasPrefix(val, "(") || strings.Contains(val, "…") {
		return "", false
	}
	t := normType(v.Type)
	if t == "" {
		switch {
		case strings.HasPrefix(v.Text, "address(") || strings.HasPrefix(v.Text, "std.Address("):
			t = "address"
		case strings.HasPrefix(v.Text, `"`):
			t = "string"
		case v.Text == "true" || v.Text == "false":
			t = "bool"
		case intRe.MatchString(strings.ReplaceAll(v.Text, "_", "")):
			t = "int"
		}
	}
	switch t {
	case "address":
		if addrRe.MatchString(val) {
			return `address("` + val + `")`, true
		}
	case "string":
		// The node renders strings with Go escapes; one with a backslash
		// cannot be copied back exactly, so it is left out.
		if strings.Contains(val, "\\") {
			return "", false
		}
		return strconv.Quote(val), true
	case "bool":
		if val == "true" || val == "false" {
			return val, true
		}
	case "int", "int64", "int32":
		if n, err := strconv.ParseInt(val, 10, 64); err == nil && (t != "int32" || n == int64(int32(n))) {
			return strconv.FormatInt(n, 10), true
		}
	case "uint", "uint64", "uint32":
		if n, err := strconv.ParseUint(val, 10, 64); err == nil && (t != "uint32" || n == uint64(uint32(n))) {
			return strconv.FormatUint(n, 10), true
		}
	}
	return "", false
}

// marker is what plumb prints after a call, with the run's nonce, so the
// code under review cannot print lines that pass for plumb's own.
func marker(nonce, what string) string { return "PLUMB" + nonce + what }

func filetest(id, nonce, pkgPath, realmAddr string, coins int64, c Call, st style, probe bool) string {
	var b strings.Builder
	pkg := "p" + nonce + id
	alias := "target"
	if c.Func == "" {
		// No call to make (a probe for a package with nothing to call): the
		// import only has to build.
		alias = "_"
	}
	timeImport := ""
	if c.Clock != nil && !probe {
		timeImport = "\t\"time\"\n"
	}
	if !probe {
		extra := map[string]string{}
		for _, x := range append([]Call{c}, c.Pre...) {
			for a, p := range x.Imports {
				extra[a] = p
			}
		}
		for _, a := range sortedKeys(extra) {
			timeImport += fmt.Sprintf("\t%s %q\n", a, extra[a])
		}
	}
	fmt.Fprintf(&b, "// PKGPATH: %s\n// MAXALLOC: %d\n\npackage %s\n\nimport (\n\t\"chain\"\n\t\"chain/banker\"\n\t\"testing\"\n%s\n\t%s %q\n)\n\n", testPkgPath(nonce, pkg), MaxAlloc, pkg, timeImport, alias, pkgPath)
	fmt.Fprintf(&b, "func coins(a address) string { return %s }\n\n", fmt.Sprintf(st.coins, "a"))
	if c.Persona.Realm != "" && !probe {
		fmt.Fprintf(&b, "func viaRealm(cur realm) {\n\ttarget.%s(%s)\n}\n\n", c.Func, strings.Join(append([]string{fwdCross(st)}, c.Args...), ", "))
	}
	fmt.Fprintf(&b, "func %s {\n", st.mainSig)
	fmt.Fprintf(&b, "\tplumbRealm := address(%q)\n", realmAddr)
	if probe {
		fmt.Fprintf(&b, "\tprintln(%q, coins(plumbRealm))\n", marker(nonce, "PROBE"))
		if c.Func != "" {
			fmt.Fprintf(&b, "\tif false {\n\t\ttarget.%s(%s)\n\t}\n", c.Func, strings.Join(append([]string{st.crossArg}, c.Args...), ", "))
		}
		b.WriteString("\t_ = testing.SetRealm\n\t_ = chain.Coins{}\n}\n")
		return b.String()
	}
	fmt.Fprintf(&b, "\ttesting.IssueCoins(plumbRealm, chain.Coins{{\"ugnot\", %d}})\n", coins)
	if len(c.Pre) > 0 {
		// The account that ran init; the deployer persona has no address of
		// its own, so remember it before any other caller is set.
		b.WriteString("\tplumbDeployer := testing.GetContext().OriginCaller\n\t_ = plumbDeployer\n")
	}
	if c.Clock != nil {
		fmt.Fprintf(&b, "\tplumbCtx := testing.GetContext()\n\tplumbCtx.Time = time.Unix(%d, 0)\n\tplumbCtx.Height = %d\n", c.Clock.Unix, c.Clock.Height)
		if c.Clock.ChainID != "" {
			fmt.Fprintf(&b, "\tplumbCtx.ChainID = %q\n", c.Clock.ChainID)
		}
		b.WriteString("\tplumbCtx.CurrentRealm = testing.NewUserRealm(plumbCtx.OriginCaller)\n\ttesting.SetContext(plumbCtx)\n")
	}
	for i, p := range c.Pre {
		if p.Persona.Realm != "" {
			continue
		}
		if p.Persona.Addr != "" {
			fmt.Fprintf(&b, "\ttesting.IssueCoins(address(%q), chain.Coins{{\"ugnot\", %d}})\n\ttesting.SetOriginCaller(address(%q))\n", p.Persona.Addr, CallerCoins, p.Persona.Addr)
		} else if i > 0 {
			b.WriteString("\ttesting.SetOriginCaller(plumbDeployer)\n")
		}
		// Coins sent with an earlier call (a deposit before a withdrawal),
		// and none carried over to the next call.
		if p.Send > 0 {
			fmt.Fprintf(&b, "\ttesting.IssueCoins(plumbRealm, chain.Coins{{\"ugnot\", %d}})\n\ttesting.SetOriginSend(chain.Coins{{\"ugnot\", %d}})\n", p.Send, p.Send)
		} else if i > 0 && c.Pre[i-1].Send > 0 {
			b.WriteString("\ttesting.SetOriginSend(chain.Coins{})\n")
		}
		b.WriteString(userRealm)
		pc := fmt.Sprintf("target.%s(%s)", p.Func, strings.Join(append([]string{st.crossArg}, p.Args...), ", "))
		if len(p.Results) > 0 {
			blanks := make([]string, len(p.Results))
			for i := range blanks {
				blanks[i] = "_"
			}
			pc = strings.Join(blanks, ", ") + " = " + pc
		}
		fmt.Fprintf(&b, "\t%s\n", pc)
	}
	if len(c.Pre) > 0 {
		fmt.Fprintf(&b, "\tprintln(%q)\n", marker(nonce, "PRE"))
	}
	if c.Persona.Addr != "" {
		fmt.Fprintf(&b, "\tplumbCaller := address(%q)\n\ttesting.IssueCoins(plumbCaller, chain.Coins{{\"ugnot\", %d}})\n\ttesting.SetOriginCaller(plumbCaller)\n", c.Persona.Addr, CallerCoins)
	} else {
		b.WriteString("\tplumbCaller := address(\"\")\n")
		if len(c.Pre) > 0 {
			b.WriteString("\ttesting.SetOriginCaller(plumbDeployer)\n")
		}
	}
	if c.Send > 0 {
		fmt.Fprintf(&b, "\ttesting.IssueCoins(plumbRealm, chain.Coins{{\"ugnot\", %d}})\n\ttesting.SetOriginSend(chain.Coins{{\"ugnot\", %d}})\n", c.Send, c.Send)
	} else if n := len(c.Pre); n > 0 && c.Pre[n-1].Send > 0 {
		b.WriteString("\ttesting.SetOriginSend(chain.Coins{})\n")
	}
	if c.Persona.Realm == "" {
		b.WriteString(userRealm)
	}
	call := fmt.Sprintf("target.%s(%s)", c.Func, strings.Join(append([]string{st.crossArg}, c.Args...), ", "))
	var rets []string
	switch {
	case c.Persona.Realm != "":
		fmt.Fprintf(&b, "\tviaRealm(%s)\n", st.crossArg)
	case len(c.Results) > 0:
		names := make([]string, len(c.Results))
		for i := range c.Results {
			names[i] = fmt.Sprintf("r%d", i)
		}
		fmt.Fprintf(&b, "\t%s := %s\n", strings.Join(names, ", "), call)
		for i, t := range c.Results {
			switch normType(t) {
			case "error":
				rets = append(rets, fmt.Sprintf("\tif r%d != nil {\n\t\tprintln(%q, r%d.Error())\n\t} else {\n\t\tprintln(%q, \"nil\")\n\t}\n", i, marker(nonce, "RET"), i, marker(nonce, "RET")))
			case "int", "int64", "int32", "int16", "int8", "uint", "uint64", "uint32", "uint16", "uint8", "bool", "string", "address":
				rets = append(rets, fmt.Sprintf("\tprintln(%q, r%d)\n", marker(nonce, "RET"), i))
			default:
				rets = append(rets, fmt.Sprintf("\t_ = r%d\n", i))
			}
		}
	default:
		fmt.Fprintf(&b, "\t%s\n", call)
	}
	fmt.Fprintf(&b, "\tprintln(%q, coins(plumbRealm))\n\tif plumbCaller != address(\"\") {\n\t\tprintln(%q, coins(plumbCaller))\n\t}\n", marker(nonce, "REALM"), marker(nonce, "CALLER"))
	b.WriteString(strings.Join(rets, ""))
	fmt.Fprintf(&b, "\tprintln(%q)\n}\n", marker(nonce, "END"))
	return b.String()
}

// fwdCross: the cross argument inside a crossing function of the test file.
func fwdCross(st style) string {
	if st.crossArg == "cross" {
		return "cross"
	}
	return "cross(cur)"
}

// parseOutcome reads what one call did from the file gno test rewrote. A
// call went through only when plumb's own end line, with this run's nonce,
// is in the output: the code under review can print anything, including
// "Error:" lines, but not the nonce.
func parseOutcome(o *Outcome, src, nonce string) {
	end := "\n// " + marker(nonce, "END") + "\n"
	if strings.Contains(src+"\n", end) {
		o.Ran, o.OK = true, true
		var rets []string
		for _, l := range strings.Split(src, "\n") {
			l = strings.TrimPrefix(l, "// ")
			switch {
			case strings.HasPrefix(l, marker(nonce, "REALM")+" "):
				o.RealmAfter = strings.TrimPrefix(l, marker(nonce, "REALM")+" ")
			case strings.HasPrefix(l, marker(nonce, "CALLER")+" "):
				o.CallerAfter = strings.TrimPrefix(l, marker(nonce, "CALLER")+" ")
			case strings.HasPrefix(l, marker(nonce, "RET")+" "):
				rets = append(rets, clip(strings.TrimPrefix(l, marker(nonce, "RET")+" "), 120))
			}
		}
		o.Returns = strings.Join(rets, ", ")
		return
	}
	i := strings.LastIndex(src, "\n// Error:\n")
	if i < 0 {
		return
	}
	msg := strings.TrimSpace(directive(src[i+len("\n// Error:\n"):]))
	if strings.HasPrefix(msg, testPkgPath(nonce, "p"+nonce)) {
		// The generated file itself failed, not the realm.
		o.Error = "the generated call did not build: " + clip(msg, 200)
		return
	}
	o.Ran, o.OK = true, false
	o.Error = clip(msg, 300)
}

// directive reads the "// " lines that follow a directive.
func directive(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "//") {
			break
		}
		out = append(out, strings.TrimPrefix(strings.TrimPrefix(l, "//"), " "))
		if len(out) > 40 {
			break
		}
	}
	return strings.Join(out, "\n")
}

func lineFor(out, name string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, name) {
			return clip(strings.TrimSpace(l), 200)
		}
	}
	return ""
}

func firstLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[:n]
	}
	return clip(strings.Join(ls, " / "), 600)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func ugnot(s string) (int64, bool) {
	if s == "" {
		return 0, true
	}
	m := coinRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseInt(m[1], 10, 64)
	return v, err == nil
}

// MissingImports lists the packages a version imports, directly or through
// its imports, that are not in Deps (standard library left out).
func MissingImports(v *Version) []string {
	var missing []string
	check := func(imports map[string]analyze.Loc) {
		for _, p := range sortedKeys(imports) {
			if source.IsStdlib(p) || p == v.Path {
				continue
			}
			if _, ok := v.Deps[p]; !ok {
				missing = append(missing, p)
			}
		}
	}
	check(v.Shape.Imports)
	for _, p := range sortedKeys(v.Deps) {
		check(analyze.Extract(p, v.Deps[p], "").Imports)
	}
	sort.Strings(missing)
	out := missing[:0]
	for i, m := range missing {
		if i == 0 || m != missing[i-1] {
			out = append(out, m)
		}
	}
	return out
}

func clipList(l []string, n int) []string {
	if len(l) > n {
		return append(append([]string{}, l[:n]...), fmt.Sprintf("and %d more", len(l)-n))
	}
	return l
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
