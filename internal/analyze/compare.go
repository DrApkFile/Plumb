package analyze

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Severity orders findings by how urgently a reviewer should read them.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case High:
		return "high"
	case Medium:
		return "medium"
	case Low:
		return "low"
	}
	return "info"
}

// ParseSeverity reads "high", "medium", "low", "info" or "none".
func ParseSeverity(s string) (Severity, bool, error) {
	switch strings.ToLower(s) {
	case "high":
		return High, true, nil
	case "medium", "med":
		return Medium, true, nil
	case "low":
		return Low, true, nil
	case "info":
		return Info, true, nil
	case "none", "":
		return Info, false, nil
	}
	return Info, false, fmt.Errorf("unknown level %q (want high, medium, low, info or none)", s)
}

// Finding is one change worth reading.
type Finding struct {
	Severity Severity `json:"-"`
	Level    string   `json:"severity"`
	Rule     string   `json:"rule"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	File     string   `json:"file,omitempty"`
	Line     int      `json:"line,omitempty"`
	Func     string   `json:"func,omitempty"`
	Approx   bool     `json:"approximate,omitempty"`
}

// Rules, with a stable ID each so results can be filtered or suppressed.
const (
	RuleNewEntry      = "PL01" // new function
	RuleRemovedEntry  = "PL02" // callable function removed
	RuleSigChange     = "PL03" // signature changed
	RuleUncrossed     = "PL04" // state-changing function callable without crossing
	RuleNowMovesCoins = "PL05" // starts moving coins or tokens
	RuleAuthRemoved   = "PL06" // a check that refuses calls removed or changed
	RuleNewImport     = "PL07" // new import
	RuleAddress       = "PL08" // hard-coded address added
	RuleConstChanged  = "PL09" // constant or starting value changed
	RuleExposedState  = "PL10" // realm state handed out
	RuleCallback      = "PL11" // caller-supplied function parameter
	RuleGnoVersion    = "PL12" // gnomod gno version changed
	RuleApproximate   = "PL13" // file read by the fallback scanner
	RuleCharge        = "PL16" // who is in charge (owner, admin, treasury) set differently
	RuleOrigin        = "PL17" // caller now identified by OriginCaller
	RuleMaths         = "PL18" // numbers, coin names or operators changed inside a function
	RuleStoredWrite   = "PL19" // method that writes data other code can hold
)

var (
	coinCalls  = []string{"SendCoins", "IssueCoin", "RemoveCoin", "NewBanker"}
	tokenCalls = []string{"Transfer", "TransferFrom", "SafeTransferFrom", "Mint", "Burn", "Approve", "IncreaseAllowance"}

	// Names that suggest an admin or money action. Ordinary user actions
	// (Update, Change, Delete) are not on the list; Set counts only for
	// settings that look like policy (SetFee, SetOwner), checked separately.
	adminNameRe  = regexp.MustCompile(`(?i)^(withdraw|mint|burn|pause|unpause|upgrade|migrate|transferownership|drain|sweep|rescue|emergency|kill|destroy|halt|freeze|seize|confiscate|grant|revoke)|admin|owner|treasury|minter|operator|guardian`)
	policyNameRe = regexp.MustCompile(`(?i)(fee|rate|ratio|cap|limit|min|max|threshold|delay|period|duration|timeout|wait|percent|bps|admin|owner|treasury|decimal|supply|price|collateral|liquidat|reward|interest|quorum|signer|addr|ceiling|denom)`)
	// chargeRe: variables that decide who is in charge or where money goes.
	chargeRe = regexp.MustCompile(`(?i)(owner|admin|treasury|authority|operator|guardian|minter|signer|council|governor|feecollector|beneficiary|recipient|payee|boss|manager|controller)`)
	// moneyCallRe: calls into another package that read as paying.
	moneyCallRe = regexp.MustCompile(`(?i)^(pay|payout|send|transfer|withdraw|refund|disburse|spend|mint|burn|approve|sweep|drain|distribute|airdrop)`)
)

// chargeWhy reports why name decides who is in charge, in either version.
func chargeWhy(old, new *Shape, name string) string {
	if w := new.Charge(name); w != "" {
		return w
	}
	return old.Charge(name)
}

// writesCharge returns a package variable in charge that fn assigns.
func writesCharge(sh *Shape, fn *Func) string {
	for _, v := range sortedKeys(fn.Assigns) {
		if _, pkg := sh.Vars[v]; pkg && sh.Charge(v) != "" {
			return v
		}
	}
	return ""
}

// newWrites: an existing function now writes a variable that decides who is
// in charge, or a limit, fee or switch (by use or by name), that it did not
// write before, including through a pointer (p := &owner; *p = x).
func newWrites(add func(Finding), k string, o, n *Func, oldS, sh *Shape, entry, approx bool) {
	if o == nil {
		return
	}
	// Writes by the function or by helpers of this package it calls.
	deep := func(sh *Shape, f *Func) (map[string]bool, map[string]bool) {
		w, ptr := map[string]bool{}, map[string]bool{}
		walk(sh, f, func(g *Func, _ int, in *Shape) {
			if in != sh {
				return
			}
			for a := range g.Assigns {
				w[a] = true
				// A local that holds the package value (p := cfg) or a
				// pointer to it (p := &owner).
				if t := g.LocalAlias[a]; t != "" {
					if v, pkg := sh.Vars[t]; pkg && (v.Ref || strings.HasPrefix(strings.TrimSpace(v.Text), "&")) {
						w[t] = true
					}
				}
			}
			for _, p := range g.PtrTaken {
				ptr[p] = true
			}
			// *ownerRef() = x writes what ownerRef returns the address of.
			for _, c := range g.DerefCalls {
				if h := sh.Funcs[c]; h != nil {
					for _, r := range h.RetAddrs {
						w[r], ptr[r] = true, true
					}
				}
			}
			// enroll(stewards, a): a helper that writes into its parameter.
			for _, ca := range g.CallArgs {
				if h := sh.Funcs[ca.Callee]; h != nil {
					for _, i := range h.ParamWrites {
						if i == ca.Pos {
							w[ca.Name] = true
						}
					}
				}
			}
			// keeper.Assign(x), lim.Resize(n): a method that writes the
			// value it is called on.
			for rc := range g.RecvCalls {
				dot := strings.IndexByte(rc, '.')
				if dot <= 0 {
					continue
				}
				if methodWrites(sh, rc[:dot], rc[dot+1:]) {
					w[rc[:dot]] = true
				}
			}
		})
		return w, ptr
	}
	oldW, _ := deep(oldS, o)
	newW, newPtr := deep(sh, n)
	for _, v := range sortedKeys(newW) {
		if oldW[v] || o.Assigns[v] {
			continue
		}
		if _, pkg := sh.Vars[v]; !pkg {
			continue
		}
		charge, setting := sh.Charge(v), sh.Setting(v)
		if setting == "" {
			setting = sensitive(sh)[v]
		}
		if charge == "" && sensitive(sh)[v] != "" && strings.HasPrefix(sensitive(sh)[v], "who may call") {
			charge = sensitive(sh)[v]
		}
		named := policyNameRe.MatchString(v) || pauseRe.MatchString(v)
		if charge == "" && setting == "" && !named {
			continue
		}
		// An assignment to who is in charge is already PL16 (chargeChanges);
		// here only writes it does not see (through a pointer).
		if charge != "" {
			direct := false
			for t := range n.SetVals {
				if t == v || strings.HasPrefix(t, v+".") || strings.HasPrefix(t, v+"[") {
					direct = true
				}
			}
			if direct {
				continue
			}
		}
		open := len(guardsDeep(sh, n)) == 0
		sev := Medium
		if (entry || n.Crossing) && (open || charge != "") {
			sev = High
		}
		why := setting
		rule := RuleConstChanged
		switch {
		case charge != "" && sh.Charge(v) == "":
			why, rule = "it decides "+charge, RuleCharge
		case charge != "":
			why, rule = "it decides who is in charge ("+chargeText(sh, v)+")", RuleCharge
		case why == "":
			why = "its name reads as a limit, fee or switch"
		}
		how := ""
		if newPtr[v] {
			how = " (through a pointer to it)"
		}
		if !n.Assigns[v] {
			how += " in a helper it calls"
		}
		detail := fmt.Sprintf("%s now changes %s%s, which it did not before; %s.", k, v, how, why)
		if open && (entry || n.Crossing) {
			detail += " It has no check on who may call it."
		}
		add(Finding{Severity: sev, Rule: rule, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title: "Now changes " + v + ": " + k, Detail: detail})
	}
}

// paysFromParam: an entry point now pays an amount its caller chooses (a
// parameter), where before the amount came from the realm.
func paysFromParam(add func(Finding), k string, o, n *Func, sh *Shape, entry, approx bool) {
	if o == nil || !(entry || n.Crossing) || len(n.PayParams) == 0 {
		return
	}
	had := map[string]bool{}
	for _, p := range o.PayParams {
		had[p] = true
	}
	for _, p := range n.PayParams {
		if had[p] {
			continue
		}
		sev := Medium
		if len(guardsDeep(sh, n)) == 0 {
			sev = High
		}
		add(Finding{Severity: sev, Rule: RuleMaths, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Pays an amount the caller chooses: " + k,
			Detail: fmt.Sprintf("%s now pays an amount taken from its parameter %s. Check what limits it.", k, p)})
		return
	}
}

// writesSetting: a limit, fee or switch (learned from use) that fn sets.
func writesSetting(sh *Shape, fn *Func) string {
	for _, v := range sortedKeys(fn.Assigns) {
		if _, pkg := sh.Vars[v]; pkg && sh.Setting(v) != "" {
			return v
		}
	}
	return ""
}

func anyCall(fn *Func, names []string) string {
	for _, n := range names {
		if fn.Calls[n] {
			return n
		}
	}
	return ""
}

// walk visits fn and the functions it calls, breadth first and up to four
// levels down. Inside the package it follows plain calls f(...) and method
// calls on a local name or a call result (x.M(), get().M()). When the
// package's imports were read (Shape.Ext), it also follows calls into them,
// one package deep: alias.F(...) and methods on package variables built
// from an imported package (owner.AssertOwned() where owner =
// ownable.New(...)). It does not follow calls through a field (a.b.M()).
// Each function is visited once, at its shallowest depth, so the result does
// not depend on map order. in is the package the visited function is from.
// maxWalkDepth and maxWalkVisits bound the walk: calls up to seven levels
// down, across imported packages too, and at most 3,000 functions.
const (
	maxWalkDepth  = 8
	maxWalkVisits = 4000
)

func walk(sh *Shape, fn *Func, visit func(f *Func, depth int, in *Shape)) {
	if fn == nil {
		return
	}
	type item struct {
		f  *Func
		in *Shape
	}
	seen := map[*Func]bool{fn: true}
	level := []item{{fn, sh}}
	visits := 0
	for depth := 0; depth <= maxWalkDepth && len(level) > 0; depth++ {
		var next []item
		for _, it := range level {
			f, in := it.f, it.in
			if visits++; visits > maxWalkVisits {
				return // a huge call graph: stop rather than run for ever
			}
			visit(f, depth, in)
			if in == nil {
				continue
			}
			add := func(g *Func, gin *Shape) {
				if g != nil && !seen[g] {
					seen[g] = true
					next = append(next, item{g, gin})
				}
			}
			for _, name := range sortedKeys(f.Bare) {
				if g, ok := in.Funcs[name]; ok && g.Recv == "" {
					add(g, in)
				}
			}
			for _, name := range sortedKeys(f.Recv1) {
				for _, g := range in.byName()[name] {
					if g.Recv != "" {
						add(g, in)
					}
				}
			}
			if in.Ext == nil {
				continue // this package's imports were not read
			}
			for _, c := range sortedKeys(f.PkgCalls) {
				ext := in.Ext[f.PkgCalls[c]]
				if ext == nil {
					continue
				}
				if g, ok := ext.Funcs[c[strings.LastIndexByte(c, '.')+1:]]; ok && g.Recv == "" && g.Exported {
					add(g, ext)
				}
			}
			for _, rc := range sortedKeys(f.RecvCalls) {
				dot := strings.IndexByte(rc, '.')
				ext := in.extOfVar(rc[:dot])
				if ext == nil {
					continue
				}
				for _, g := range ext.byName()[rc[dot+1:]] {
					if g.Recv != "" && g.Exported {
						add(g, ext)
					}
				}
			}
		}
		level = next
	}
}

var aliasUseRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\.`)

// extOfVar returns the read imported package that a package variable's type
// or initialiser comes from (var owner = ownable.New(...)), or nil.
func (sh *Shape) extOfVar(name string) *Shape {
	v := sh.Vars[name]
	if v == nil || sh.Ext == nil {
		return nil
	}
	for _, m := range aliasUseRe.FindAllStringSubmatch(v.Type+" "+v.Text, -1) {
		if p, ok := sh.Aliases[m[1]]; ok && sh.Ext[p] != nil {
			return sh.Ext[p]
		}
	}
	return nil
}

// guardsDeep lists fn's guards plus those of the helpers it calls.
func guardsDeep(sh *Shape, fn *Func) []Guard {
	if sh != nil {
		if g, ok := sh.memoGuards[fn]; ok {
			return g
		}
	}
	var out []Guard
	// Functions in imported packages that this package gives the caller to
	// (gate.Check(caller, owner)): their comparisons are checks on the caller
	// whatever their parameters are called.
	givenCaller := map[string]bool{}
	if sh != nil {
		for _, f := range sh.Funcs {
			for _, c := range f.CallerCalls {
				givenCaller[c] = true
			}
		}
	}
	// ...and every function those reach, inside the imported packages.
	given := map[*Func]bool{}
	if len(givenCaller) > 0 {
		var find func(s *Shape, path string, depth int) *Shape
		find = func(s *Shape, path string, depth int) *Shape {
			if s == nil || depth > 8 {
				return nil
			}
			if e := s.Ext[path]; e != nil {
				return e
			}
			for _, e := range s.Ext {
				if r := find(e, path, depth+1); r != nil {
					return r
				}
			}
			return nil
		}
		for c := range givenCaller {
			i := strings.LastIndexByte(c, '.')
			e := find(sh, c[:i], 0)
			if e == nil || e.Funcs[c[i+1:]] == nil {
				continue
			}
			walk(e, e.Funcs[c[i+1:]], func(g *Func, _ int, _ *Shape) { given[g] = true })
		}
	}
	walk(sh, fn, func(f *Func, _ int, in *Shape) {
		for _, g := range f.Guards {
			g.Ext = in != sh
			if g.Ext && in != nil && (givenCaller[in.Path+"."+f.Name] || given[f]) && !g.Strong {
				g.Identity, g.Strong = true, true
			}
			out = append(out, g)
		}
	})
	if sh != nil {
		if sh.memoGuards == nil {
			sh.memoGuards = map[*Func][]Guard{}
		}
		sh.memoGuards[fn] = out
	}
	return out
}

var predCallRe = regexp.MustCompile(`\b(?:([A-Za-z_]\w*)\.)?([A-Za-z_]\w*)\(`)

// expandPreds writes the returned condition of each true/false helper a
// check calls next to the call (isOwner(caller) -> isOwner(caller){a ==
// owner}), so a check whose helper changed reads differently. depth bounds
// helpers that call helpers.
func expandPreds(text string, in *Shape, depth int) string {
	budget := maxPredExpand
	return expandPredsB(text, in, depth, &budget)
}

// maxPredExpand bounds the text one check's expansion may add, across every
// level: helpers that call each other twice per level would otherwise grow
// it exponentially.
const maxPredExpand = 2000

func expandPredsB(text string, in *Shape, depth int, budget *int) string {
	if in == nil || depth <= 0 || len(text) > 4000 || *budget <= 0 {
		return text
	}
	seen := map[string]bool{}
	var add []string
	for _, m := range predCallRe.FindAllStringSubmatch(text, -1) {
		var f *Func
		key := m[2]
		switch {
		case m[1] == "":
			f = in.Funcs[m[2]]
		case in.Ext != nil && in.Aliases[m[1]] != "":
			if e := in.Ext[in.Aliases[m[1]]]; e != nil {
				f = e.Funcs[m[2]]
				key = m[1] + "." + m[2]
				if f != nil && f.Pred != "" && !seen[key] {
					seen[key] = true
					if *budget -= len(f.Pred) + len(key); *budget < 0 {
						break
					}
					add = append(add, key+"{"+expandPredsB(f.Pred, e, depth-1, budget)+"}")
				}
				continue
			}
		}
		if f == nil || f.Pred == "" || seen[key] {
			continue
		}
		seen[key] = true
		if *budget -= len(f.Pred) + len(key); *budget < 0 {
			break
		}
		add = append(add, key+"{"+expandPredsB(f.Pred, in, depth-1, budget)+"}")
	}
	if len(add) == 0 {
		return text
	}
	return text + " where " + strings.Join(add, "; ")
}

// reaches reports the first coin or token call reachable from fn, and the
// helper it is in ("" when fn calls it itself).
func reaches(sh *Shape, fn *Func, names []string) (call, via string) {
	k := reachKey{fn, strings.Join(names, ",")}
	if sh != nil {
		if r, ok := sh.memoReach[k]; ok {
			return r[0], r[1]
		}
		defer func() {
			if sh.memoReach == nil {
				sh.memoReach = map[reachKey][2]string{}
			}
			sh.memoReach[k] = [2]string{call, via}
		}()
	}
	walk(sh, fn, func(f *Func, depth int, in *Shape) {
		if call != "" {
			return
		}
		if c := anyCall(f, names); c != "" {
			call = c
			if in != sh && in != nil {
				via = in.Path + "." + f.Key
			} else if depth > 0 {
				via = f.Key
			}
		}
	})
	return
}

// Reaches reports whether fn, or a helper it calls (in this package or a read
// import), calls name.
func Reaches(sh *Shape, fn *Func, name string) bool {
	c, _ := reaches(sh, fn, []string{name})
	return c != ""
}

// writes reports whether fn changes package-level state of its realm.
func writes(sh *Shape, fn *Func) bool {
	for v := range fn.Assigns {
		if _, ok := sh.Vars[v]; ok {
			return true
		}
	}
	return false
}

// changesThings: a function whose behaviour matters, because a transaction
// can call it, it writes the realm's state, or it can move funds.
func changesThings(sh *Shape, fn *Func) bool {
	if fn.Crossing || writes(sh, fn) {
		return true
	}
	c, _ := reaches(sh, fn, coinCalls)
	return c != ""
}

func isAdminName(name string) bool {
	if adminNameRe.MatchString(name) {
		return true
	}
	return strings.HasPrefix(name, "Set") && policyNameRe.MatchString(name[3:])
}

// isEntry reports whether a function can be called from outside the package.
func isEntry(fn *Func) bool { return fn.Exported && fn.Name != "init" }

func kindOf(sh *Shape, fn *Func) string {
	switch {
	case sh.IsRealm && fn.Crossing && fn.Recv == "":
		return "callable in a transaction"
	case sh.IsRealm && fn.Crossing:
		return "a crossing method (other realms can call it on a value they hold)"
	case sh.IsRealm:
		return "exported (other realms can call it)"
	default:
		return "exported API"
	}
}

// Compare returns the findings for going from old to new, most severe first.
func Compare(old, new *Shape) []Finding {
	var out []Finding
	add := func(f Finding) {
		f.Level = f.Severity.String()
		out = append(out, f)
	}
	realm := new.IsRealm || old.IsRealm
	new.renames = findRenames(old, new)

	for _, name := range new.Unparsed {
		add(Finding{Severity: Info, Rule: RuleApproximate, File: name,
			Title:  "File read approximately",
			Detail: "The Go parser could not read this file (it may use newer Gno syntax), so its functions were found by a simpler scanner. Read it in full."})
	}

	// Methods of a renamed type pair with their old selves.
	tr := typeRenames(old, new)
	renamedTo := map[string]string{}
	renamedFromKey := map[string]string{}
	for _, k := range sortedKeys(old.Funcs) {
		for from, to := range tr {
			if strings.HasPrefix(k, from) {
				nk := to + strings.TrimPrefix(k, from)
				renamedTo[k], renamedFromKey[nk] = nk, k
			}
		}
	}
	for _, from := range sortedKeys(tr) {
		add(Finding{Severity: Low, Rule: RuleRemovedEntry, Title: "Type renamed: " + strings.TrimSuffix(from, ".") + " to " + strings.TrimSuffix(tr[from], "."),
			Detail: "Every method kept the same signature and body. Code outside that names the old type will break."})
	}
	for _, k := range unionKeys(old.Funcs, new.Funcs) {
		o, n := old.Funcs[k], new.Funcs[k]
		if _, gone := renamedTo[k]; gone && n == nil {
			continue
		}
		if ok := renamedFromKey[k]; ok != "" && o == nil {
			o = old.Funcs[ok]
		}
		switch {
		case o == nil && n != nil:
			newFunction(add, realm, k, n, new)
		case o != nil && n == nil:
			if !isEntry(o) {
				continue
			}
			add(Finding{Severity: Low, Rule: RuleRemovedEntry, Func: k, File: o.File, Line: o.Line, Approx: o.Approx,
				Title:  "Removed function: " + k,
				Detail: fmt.Sprintf("%s was %s in the old version and is gone. Scripts, front ends and realms that call it will break.", k, kindOf(old, o))})
		default:
			compareFunc(add, realm, k, o, n, old, new)
		}
	}

	helperChanges(add, old, new)

	if realm {
		compareInits(add, old, new)
	}

	// imports
	usedCallerBefore := false
	for _, f := range old.Funcs {
		if f.Origin || f.Previous || f.Calls["OriginSend"] {
			usedCallerBefore = true
		}
	}
	// Key removed imports by the name the code uses for them (an alias if
	// one is given), so `ownable "gno.land/p/x/safeown"` pairs with the
	// ownable it replaced.
	usedName := func(sh *Shape, p string) string {
		for _, a := range sortedKeys(sh.Aliases) {
			if sh.Aliases[a] == p {
				return a
			}
		}
		return importName(p)
	}
	removedByName := map[string]string{}
	for _, p := range sortedKeys(old.Imports) {
		if _, still := new.Imports[p]; !still {
			removedByName[usedName(old, p)] = p
		}
	}
	for _, p := range sortedKeys(new.Imports) {
		if _, ok := old.Imports[p]; ok {
			continue
		}
		loc := new.Imports[p]
		f := Finding{Severity: Low, Rule: RuleNewImport, File: loc.File, Line: loc.Line,
			Title: "New import: " + p, Detail: "The new version depends on " + p + "."}
		was, swapped := removedByName[usedName(new, p)]
		if !swapped {
			was, swapped = removedByName[importName(p)]
		}
		switch {
		case swapped && importStem(was) != importStem(p) && coreNamespace(was) && coreNamespace(p):
			// p/demo/ufmt -> p/nt/ufmt: a move between gno.land's own namespaces.
			f.Detail = fmt.Sprintf("The new version moves from %s to %s, both published by gno.land. Read what changed in it.", was, p)
			if isRealmPath(p) || (realm && (paysThrough(new, p) || extMathChanged(old, new, was, p) != "")) {
				f.Severity = Medium
				f.Detail += " Code that moves funds, or a realm, depends on it."
			}
		case swapped && importStem(was) != importStem(p):
			f.Severity, f.Title = High, "Import swapped for one with the same name: "+p
			if !realm {
				f.Severity = Medium
			}
			if coreNamespace(p) {
				// Moving to gno.land's own package is usually a clean-up.
				f.Severity = Medium
			}
			f.Detail = fmt.Sprintf("The old version imported %s; the new one imports %s, from a different publisher or path, used under the same name, so the code reads the same. Check who publishes the new package and what it does.", was, p)
		case swapped:
			f.Detail = fmt.Sprintf("The new version moves from %s to %s (a new version of the same package). Read what changed in it.", was, p)
			if fn := extMathChanged(old, new, was, p); realm && fn != "" {
				f.Severity = Medium
				f.Detail += " Numbers or maths inside it changed, and code that moves funds uses it."
			} else if realm && paysThrough(new, p) {
				f.Severity = Medium
				f.Detail += " Code that moves funds uses it, so a change in its maths can change an amount."
			} else if realm && new.Ext[p] == nil && paysUsing(new, p) {
				f.Severity = Medium
				f.Detail += " Code that moves funds calls it and plumb could not read it, so read what changed."
			}
			if isRealmPath(p) {
				f.Severity = maxSev(f.Severity, Medium)
				f.Detail += " It is a realm: its behaviour, and anyone who controls it, affects this one."
			}
		case (strings.HasSuffix(p, "/unsafe") || p == "unsafe") && usedCallerBefore:
			f.Detail = "The new version imports " + p + ". The old version already read the caller through the standard library, so this is most likely the library move to unsafe; read the uses to be sure."
		case strings.HasSuffix(p, "/unsafe") || p == "unsafe":
			f.Severity, f.Detail = Medium, "The new version imports "+p+", which reads raw caller and realm details. Read every use: identity checks built on it are easy to get wrong."
		case isRealmPath(p) && renderOnlyUse(new, p):
			f.Detail = "The new version reads another realm, " + p + ", only to show pages (in Render and its helpers). Nothing it does there changes state or moves funds."
		case isRealmPath(p):
			f.Severity, f.Detail = Medium, "The new version calls into another realm, "+p+". Its behaviour, and anyone who controls it, now affects this one."
		}
		add(f)
	}

	// hard-coded addresses (string literals only)
	for _, a := range sortedKeys(new.Addrs) {
		if _, ok := old.Addrs[a]; ok {
			continue
		}
		loc := new.Addrs[a]
		sev := Medium
		if realm {
			sev = High
		}
		detail := "This address was not in the old version's code. Find out whose it is and what power it gets (admin, treasury, fee receiver)."
		if loc.RenderOnly {
			sev, detail = Low, "This address only appears in the page text that Render shows. Check that it is only display text."
		}
		add(Finding{Severity: sev, Rule: RuleAddress, File: loc.File, Line: loc.Line,
			Title: "New hard-coded address: " + a, Detail: detail})
	}

	// constants
	for _, k := range sortedKeys(new.Consts) {
		o, n := old.Consts[k], new.Consts[k]
		if o == nil || n.Text == "" || o.Text == "" || normCode(o.Text) == normCode(n.Text) {
			continue // unchanged, or a value plumb cannot read (iota)
		}
		sev := Low
		if policyNameRe.MatchString(k) || chargeWhy(old, new, k) != "" || usedByPayer(new, k) || usedByPayer(old, k) || new.Setting(k) != "" || old.Setting(k) != "" {
			sev = Medium
		}
		if w := chargeWhy(old, new, k); w != "" && w != "name" && realm {
			sev = High
		}
		add(Finding{Severity: sev, Rule: RuleConstChanged, File: n.File, Line: n.Line,
			Title:  "Constant changed: " + k,
			Detail: fmt.Sprintf("%s was %s and is now %s.", k, clip(orEmpty(o.Text)), clip(orEmpty(n.Text)))})
	}
	// package variables: starting value changes and newly exposed state
	for _, k := range sortedKeys(new.Vars) {
		o, n := old.Vars[k], new.Vars[k]
		why := chargeWhy(old, new, k)
		setting := policyNameRe.MatchString(k) || why != "" || new.DenomVar(k) || old.DenomVar(k) || usedByPayer(new, k) || new.Setting(k) != "" || old.Setting(k) != ""
		if o != nil && startOf(old, k) != startOf(new, k) && n.Text != "" && setting && (isLiteralish(o.Text) || isLiteralish(n.Text)) {
			sev := Medium
			if why != "" && realm {
				sev = High
			}
			detail := fmt.Sprintf("%s started as %s and now starts as %s.", k, clip(orEmpty(o.Text)), clip(orEmpty(n.Text)))
			if why != "" && why != "name" {
				detail += " It decides who is in charge: it is " + why + "."
			}
			add(Finding{Severity: sev, Rule: RuleConstChanged, File: n.File, Line: n.Line,
				Title: "Starting value changed: " + k, Detail: detail})
		}
		if realm && n.Exported && n.Ref && !isErrorVar(n) && (o == nil || !o.Exported || !o.Ref) {
			add(Finding{Severity: Medium, Rule: RuleExposedState, File: n.File, Line: n.Line,
				Title:  "Exported pointer, slice or map: " + k,
				Detail: "Other realms can reach " + k + " directly. Check that nothing reachable through it can be changed from outside."})
		}
	}

	if old.GnoVersion != new.GnoVersion && (old.GnoVersion != "" || new.GnoVersion != "") {
		sev := Low
		if versionLess(new.GnoVersion, old.GnoVersion) {
			sev = Medium
		}
		add(Finding{Severity: sev, Rule: RuleGnoVersion, File: "gnomod.toml",
			Title:  "Gno language version changed",
			Detail: fmt.Sprintf("gno = %q became %q. Language rules, including the write rules between realms, differ between versions.", old.GnoVersion, new.GnoVersion)})
	}

	Sort(out)
	return out
}

func newFunction(add func(Finding), realm bool, k string, n *Func, sh *Shape) {
	if n.Name == "init" {
		return // compared in compareInits
	}
	if realm {
		chargeChanges(add, k, nil, n, sh, isEntry(n) || n.Crossing)
		roleWrites(add, k, nil, n, sh, isEntry(n) || n.Crossing)
	}
	if !isEntry(n) {
		return
	}
	sev, why := Medium, ""
	switch {
	case !realm:
		sev = Low
	case !n.Crossing && writes(sh, n):
		why = " It changes the realm's stored state without taking `cur realm`, so other realms may be able to change that state through it."
	case !n.Crossing:
		sev = Low // a read-only helper other realms can call
	}
	if realm && changesThings(sh, n) {
		if c, via := reaches(sh, n, coinCalls); c != "" {
			sev, why = High, why+" It moves coins ("+c+viaText(via)+")."
		} else if c, via := reaches(sh, n, tokenCalls); c != "" {
			sev, why = High, why+" It moves tokens ("+c+viaText(via)+")."
		} else if v := writesCharge(sh, n); v != "" {
			sev, why = High, why+" It changes "+v+", which decides who is in charge ("+chargeText(sh, v)+")."
		} else if v := writesSetting(sh, n); v != "" {
			// Learned from use: a limit, fee or switch other code checks.
			sev, why = Medium, why+" It changes "+v+", "+sh.Setting(v)+"."
			if len(guardsDeep(sh, n)) == 0 && n.Crossing {
				sev = High
			}
		} else if isAdminName(n.Name) {
			sev, why = High, why+" Its name suggests an admin or money action (by its name only: plumb saw no payment or change of who is in charge)."
		}
		if len(guardsDeep(sh, n)) == 0 && n.Crossing && sev >= Medium {
			why += " It has no check on who may call it."
		}
	}
	add(Finding{Severity: sev, Rule: RuleNewEntry, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
		Title:  "New function: " + k,
		Detail: fmt.Sprintf("%s is new and %s.%s Signature: %s", k, kindOf(sh, n), why, n.Sig)})
	if realm {
		storedWrite(add, k, nil, n, sh)
		handsOutMethods(add, k, nil, n, sh)
	}
	if n.Callback && realm && n.Crossing {
		add(Finding{Severity: Medium, Rule: RuleCallback, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
			Title:  "Takes a function or interface from the caller: " + k,
			Detail: "Caller-chosen code can run inside this realm's call. Check it cannot change the realm's state or move its funds."})
	}
	if n.ReturnRef && realm {
		add(Finding{Severity: Medium, Rule: RuleExposedState, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
			Title:  "Returns a pointer or map: " + k,
			Detail: "If this hands out the realm's own stored data, other code may be able to change it. Check that it returns a copy."})
	}
}

func chargeText(sh *Shape, v string) string {
	if w := sh.Charge(v); w != "name" {
		return "it is " + w
	}
	return "by its name"
}

// storedWrite reports a method that writes its receiver, on a type whose
// values live in the realm's state or are handed to other code. Gno runs a
// method declared in a realm with that realm's authority (and a /p/ method
// with the authority of the realm that owns the receiver), so anyone holding
// such a value can change it through the method, crossing or not.
func storedWrite(add func(Finding), k string, o, n *Func, sh *Shape) {
	if n.Recv == "" || n.RecvVar == "" || !n.Exported || n.Crossing || !writesRecv(n) {
		return
	}
	if o != nil && writesRecv(o) {
		return
	}
	sev, where := Medium, "values of "+n.Recv+" are kept in the realm's state"
	switch {
	case sh.handedOut[n.Recv]:
		sev, where = High, "values of "+n.Recv+" are handed out (an exported function or variable gives them to other code)"
	case sh.stored[n.Recv]:
	default:
		return
	}
	what := "is new and"
	if o != nil {
		what = "now"
	}
	add(Finding{Severity: sev, Rule: RuleStoredWrite, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
		Title:  "Method changes stored data: " + k,
		Detail: fmt.Sprintf("%s %s changes the %s it is called on, without taking `cur realm`, and %s. Code that holds one can call it, and it runs with this realm's authority. Check who can reach these values and what the method lets them change.", k, what, n.Recv, where)})
}

// extMathChanged: when both versions of a swapped import were read, the
// first function that a paying function calls whose numbers or operators
// differ between the two package versions ("" when none).
func extMathChanged(old, new *Shape, was, now string) string {
	oe, ne := old.Ext[was], new.Ext[now]
	if oe == nil || ne == nil {
		return ""
	}
	// Does code that moves funds use the package, by a call or through a
	// package variable built from it (fees.Net() with fees = split.New())?
	used := false
	for _, k := range sortedKeys(new.Funcs) {
		f := new.Funcs[k]
		c, _ := reaches(new, f, coinCalls)
		t, _ := reaches(new, f, tokenCalls)
		if c == "" && t == "" {
			continue
		}
		for call, p := range f.PkgCalls {
			if p == now && !fmtCallRe.MatchString(call[strings.LastIndexByte(call, '.')+1:]) {
				used = true
			}
		}
		for rc := range f.RecvCalls {
			if dot := strings.IndexByte(rc, '.'); dot > 0 && new.extOfVar(rc[:dot]) == ne {
				used = true
			}
		}
	}
	if !used {
		return ""
	}
	// Compare every number, operator, coin name and constant in the package,
	// helpers included: a change two calls deep moves amounts just the same.
	// Functions only one version has are left out: a new String() method no
	// old code can reach changes no amount the realm moves (a new function the
	// realm calls changes the realm's own calls, which are compared).
	bag := func(sh *Shape) (nums, ops, seqs, denoms map[string]int) {
		nums, ops, seqs, denoms = map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
		for _, k := range sortedKeys(sh.Funcs) {
			f := sh.Funcs[k]
			if isRenderName(f.Name) || f.Name == "String" || oe.Funcs[k] == nil || ne.Funcs[k] == nil {
				continue
			}
			for x, c := range f.Nums {
				nums[x] += c
			}
			for x, c := range f.Ops {
				ops[x] += c
			}
			for x, c := range f.OpSeqs {
				seqs[x] += c
			}
			for x, c := range f.Denoms {
				denoms[x] += c
			}
		}
		for name, v := range sh.Consts {
			nums["const "+name+"="+normCode(v.Text)]++
		}
		for name, v := range sh.Vars {
			if v.Text != "" && !v.Ref {
				nums["var "+name+"="+normCode(v.Text)]++
			}
		}
		return
	}
	on, oo, os, od := bag(oe)
	nn, no, ns, nd := bag(ne)
	if !sameBag(on, nn) || !sameBag(oo, no) || !sameBag(os, ns) || !sameBag(od, nd) {
		return now
	}
	return ""
}

// stdCallerCheck: the old check asked what kind of caller this is (a user,
// the origin) and the new one is gno's own standard call for the same.
func stdCallerCheck(old, call string) bool {
	name := call[strings.LastIndexByte(call, '.')+1:]
	if !stdKindCallRe.MatchString(name) {
		return false
	}
	return onlyCallerKind(old)
}

var stdKindCallRe = regexp.MustCompile(`^(IsUserCall|IsUser|IsOriginCall|AssertOriginCall|AssertIsUserCall)$`)

// onlyCallerKind: a check that asks only what kind of caller this is (a
// user, the origin) and compares the caller with nothing else.
func onlyCallerKind(text string) bool {
	t := strings.TrimPrefix(strings.TrimPrefix(text, "if "), "call ")
	if !regexp.MustCompile(`\b(IsUser|IsUserCall|IsOriginCall|AssertOriginCall|AssertIsUserCall)\b`).MatchString(t) {
		return false
	}
	t = regexp.MustCompile(`(?:(?:runtime|std|\w+)\.)?(?:Previous(?:Realm)?\(\)\.)?(IsUser|IsUserCall|IsOriginCall|AssertOriginCall|AssertIsUserCall)(\(\))?`).ReplaceAllString(t, "")
	t = regexp.MustCompile(`\b(cur|rlm|runtime|std)\b`).ReplaceAllString(t, "")
	return strings.Trim(t, " !()&|.") == ""
}

// paysUsing: a function that moves funds calls something in package path
// other than text formatting.
func paysUsing(sh *Shape, path string) bool {
	for _, k := range sortedKeys(sh.Funcs) {
		f := sh.Funcs[k]
		uses := false
		for c, p := range f.PkgCalls {
			if p == path && !fmtCallRe.MatchString(c[strings.LastIndexByte(c, '.')+1:]) {
				uses = true
			}
		}
		if !uses {
			continue
		}
		if c, _ := reaches(sh, f, coinCalls); c != "" {
			return true
		}
		if t, _ := reaches(sh, f, tokenCalls); t != "" {
			return true
		}
	}
	return false
}

var fmtCallRe = regexp.MustCompile(`^(Sprintf|Printf|Println|Sprint|Errorf|Itoa|Atoi|FormatInt|FormatUint|ParseInt|ParseUint|Quote|String|Render|New|Join|Split|Contains|HasPrefix|HasSuffix|TrimSpace|ToLower|ToUpper|Replace|Repeat|Bold|Italic|H1|H2|H3|Link|Paragraph|BulletList)$`)

func maxSev(a, b Severity) Severity {
	if a >= b {
		return a
	}
	return b
}

// mathCallRe: calls into a package that compute or move amounts.
var mathCallRe = regexp.MustCompile(`(?i)(mul|div|add|sub|calc|compute|fee|price|rate|amount|pay|send|transfer|mint|burn|swap|quote|convert|scale|percent|bps|round|sqrt|pow|balance|share|reward|interest)`)

// paysThrough reports whether a function that moves funds calls something
// in package path that computes or moves amounts.
func paysThrough(sh *Shape, path string) bool {
	for _, k := range sortedKeys(sh.Funcs) {
		f := sh.Funcs[k]
		uses := false
		for c, p := range f.PkgCalls {
			if p == path && mathCallRe.MatchString(c[strings.LastIndexByte(c, '.')+1:]) {
				uses = true
			}
		}
		if !uses {
			continue
		}
		if c, _ := reaches(sh, f, coinCalls); c != "" {
			return true
		}
		if t, _ := reaches(sh, f, tokenCalls); t != "" {
			return true
		}
	}
	return false
}

// usedByPayer reports whether a function that moves funds uses name.
func usedByPayer(sh *Shape, name string) bool {
	for _, k := range sortedKeys(sh.Funcs) {
		f := sh.Funcs[k]
		if !f.Idents[name] {
			continue
		}
		if c, _ := reaches(sh, f, coinCalls); c != "" {
			return true
		}
		if t, _ := reaches(sh, f, tokenCalls); t != "" {
			return true
		}
	}
	return false
}

// writesRecv reports whether a method changes the value it is called on:
// through a pointer receiver (or a local that holds it), or, for a value
// receiver, through a pointer, map or tree inside it (c.p.x = .., c.m[k] = ..,
// c.tree.Set(..)), which the copy shares with the original.
func writesRecv(f *Func) bool {
	for _, w := range f.RecvWrites {
		if f.RecvPtr || strings.Count(w, ".") >= 2 || strings.Contains(w, "[") {
			return true
		}
	}
	return false
}

// handsOutMethods reports an exported function that newly returns a method
// value whose method changes the data it belongs to (return box.setOwner):
// whoever gets it can call it with this realm's authority.
func handsOutMethods(add func(Finding), k string, o, n *Func, sh *Shape) {
	if !n.Exported {
		return
	}
	for _, m := range sortedKeys(n.RetMethods) {
		if o != nil && o.RetMethods[m] {
			continue
		}
		for _, g := range sh.byName()[m] {
			if g.Recv != "" && writesRecv(g) {
				add(Finding{Severity: High, Rule: RuleStoredWrite, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
					Title:  "Hands out a method that changes stored data: " + k,
					Detail: fmt.Sprintf("%s returns %s as a value. %s changes the %s it belongs to, and whoever holds the value can call it with this realm's authority.", k, g.Key, g.Key, g.Recv)})
				break
			}
		}
	}
}

// deepCoinSites counts payment sites in fn and the package helpers it calls.
func deepCoinSites(sh *Shape, fn *Func) int {
	n := 0
	walk(sh, fn, func(f *Func, _ int, in *Shape) {
		if in == sh {
			n += f.CoinSites
		}
	})
	return n
}

// deepBags adds up a maths bag over fn and the package helpers it calls.
func deepBags(sh *Shape, fn *Func) [4]map[string]int {
	var out [4]map[string]int
	for i := range out {
		out[i] = map[string]int{}
	}
	walk(sh, fn, func(f *Func, _ int, in *Shape) {
		if in != sh {
			return
		}
		for i, b := range []map[string]int{f.Nums, f.Denoms, f.Ops, f.OpSeqs} {
			for k, v := range b {
				out[i][k] += v
			}
		}
	})
	return out
}

func sameBag(a, b map[string]int) bool {
	l, g := bagDiff(a, b)
	return len(l)+len(g) == 0
}

// paidThrough reports whether fn is reached from an entry function that
// pays, so its numbers can change an amount.
func paidThrough(sh *Shape, fn *Func) bool {
	if sh.payReach == nil {
		sh.payReach = map[*Func]bool{}
		for _, k := range sortedKeys(sh.Funcs) {
			f := sh.Funcs[k]
			if !(isEntry(f) || f.Crossing) {
				continue
			}
			c, _ := reaches(sh, f, coinCalls)
			t, _ := reaches(sh, f, tokenCalls)
			if c == "" && t == "" {
				continue
			}
			walk(sh, f, func(g *Func, _ int, in *Shape) {
				if in == sh {
					sh.payReach[g] = true
				}
			})
		}
	}
	return sh.payReach[fn]
}

// maths reports numbers, coin denominations and operators that changed
// inside a function (outside its checks, which PL06 compares), so a fee
// going from 1% to 10% or a + becoming a - is pointed out.
func maths(add func(Finding), realm bool, k string, o, n *Func, oldS, newS *Shape, approx bool) {
	if isRenderName(n.Name) || o.Approx || n.Approx {
		return
	}
	numLost, numGot := bagDiff(o.Nums, n.Nums)
	loopLost, loopGot := bagDiff(o.LoopNums, n.LoopNums)
	denLost, denGot := bagDiff(o.Denoms, n.Denoms)
	opLost, opGot := bagDiff(o.Ops, n.Ops)
	seqLost, seqGot := bagDiff(o.OpSeqs, n.OpSeqs)
	pays := func(sh *Shape, f *Func) bool {
		c, _ := reaches(sh, f, coinCalls)
		t, _ := reaches(sh, f, tokenCalls)
		return c != "" || t != ""
	}
	money := pays(oldS, o) || pays(newS, n) || paidThrough(newS, n) || paidThrough(oldS, o)
	if money {
		// Where money moves, a loop bound can multiply a payment.
		numLost, numGot = append(numLost, loopLost...), append(numGot, loopGot...)
	}
	nums := len(numLost) + len(numGot) + len(denLost) + len(denGot)
	swapped := len(opLost) > 0 && len(opGot) > 0
	moved := len(seqLost) > 0 && len(seqGot) > 0
	// Operators added with new code are expected; an operator swapped for
	// another (+ became -), moved between statements, or (where money moves)
	// taken out, is not.
	if nums == 0 && !swapped && !moved && !(money && len(opLost) > 0) {
		return
	}
	// The same maths moved into a helper of this package is not a change.
	od, nd := deepBags(oldS, o), deepBags(newS, n)
	loopsSame := !money || len(loopLost)+len(loopGot) == 0
	if loopsSame && sameBag(od[0], nd[0]) && sameBag(od[1], nd[1]) && sameBag(od[2], nd[2]) && sameBag(od[3], nd[3]) {
		return
	}
	policy := false
	for v := range n.Assigns {
		if _, pkg := newS.Vars[v]; pkg && (policyNameRe.MatchString(v) || newS.Charge(v) != "") {
			policy = true
		}
	}
	sev := Low
	why := ""
	switch {
	case !realm:
	case (len(denLost) > 0 || len(denGot) > 0) && money:
		sev, why = High, " It moves funds, and the coin it names changed."
		if !isEntry(n) && !n.Crossing {
			sev = Medium
		}
	case money:
		sev, why = Medium, " It moves funds, so a changed number or operator can change an amount."
	case policy:
		sev, why = Medium, " It sets a fee, limit or who is in charge."
	}
	var parts []string
	if s := change(numLost, numGot); s != "" {
		parts = append(parts, "numbers "+s)
	}
	if s := change(denLost, denGot); s != "" {
		parts = append(parts, "coin names "+s)
	}
	if s := change(opLost, opGot); s != "" {
		parts = append(parts, "operators "+s)
	} else if moved {
		parts = append(parts, "operators moved between statements: "+clip(strings.Join(seqLost, " ")+" became "+strings.Join(seqGot, " ")))
	}
	add(Finding{Severity: sev, Rule: RuleMaths, Func: k, File: n.File, Line: n.Line, Approx: approx,
		Title:  "Numbers or maths changed: " + k,
		Detail: clip(strings.Join(parts, "; ")) + "." + why + " Read the lines in the diff."})
}

// bagDiff compares two multisets: what the first has more of, and what the
// second has more of, each repeated by the difference, sorted.
func bagDiff(a, b map[string]int) (lost, got []string) {
	for _, k := range unionKeys(a, b) {
		for i := b[k]; i < a[k]; i++ {
			lost = append(lost, k)
		}
		for i := a[k]; i < b[k]; i++ {
			got = append(got, k)
		}
	}
	return
}

func change(lost, got []string) string {
	// Show operators readably.
	for _, l := range [][]string{lost, got} {
		for i, x := range l {
			l[i] = "`" + x + "`"
		}
	}
	q := func(l []string) string {
		if len(l) > 6 {
			return strings.Join(l[:6], ", ") + fmt.Sprintf(" and %d more", len(l)-6)
		}
		return strings.Join(l, ", ")
	}
	switch {
	case len(lost) == 0 && len(got) == 0:
		return ""
	case len(lost) == 0:
		return "added: " + q(got)
	case len(got) == 0:
		return "removed: " + q(lost)
	default:
		return q(lost) + " became " + q(got)
	}
}

func viaText(via string) string {
	if via == "" {
		return ""
	}
	return " through " + via
}

func compareFunc(add func(Finding), realm bool, k string, o, n *Func, oldS, newS *Shape) {
	approx := o.Approx || n.Approx
	if n.Name == "init" {
		return // compared in compareInits
	}
	if isEntry(o) && !isEntry(n) {
		add(Finding{Severity: Low, Rule: RuleRemovedEntry, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "No longer exported: " + k,
			Detail: k + " can no longer be called from outside. Callers will break."})
	}
	if isEntry(n) {
		switch {
		case realm && o.Crossing && !n.Crossing && changesThings(newS, n):
			add(Finding{Severity: High, Rule: RuleUncrossed, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Stopped crossing: " + k,
				Detail: k + " no longer takes `cur realm` but still changes state or moves funds. Other realms can now call it without crossing into this realm, so check it cannot change this realm's state for them."})
		case realm && o.Crossing && !n.Crossing:
			add(Finding{Severity: Low, Rule: RuleSigChange, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "No longer crossing: " + k,
				Detail: k + " no longer takes `cur realm`. It looks read-only, but callers that used cross(...) must be updated."})
		case realm && !o.Crossing && n.Crossing:
			add(Finding{Severity: Low, Rule: RuleSigChange, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Now crossing: " + k,
				Detail: k + " now takes `cur realm`. Callers must use cross(...)."})
		case o.Sig != n.Sig && !approx:
			add(Finding{Severity: Low, Rule: RuleSigChange, Func: k, File: n.File, Line: n.Line,
				Title:  "Signature changed: " + k,
				Detail: fmt.Sprintf("%s → %s. Callers must be updated.", o.Sig, n.Sig)})
		}
		if realm && !n.Crossing && writes(newS, n) && !writes(oldS, o) {
			add(Finding{Severity: High, Rule: RuleUncrossed, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Now changes state without crossing: " + k,
				Detail: k + " is exported, does not take `cur realm`, and now writes the realm's stored state. Other realms may be able to change that state through it."})
		}
		if realm && n.Crossing && n.Callback && !o.Callback {
			add(Finding{Severity: Medium, Rule: RuleCallback, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Now takes a function or interface from the caller: " + k,
				Detail: "Caller-chosen code can run inside this realm's call. Check it cannot change the realm's state or move its funds."})
		}
		if realm && n.ReturnRef && !o.ReturnRef {
			add(Finding{Severity: Medium, Rule: RuleExposedState, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Now returns a pointer or map: " + k,
				Detail: "If this hands out the realm's own stored data, other code may be able to change it. Check that it returns a copy."})
		}
	}
	maths(add, realm, k, o, n, oldS, newS, approx)
	if !realm {
		return
	}
	storedWrite(add, k, o, n, newS)
	handsOutMethods(add, k, o, n, newS)
	entry := isEntry(n) || n.Crossing
	sev := Medium
	if entry {
		sev = High
	}
	money(add, k, o, n, oldS, newS, approx, sev)
	if changesThings(newS, n) && n.Name != "Render" {
		guards(add, k, o, n, oldS, newS, approx, sev)
	}
	// A helper that used to refuse calls and no longer refuses anyone weakens
	// every function that relies on it.
	idGuards := func(f *Func) []string {
		var l []string
		for _, g := range f.Guards {
			if g.Identity && g.Strong {
				l = append(l, g.Text)
			}
		}
		return l
	}
	if list := idGuards(o); !entry && len(list) > 0 && len(idGuards(n)) == 0 {
		add(Finding{Severity: High, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Helper no longer checks the caller: " + k,
			Detail: fmt.Sprintf("%s used to refuse some callers (%s) and now checks no caller. Every function that relies on it is weaker.", k, clip(strings.Join(list, "; ")))})
	}
	chargeChanges(add, k, o, n, newS, entry)
	roleWrites(add, k, o, n, newS, entry)
	newWrites(add, k, o, n, oldS, newS, entry, approx)
	paysFromParam(add, k, o, n, newS, entry, approx)
	usesOrigin := func(sh *Shape, f *Func) (yes bool) {
		if v, ok := sh.memoOrigin[f]; ok {
			return v
		}
		walk(sh, f, func(g *Func, _ int, _ *Shape) { yes = yes || g.Origin })
		if sh.memoOrigin == nil {
			sh.memoOrigin = map[*Func]bool{}
		}
		sh.memoOrigin[f] = yes
		return
	}
	if n.Origin && !usesOrigin(oldS, o) && (len(n.Guards) > 0 || writes(newS, n)) {
		add(Finding{Severity: Medium, Rule: RuleOrigin, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now identifies the caller by OriginCaller: " + k,
			Detail: "OriginCaller is the account that signed the transaction, not the realm that called this one. A malicious realm in between can act with the signer's identity. Check this is intended."})
	}
	// Addresses newly written into this function's body (page text aside).
	for _, a := range sortedKeys(n.Addrs) {
		if isRenderName(n.Name) {
			break
		}
		if !o.Addrs[a] {
			add(Finding{Severity: Medium, Rule: RuleAddress, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Address now used in " + k,
				Detail: a + " appears in " + k + " in the new version. Check what it is for."})
		}
	}
}

func money(add func(Finding), k string, o, n *Func, oldS, newS *Shape, approx bool, sev Severity) {
	oc, _ := reaches(oldS, o, coinCalls)
	nc, via := reaches(newS, n, coinCalls)
	if nc != "" && oc == "" {
		add(Finding{Severity: sev, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now moves coins: " + k,
			Detail: fmt.Sprintf("%s now reaches %s%s and did not move coins before. Check who can trigger it and where the coins go.", k, nc, viaText(via))})
	} else if h := newlyCalls(o, n, newS); nc != "" && h != "" && deepCoinSites(newS, n) > deepCoinSites(oldS, o) {
		// Already moved coins, but now through a helper it did not call
		// before (for example a new skim to the treasury).
		if hc, _ := reaches(newS, newS.Funcs[h], coinCalls); hc != "" {
			add(Finding{Severity: sev, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Pays out through a new path: " + k,
				Detail: fmt.Sprintf("%s now calls %s, which moves coins (%s), and did not call it before. Check the amount and who receives it.", k, h, hc)})
		}
	}
	if od, nd := deepCoinSites(oldS, o), deepCoinSites(newS, n); oc != "" && nd > od && n.CoinSites > o.CoinSites {
		add(Finding{Severity: sev, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Pays out in more places: " + k,
			Detail: fmt.Sprintf("%s moved coins before and now has %d places that move coins instead of %d. Check the new payment: the amount and who receives it.", k, nd, od)})
	}
	ot, _ := reaches(oldS, o, tokenCalls)
	nt, tvia := reaches(newS, n, tokenCalls)
	if nt != "" && ot == "" {
		add(Finding{Severity: sev, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now moves or approves tokens: " + k,
			Detail: fmt.Sprintf("%s now reaches %s%s and did not before. Check who can trigger it and whose tokens move.", k, nt, viaText(tvia))})
	}
	for _, c := range sortedKeys(n.PkgCalls) {
		if _, before := o.PkgCalls[c]; before {
			continue
		}
		name := c[strings.LastIndexByte(c, '.')+1:]
		if newS.Ext[n.PkgCalls[c]] != nil {
			// The package was read: what it does is followed above, not
			// guessed from the name. A new call that pays is reported here.
			ext := newS.Ext[n.PkgCalls[c]]
			if g, ok := ext.Funcs[name]; ok && g.Recv == "" {
				if hc, hv := reaches(ext, g, coinCalls); hc != "" && nc != "" {
					add(Finding{Severity: sev, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
						Title:  "Pays out through a new path: " + k,
						Detail: fmt.Sprintf("%s now calls %s in %s, which moves coins (%s%s), and did not call it before. Check the amount and who receives it.", k, c, n.PkgCalls[c], hc, viaText(hv))})
				}
			}
			continue
		}
		if moneyCallRe.MatchString(name) {
			add(Finding{Severity: Medium, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Now calls " + c + ": " + k,
				Detail: fmt.Sprintf("%s now calls %s in %s, whose name reads as paying or moving funds. plumb cannot see inside other packages: read it.", k, c, n.PkgCalls[c])})
		}
	}
}

// newlyCalls returns a package function that n calls and o did not, and
// that moves coins; "" when there is none.
func newlyCalls(o, n *Func, sh *Shape) string {
	for _, c := range sortedKeys(n.Bare) {
		if o.Bare[c] {
			continue
		}
		if g, ok := sh.Funcs[c]; ok && g.Recv == "" {
			if hc, _ := reaches(sh, g, coinCalls); hc != "" {
				return c
			}
		}
	}
	return ""
}

func guards(add func(Finding), k string, o, n *Func, oldS, newS *Shape, approx bool, sev Severity) {
	og, ng := append([]Guard(nil), guardsDeep(oldS, o)...), guardsDeep(newS, n)
	// Compare guards with import qualifiers dropped, so a moved constant
	// (RoleGuest -> permissions.RoleGuest) is not a changed check. Other
	// qualifiers stay: cfg.lead and p.lead are different variables.
	qual := aliasQualRe(oldS, newS)
	key := func(g Guard) string { return qual.ReplaceAllString(g.Text, "") }
	// Old checks read with renamed variables under their new names.
	if len(newS.renames) > 0 {
		var olds []string
		for o := range newS.renames {
			olds = append(olds, regexp.QuoteMeta(o))
		}
		sort.Strings(olds)
		ren := regexp.MustCompile(`\b(` + strings.Join(olds, "|") + `)\b`)
		plain := key
		key = func(g Guard) string { return plain(g) }
		for i, g := range og {
			og[i].Text = ren.ReplaceAllStringFunc(g.Text, func(m string) string { return newS.renames[m] })
		}
	}
	count := func(gs []Guard) map[string]int {
		m := map[string]int{}
		for _, g := range gs {
			m[key(g)]++
		}
		return m
	}
	var lost, gained []Guard
	nc := count(ng)
	for _, g := range og {
		if nc[key(g)] > 0 {
			nc[key(g)]--
		} else {
			lost = append(lost, g)
		}
	}
	oc := count(og)
	for _, g := range ng {
		if oc[key(g)] > 0 {
			oc[key(g)]--
		} else {
			gained = append(gained, g)
		}
	}
	// A check helper inlined: the helper's own checks all still run in the
	// new version, so losing the call to it loses nothing.
	ngKeys := map[string]bool{}
	for _, g := range ng {
		ngKeys[key(g)] = true
	}
	var keptLost []Guard
	for _, l := range lost {
		if name := guardCallName(l.Text); name != "" && !strings.Contains(l.Text, "(func:") {
			if hf := oldS.Funcs[name]; hf != nil && len(hf.Guards) > 0 {
				all := true
				for _, hg := range hf.Guards {
					if !ngKeys[key(hg)] {
						all = false
					}
				}
				if all {
					continue
				}
			}
		}
		keptLost = append(keptLost, l)
	}
	lost = keptLost
	moves := false
	if c, _ := reaches(newS, n, coinCalls); c != "" {
		moves = true
	} else if t, _ := reaches(newS, n, tokenCalls); t != "" {
		moves = true
	} else if len(n.Assigns) > 0 {
		moves = true
	}
	// A call into an unread package that was given the caller may have been
	// the check (acl.Gate(caller)); losing it from code that pays or writes
	// state is worth reading.
	if moves {
		still := map[string]bool{}
		for _, c := range n.CallerCalls {
			still[c] = true
			still[c[:strings.LastIndexByte(c, '.')]] = true // the same receiver or package
		}
		for _, c := range o.CallerCalls {
			// Check-named calls are compared as checks above; a call whose
			// receiver or package is still given the caller was reworded.
			if still[c] || still[c[:strings.LastIndexByte(c, '.')]] || CheckCallRe.MatchString(c[strings.LastIndexByte(c, '.')+1:]) {
				continue
			}
			p := c[:strings.LastIndexByte(c, '.')]
			if strings.HasPrefix(c, "var:") {
				v := oldS.Vars[strings.TrimPrefix(p, "var:")]
				if v == nil {
					continue
				}
				m := regexp.MustCompile(`^&?(\w+)\.`).FindStringSubmatch(strings.TrimSpace(v.Text))
				if m == nil || oldS.Aliases[m[1]] == "" || isStdlibPath(oldS.Aliases[m[1]]) {
					continue
				}
				p = oldS.Aliases[m[1]]
				c = strings.TrimPrefix(c, "var:")
			}
			if newS.Ext[p] != nil || oldS.Ext[p] != nil {
				continue
			}
			add(Finding{Severity: Medium, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Call given the caller removed: " + k,
				Detail: fmt.Sprintf("%s no longer calls %s with the caller. plumb did not read that package, so it may have been the check on who may call. Read it.", k, c)})
		}
	}
	oldID, newID, oldLocalID := 0, 0, 0
	for _, g := range og {
		if g.Identity {
			oldID++
			if !g.Ext {
				oldLocalID++
			}
		}
	}
	for _, g := range ng {
		if g.Identity {
			newID++
		}
	}
	texts := func(gs []Guard) string {
		var l []string
		for _, g := range gs {
			l = append(l, g.Text)
		}
		sort.Strings(l)
		return clip(strings.Join(l, "; "))
	}
	if oldID > 0 && newID == 0 && oldLocalID == 0 {
		// The only checks on the caller were inside imported packages.
		level := Low
		if moves {
			level = sev
		}
		add(Finding{Severity: level, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Check in an imported package no longer reached: " + k,
			Detail: fmt.Sprintf("The old %s reached checks on the caller inside an imported package (%s); plumb no longer finds a path to them. Read how the new version checks who may call it.", k, texts(lost))})
		return
	}
	if oldID > 0 && newID == 0 {
		var ids []Guard
		for _, g := range lost {
			if g.Identity {
				ids = append(ids, g)
			}
		}
		add(Finding{Severity: sev, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Access checks gone: " + k,
			Detail: fmt.Sprintf("The old %s refused some callers (%s); the new one has no check on who is calling, here or in the helpers of this package it calls. Check that anyone calling it now is still allowed to.", k, texts(ids))})
		return
	}
	// Pair a lost guard with a gained one over the same names: the same check
	// written differently (an inverted comparison, a new limit).
	var changed [][2]Guard
	used := map[int]bool{}
	var unpaired []Guard
	identRe := regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	skeleton := func(g Guard) string { return identRe.ReplaceAllString(key(g), "_") }
	for _, l := range lost {
		found := -1
		for i, g := range gained {
			if !used[i] && l.Words != "" && g.Words == l.Words {
				found = i
				break
			}
		}
		// The same check with one name swapped (unlockAt -> startedAt), in
		// code that moves funds or a check on the time: a changed check.
		if found < 0 && strings.HasPrefix(l.Text, "if ") && (moves || clockRe.MatchString(l.Text)) {
			for i, g := range gained {
				if !used[i] && skeleton(g) == skeleton(l) && onePkgNameSwapped(key(l), key(g), oldS, newS) {
					found = i
					break
				}
			}
		}
		if found >= 0 {
			used[found] = true
			changed = append(changed, [2]Guard{l, gained[found]})
		} else {
			unpaired = append(unpaired, l)
		}
	}
	unpairedGained := len(gained) - len(used)
	for _, c := range changed {
		s := Medium
		title := "Check changed: "
		if c[0].Identity {
			s, title = sev, "Access check changed: "
		}
		add(Finding{Severity: s, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  title + k,
			Detail: fmt.Sprintf("`%s` became `%s`. Check the new condition refuses the calls it should (an inverted comparison lets the wrong callers in).%s", clip(c[0].Text), clip(c[1].Text), clockNote(c[1].Text))})
	}
	// A check on the caller that lost its pairing: what replaced it?
	var gainedLeft []Guard
	for i, g := range gained {
		if !used[i] {
			gainedLeft = append(gainedLeft, g)
		}
	}
	var rest []Guard
	for _, l := range unpaired {
		if !l.Identity || !l.Strong {
			rest = append(rest, l)
			continue
		}
		lcond := strings.TrimPrefix(key(l), "if ")
		narrowed, sameHolder, viaCall, inHelper := "", false, "", false
		unread, crossPkg, extChanged := false, false, ""
		for _, g := range gainedLeft {
			gk := key(g)
			if strings.HasPrefix(gk, "if ") && strings.Contains(gk, lcond) && strings.Contains(gk, "&&") {
				narrowed = g.Text
			}
			// A check call into a package plumb did not read: what it does
			// is unknown, whatever it is given.
			if g.Pkg != "" && newS.Ext[g.Pkg] == nil {
				viaCall = strings.TrimPrefix(g.Text, "call ")
				unread = true
				continue
			}
			// Only a new check that itself reads the caller can stand in for
			// one that did: `if owner == ""` mentions the holder but lets
			// anyone through.
			// Both inside an imported package: the realm did not move the
			// check, the package changed it.
			if l.Ext && g.Ext && g.Identity {
				extChanged = g.Text
			}
			if g.Identity && g.Strong && (g.Ext || sharesHolder(l, g, oldS, newS)) {
				if g.Ext || g.Pkg != "" {
					crossPkg = true
				}
				sameHolder = true
				if !g.Ext && !ownGuard(n, g) {
					inHelper = true
				}
			}
			if strings.HasPrefix(g.Text, "call ") && g.Identity {
				viaCall = strings.TrimPrefix(g.Text, "call ")
			}
			// AssertOwned -> AssertOwnedBy: the same check call, renamed. The
			// verb (Assert, Require) is not the check: compare what follows.
			if ln, gn := guardCallName(l.Text), guardCallName(g.Text); ln != "" && gn != "" && g.Strong {
				ls, gs := checkStem(ln), checkStem(gn)
				if len(ls) >= 4 && len(gs) >= 4 && commonPrefix(ls, gs) >= 4 && callRecv(l.Text) == callRecv(g.Text) {
					sameHolder, inHelper = true, true
				}
			}
			// AssertOriginCall -> if !IsUser(): one standard caller-kind
			// check for another.
			if onlyCallerKind(l.Text) && onlyCallerKind(g.Text) {
				sameHolder, inHelper = true, true
			}
		}
		isCall := strings.HasPrefix(l.Text, "call ")
		switch {
		case narrowed != "":
			add(Finding{Severity: sev, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check narrowed: " + k,
				Detail: fmt.Sprintf("`%s` became `%s`: the added condition means the check refuses callers only some of the time. Check when it no longer applies.%s", clip(l.Text), clip(narrowed), clockNote(narrowed))})
		case extChanged != "" && narrowed == "":
			add(Finding{Severity: sev, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check changed in an imported package: " + k,
				Detail: fmt.Sprintf("A check %s relies on, inside an imported package, was `%s` and is now `%s`. Check it refuses the same callers.", k, clip(l.Text), clip(extChanged))})
		case unread && !sameHolder:
			add(Finding{Severity: Medium, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check moved into a call plumb cannot read: " + k,
				Detail: fmt.Sprintf("%s no longer has `%s` and calls %s instead, which plumb could not read. Read %s and check it refuses the same callers.", k, clip(l.Text), viaCall, viaCall)})
		case sameHolder && crossPkg:
			add(Finding{Severity: Medium, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check moved into another package: " + k,
				Detail: fmt.Sprintf("%s no longer has `%s` itself; a check in an imported package on the same holder takes its place. Read that package's check.", k, clip(l.Text))})
		case sameHolder && inHelper:
			add(Finding{Severity: Low, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check moved into a helper: " + k,
				Detail: fmt.Sprintf("%s no longer has `%s` itself; a helper it calls checks the same holder. Check the helper is given the real caller.", k, clip(l.Text))})
		case sameHolder:
			add(Finding{Severity: Low, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check rewritten: " + k,
				Detail: fmt.Sprintf("%s no longer has `%s`; a new check on the same holder replaces it. Check it refuses the same callers.", k, clip(l.Text))})
		case viaCall != "" && stdCallerCheck(l.Text, viaCall):
			add(Finding{Severity: Low, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check rewritten with a standard call: " + k,
				Detail: fmt.Sprintf("%s no longer has `%s` and calls %s, a standard gno check on the caller, instead. Check it asks the same thing.", k, clip(l.Text), viaCall)})
		case viaCall != "" && !resolvable(newS, viaCall):
			add(Finding{Severity: Medium, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check moved into a call plumb cannot read: " + k,
				Detail: fmt.Sprintf("%s no longer has `%s` and calls %s instead, which plumb could not read. Read %s and check it refuses the same callers.", k, clip(l.Text), viaCall, viaCall)})
		case isCall:
			add(Finding{Severity: Medium, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check call replaced: " + k,
				Detail: fmt.Sprintf("%s no longer calls %s, and no new check plumb can match takes its place. Check how it now decides who may call it.", k, strings.TrimPrefix(l.Text, "call "))})
		default:
			add(Finding{Severity: sev, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Access check replaced: " + k,
				Detail: fmt.Sprintf("%s no longer has `%s`, and no new check compares the caller with the same holder. Check who can call it now.", k, clip(l.Text))})
		}
	}
	unpaired = rest
	unpairedGained = len(gainedLeft)
	if len(unpaired) == 0 {
		return
	}
	if unpairedGained > 0 {
		add(Finding{Severity: Low, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Checks rewritten: " + k,
			Detail: fmt.Sprintf("%s lost %s and gained other checks. Check the new ones cover what the old ones did.", k, texts(unpaired))})
		return
	}
	// A check removed from the function's own body is worth a medium; one
	// that vanished from a helper (often moved to another package plumb
	// cannot follow) is only low.
	own := map[string]bool{}
	for _, g := range o.Guards {
		own[key(g)] = true
	}
	ownLost := false
	for _, g := range unpaired {
		if own[key(g)] {
			ownLost = true
		}
	}
	level := Low
	if ownLost {
		level = Medium
	}
	add(Finding{Severity: level, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
		Title:  "Check removed: " + k,
		Detail: fmt.Sprintf("%s no longer has %s, and nothing replaced it. Check the calls it used to refuse are safe now.", k, texts(unpaired))})
}

var qualAnyRe = regexp.MustCompile(`\b\w+(\(\))?\.`)

// findRenames pairs package variables and constants that disappeared with
// ones that appeared under another name, with the same type and starting
// value, one to one: owner -> keeper.
func findRenames(old, new *Shape) map[string]string {
	out := map[string]string{}
	// admin = address("g1..") and var admin address = "g1..": the same
	// starting value written two ways.
	conv := regexp.MustCompile(`^(\w+(?:\.\w+)?)\((.*)\)$`)
	sig := func(v *Value) string {
		t, x := normCode(v.Type), normCode(v.Text)
		if m := conv.FindStringSubmatch(x); t == "" && m != nil && !strings.Contains(m[2], ",") && (strings.HasPrefix(m[2], `"`) || strings.Trim(m[2], "0123456789") == "") {
			t, x = m[1], m[2]
		}
		return t + "=" + x
	}
	for _, pair := range []struct{ o, n map[string]*Value }{{old.Vars, new.Vars}, {old.Consts, new.Consts}} {
		gone := map[string][]string{}
		for k, v := range pair.o {
			if _, still := pair.n[k]; !still {
				gone[sig(v)] = append(gone[sig(v)], k)
			}
		}
		came := map[string][]string{}
		for k, v := range pair.n {
			if _, before := pair.o[k]; !before {
				came[sig(v)] = append(came[sig(v)], k)
			}
		}
		for sg, g := range gone {
			if c := came[sg]; len(g) == 1 && len(c) == 1 {
				out[g[0]] = c[0]
			}
		}
	}
	return out
}

// sharesHolder reports whether two caller checks compare against the same
// package variable (owner, members, ...), allowing for a renamed variable.
func sharesHolder(a, b Guard, oldS, newS *Shape) bool {
	held := map[string]bool{}
	for _, id := range a.Idents {
		_, isVar := oldS.Vars[id]
		_, isConst := oldS.Consts[id]
		if isVar || isConst {
			held[id] = true
			if r, ok := newS.renames[id]; ok {
				held[r] = true
			}
		}
	}
	for _, id := range b.Idents {
		if held[id] {
			return true
		}
	}
	// No variable on either side (both compare with a literal or a call):
	// the same words mean the same holder.
	return len(held) == 0 && a.Words == b.Words
}

// onePkgNameSwapped: two checks of the same shape where exactly one name
// differs, and both names are package-level values (unlockAt -> startedAt):
// the check now compares against another setting.
func onePkgNameSwapped(a, b string, oldS, newS *Shape) bool {
	re := regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	x, y := re.FindAllString(a, -1), re.FindAllString(b, -1)
	if len(x) != len(y) {
		return false
	}
	diff := -1
	for i := range x {
		if x[i] != y[i] {
			if diff >= 0 {
				return false
			}
			diff = i
		}
	}
	if diff < 0 {
		return false
	}
	pkg := func(sh *Shape, n string) bool {
		_, v := sh.Vars[n]
		_, c := sh.Consts[n]
		return v || c
	}
	return pkg(oldS, x[diff]) && pkg(newS, y[diff])
}

// guardCallName: the function a check call names ("call x.AssertOwnedBy(...)"
// -> "AssertOwnedBy"), "" for an if.
func guardCallName(text string) string {
	i := strings.Index(text, "call ")
	if i < 0 || (i > 0 && !strings.HasSuffix(text[:i], "&& ")) {
		return ""
	}
	name := text[i+len("call "):]
	if j := strings.IndexByte(name, '('); j >= 0 {
		name = name[:j]
	}
	return name[strings.LastIndexByte(name, '.')+1:]
}

// callRecv: what a check call is asked of (call Ownable.AssertOwnedBy -> Ownable).
func callRecv(text string) string {
	i := strings.Index(text, "call ")
	if i < 0 {
		return ""
	}
	name := text[i+len("call "):]
	if j := strings.IndexByte(name, '('); j >= 0 {
		name = name[:j]
	}
	if j := strings.LastIndexByte(name, '.'); j >= 0 {
		return name[:j]
	}
	return ""
}

var checkVerbRe = regexp.MustCompile(`^(?i)(assert|require|check|only|must|ensure|verify|is|has)`)

// checkStem drops the verb of a check's name: AssertOwnedBy -> OwnedBy.
func checkStem(name string) string { return checkVerbRe.ReplaceAllString(name, "") }

var clockRe = regexp.MustCompile(`\b(time\.Now|Unix|ChainHeight|BlockHeight|Height)\b`)

func clockNote(s string) string {
	if clockRe.MatchString(s) {
		return " The condition depends on the time or block height, so it can switch the check off later without any new code."
	}
	return ""
}

func commonPrefix(a, b string) int {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return i
}

// ownGuard reports whether g is in fn's own body (not a helper's).
func ownGuard(fn *Func, g Guard) bool {
	for _, x := range fn.Guards {
		if x.Text == g.Text {
			return true
		}
	}
	return false
}

// resolvable reports whether plumb can read the function a check calls.
func resolvable(sh *Shape, name string) bool {
	if fs := sh.byName()[name]; len(fs) > 0 {
		return true
	}
	for _, e := range sh.Ext {
		if _, ok := e.Funcs[name]; ok {
			return true
		}
		if len(e.byName()[name]) > 0 {
			return true
		}
	}
	return false
}

// aliasQualRe matches "alias." for the import aliases of both versions.
func aliasQualRe(a, b *Shape) *regexp.Regexp {
	seen := map[string]bool{}
	var names []string
	for _, sh := range []*Shape{a, b} {
		for al := range sh.Aliases {
			if !seen[al] && al != "_" && al != "." {
				seen[al] = true
				names = append(names, regexp.QuoteMeta(al))
			}
		}
	}
	if len(names) == 0 {
		return regexp.MustCompile(`$^`)
	}
	sort.Strings(names)
	return regexp.MustCompile(`\b(` + strings.Join(names, "|") + `)\.`)
}

// chargeChanges reports assignments to variables that decide who is in
// charge (owner, admin, treasury, ...) that are new or set to a new value.
func chargeChanges(add func(Finding), k string, o, n *Func, sh *Shape, entry bool) {
	// Writes through a local that holds the value (p := cfg; p.Keeper = x)
	// count as writes to the value.
	viaAlias := func(f *Func) map[string]string {
		m := map[string]string{}
		if f == nil {
			return m
		}
		for t, v := range f.SetVals {
			m[t] = v
			root := t
			if i := strings.IndexAny(root, ".["); i >= 0 {
				root = root[:i]
			}
			if a := f.LocalAlias[root]; a != "" && root != t {
				m[a+t[len(root):]] = v
			}
		}
		return m
	}
	nSet, oSet := viaAlias(n), viaAlias(o)
	for _, target := range sortedKeys(nSet) {
		root := target
		if i := strings.IndexAny(root, ".["); i >= 0 {
			root = root[:i]
		}
		if _, pkgVar := sh.Vars[root]; !pkgVar || (sh.Charge(root) == "" && !chargeRe.MatchString(target) && !strings.HasPrefix(sensitive(sh)[root], "who may call")) {
			continue
		}
		val := nSet[target]
		if o != nil {
			if ov, had := oSet[target]; had && (ov == val || byPosition(ov, o.Params) == byPosition(val, n.Params)) {
				continue
			}
			if renamedFrom(o, sh, target, val) {
				continue
			}
		}
		sev := Medium
		if entry {
			sev = High
		}
		what := "now sets"
		if o == nil {
			what = "sets"
		}
		add(Finding{Severity: sev, Rule: RuleCharge, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
			Title:  "Changes who is in charge: " + k,
			Detail: fmt.Sprintf("%s %s %s = %s. Check who can reach this and who ends up in control.", k, what, target, clip(val))})
	}
}

// importName is the name a package is used under (its last element, before
// a version suffix): gno.land/p/nt/ownable/v0 -> ownable.
func importName(p string) string {
	parts := strings.Split(p, "/")
	last := parts[len(parts)-1]
	if len(parts) > 1 && len(last) > 1 && last[0] == 'v' && strings.Trim(last[1:], "0123456789") == "" {
		last = parts[len(parts)-2]
	}
	return last
}

// coreNamespace: packages published by gno.land itself (gno.land/p/nt/..,
// p/demo, p/gnoland, p/sys, r/gov, ..). Moving between these is a
// migration; moving from one to anyone else's namespace is a look-alike risk.
func coreNamespace(p string) bool {
	parts := strings.Split(p, "/")
	if len(parts) < 3 || parts[0] != "gno.land" {
		return false
	}
	switch parts[2] {
	case "nt", "demo", "gnoland", "sys", "gov", "moul", "onbloc":
		return true
	}
	return false
}

// importStem is the path without a version suffix.
func importStem(p string) string {
	parts := strings.Split(p, "/")
	last := parts[len(parts)-1]
	if len(parts) > 1 && len(last) > 1 && last[0] == 'v' && strings.Trim(last[1:], "0123456789") == "" {
		return strings.Join(parts[:len(parts)-1], "/")
	}
	return p
}

// renamedFrom: the old function set a variable that no longer exists to the
// same value, so this is the same assignment under a new name.
func renamedFrom(o *Func, sh *Shape, target, val string) bool {
	for t, v := range o.SetVals {
		root := t
		if i := strings.IndexAny(root, ".["); i >= 0 {
			root = root[:i]
		}
		if _, still := sh.Vars[root]; !still && v == val && t != target {
			return true
		}
	}
	return false
}

// roleWrites reports a function that newly writes into a map or tree that
// decides who may act (members[x] = true, staff.Set(x, true)): it hands out
// a role.
func roleWrites(add func(Finding), k string, o, n *Func, sh *Shape, entry bool) {
	if n.Name == "init" {
		return
	}
	for _, v := range sortedKeys(n.Assigns) {
		val := sh.Vars[v]
		if val == nil || sh.Charge(v) == "" || !(val.Ref || strings.Contains(val.Text, "NewTree") || strings.Contains(val.Type, "map[") || strings.Contains(val.Type, "Tree")) {
			continue
		}
		if o != nil && o.Assigns[v] {
			continue
		}
		sev := Medium
		if entry {
			sev = High
		}
		add(Finding{Severity: sev, Rule: RuleCharge, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
			Title:  "Now hands out a role: " + k,
			Detail: fmt.Sprintf("%s now writes into %s, which decides who may act (%s). Check who can call it and whom it adds.", k, v, chargeText(sh, v))})
	}
}

// compareInits compares what the package's init functions set, together,
// since code can move between init functions and files.
func compareInits(add func(Finding), old, new *Shape) {
	merged := func(sh *Shape) (*Func, map[string]bool) {
		m := newFunc("init", "", 0)
		for _, f := range sh.Inits() {
			if m.File == "" {
				m.File, m.Line, m.Key = f.File, f.Line, f.Key
			}
			for k, v := range f.SetVals {
				m.SetVals[k] = v
			}
			for k := range f.Calls {
				m.Calls[k] = true
			}
			for k, v := range f.Nums {
				m.Nums[k] += v
			}
			for k, v := range f.Denoms {
				m.Denoms[k] += v
			}
			for k, v := range f.Ops {
				m.Ops[k] += v
			}
			for k := range f.Assigns {
				m.Assigns[k] = true
			}
		}
		return m, nil
	}
	o, _ := merged(old)
	n, _ := merged(new)
	if n.File != "" && o.File != "" {
		maths(add, true, "init", o, n, old, new, false)
	}
	for _, target := range sortedKeys(n.SetVals) {
		root := target
		if i := strings.IndexAny(root, ".["); i >= 0 {
			root = root[:i]
		}
		if _, pkgVar := new.Vars[root]; !pkgVar {
			continue
		}
		val := n.SetVals[target]
		ov, had := o.SetVals[target]
		if had && ov == val {
			continue
		}
		// Moved from the variable's declaration into init, same value.
		if v := old.Vars[root]; !had && target == root && v != nil && normCode(v.Text) == val {
			continue
		}
		if chargeRe.MatchString(target) || chargeWhy(old, new, root) != "" {
			file, line := n.File, n.Line
			for _, f := range new.Inits() {
				if f.SetVals[target] == val {
					file, line = f.File, f.Line
				}
			}
			old := "(not set at start)"
			if had {
				old = ov
			}
			add(Finding{Severity: High, Rule: RuleCharge, Func: "init", File: file, Line: line,
				Title:  "Start-up code changes who is in charge",
				Detail: fmt.Sprintf("init now sets %s = %s (was %s). This runs once at deployment and decides who controls the realm.", target, clip(val), clip(old))})
		} else if policyNameRe.MatchString(target) {
			add(Finding{Severity: Low, Rule: RuleConstChanged, Func: "init", File: n.File, Line: n.Line,
				Title:  "Start-up value changed: " + target,
				Detail: fmt.Sprintf("init now sets %s = %s.", target, clip(val))})
		}
	}
}

// versionLess compares dotted versions like "0.9" and "0.10".
func versionLess(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y int
		if i < len(as) {
			fmt.Sscan(as[i], &x)
		}
		if i < len(bs) {
			fmt.Sscan(bs[i], &y)
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// isLiteralish: a starting value worth comparing holds a number, a string or
// an address, not a constructor like avl.NewTree().
var literalRe = regexp.MustCompile(`(^|[^\w])[0-9]|["'` + "`" + `]`)

func isLiteralish(s string) bool { return literalRe.MatchString(s) }

// isErrorVar: `var ErrX = errors.New(...)` is a shared error value, not state.
func isErrorVar(v *Value) bool {
	return strings.HasPrefix(v.Name, "Err") || strings.Contains(v.Text, "errors.New(") || strings.Contains(v.Text, "Errorf(")
}

// clip keeps quoted code short in findings.
func clip(s string) string {
	if len(s) > 160 {
		return s[:157] + "..."
	}
	return s
}

func orEmpty(s string) string {
	if s == "" {
		return "(no value)"
	}
	return s
}

func unionKeys[V any](a, b map[string]V) []string {
	set := map[string]bool{}
	for k := range a {
		set[k] = true
	}
	for k := range b {
		set[k] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Counts tallies findings by severity.
func Counts(fs []Finding) map[Severity]int {
	c := map[Severity]int{}
	for _, f := range fs {
		c[f.Severity]++
	}
	return c
}

// Sort orders findings most severe first, with a stable order inside a level.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		if fs[i].Rule != fs[j].Rule {
			return fs[i].Rule < fs[j].Rule
		}
		return fs[i].Title < fs[j].Title
	})
}

// helperRef is a function a check calls, wherever it lives.
type helperRef struct {
	key string // "isOwner", "Keyring.Has", "acl.Allowed"
	fn  *Func
	in  *Shape
}

var helperCallRe = regexp.MustCompile(`\b(?:([A-Za-z_]\w*)\.)?([A-Za-z_]\w*)\(`)

// resolveHelpers finds the functions a piece of check text calls: local
// functions and function variables, methods of local types, functions in
// imported packages, and methods of imported types.
func resolveHelpers(text string, sh *Shape) []helperRef {
	var out []helperRef
	seen := map[string]bool{}
	addRef := func(r helperRef) {
		if r.fn != nil && !seen[r.key] {
			seen[r.key] = true
			out = append(out, r)
		}
	}
	for _, m := range helperCallRe.FindAllStringSubmatch(text, -1) {
		recv, name := m[1], m[2]
		if goWords[name] || name == "panic" || name == "cross" {
			continue
		}
		switch {
		case recv == "":
			if f := sh.Funcs[name]; f != nil {
				addRef(helperRef{name, f, sh})
			} else if f := sh.FuncVars[name]; f != nil {
				addRef(helperRef{name, f, sh})
			}
		case sh.Aliases[recv] != "":
			if e := sh.Ext[sh.Aliases[recv]]; e != nil {
				if f := e.Funcs[name]; f != nil {
					addRef(helperRef{importName(sh.Aliases[recv]) + "." + name, f, e})
				}
			}
		default:
			// A method on a value: local types first, then imported ones.
			found := false
			for _, k := range sortedKeys(sh.Funcs) {
				f := sh.Funcs[k]
				if f.Recv != "" && f.Name == name {
					addRef(helperRef{k, f, sh})
					found = true
				}
			}
			if !found {
				for _, p := range sortedKeys(sh.Ext) {
					e := sh.Ext[p]
					for _, k := range sortedKeys(e.Funcs) {
						if f := e.Funcs[k]; f.Recv != "" && f.Name == name {
							addRef(helperRef{importName(p) + "." + k, f, e})
						}
					}
				}
			}
		}
	}
	return out
}

// helperIn finds the same helper in the other version (an imported package
// may have moved to a new version path, and may be imported by an import).
func helperIn(r helperRef, sh *Shape) *Func {
	if i := strings.IndexByte(r.key, '.'); i > 0 {
		head, rest := r.key[:i], r.key[i+1:]
		if f := sh.Funcs[r.key]; f != nil && f.Recv != "" {
			return f
		}
		var find func(s *Shape, depth int) *Func
		find = func(s *Shape, depth int) *Func {
			if s == nil || depth > 6 {
				return nil
			}
			for _, p := range sortedKeys(s.Ext) {
				if importName(p) == head {
					if f := s.Ext[p].Funcs[rest]; f != nil {
						return f
					}
				}
			}
			for _, p := range sortedKeys(s.Ext) {
				if f := find(s.Ext[p], depth+1); f != nil {
					return f
				}
			}
			return nil
		}
		return find(sh, 0)
	}
	if f := sh.Funcs[r.key]; f != nil {
		return f
	}
	return sh.FuncVars[r.key]
}

// helperChanges: a check whose own text did not change can still change
// what it does, when a helper it calls (isOwner, keyring.Has, a function
// variable) now has another body. Every shape of helper counts: an if that
// returns true, a named result, a method, a closure, a library method.
func helperChanges(add func(Finding), old, new *Shape) {
	type hit struct {
		users []string
		sev   Severity
		file  string
		line  int
		was   string
		now   string
	}
	hits := map[string]*hit{}
	var order []string
	for _, k := range sortedKeys(new.Funcs) {
		n, o := new.Funcs[k], old.Funcs[k]
		if o == nil || !isEntry(n) {
			continue
		}
		oldText := map[string]bool{}
		for _, g := range guardsDeep(old, o) {
			oldText[g.Text] = true
		}
		for _, g := range guardsDeep(new, n) {
			if !oldText[g.Text] || g.Ext {
				continue
			}
			check := g.Identity || len(g.Ordered) > 0 || g.Switch != "" || callerWordRe.MatchString(g.Text)
			if !check {
				// Input validation (validateName, Valid()): its helpers
				// change for many ordinary reasons.
				continue
			}
			// Follow helpers that call helpers, a few levels.
			queue := resolveHelpers(g.Text, new)
			visited := map[string]bool{}
			for depth := 0; len(queue) > 0 && depth < 8; depth++ {
				var next []helperRef
				for _, r := range queue {
					if visited[r.key] {
						continue
					}
					visited[r.key] = true
					of := helperIn(r, old)
					if of == nil || of.BodyNorm == "" || r.fn.BodyNorm == "" {
						continue
					}
					if of.BodyNorm != r.fn.BodyNorm {
						h := hits[r.key]
						if h == nil {
							h = &hit{file: r.fn.File, line: r.fn.Line, was: of.BodyNorm, now: r.fn.BodyNorm, sev: Medium}
							hits[r.key] = h
							order = append(order, r.key)
						}
						if check && widened(of.BodyNorm, r.fn.BodyNorm) {
							h.sev = High
						}
						if len(h.users) < 3 && !contains(h.users, k) {
							h.users = append(h.users, k)
						}
					}
					next = append(next, resolveHelpers(r.fn.BodyNorm, r.in)...)
				}
				queue = next
			}
		}
	}
	for _, key := range order {
		h := hits[key]
		add(Finding{Severity: h.sev, Rule: RuleAuthRemoved, Func: strings.Join(h.users, ", "), File: h.file, Line: h.line,
			Title:  "Check helper changed: " + key,
			Detail: fmt.Sprintf("%s rely on %s in a check that reads the same, but %s now does something else. Was: %s Now: %s", strings.Join(h.users, ", "), key, key, clipCode(h.was, 160), clipCode(h.now, 160))})
	}
}

// widened: the new body has more ways to say yes (an added ||, another
// `return true`) or fewer ways to say no (a removed panic or `return false`).
func widened(was, now string) bool {
	c := func(s, sub string) int { return strings.Count(s, sub) }
	// An equivalent rewrite uses the same names and values; a new way in
	// brings something new (a call, a value, a variable).
	words := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, w := range wordRe.FindAllString(s, -1) {
			if !goWords[w] && w != "return" && w != "if" && w != "else" && w != "true" && w != "false" && w != "panic" {
				m[w] = true
			}
		}
		return m
	}
	ow, nw := words(was), words(now)
	fresh := false
	for w := range nw {
		if !ow[w] {
			fresh = true
		}
	}
	if !fresh {
		return false
	}
	return c(now, "||") > c(was, "||") || c(now, "return true") > c(was, "return true") ||
		c(now, "panic(") < c(was, "panic(") || c(now, "return false") < c(was, "return false") ||
		c(now, "==") < c(was, "==") || c(now, "!=") < c(was, "!=")
}

var wordRe = regexp.MustCompile(`[A-Za-z_]\w*|"[^"]*"|\b[0-9]+\b`)

func clipCode(s string, n int) string {
	if len(s) > n {
		return "`" + s[:n] + "…`"
	}
	return "`" + s + "`"
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// byPosition writes parameter names as $1, $2, so a renamed parameter reads
// the same.
func byPosition(s string, params []string) string {
	for i, p := range params {
		if p != "_" && p != "" && identRe.MatchString(p) {
			s = regexp.MustCompile(`\b`+regexp.QuoteMeta(p)+`\b`).ReplaceAllString(s, "$$p"+strconv.Itoa(i+1))
		}
	}
	return s
}

// typeRenames pairs a type that disappeared with a new one whose methods
// are the same, body for body (Schedular -> Scheduler).
func typeRenames(old, new *Shape) map[string]string {
	methods := func(sh *Shape, other *Shape) map[string]map[string]string {
		inOther := map[string]bool{}
		for _, f := range other.Funcs {
			inOther[f.Recv] = true
		}
		m := map[string]map[string]string{}
		for _, f := range sh.Funcs {
			if f.Recv == "" || inOther[f.Recv] {
				continue
			}
			if m[f.Recv] == nil {
				m[f.Recv] = map[string]string{}
			}
			m[f.Recv][f.Name] = f.Sig + "|" + f.BodyNorm
		}
		return m
	}
	om, nm := methods(old, new), methods(new, old)
	out := map[string]string{}
	used := map[string]bool{}
	for _, ot := range sortedKeys(om) {
		for _, nt := range sortedKeys(nm) {
			if used[nt] || len(om[ot]) != len(nm[nt]) {
				continue
			}
			same := true
			for k, v := range om[ot] {
				if nm[nt][k] != v {
					same = false
					break
				}
			}
			if same {
				out[ot+"."] = nt + "."
				used[nt] = true
				break
			}
		}
	}
	return out
}

var readerMethodRe = regexp.MustCompile(`^(Get|Is|Has|Can|String|Len|Size|Contains|Equal|Valid|Iterate|Reverse|Render|Owner|Value|Find|Lookup|Count|Total|Balance|Allowance|Name|Symbol|Decimals|Address|Check|Assert|Must|Holds|Allowed|Allows|At|Index|Keys|Values|List|Each|ForEach|Show|View|Peek|Cap|Bytes|Hash|Copy|Clone|Since|Until|Before|After|Unix|Format)`)

// methodWrites: does calling method m on package value v change v? Read
// from the method itself where its package is read; otherwise judged by its
// name (anything not named like a reader counts as a write).
func methodWrites(sh *Shape, v, m string) bool {
	val, pkg := sh.Vars[v]
	if !pkg {
		return false
	}
	if mutatorRe.MatchString(m) {
		return true
	}
	// A method of a local type.
	for _, f := range sh.Funcs {
		if f.Recv != "" && f.Name == m && strings.Contains(val.Type+" "+val.Text, f.Recv) {
			return writesRecv(f)
		}
	}
	// A method of an imported type the value is built from.
	if e := sh.extOfVar(v); e != nil {
		for _, f := range e.Funcs {
			if f.Recv != "" && f.Name == m {
				return writesRecv(f)
			}
		}
	}
	// Not read: only a name that says it changes something counts.
	return !readerMethodRe.MatchString(m) && writerMethodRe.MatchString(m)
}

var writerMethodRe = regexp.MustCompile(`^(Assign|Grant|Revoke|Transfer|Resize|Change|Reset|Enable|Disable|Toggle|Pause|Unpause|Resume|Register|Unregister|Approve|Mint|Burn|Lock|Unlock|Drop|Claim|Accept|Renounce|Promote|Demote|Elect|Appoint|Nominate|Rotate|Swap|Move|Withdraw|Deposit|Credit|Debit|Charge|Pay|Spend|Raise|Lower|Bump|Extend|Shrink|Configure|Init|Start|Stop|Halt|Freeze|Unfreeze|Ban|Unban|Allow|Deny|Block|Unblock|Write|Mark|Flag|Record|Note|Save|Commit|Apply|Make|Become|Take|Give|Join|Leave|Kick|Invite)`)

// sensitive lists package values that a check reads (directly or in a
// helper the check calls) or that paying code uses in its maths, with why.
// Learned from use, so no name is needed.
func sensitive(sh *Shape) map[string]string {
	if sh.sens != nil {
		return sh.sens
	}
	out := map[string]string{}
	isVar := func(n string) bool { _, ok := sh.Vars[n]; return ok }
	note := func(n, why string) {
		if isVar(n) && !goWords[n] {
			if _, had := out[n]; !had {
				out[n] = why
			}
		}
	}
	for _, k := range sortedKeys(sh.Funcs) {
		f := sh.Funcs[k]
		if !isEntry(f) {
			continue
		}
		for _, g := range guardsDeep(sh, f) {
			helpers := resolveHelpers(g.Text, sh)
			// A check written as a call (if overQuota(n), if !lim.Allow(c)):
			// the method's value and the helper's reads decide it too.
			if g.Identity || callerWordRe.MatchString(g.Text) {
				for _, m := range helperCallRe.FindAllStringSubmatch(g.Text, -1) {
					if m[1] != "" {
						note(m[1], "who may call "+k+" (a check calls "+m[1]+"."+m[2]+")")
					}
				}
			}
			if g.Ext || !(g.Identity || len(g.Ordered) > 0 || g.Switch != "" || len(helpers) > 0) {
				continue
			}
			for _, id := range g.Idents {
				if g.Identity {
					note(id, "who may call "+k)
				} else {
					note(id, "a limit or switch checked in "+k)
				}
			}
			// Values read inside helpers the check calls.
			for _, r := range helpers {
				if r.in != sh {
					continue
				}
				for _, w := range wordRe.FindAllString(r.fn.BodyNorm, -1) {
					if g.Identity && !callerWordRe.MatchString(w) {
						note(w, "who may call "+k+" (read in "+r.key+")")
					} else {
						note(w, "a limit or switch checked in "+k+" (read in "+r.key+")")
					}
				}
			}
		}
		// Maths in paying code and its helpers (fees, cuts, rates).
		if c, _ := reaches(sh, f, coinCalls); c != "" {
			walk(sh, f, func(g *Func, _ int, in *Shape) {
				if in != sh {
					return
				}
				for id := range g.MathIdents {
					note(id, "used in the maths of "+k+", which pays")
				}
			})
		}
	}
	sh.sens = out
	return out
}

// startOf is a package variable's starting value, wherever it is set: in its
// declaration, or else in init (the same value moved between the two is
// no change).
func startOf(sh *Shape, k string) string {
	v := sh.Vars[k]
	t := ""
	if v != nil {
		t = normCode(v.Text)
	}
	if t == "" {
		for _, f := range sh.Inits() {
			if x, ok := f.SetVals[k]; ok {
				t = x
			}
		}
	}
	if m := regexp.MustCompile(`^(?:address|std\.Address)\((".*")\)$`).FindStringSubmatch(t); m != nil {
		t = m[1]
	}
	return t
}

// renderOnlyUse: every function that uses import p is a page-rendering one
// (Render, RenderXxx, render helpers) or is only called from those.
func renderOnlyUse(sh *Shape, p string) bool {
	users := map[string]bool{}
	for k, f := range sh.Funcs {
		for _, path := range f.PkgCalls {
			if path == p {
				users[k] = true
			}
		}
	}
	if len(users) == 0 {
		return false
	}
	callers := map[string][]string{}
	for k, f := range sh.Funcs {
		for c := range f.Bare {
			callers[c] = append(callers[c], k)
		}
	}
	var renderish func(k string, depth int) bool
	renderish = func(k string, depth int) bool {
		f := sh.Funcs[k]
		if f == nil || depth > 6 {
			return false
		}
		if isRenderName(f.Name) {
			return true
		}
		if f.Exported || f.Crossing || len(callers[f.Name]) == 0 {
			return false
		}
		for _, c := range callers[f.Name] {
			if !renderish(c, depth+1) {
				return false
			}
		}
		return true
	}
	for k := range users {
		if !renderish(k, 0) {
			return false
		}
	}
	return true
}
