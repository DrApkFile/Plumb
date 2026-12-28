package analyze

import (
	"fmt"
	"regexp"
	"sort"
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
	RuleNewEntry      = "TF01" // new function callable in a transaction
	RuleRemovedEntry  = "TF02" // callable function removed
	RuleSigChange     = "TF03" // signature changed
	RuleUncrossed     = "TF04" // crossing function no longer crosses
	RuleNowMovesCoins = "TF05" // function starts moving coins or tokens
	RuleAuthRemoved   = "TF06" // access check gone from a function
	RuleNewImport     = "TF07" // new import (realm, unsafe, other)
	RuleAddress       = "TF08" // hard-coded address added
	RuleConstChanged  = "TF09" // constant changed
	RuleExposedState  = "TF10" // realm state handed out (exported ref var or ref-returning func)
	RuleCallback      = "TF11" // caller-supplied function parameter
	RuleGnoVersion    = "TF12" // gnomod gno version changed
	RuleApproximate   = "TF13" // file read by the fallback scanner
)

var (
	coinCalls  = []string{"SendCoins", "IssueCoin", "RemoveCoin", "NewBanker"}
	tokenCalls = []string{"Transfer", "TransferFrom", "SafeTransferFrom", "Mint", "Burn"}

	// Access checks: assert/only/require/check helpers and user-call checks.
	// Reading the caller (PreviousRealm, OriginCaller) is not a check by
	// itself, so it does not count.
	authCallRe  = regexp.MustCompile(`(?i)^(assert\w*|only\w+|require\w*|check(owner|admin|auth|caller|role|access|permission)\w*|isusercall|isuser|isorigincall|hasrole|isadmin|isowner|isauthorized|isallowed)$`)
	authIdentRe = regexp.MustCompile(`(?i)(owner|admin|council|authority|operator|guardian|governor|whitelist|allowlist)`)

	// Names that suggest an admin or money action. Ordinary user actions
	// (Update, Change, Delete) are not on the list; Set counts only for
	// settings that look like policy (SetFee, SetOwner), checked separately.
	adminNameRe  = regexp.MustCompile(`(?i)^(withdraw|mint|burn|pause|unpause|upgrade|migrate|transferownership|drain|sweep|rescue|emergency|kill|destroy|halt|freeze|seize|confiscate|grant|revoke)|admin|owner|treasury|minter|operator|guardian`)
	policyNameRe = regexp.MustCompile(`(?i)(fee|rate|ratio|cap|limit|min|max|threshold|delay|period|duration|timeout|wait|percent|bps|admin|owner|treasury|decimal|supply|price|collateral|liquidat|reward|interest|quorum|signer|addr)`)
)

// writes reports whether fn changes package-level state of its realm.
func writes(sh *Shape, fn *Func) bool {
	for v := range fn.Assigns {
		if _, ok := sh.Vars[v]; ok {
			return true
		}
	}
	return false
}

// changesThings: a function whose access matters, because a transaction can
// call it or because it writes the realm's state.
func changesThings(sh *Shape, fn *Func) bool { return fn.Crossing || writes(sh, fn) }

func isAdminName(name string) bool {
	if adminNameRe.MatchString(name) {
		return true
	}
	return strings.HasPrefix(name, "Set") && policyNameRe.MatchString(name[3:])
}

func anyCall(fn *Func, names []string) string {
	for _, n := range names {
		if fn.Calls[n] {
			return n
		}
	}
	return ""
}

// authSignals lists the access-check signals in a function body.
func authSignals(fn *Func) []string {
	set := map[string]bool{}
	for c := range fn.Calls {
		base := c
		if i := strings.LastIndexByte(c, '.'); i >= 0 {
			base = c[i+1:]
		}
		if authCallRe.MatchString(base) {
			set[base+"()"] = true
		}
	}
	for id := range fn.Idents {
		if authIdentRe.MatchString(id) {
			set[id] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// isEntry reports whether a function can be called from outside the package:
// in a realm, a crossing function (a transaction can call it) or any exported
// function (another realm can call it); in a pure package, any exported one.
func isEntry(fn *Func) bool { return fn.Exported }

func kindOf(info *Shape, fn *Func) string {
	switch {
	case info.IsRealm && fn.Crossing:
		return "callable in a transaction"
	case info.IsRealm:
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

	for _, name := range new.Unparsed {
		add(Finding{Severity: Info, Rule: RuleApproximate, File: name,
			Title:  "File read approximately",
			Detail: "The Go parser could not read this file (it may use newer Gno syntax), so its functions were found by a simpler scanner. Read it in full."})
	}

	keys := unionKeys(old.Funcs, new.Funcs)
	for _, k := range keys {
		o, n := old.Funcs[k], new.Funcs[k]
		switch {
		case o == nil && n != nil:
			if !isEntry(n) {
				continue
			}
			sev, why := Medium, ""
			switch {
			case !realm:
				sev = Low
			case !n.Crossing && writes(new, n):
				why = " It changes the realm's stored state without taking `cur realm`, so other realms may be able to change that state through it."
			case !n.Crossing:
				sev = Low // a read-only helper other realms can call
			}
			if realm && changesThings(new, n) {
				if c := anyCall(n, coinCalls); c != "" {
					sev, why = High, why+" It moves coins ("+c+")."
				} else if c := anyCall(n, tokenCalls); c != "" {
					sev, why = High, why+" It moves tokens ("+c+")."
				} else if isAdminName(n.Name) {
					sev, why = High, why+" Its name suggests an admin or money action."
				}
			}
			add(Finding{Severity: sev, Rule: RuleNewEntry, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
				Title:  "New function: " + k,
				Detail: fmt.Sprintf("%s is new and %s.%s Signature: %s", k, kindOf(new, n), why, n.Sig)})
			if n.Callback && realm && n.Crossing {
				add(Finding{Severity: Medium, Rule: RuleCallback, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
					Title:  "Takes a function from the caller: " + k,
					Detail: "A caller-chosen function can run inside this realm's call. Check it cannot change the realm's state or move its funds."})
			}
			if n.ReturnRef && realm {
				add(Finding{Severity: Medium, Rule: RuleExposedState, Func: k, File: n.File, Line: n.Line, Approx: n.Approx,
					Title:  "Returns a pointer or map: " + k,
					Detail: "If this hands out the realm's own stored data, other code may be able to change it. Check that it returns a copy."})
			}
		case o != nil && n == nil:
			if !isEntry(o) {
				continue
			}
			add(Finding{Severity: Medium, Rule: RuleRemovedEntry, Func: k, File: o.File, Line: o.Line, Approx: o.Approx,
				Title:  "Removed function: " + k,
				Detail: fmt.Sprintf("%s was %s in the old version and is gone. Scripts, front ends and realms that call it will break.", k, kindOf(old, o))})
		default:
			compareFunc(add, realm, k, o, n, old, new)
		}
	}

	// imports
	for _, p := range sortedKeys(new.Imports) {
		if _, ok := old.Imports[p]; ok {
			continue
		}
		loc := new.Imports[p]
		f := Finding{Severity: Low, Rule: RuleNewImport, File: loc.File, Line: loc.Line,
			Title: "New import: " + p, Detail: "The new version depends on " + p + "."}
		switch {
		case strings.HasSuffix(p, "/unsafe") || p == "unsafe":
			f.Severity, f.Detail = High, "The new version imports "+p+", which gives access to raw caller and realm details. Read every use."
		case isRealmPath(p):
			f.Severity, f.Detail = Medium, "The new version calls into another realm, "+p+". Its behaviour, and anyone who controls it, now affects this one."
		}
		add(f)
	}

	// hard-coded addresses
	for _, a := range sortedKeys(new.Addrs) {
		if _, ok := old.Addrs[a]; ok {
			continue
		}
		loc := new.Addrs[a]
		sev := Medium
		if realm {
			sev = High
		}
		add(Finding{Severity: sev, Rule: RuleAddress, File: loc.File, Line: loc.Line,
			Title:  "New hard-coded address: " + a,
			Detail: "This address was not in the old version. Find out whose it is and what power it gets (admin, treasury, fee receiver)."})
	}

	// constants
	for _, k := range sortedKeys(new.Consts) {
		o, n := old.Consts[k], new.Consts[k]
		if o == nil || o.Text == n.Text {
			continue
		}
		sev := Low
		if policyNameRe.MatchString(k) {
			sev = Medium
		}
		add(Finding{Severity: sev, Rule: RuleConstChanged, File: n.File, Line: n.Line,
			Title:  "Constant changed: " + k,
			Detail: fmt.Sprintf("%s was %s and is now %s.", k, orEmpty(o.Text), orEmpty(n.Text))})
	}
	// package variables: initial value changes and newly exposed state
	for _, k := range sortedKeys(new.Vars) {
		o, n := old.Vars[k], new.Vars[k]
		if o != nil && o.Text != n.Text && n.Text != "" && policyNameRe.MatchString(k) {
			add(Finding{Severity: Medium, Rule: RuleConstChanged, File: n.File, Line: n.Line,
				Title:  "Starting value changed: " + k,
				Detail: fmt.Sprintf("%s started as %s and now starts as %s.", k, orEmpty(o.Text), orEmpty(n.Text))})
		}
		if realm && n.Exported && n.Ref && !isErrorVar(n) && (o == nil || !o.Exported || !o.Ref) {
			add(Finding{Severity: Medium, Rule: RuleExposedState, File: n.File, Line: n.Line,
				Title:  "Exported pointer, slice or map: " + k,
				Detail: "Other realms can reach " + k + " directly. Check that nothing reachable through it can be changed from outside."})
		}
	}

	if old.GnoVersion != new.GnoVersion && (old.GnoVersion != "" || new.GnoVersion != "") {
		add(Finding{Severity: Low, Rule: RuleGnoVersion, File: "gnomod.toml",
			Title:  "Gno language version changed",
			Detail: fmt.Sprintf("gno = %q became %q. Language rules differ between versions.", old.GnoVersion, new.GnoVersion)})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}

func compareFunc(add func(Finding), realm bool, k string, o, n *Func, oldS, newS *Shape) {
	approx := o.Approx || n.Approx
	if !isEntry(o) && !isEntry(n) {
		// Internal helpers still matter for coins and access checks: an
		// exported function may call them.
		if realm {
			moneyAndAuth(add, k, o, n, approx, Medium, changesThings(newS, n))
		}
		return
	}
	if isEntry(o) && !isEntry(n) {
		add(Finding{Severity: Medium, Rule: RuleRemovedEntry, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "No longer exported: " + k,
			Detail: k + " can no longer be called from outside. Callers will break."})
		return
	}
	if realm && o.Crossing && !n.Crossing {
		add(Finding{Severity: High, Rule: RuleUncrossed, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Stopped crossing: " + k,
			Detail: k + " no longer takes `cur realm`. Other realms can now call it without crossing into this realm, so check it cannot change this realm's state for them."})
	} else if realm && !o.Crossing && n.Crossing {
		add(Finding{Severity: Medium, Rule: RuleSigChange, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now crossing: " + k,
			Detail: k + " now takes `cur realm`. Callers must use cross(...) and it can now be called in a transaction."})
	} else if o.Sig != n.Sig && !approx {
		add(Finding{Severity: Medium, Rule: RuleSigChange, Func: k, File: n.File, Line: n.Line,
			Title:  "Signature changed: " + k,
			Detail: fmt.Sprintf("%s → %s. Callers must be updated.", o.Sig, n.Sig)})
	}
	if realm && n.Crossing && n.Callback && !o.Callback {
		add(Finding{Severity: Medium, Rule: RuleCallback, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now takes a function from the caller: " + k,
			Detail: "A caller-chosen function can run inside this realm's call. Check it cannot change the realm's state or move its funds."})
	}
	if realm && n.ReturnRef && !o.ReturnRef {
		add(Finding{Severity: Medium, Rule: RuleExposedState, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now returns a pointer or map: " + k,
			Detail: "If this hands out the realm's own stored data, other code may be able to change it. Check that it returns a copy."})
	}
	if realm && !n.Crossing && writes(newS, n) && !writes(oldS, o) {
		add(Finding{Severity: High, Rule: RuleUncrossed, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now changes state without crossing: " + k,
			Detail: k + " is exported, does not take `cur realm`, and now writes the realm's stored state. Other realms may be able to change that state through it."})
	}
	if realm {
		moneyAndAuth(add, k, o, n, approx, High, changesThings(newS, n))
	}
}

func moneyAndAuth(add func(Finding), k string, o, n *Func, approx bool, sev Severity, mutating bool) {
	if c := anyCall(n, coinCalls); c != "" && anyCall(o, coinCalls) == "" {
		add(Finding{Severity: sev, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now moves coins: " + k,
			Detail: fmt.Sprintf("%s calls %s in the new version and did not move coins before. Check who can trigger it and where the coins go.", k, c)})
	} else if c := anyCall(n, tokenCalls); c != "" && anyCall(o, tokenCalls) == "" {
		add(Finding{Severity: sev, Rule: RuleNowMovesCoins, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Now moves tokens: " + k,
			Detail: fmt.Sprintf("%s calls %s in the new version and did not before. Check who can trigger it and whose tokens move.", k, c)})
	}
	// A lost access check only matters where the function can change things.
	oa, na := authSignals(o), authSignals(n)
	if mutating && len(oa) > 0 && len(na) == 0 {
		add(Finding{Severity: sev, Rule: RuleAuthRemoved, Func: k, File: n.File, Line: n.Line, Approx: approx,
			Title:  "Access check may be gone: " + k,
			Detail: fmt.Sprintf("The old %s used %s; the new one uses none of these. Check that anyone calling it now is still allowed to.", k, strings.Join(oa, ", "))})
	}
	// Addresses newly written into this function's body.
	for a := range n.Addrs {
		if !o.Addrs[a] {
			add(Finding{Severity: Medium, Rule: RuleAddress, Func: k, File: n.File, Line: n.Line, Approx: approx,
				Title:  "Address now used in " + k,
				Detail: a + " appears in " + k + " in the new version. Check what it is for."})
		}
	}
}

// isErrorVar: `var ErrX = errors.New(...)` is a shared error value, not state.
func isErrorVar(v *Value) bool {
	return strings.HasPrefix(v.Name, "Err") || strings.Contains(v.Text, "errors.New(") || strings.Contains(v.Text, "Errorf(")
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

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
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
