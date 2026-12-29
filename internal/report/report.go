// Package report builds the comparison of two package versions and renders
// it as plain text, Markdown or JSON.
package report

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/DrApkFile/plumb/internal/analyze"
	"github.com/DrApkFile/plumb/internal/diff"
	"github.com/DrApkFile/plumb/internal/source"
)

// Side describes one of the two versions.
type Side struct {
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	Remote  bool   `json:"remote"`
	Files   int    `json:"files"`
	Creator string `json:"creator,omitempty"` // deployer, from the chain's gnomod.toml
	Node    string `json:"node,omitempty"`    // node it was read from, for on-chain packages
	Height  int64  `json:"height,omitempty"`  // block height asked for (0 = latest)
	// CheckedWith: other nodes the code and values were compared with.
	CheckedWith []string `json:"checked_with,omitempty"`
	// Imports: packages this version imports (standard library left out),
	// and which of them were read so checks and payments could be followed.
	Imports     int      `json:"imports"`
	ImportsRead int      `json:"imports_read"`
	NotRead     []string `json:"imports_not_read,omitempty"`
	DepsRead    int      `json:"packages_read,omitempty"` // imports of imports included
	// Live state read from the node (on-chain versions only).
	RealmAddress string       `json:"realm_address,omitempty"`
	Balance      string       `json:"balance,omitempty"`
	State        []StateValue `json:"state,omitempty"`
}

// StateValue is one package-level value as the chain holds it now.
type StateValue struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
	Why   string `json:"why,omitempty"`   // why it was read
	Error string `json:"error,omitempty"` // when the node could not answer
}

// FileChange is one file's change.
type FileChange struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // added, removed, changed, line-endings, same
	Test    bool   `json:"test"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Diff    string `json:"diff,omitempty"`
}

// Result is the whole comparison.
type Result struct {
	Tool     string            `json:"tool"`
	Version  string            `json:"version"`
	Old      Side              `json:"old"`
	New      Side              `json:"new"`
	Files    []FileChange      `json:"files"`
	Findings []analyze.Finding `json:"findings"`
	Counts   map[string]int    `json:"counts"`
	DepsHint string            `json:"-"`
	Sim      *SimSection       `json:"simulation,omitempty"`
}

// Options control what goes into a Result.
type Options struct {
	Context      int
	IncludeTests bool // put diffs of test files in the output too
	Tool         string
	Version      string
	Node         string // RPC address used for on-chain packages
	Height       int64
	// Deps, when set, reads the imported packages so checks and payments
	// can be followed into them. Nil leaves imports unread.
	Deps    *source.Deps
	DepsCtx context.Context
	// DepsHint is shown next to imports that could not be read.
	DepsHint string
	// State, when set, reads current values and the realm's balance for
	// on-chain versions with read-only queries.
	State *source.Client
	// Check: other nodes to read the same on-chain packages and values from;
	// a difference is reported (PL22), since one node can lie.
	Check []*source.Client
}

// hiddenRe finds characters that change how source text looks without
// showing themselves: bidirectional controls ("Trojan Source") and zero-width
// characters.
var hiddenRe = regexp.MustCompile("[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\ufeff\u061c]")

// Build compares two loaded packages.
func Build(oldP, newP *source.Package, opt Options) *Result {
	side := func(p *source.Package) Side {
		s := Side{Name: p.Name, Path: p.Path, Remote: p.Remote, Files: len(p.Files)}
		if p.Remote {
			// Only the chain's own gnomod.toml says who deployed; a local
			// folder could claim anyone.
			s.Creator = source.Creator(modOf(p))
		}
		if p.Remote {
			s.Node, s.Height = opt.Node, opt.Height
		}
		return s
	}
	r := &Result{
		Tool:     opt.Tool,
		Version:  opt.Version,
		DepsHint: opt.DepsHint,
		Old:      side(oldP),
		New:      side(newP),
		Counts:   map[string]int{},
	}
	names := map[string]bool{}
	for n := range oldP.Files {
		names[n] = true
	}
	for n := range newP.Files {
		names[n] = true
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)

	for _, n := range sorted {
		o, inOld := oldP.Files[n]
		nw, inNew := newP.Files[n]
		fc := FileChange{Name: n, Test: analyze.IsTestFile(n)}
		switch {
		case inOld && !inNew:
			fc.Status = "removed"
		case !inOld && inNew:
			fc.Status = "added"
		case o == nw:
			fc.Status = "same"
		default:
			fc.Status = "changed"
		}
		if fc.Status != "same" {
			edits := diff.Lines(diff.SplitLines(o), diff.SplitLines(nw))
			fc.Added, fc.Removed = diff.Stats(edits)
			if fc.Status == "changed" && fc.Added == 0 && fc.Removed == 0 {
				fc.Status = "line-endings" // only CRLF/LF or a final newline differ
			}
			if !fc.Test || opt.IncludeTests {
				oldName, newName := "a/"+n, "b/"+n
				if !inOld {
					oldName = "/dev/null"
				}
				if !inNew {
					newName = "/dev/null"
				}
				fc.Diff = diff.UnifiedEdits(oldName, newName, edits, opt.Context)
			}
		}
		r.Files = append(r.Files, fc)
	}

	oldS := analyze.Extract(pathOf(oldP, newP), oldP.Files, source.GnoVersion(modOf(oldP)))
	newS := analyze.Extract(pathOf(newP, oldP), newP.Files, source.GnoVersion(modOf(newP)))
	// Both versions look in the same local trees (a version outside any
	// tree borrows the other's), and an import read for one version but not
	// the other is dropped from both, so the two sides are followed alike.
	trees := localTrees(oldP, oldS, newP, newS)
	readImports(opt, oldP, oldS, &r.Old, trees)
	readImports(opt, newP, newS, &r.New, trees)
	evenImports(oldS, newS, &r.Old, &r.New)
	readState(opt, oldP, oldS, &r.Old)
	readState(opt, newP, newS, &r.New)
	r.Findings = analyze.Compare(oldS, newS)
	r.Findings = append(r.Findings, stateFindings(r, oldS, newS)...)
	r.Findings = append(r.Findings, crossCheck(opt, oldP, &r.Old)...)
	r.Findings = append(r.Findings, crossCheck(opt, newP, &r.New)...)
	r.Findings = append(r.Findings, crossCheckDeps(opt)...)

	// A new version published by a different address than the old one.
	if r.Old.Creator != "" && r.New.Creator != "" && r.Old.Creator != r.New.Creator {
		r.Findings = append(r.Findings, analyze.Finding{
			Severity: analyze.Medium, Level: "medium", Rule: "PL15", File: "gnomod.toml",
			Title:  "Published by a different address",
			Detail: fmt.Sprintf("The old version was deployed by %s and the new one by %s. Check that the new deployer is really the same team.", r.Old.Creator, r.New.Creator),
		})
	}

	// Hidden characters: a line of the new version holds more of them than the
	// same line did before (a byte-order mark at the very start is fine).
	for _, fc := range r.Files {
		if fc.Status != "added" && fc.Status != "changed" {
			continue
		}
		if ln := newHidden(oldP.Files[fc.Name], newP.Files[fc.Name]); ln > 0 {
			r.Findings = append(r.Findings, analyze.Finding{
				Severity: analyze.High, Level: "high", Rule: "PL14", File: fc.Name, Line: ln,
				Title:  "Hidden characters in source",
				Detail: "This file has new invisible or text-direction characters, which can make code read differently from how it runs. Look at the raw bytes.",
			})
		}
	}
	analyze.Sort(r.Findings)
	for _, f := range r.Findings {
		r.Counts[f.Level]++
	}
	return r
}

// newHidden returns the first line (1-based) of newText that has more hidden
// characters than the same text had in oldText, or 0.
func newHidden(oldText, newText string) int {
	count := map[string]int{}
	for _, l := range strings.Split(strings.TrimPrefix(oldText, "\ufeff"), "\n") {
		count[hiddenRe.ReplaceAllString(l, "")] += len(hiddenRe.FindAllString(l, -1))
	}
	for i, l := range strings.Split(strings.TrimPrefix(newText, "\ufeff"), "\n") {
		n := len(hiddenRe.FindAllString(l, -1))
		if n == 0 {
			continue
		}
		key := hiddenRe.ReplaceAllString(l, "")
		if n > count[key] {
			return i + 1
		}
		count[key] -= n
	}
	return 0
}

// pathOf picks a package path for analysis. Comparing a local directory
// without gnomod.toml to a chain package should still know it is a realm.
func pathOf(p, other *source.Package) string {
	if p.Path != "" {
		return p.Path
	}
	return other.Path
}

func modOf(p *source.Package) string {
	if m, ok := p.Files["gnomod.toml"]; ok {
		return m
	}
	return ""
}

// Highest returns the most severe finding level, and false when none.
func (r *Result) Highest() (analyze.Severity, bool) {
	if len(r.Findings) == 0 {
		return analyze.Info, false
	}
	top := r.Findings[0].Severity
	for _, f := range r.Findings {
		if f.Severity > top {
			top = f.Severity
		}
	}
	return top, true
}

// Safe makes text from a package (or a node) safe to print to a terminal:
// control characters, which could move the cursor or rewrite earlier output,
// and hidden direction characters are shown as escapes instead.
func Safe(s string) string {
	var sb strings.Builder
	for _, c := range s {
		switch {
		case c == '\t' || c == '\n':
			sb.WriteRune(c)
		case c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f) || hiddenRe.MatchString(string(c)):
			fmt.Fprintf(&sb, "\\u{%x}", c)
		default:
			sb.WriteRune(c)
		}
	}
	return sb.String()
}

// Colors used for text output.
type palette struct{ red, yellow, cyan, green, bold, dim, reset string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\x1b[31m", "\x1b[33m", "\x1b[36m", "\x1b[32m", "\x1b[1m", "\x1b[2m", "\x1b[0m"}
}

func (p palette) level(s string) string {
	switch s {
	case "high":
		return p.red + p.bold + "HIGH  " + p.reset
	case "medium":
		return p.yellow + "MEDIUM" + p.reset
	case "low":
		return p.cyan + "LOW   " + p.reset
	}
	return p.dim + "INFO  " + p.reset
}

func plural(n int, one string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func fileSummary(r *Result) (added, removed, changed, tests int) {
	for _, f := range r.Files {
		switch f.Status {
		case "added":
			added++
		case "removed":
			removed++
		case "changed", "line-endings":
			changed++
		default:
			continue
		}
		if f.Test {
			tests++
		}
	}
	return
}

// disclaimer is printed with every result, clean or not.
const disclaimer = "Each line is a place to read, not a verdict. plumb compares code against 22 known patterns (and, with -simulate, a small set of calls); a clean result means none of them changed, not that the new version is safe. Read the diff."

func countLine(r *Result) string {
	if len(r.Findings) == 0 {
		return "none of plumb's patterns changed (read the diff below)"
	}
	var parts []string
	for _, l := range []string{"high", "medium", "low", "info"} {
		if n := r.Counts[l]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, l))
		}
	}
	return strings.Join(parts, ", ")
}

func label(s Side) string {
	if s.Remote {
		l := s.Name + " (on chain, read from " + s.Node
		if s.Height > 0 {
			l += fmt.Sprintf(" at height %d", s.Height)
		}
		return l + ")"
	}
	if s.Path == "" || s.Path == s.Name {
		return s.Name + " (local)"
	}
	return s.Name + " (local, module " + s.Path + ")"
}

// Text writes the human report.
// readImports reads the packages sh imports (up to source.MaxDeps), so the
// analysis can follow calls into them.
func localTrees(oldP *source.Package, oldS *analyze.Shape, newP *source.Package, newS *analyze.Shape) []string {
	var out []string
	for _, x := range []struct {
		p  *source.Package
		sh *analyze.Shape
	}{{oldP, oldS}, {newP, newS}} {
		if x.p.Remote {
			continue
		}
		if t := source.FindTree(x.p.Name, x.sh.Path); t != "" && (len(out) == 0 || out[0] != t) {
			out = append(out, t)
		}
	}
	return out
}

func evenImports(oldS, newS *analyze.Shape, o, n *Side) {
	for _, pair := range []struct {
		a, b   *analyze.Shape
		sa, sb *Side
	}{{oldS, newS, o, n}, {newS, oldS, n, o}} {
		for ip := range pair.a.Ext {
			if _, imported := pair.b.Imports[ip]; imported && pair.b.Ext[ip] == nil {
				delete(pair.a.Ext, ip)
				pair.sa.ImportsRead--
				pair.sa.NotRead = append(pair.sa.NotRead, ip)
			}
		}
	}
	sort.Strings(o.NotRead)
	sort.Strings(n.NotRead)
}

func readImports(opt Options, p *source.Package, sh *analyze.Shape, side *Side, trees []string) {
	var paths []string
	for _, ip := range sortedImports(sh) {
		if !source.IsStdlib(ip) {
			paths = append(paths, ip)
		}
	}
	side.Imports = len(paths)
	if opt.Deps == nil {
		side.NotRead = paths
		return
	}
	ctx := opt.DepsCtx
	if ctx == nil {
		ctx = context.Background()
	}
	if p.Remote {
		trees = nil // an on-chain version reads its imports from the node
	}
	// Imports of imports are read too, up to source.MaxDepDepth levels and
	// source.MaxDeps packages in all, each package once.
	cache := map[string]*analyze.Shape{}
	loads := 0
	var load func(sh *analyze.Shape, depth int, top bool)
	load = func(sh *analyze.Shape, depth int, top bool) {
		sh.Ext = map[string]*analyze.Shape{}
		for _, ip := range sortedImports(sh) {
			if source.IsStdlib(ip) {
				continue
			}
			if e, ok := cache[ip]; ok {
				if e != nil {
					sh.Ext[ip] = e
					if top {
						side.ImportsRead++
					}
				} else if top {
					side.NotRead = append(side.NotRead, ip)
				}
				continue
			}
			if loads >= source.MaxDeps || ctx.Err() != nil {
				if top {
					side.NotRead = append(side.NotRead, ip)
				}
				continue
			}
			loads++
			dp, err := opt.Deps.Load(ctx, ip, trees)
			if err != nil {
				cache[ip] = nil
				if top {
					side.NotRead = append(side.NotRead, ip)
				}
				continue
			}
			e := analyze.Extract(ip, dp.Files, source.GnoVersion(modOf(dp)))
			cache[ip] = e
			sh.Ext[ip] = e
			if top {
				side.ImportsRead++
			}
			if depth+1 < source.MaxDepDepth {
				load(e, depth+1, false)
			}
		}
	}
	load(sh, 0, true)
	side.DepsRead = loads
}

// readState reads, for an on-chain realm, its balance and the current values
// of the names in its watch list. Queries are read-only (vm/qeval and
// bank/balances): nothing is signed or sent.
func readState(opt Options, p *source.Package, sh *analyze.Shape, side *Side) {
	if opt.State == nil || !p.Remote || !sh.IsRealm || sh.Path == "" {
		return
	}
	ctx := opt.DepsCtx
	if ctx == nil {
		ctx = context.Background()
	}
	side.RealmAddress = source.RealmAddress(sh.Path)
	if b, err := opt.State.Balance(ctx, side.RealmAddress); err == nil {
		side.Balance = b
	} else {
		side.Balance = "(could not read: " + firstLineOf(err.Error()) + ")"
	}
	for _, n := range sh.WatchList() {
		sv := StateValue{Name: n, Why: watchWhy(sh, n)}
		if v, err := opt.State.ReadVar(ctx, sh.Path, n); err != nil {
			sv.Error = firstLineOf(err.Error())
		} else {
			sv.Value = v
		}
		side.State = append(side.State, sv)
	}
}

func watchWhy(sh *analyze.Shape, n string) string {
	if w := sh.Charge(n); w != "" {
		if w == "name" {
			return "in charge"
		}
		return "in charge: " + w
	}
	return "setting"
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

var addrValueRe = regexp.MustCompile(`^g1[02-9ac-hj-np-z]{38}$`)

// stateFindings compares what the two deployed versions hold now: a
// variable in charge that names a different address in the new realm than
// in the old one means control is not where it was.
func stateFindings(r *Result, oldS, newS *analyze.Shape) []analyze.Finding {
	var out []analyze.Finding
	if len(r.Old.State) == 0 || len(r.New.State) == 0 {
		return nil
	}
	old := map[string]string{}
	for _, v := range r.Old.State {
		old[v.Name] = v.Value
	}
	for _, v := range r.New.State {
		ov, ok := old[v.Name]
		if !ok || !addrValueRe.MatchString(ov) || !addrValueRe.MatchString(v.Value) || ov == v.Value {
			continue
		}
		if oldS.Charge(v.Name) == "" && newS.Charge(v.Name) == "" {
			continue
		}
		out = append(out, analyze.Finding{Severity: analyze.Medium, Level: "medium", Rule: "PL20",
			Title:  "In charge now differs: " + v.Name,
			Detail: fmt.Sprintf("On chain right now, %s is %s in the old realm and %s in the new one. Check that the new address belongs to the same people.", v.Name, ov, v.Value)})
	}
	return out
}

func nodeOf(r *Result) string {
	if r.Old.Node != "" {
		return r.Old.Node
	}
	return r.New.Node
}

func stateLines(r *Result) []string {
	var l []string
	for _, s := range []struct {
		tag  string
		side Side
	}{{"old", r.Old}, {"new", r.New}} {
		if s.side.RealmAddress == "" {
			continue
		}
		l = append(l, fmt.Sprintf("%s  coins held by %s: %s", s.tag, s.side.RealmAddress, s.side.Balance))
		for _, v := range s.side.State {
			val := v.Value
			if v.Error != "" {
				val = "(could not read: " + v.Error + ")"
			}
			if len(val) > 200 {
				val = val[:200] + "…"
			}
			l = append(l, fmt.Sprintf("%s  %s = %s  (%s)", s.tag, v.Name, val, v.Why))
		}
	}
	return l
}

func sortedImports(sh *analyze.Shape) []string {
	out := make([]string, 0, len(sh.Imports))
	for k := range sh.Imports {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func importsLine(r *Result, hint string) string {
	if r.Old.Imports+r.New.Imports == 0 {
		return ""
	}
	s := fmt.Sprintf("Imports followed: %d of %d read in the old version, %d of %d in the new", r.Old.ImportsRead, r.Old.Imports, r.New.ImportsRead, r.New.Imports)
	missing := map[string]bool{}
	for _, m := range append(append([]string{}, r.Old.NotRead...), r.New.NotRead...) {
		missing[m] = true
	}
	if len(missing) > 0 {
		var l []string
		for m := range missing {
			l = append(l, m)
		}
		sort.Strings(l)
		if len(l) > 4 {
			l = append(l[:4], fmt.Sprintf("and %d more", len(l)-4))
		}
		s += " (not read: " + strings.Join(l, ", ")
		if hint != "" {
			s += "; " + hint
		}
		s += ")"
	}
	return s
}

func Text(w io.Writer, r *Result, color, summaryOnly bool) {
	p := colors(color)
	a, rm, ch, tests := fileSummary(r)
	fmt.Fprintf(w, "%sComparing%s %s\n       %s→%s %s\n", p.bold, p.reset, Safe(label(r.Old)), p.dim, p.reset, Safe(label(r.New)))
	if r.Old.Creator != "" || r.New.Creator != "" {
		fmt.Fprintf(w, "Deployed by: %s → %s\n", orDash(r.Old.Creator), orDash(r.New.Creator))
	}
	if c := checkedLine(r); c != "" {
		fmt.Fprintf(w, "%s\n", Safe(c))
	}
	fmt.Fprintf(w, "Files: %d → %d (%d added, %d removed, %d changed", r.Old.Files, r.New.Files, a, rm, ch)
	if tests > 0 {
		fmt.Fprintf(w, "; %s", plural(tests, "test file"))
	}
	fmt.Fprintln(w, ")")
	if l := importsLine(r, r.DepsHint); l != "" {
		fmt.Fprintln(w, Safe(l))
	}
	if sl := stateLines(r); len(sl) > 0 {
		fmt.Fprintf(w, "\n%sOn chain now%s %s(read-only queries to %s; nothing signed or sent)%s\n", p.bold, p.reset, p.dim, Safe(nodeOf(r)), p.reset)
		for _, x := range sl {
			fmt.Fprintf(w, "  %s\n", Safe(x))
		}
	}
	writeSim(w, r, p.bold, p.reset, false)
	fmt.Fprintf(w, "\n%sWhat to read first:%s %s\n", p.bold, p.reset, countLine(r))
	for _, f := range r.Findings {
		loc := Safe(f.File)
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", Safe(f.File), f.Line)
		}
		approx := ""
		if f.Approx {
			approx = " (approximate)"
		}
		fmt.Fprintf(w, "  %s %s%s%s  %s%s %s%s\n", p.level(f.Level), p.bold, Safe(f.Title), p.reset, p.dim, f.Rule, loc, p.reset+approx)
		fmt.Fprintf(w, "         %s\n", Safe(f.Detail))
	}
	fmt.Fprintf(w, "  %s%s%s\n", p.dim, disclaimer, p.reset)

	fmt.Fprintf(w, "\n%sFiles%s\n", p.bold, p.reset)
	for _, f := range r.Files {
		if f.Status == "same" {
			continue
		}
		t := ""
		if f.Test {
			t = " (test)"
		}
		fmt.Fprintf(w, "  %-8s %s%s  %s+%d%s %s-%d%s\n", f.Status, Safe(f.Name), t, p.green, f.Added, p.reset, p.red, f.Removed, p.reset)
	}
	if a+rm+ch == 0 {
		fmt.Fprintln(w, "  (the two versions have identical files)")
	}
	if summaryOnly {
		return
	}
	for _, f := range r.Files {
		if f.Diff == "" {
			continue
		}
		fmt.Fprintln(w)
		for _, line := range strings.Split(strings.TrimSuffix(f.Diff, "\n"), "\n") {
			line = Safe(line)
			switch {
			case strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---"):
				fmt.Fprintln(w, p.bold+line+p.reset)
			case strings.HasPrefix(line, "@@"):
				fmt.Fprintln(w, p.cyan+line+p.reset)
			case strings.HasPrefix(line, "+"):
				fmt.Fprintln(w, p.green+line+p.reset)
			case strings.HasPrefix(line, "-"):
				fmt.Fprintln(w, p.red+line+p.reset)
			default:
				fmt.Fprintln(w, line)
			}
		}
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return Safe(s)
}

// mdCell escapes text for a Markdown table cell or inline use.
func mdCell(s string) string {
	s = Safe(s)
	if len(s) > 400 {
		s = s[:397] + "..."
	}
	// Escape backslashes first, then anything Markdown or GitHub would act on:
	// tables, HTML, emphasis, links, @-mentions and #-references.
	r := strings.NewReplacer("\\", "\\\\", "|", "\\|", "<", "&lt;", ">", "&gt;", "`", "'", "\n", " ", "*", "\\*",
		"_", "\\_", "[", "\\[", "]", "\\]", "@", "&#64;", "#", "&#35;", "http", "h&#116;tp", "www.", "www&#46;", "WWW.", "WWW&#46;")
	return r.Replace(s)
}

// fence returns a code fence longer than any backtick run in s.
func fence(s string) string {
	longest, run := 0, 0
	for _, c := range s {
		if c == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	if longest < 3 {
		return "```"
	}
	return strings.Repeat("`", longest+1)
}

// Markdown writes a report suited to a pull request comment or an issue.
func Markdown(w io.Writer, r *Result, summaryOnly bool) {
	a, rm, ch, _ := fileSummary(r)
	fmt.Fprintf(w, "### %s: %s → %s\n\n", r.Tool, mdCell(label(r.Old)), mdCell(label(r.New)))
	if r.Old.Creator != "" || r.New.Creator != "" {
		fmt.Fprintf(w, "Deployed by: %s → %s\n\n", mdCell(orDash(r.Old.Creator)), mdCell(orDash(r.New.Creator)))
	}
	if c := checkedLine(r); c != "" {
		fmt.Fprintf(w, "%s\n\n", mdCell(c))
	}
	fmt.Fprintf(w, "%d → %d files: %d added, %d removed, %d changed. **What to read first:** %s.\n\n", r.Old.Files, r.New.Files, a, rm, ch, countLine(r))
	if len(r.Findings) > 0 {
		fmt.Fprintln(w, "| Level | Change | Where | Why it matters |")
		fmt.Fprintln(w, "|---|---|---|---|")
		for _, f := range r.Findings {
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			lvl := f.Level
			if f.Approx {
				lvl += " (approx.)"
			}
			fmt.Fprintf(w, "| %s | %s | %s %s | %s |\n", lvl, mdCell(f.Title), f.Rule, mdCell(loc), mdCell(f.Detail))
		}
	}
	fmt.Fprintln(w, "\n"+disclaimer)
	if l := importsLine(r, r.DepsHint); l != "" {
		fmt.Fprintln(w, "\n"+mdCell(l))
	}
	if sl := stateLines(r); len(sl) > 0 {
		fmt.Fprintf(w, "\n**On chain now** (read-only queries to %s; nothing signed or sent)\n\n", mdCell(nodeOf(r)))
		for _, x := range sl {
			fmt.Fprintf(w, "- %s\n", mdCell(x))
		}
	}
	writeSim(w, r, "", "", true)
	fmt.Fprintln(w, "\n| File | Status | + | − |\n|---|---|---|---|")
	for _, f := range r.Files {
		if f.Status == "same" {
			continue
		}
		name := mdCell(f.Name)
		if f.Test {
			name += " (test)"
		}
		fmt.Fprintf(w, "| %s | %s | %d | %d |\n", name, f.Status, f.Added, f.Removed)
	}
	if summaryOnly {
		return
	}
	for _, f := range r.Files {
		if f.Diff == "" {
			continue
		}
		body := Safe(f.Diff)
		fn := fence(body)
		fmt.Fprintf(w, "\n<details><summary>%s (+%d −%d)</summary>\n\n%sdiff\n%s%s\n</details>\n", mdCell(f.Name), f.Added, f.Removed, fn, body, fn)
	}
}

// JSON writes the result as indented JSON.
func JSON(w io.Writer, r *Result, summaryOnly bool) error {
	out := *r
	if summaryOnly {
		out.Files = make([]FileChange, len(r.Files))
		for i, f := range r.Files {
			f.Diff = ""
			out.Files[i] = f
		}
	}
	if out.Findings == nil {
		out.Findings = []analyze.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// crossCheck reads an on-chain version again from each other node and
// compares its files and the values plumb showed. Code that differs means at
// least one node is not telling the truth; values can also differ because
// the nodes are a few blocks apart, so those are a lesser finding.
func crossCheck(opt Options, p *source.Package, side *Side) []analyze.Finding {
	if len(opt.Check) == 0 || !p.Remote || p.Path == "" {
		return nil
	}
	ctx := opt.DepsCtx
	if ctx == nil {
		ctx = context.Background()
	}
	var out []analyze.Finding
	for _, c := range opt.Check {
		side.CheckedWith = append(side.CheckedWith, c.Remote)
		other, err := c.LoadRemote(ctx, p.Path)
		if err != nil {
			out = append(out, analyze.Finding{Severity: analyze.Medium, Level: "medium", Rule: "PL22",
				Title:  "Second node could not confirm the code: " + p.Path,
				Detail: fmt.Sprintf("%s could not be read from %s (%s), so the code shown is only what %s returned.", p.Path, c.Remote, firstLineOf(err.Error()), opt.Node)})
			continue
		}
		var diff []string
		for _, n := range sortedFileNames(p.Files, other.Files) {
			if p.Files[n] != other.Files[n] {
				diff = append(diff, n)
			}
		}
		if len(diff) > 0 {
			out = append(out, analyze.Finding{Severity: analyze.High, Level: "high", Rule: "PL22",
				Title:  "Nodes disagree about the code: " + p.Path,
				Detail: fmt.Sprintf("%s and %s returned different files for %s (%s). At least one of them is not telling the truth; do not rely on this review until you know which.", opt.Node, c.Remote, p.Path, strings.Join(clipNames(diff, 5), ", "))})
		}
		for _, v := range side.State {
			if v.Error != "" || v.Value == "" {
				continue
			}
			ov, err := c.ReadVar(ctx, p.Path, v.Name)
			if err != nil || ov == v.Value {
				continue
			}
			sev, lvl := analyze.Low, "low"
			if strings.HasPrefix(v.Why, "in charge") {
				sev, lvl = analyze.Medium, "medium"
			}
			out = append(out, analyze.Finding{Severity: sev, Level: lvl, Rule: "PL22",
				Title:  "Nodes give different values: " + p.Path + "." + v.Name,
				Detail: fmt.Sprintf("%s says %s and %s says %s. The nodes may be a few blocks apart; if they still differ when read again, one is not telling the truth.", opt.Node, clipValue(v.Value), c.Remote, clipValue(ov))})
		}
	}
	return out
}

func sortedFileNames(a, b map[string]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]string{a, b} {
		for n := range m {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

func clipNames(l []string, n int) []string {
	if len(l) > n {
		return append(l[:n:n], fmt.Sprintf("and %d more", len(l)-n))
	}
	return l
}

func clipValue(s string) string {
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}

// checkedLine says which other nodes were asked, and whether they agreed.
func checkedLine(r *Result) string {
	nodes := r.Old.CheckedWith
	if len(nodes) == 0 {
		nodes = r.New.CheckedWith
	}
	if len(nodes) == 0 {
		return ""
	}
	agree := "they agree on the code"
	for _, f := range r.Findings {
		if f.Rule == "PL22" && f.Severity >= analyze.Medium {
			agree = "see PL22 below"
		}
	}
	return "Also read from: " + strings.Join(nodes, ", ") + " (" + agree + ")"
}

// crossCheckDeps compares the imported packages read from the main node, and
// the nodes' latest heights, with each other node: the rules and the
// simulation rely on both.
func crossCheckDeps(opt Options) []analyze.Finding {
	if len(opt.Check) == 0 {
		return nil
	}
	ctx := opt.DepsCtx
	if ctx == nil {
		ctx = context.Background()
	}
	var out []analyze.Finding
	var deps []*source.Package
	if opt.Deps != nil {
		deps = opt.Deps.FromNode()
	}
	var mainH int64
	if opt.State != nil {
		mainH, _, _ = opt.State.Status(ctx)
	}
	for _, c := range opt.Check {
		var bad []string
		for _, p := range deps {
			other, err := c.LoadRemote(ctx, p.Path)
			if err != nil {
				bad = append(bad, p.Path+" (could not read)")
				continue
			}
			for _, n := range sortedFileNames(p.Files, other.Files) {
				if p.Files[n] != other.Files[n] {
					bad = append(bad, p.Path)
					break
				}
			}
		}
		if len(bad) > 0 {
			out = append(out, analyze.Finding{Severity: analyze.High, Level: "high", Rule: "PL22",
				Title:  "Nodes disagree about imported packages",
				Detail: fmt.Sprintf("%s and %s returned different code for packages this review relies on: %s. At least one node is not telling the truth.", opt.Node, c.Remote, strings.Join(clipNames(bad, 5), ", "))})
		}
		if mainH > 0 {
			if h, _, err := c.Status(ctx); err == nil && (h-mainH > 100 || mainH-h > 100) {
				out = append(out, analyze.Finding{Severity: analyze.Low, Level: "low", Rule: "PL22",
					Title:  "Nodes are far apart",
					Detail: fmt.Sprintf("%s is at height %d and %s at %d. Values read from them can differ for that reason alone.", opt.Node, mainH, c.Remote, h)})
			}
		}
	}
	return out
}
