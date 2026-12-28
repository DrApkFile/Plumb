// Package report builds the comparison of two package versions and renders
// it as plain text, Markdown or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/DrApkFile/tofauti/internal/analyze"
	"github.com/DrApkFile/tofauti/internal/diff"
	"github.com/DrApkFile/tofauti/internal/source"
)

// Side describes one of the two versions.
type Side struct {
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	Remote  bool   `json:"remote"`
	Files   int    `json:"files"`
	Creator string `json:"creator,omitempty"` // deployer, from the chain's gnomod.toml
}

// FileChange is one file's change.
type FileChange struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // added, removed, changed, same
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
}

// Options control what goes into a Result.
type Options struct {
	Context      int
	IncludeTests bool // put diffs of test files in the output too
	Tool         string
	Version      string
}

// hiddenRe finds characters that change how source text looks without
// showing themselves: bidirectional controls ("Trojan Source") and zero-width
// characters.
var hiddenRe = regexp.MustCompile("[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\ufeff]")

// Build compares two loaded packages.
func Build(oldP, newP *source.Package, opt Options) *Result {
	r := &Result{
		Tool:    opt.Tool,
		Version: opt.Version,
		Old:     Side{Name: oldP.Name, Path: oldP.Path, Remote: oldP.Remote, Files: len(oldP.Files), Creator: source.Creator(modOf(oldP))},
		New:     Side{Name: newP.Name, Path: newP.Path, Remote: newP.Remote, Files: len(newP.Files), Creator: source.Creator(modOf(newP))},
		Counts:  map[string]int{},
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
			if !fc.Test || opt.IncludeTests {
				oldName, newName := "a/"+n, "b/"+n
				if !inOld {
					oldName = "/dev/null"
				}
				if !inNew {
					newName = "/dev/null"
				}
				fc.Diff = diff.Unified(oldName, newName, o, nw, opt.Context)
			}
		}
		r.Files = append(r.Files, fc)
	}

	oldS := analyze.Extract(pathOf(oldP, newP), oldP.Files, source.GnoVersion(modOf(oldP)))
	newS := analyze.Extract(pathOf(newP, oldP), newP.Files, source.GnoVersion(modOf(newP)))
	r.Findings = analyze.Compare(oldS, newS)

	// A new version published by a different address than the old one.
	if r.Old.Creator != "" && r.New.Creator != "" && r.Old.Creator != r.New.Creator {
		r.Findings = append([]analyze.Finding{{
			Severity: analyze.Medium, Level: "medium", Rule: "TF15", File: "gnomod.toml",
			Title:  "Published by a different address",
			Detail: fmt.Sprintf("The old version was deployed by %s and the new one by %s. Check that the new deployer is really the same team.", r.Old.Creator, r.New.Creator),
		}}, r.Findings...)
	}

	// Hidden characters in the new version's files (new or changed only).
	for _, fc := range r.Files {
		if fc.Status != "added" && fc.Status != "changed" {
			continue
		}
		body := newP.Files[fc.Name]
		if loc := hiddenRe.FindStringIndex(body); loc != nil && !hiddenRe.MatchString(oldP.Files[fc.Name]) {
			r.Findings = append([]analyze.Finding{{
				Severity: analyze.High, Level: "high", Rule: "TF14", File: fc.Name,
				Line:   1 + strings.Count(body[:loc[0]], "\n"),
				Title:  "Hidden characters in source",
				Detail: "This file has invisible or text-direction characters, which can make code read differently from how it runs. Look at the raw bytes.",
			}}, r.Findings...)
		}
	}
	for _, f := range r.Findings {
		r.Counts[f.Level]++
	}
	return r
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
	return r.Findings[0].Severity, true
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
		case "changed":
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

func countLine(r *Result) string {
	if len(r.Findings) == 0 {
		return "no risky changes found"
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
		return s.Name + " (on chain)"
	}
	if s.Path == "" || s.Path == s.Name {
		return s.Name + " (local)"
	}
	return s.Name + " (" + s.Path + ")"
}

// Text writes the human report.
func Text(w io.Writer, r *Result, color, summaryOnly bool) {
	p := colors(color)
	a, rm, ch, tests := fileSummary(r)
	fmt.Fprintf(w, "%sComparing%s %s\n       %s→%s %s\n", p.bold, p.reset, Safe(label(r.Old)), p.dim, p.reset, Safe(label(r.New)))
	if r.Old.Creator != "" || r.New.Creator != "" {
		fmt.Fprintf(w, "Deployed by: %s → %s\n", orDash(r.Old.Creator), orDash(r.New.Creator))
	}
	fmt.Fprintf(w, "Files: %d → %d (%d added, %d removed, %d changed", r.Old.Files, r.New.Files, a, rm, ch)
	if tests > 0 {
		fmt.Fprintf(w, "; %s", plural(tests, "test file"))
	}
	fmt.Fprintln(w, ")")
	fmt.Fprintf(w, "\n%sWhat to read first:%s %s\n", p.bold, p.reset, countLine(r))
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		approx := ""
		if f.Approx {
			approx = " (approximate)"
		}
		fmt.Fprintf(w, "  %s %s%s%s  %s%s %s%s\n", p.level(f.Level), p.bold, Safe(f.Title), p.reset, p.dim, f.Rule, loc, p.reset+approx)
		fmt.Fprintf(w, "         %s\n", Safe(f.Detail))
	}
	if len(r.Findings) > 0 {
		fmt.Fprintf(w, "  %sEach line is a place to read, not a verdict. A clean result does not mean the new version is safe.%s\n", p.dim, p.reset)
	}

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
	r := strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;", "`", "'", "\n", " ", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]")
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
		fmt.Fprintln(w, "\nEach row is a place to read, not a verdict. A clean result does not mean the new version is safe.")
	}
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
