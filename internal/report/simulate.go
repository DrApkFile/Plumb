package report

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/DrApkFile/plumb/internal/analyze"
	"github.com/DrApkFile/plumb/internal/sim"
	"github.com/DrApkFile/plumb/internal/source"
)

// SimSection is the simulation's part of a report.
type SimSection struct {
	Ran      bool     `json:"ran"`
	Error    string   `json:"error,omitempty"`
	Calls    int      `json:"calls"`
	Seqs     int      `json:"calls_after_another,omitempty"`
	Chains   int      `json:"calls_after_two_or_more,omitempty"`
	Clocked  int      `json:"calls_at_other_times,omitempty"`
	Clocks   []string `json:"clocks,omitempty"`
	Reshaped []string `json:"inputs_changed,omitempty"`
	NotComp  []string `json:"not_compared,omitempty"`
	Personas []string `json:"callers"`
	Old      *SimSide `json:"old,omitempty"`
	New      *SimSide `json:"new,omitempty"`
	Table    []SimRow `json:"who_can_call_what,omitempty"`
}

// SimSide summarises one version's run.
type SimSide struct {
	Built     bool     `json:"built"`
	BuildErr  string   `json:"build_error,omitempty"`
	Copied    []string `json:"state_copied,omitempty"`
	NotCopied []string `json:"state_not_copied,omitempty"`
	Skipped   []string `json:"not_run,omitempty"`
	Ran       int      `json:"calls_run"`
	StateFrom string   `json:"state_from,omitempty"`
	StateNote string   `json:"state_note,omitempty"`
	Coins     int64    `json:"realm_coins_in_run"`
}

// SimRow: for one function, which callers got through in each version.
type SimRow struct {
	Func  string            `json:"func"`
	Cells map[string]string `json:"callers"` // persona -> "old/new", e.g. "no/yes"
}

// MaxSimDeps caps how many packages the simulation writes into its folder,
// and MaxSimDepBytes how much they may hold together.
const (
	MaxSimDeps     = 150
	MaxSimDepBytes = 64 << 20
)

var balanceRe = regexp.MustCompile(`^([0-9]{1,30})ugnot$`)

// Simulate runs both versions in a local GnoVM (sim package) and adds what
// it finds to the report as PL21 findings and a SIMULATION section.
func Simulate(ctx context.Context, r *Result, oldP, newP *source.Package, deps *source.Deps, cfg sim.Config) {
	sec := &SimSection{}
	r.Sim = sec
	trees := localTrees(oldP, analyze.Extract(pathOf(oldP, newP), oldP.Files, ""), newP, analyze.Extract(pathOf(newP, oldP), newP.Files, ""))
	mk := func(label string, p *source.Package, side Side) (*sim.Version, error) {
		path := side.Path
		if path == "" {
			path = pathOf(p, p)
		}
		if path == "" || !strings.Contains(path, "/r/") {
			return nil, fmt.Errorf("the %s version has no realm path (a gnomod.toml with module = \"gno.land/r/...\" is needed)", label)
		}
		v := &sim.Version{Label: label, Path: path, Files: p.Files, State: map[string]string{}, Coins: -1}
		v.Shape = analyze.Extract(path, p.Files, source.GnoVersion(modOf(p)))
		for _, s := range side.State {
			if _, isVar := v.Shape.Vars[s.Name]; isVar && s.Error == "" {
				v.State[s.Name] = s.Value
			}
		}
		if m := balanceRe.FindStringSubmatch(side.Balance); m != nil {
			c, _ := strconv.ParseInt(m[1], 10, 64)
			if c > sim.DefaultCoins {
				v.Coins = c
			}
		}
		v.Deps = map[string]map[string]string{}
		var tr []string
		if !p.Remote {
			tr = trees
		}
		total := 0
		todo := sortedImports(v.Shape)
		for len(todo) > 0 && len(v.Deps) < MaxSimDeps {
			ip := todo[0]
			todo = todo[1:]
			if source.IsStdlib(ip) || v.Deps[ip] != nil || ip == path {
				continue
			}
			if deps == nil {
				break
			}
			dp, err := deps.Load(ctx, ip, tr)
			if err != nil {
				continue // reported as missing before the run
			}
			for _, f := range dp.Files {
				total += len(f)
			}
			if total > MaxSimDepBytes {
				return nil, fmt.Errorf("the %s version's imports hold more than %d bytes; plumb stops there", label, MaxSimDepBytes)
			}
			v.Deps[ip] = dp.Files
			todo = append(todo, sortedImports(analyze.Extract(ip, dp.Files, ""))...)
		}
		return v, nil
	}
	ov, err := mk("old", oldP, r.Old)
	if err == nil {
		var nv *sim.Version
		nv, err = mk("new", newP, r.New)
		if err == nil && len(nv.State) == 0 && len(ov.State) > 0 {
			// A new version that is not deployed runs with the old realm's
			// values, for variables it declares under the same name: as if
			// it took over today's state.
			// A value the new version sets in its own init is what a fresh
			// deployment would hold, so it is not overwritten.
			setByInit := map[string]bool{}
			for _, f := range nv.Shape.Inits() {
				for k := range f.Assigns {
					setByInit[k] = true
				}
			}
			for n, val := range ov.State {
				if _, ok := nv.Shape.Vars[n]; ok && !setByInit[n] {
					nv.State[n] = val
				}
			}
			nv.StateFrom = "the old realm"
		}
		if err == nil {
			var res *sim.Result
			res, err = sim.Run(ctx, cfg, ov, nv)
			if err == nil {
				fill(sec, res)
				for _, d := range res.Diffs {
					r.Findings = append(r.Findings, analyze.Finding{Severity: d.Severity, Level: d.Severity.String(), Rule: "PL21", Func: d.Func, Title: d.Title, Detail: d.Detail})
				}
				// A side that built but whose run was cut short (its time
				// limit): part of the calls were never compared.
				for _, sd := range []*sim.Side{res.Old, res.New} {
					if sd != nil && sd.Built && sd.BuildErr != "" {
						r.Findings = append(r.Findings, analyze.Finding{Severity: analyze.Medium, Level: "medium", Rule: "PL21",
							Title: "Simulation stopped early", Detail: "Part of the simulation did not finish (" + firstLineOf(sd.BuildErr) + "), so some calls were never compared. Lower -sim-calls or raise -timeout."})
						break
					}
				}
				analyze.Sort(r.Findings)
				r.Counts = map[string]int{}
				for _, f := range r.Findings {
					r.Counts[f.Level]++
				}
			}
		}
	}
	if err == nil && sec.Ran && (!sec.Old.Built || !sec.New.Built) {
		err = fmt.Errorf("a version could not be built for the simulation")
	}
	if err != nil {
		if sec.Error == "" {
			sec.Error = err.Error()
		}
		// Asked for and not done: say so where -fail-on sees it.
		r.Findings = append(r.Findings, analyze.Finding{Severity: analyze.Medium, Level: "medium", Rule: "PL21",
			Title: "Simulation did not run", Detail: "The simulation was asked for but did not run: " + firstLineOf(sec.Error) + " Nothing was learned from running the code."})
		analyze.Sort(r.Findings)
		r.Counts = map[string]int{}
		for _, f := range r.Findings {
			r.Counts[f.Level]++
		}
	}
}

func fill(sec *SimSection, res *sim.Result) {
	sec.Ran = true
	sec.Calls = res.Calls
	sec.Seqs = res.Sequences
	sec.Chains = res.Chains
	sec.Clocked = res.Clocked
	for _, c := range res.Clocks {
		sec.Clocks = append(sec.Clocks, c.Label)
	}
	sec.Reshaped, sec.NotComp = res.Reshaped, res.NotCompared
	for _, p := range res.Personas {
		sec.Personas = append(sec.Personas, p.Name+": "+p.Detail)
	}
	side := func(s *sim.Side) *SimSide {
		if s == nil {
			return nil
		}
		ss := &SimSide{Built: s.Built, BuildErr: s.BuildErr, Copied: s.Copied, NotCopied: s.NotCopied, Skipped: s.Skipped, StateFrom: s.StateFrom, StateNote: s.StateNote, Coins: s.Coins}
		for _, o := range s.Outcomes {
			if o.Ran {
				ss.Ran++
			}
		}
		return ss
	}
	sec.Old, sec.New = side(res.Old), side(res.New)
	funcs, rows := sim.Table(res)
	for _, f := range funcs {
		row := SimRow{Func: f, Cells: map[string]string{}}
		for p, c := range rows[f] {
			row.Cells[p] = orDash(c[0]) + "/" + orDash(c[1])
		}
		sec.Table = append(sec.Table, row)
	}
}

// simLines renders the section as plain lines.
func simLines(sec *SimSection) []string {
	if sec == nil {
		return nil
	}
	if sec.Error != "" {
		return []string{"Simulation not run: " + sec.Error}
	}
	var l []string
	var notes []string
	if sec.Seqs > 0 {
		n := fmt.Sprintf("%d right after other calls", sec.Seqs)
		if sec.Chains > 0 {
			n += fmt.Sprintf(" (%d after two or more)", sec.Chains)
		}
		notes = append(notes, n)
	}
	if sec.Clocked > 0 {
		notes = append(notes, fmt.Sprintf("%d at other times and block heights", sec.Clocked))
	}
	seqNote := ""
	if len(notes) > 0 {
		seqNote = " (" + strings.Join(notes, "; ") + ")"
	}
	l = append(l, fmt.Sprintf("%d generated calls per version%s, run with gno test in a throwaway folder; nothing signed or sent.", sec.Calls/2, seqNote))
	if len(sec.Clocks) > 0 {
		l = append(l, "Times tried: gno test's own clock, "+strings.Join(sec.Clocks, ", ")+".")
	}
	if len(sec.Reshaped) > 0 {
		l = append(l, "Inputs changed, compared with the old version's typical call: "+strings.Join(sec.Reshaped, ", ")+".")
	}
	if len(sec.NotComp) > 0 {
		l = append(l, "Inputs changed and not compared call by call: "+strings.Join(sec.NotComp, ", ")+".")
	}
	for _, s := range []struct {
		tag  string
		side *SimSide
	}{{"old", sec.Old}, {"new", sec.New}} {
		if s.side == nil {
			continue
		}
		if !s.side.Built {
			l = append(l, s.tag+": could not run: "+s.side.BuildErr)
			continue
		}
		line := fmt.Sprintf("%s: %d calls ran", s.tag, s.side.Ran)
		line += fmt.Sprintf("; the realm held %d ugnot at the start", s.side.Coins)
		if len(s.side.Copied) > 0 {
			from := "the chain"
			if s.side.StateFrom != "" {
				from = s.side.StateFrom + " on chain"
			}
			line += "; values copied from " + from + ": " + strings.Join(s.side.Copied, ", ")
		}
		if s.side.StateNote != "" {
			line += "; " + s.side.StateNote
		}
		if len(s.side.NotCopied) > 0 {
			line += "; not copied (not a simple value): " + strings.Join(s.side.NotCopied, ", ")
		}
		if len(s.side.Skipped) > 0 {
			line += "; not run: " + strings.Join(s.side.Skipped, ", ")
		}
		l = append(l, line)
	}
	if len(sec.Table) > 0 {
		l = append(l, "Who got through on a fresh realm (old/new; yes = at least one call went through):")
		for _, row := range sec.Table {
			var cells []string
			for _, p := range sortedCells(row.Cells) {
				cells = append(cells, p+" "+row.Cells[p])
			}
			l = append(l, "  "+row.Func+": "+strings.Join(cells, ", "))
		}
	}
	return l
}

func sortedCells(m map[string]string) []string {
	order := map[string]int{"deployer": 0, "stranger": 8, "realm": 9}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	rank := func(k string) int {
		if v, ok := order[k]; ok {
			return v
		}
		return 5
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && (rank(keys[j]) < rank(keys[j-1]) || rank(keys[j]) == rank(keys[j-1]) && keys[j] < keys[j-1]); j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

func writeSim(w io.Writer, r *Result, bold, reset string, md bool) {
	ls := simLines(r.Sim)
	if len(ls) == 0 {
		return
	}
	if md {
		fmt.Fprint(w, "\n**Simulation** (local GnoVM)\n\n")
		for _, x := range ls {
			fmt.Fprintf(w, "- %s\n", mdCell(x))
		}
		return
	}
	fmt.Fprintf(w, "\n%sSimulation%s (local GnoVM)\n", bold, reset)
	for _, x := range ls {
		fmt.Fprintf(w, "  %s\n", Safe(x))
	}
}
