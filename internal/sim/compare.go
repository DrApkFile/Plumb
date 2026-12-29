package sim

import (
	"fmt"
	"sort"
	"strings"

	"github.com/DrApkFile/plumb/internal/analyze"
)

// Compare lists where the two versions behaved differently on the same
// call, grouped per function and kind of difference.
func Compare(old, nw *Side, ov, nv *Version) []Diff {
	if old == nil || nw == nil || !old.Built || !nw.Built {
		return nil
	}
	type group struct {
		sev      analyze.Severity
		examples []string
	}
	groups := map[string]*group{}
	add := func(fn, kind string, sev analyze.Severity, example string) {
		first := strings.HasPrefix(example, "stranger") || strings.HasPrefix(example, "realm")
		k := fn + "|" + kind
		g := groups[k]
		if g == nil {
			g = &group{sev: sev}
			groups[k] = g
		}
		if sev > g.sev {
			g.sev = sev
		}
		switch {
		case first:
			g.examples = append([]string{example}, g.examples...)
		default:
			g.examples = append(g.examples, example)
		}
		if len(g.examples) > 3 {
			g.examples = g.examples[:3]
		}
	}
	keys := sortedKeys(nw.Outcomes)
	for _, k := range keys {
		n := nw.Outcomes[k]
		o, both := old.Outcomes[k]
		if !n.Ran {
			continue
		}
		who := describe(n.Call)
		fallback := false
		if !both {
			// A function only the new version has: what can a stranger do?
			if of, inOld := ov.Shape.Funcs[n.Call.Func]; inOld {
				nf := nv.Shape.Funcs[n.Call.Func]
				if nf == nil || of.Sig == nf.Sig {
					continue
				}
				// Its inputs changed: compare with the old version's typical
				// call from the same caller (the new input's value is made up).
				fk := fallbackKey(old, n.Call)
				if fk == "" {
					continue
				}
				o, both = old.Outcomes[fk], true
				fallback = true
				who += " (the old version takes other inputs; compared with its typical call)"
			} else {
				if n.OK && outsider(n.Call.Persona) && len(n.Call.Pre) == 0 && n.Call.Clock == nil {
					before, _ := ugnot(fmt.Sprintf("%dugnot", startCoins(nv)))
					after, ok := ugnot(n.RealmAfter)
					if ok && after < before {
						add(n.Call.Func, "new-pays", analyze.High, fmt.Sprintf("%s: the realm went from %d to %d ugnot", who, before, after))
					} else {
						add(n.Call.Func, "new-open", analyze.Medium, who+": it went through")
					}
				}
				continue
			}
		}
		if !o.Ran {
			continue
		}
		// Same argument-set name, but the function's inputs changed: the
		// arguments mean different things, so compare as for changed inputs.
		if of, nf := ov.Shape.Funcs[n.Call.Func], nv.Shape.Funcs[n.Call.Func]; !fallback && of != nil && nf != nil && of.Sig != nf.Sig {
			fallback = true
			who += " (its inputs changed; compared with the old call of the same name)"
		}
		switch {
		case !o.OK && n.OK:
			sev := analyze.Medium
			if outsider(n.Call.Persona) {
				sev = analyze.High
			}
			moved := ""
			if before, ok1 := ugnot(fmt.Sprintf("%dugnot", startCoins(nv)+n.Call.Send)); ok1 {
				if after, ok2 := ugnot(n.RealmAfter); ok2 && after != before {
					moved = fmt.Sprintf(", and the realm went from %d to %d ugnot", before, after)
				}
			}
			// The same function called again after it went through once: a
			// refusal turned into a quiet return reads the same here, so it
			// is a medium unless coins moved.
			if len(n.Call.Pre) > 0 && n.Call.Pre[len(n.Call.Pre)-1].Func == n.Call.Func && moved == "" && sev == analyze.High {
				sev = analyze.Medium
				moved = " (it may only return early now; check whether the second call changes anything)"
			}
			add(n.Call.Func, "now-allows", sev, fmt.Sprintf("%s: refused before (%s), goes through now%s", who, clip(o.Error, 80), moved))
		case fallback && o.OK && n.OK && outsider(n.Call.Persona):
			// The inputs differ, so amounts are compared only for what an
			// outsider takes out of the realm.
			oa, ok1 := ugnot(o.RealmAfter)
			na, ok2 := ugnot(n.RealmAfter)
			if ok1 && ok2 && na < oa {
				add(n.Call.Func, "pays-differently", analyze.High, fmt.Sprintf("%s: the realm kept %s before and %s now", who, orNone(o.RealmAfter), orNone(n.RealmAfter)))
			}
		case fallback:
			// The inputs differ, so only a caller let in now is comparable.
		case o.OK && !n.OK:
			sev := analyze.Low
			if !outsider(n.Call.Persona) {
				sev = analyze.Medium
			}
			add(n.Call.Func, "now-refuses", sev, fmt.Sprintf("%s: went through before, refused now (%s)", who, clip(n.Error, 80)))
		case o.OK && n.OK && o.RealmAfter != n.RealmAfter:
			oa, ok1 := ugnot(o.RealmAfter)
			na, ok2 := ugnot(n.RealmAfter)
			sev := analyze.Medium
			if ok1 && ok2 && na < oa {
				sev = analyze.High
			}
			add(n.Call.Func, "pays-differently", sev, fmt.Sprintf("%s: the realm kept %s before and %s now", who, orNone(o.RealmAfter), orNone(n.RealmAfter)))
		case o.OK && n.OK && o.CallerAfter != n.CallerAfter:
			add(n.Call.Func, "pays-differently", analyze.Medium, fmt.Sprintf("%s: the caller ended with %s before and %s now", who, orNone(o.CallerAfter), orNone(n.CallerAfter)))
		case o.OK && n.OK && o.Returns != n.Returns:
			add(n.Call.Func, "returns-differently", analyze.Low, fmt.Sprintf("%s: returned %s before and %s now", who, orNone(o.Returns), orNone(n.Returns)))
		}
	}
	var out []Diff
	for _, k := range sortedKeys(groups) {
		g := groups[k]
		fn, kind, _ := strings.Cut(k, "|")
		d := Diff{Severity: g.sev, Func: fn, Kind: kind}
		ex := strings.Join(g.examples, "; ")
		switch kind {
		case "now-allows":
			d.Title = "Lets in a caller it refused before: " + fn
			d.Detail = "In the simulation, " + ex + ". Check that this caller should be allowed."
		case "now-refuses":
			d.Title = "Refuses a call it allowed before: " + fn
			d.Detail = "In the simulation, " + ex + "."
		case "pays-differently":
			d.Title = "Moves a different amount: " + fn
			d.Detail = "In the simulation, " + ex + ". Check the amounts."
		case "new-pays":
			d.Title = "New function pays a caller with no role: " + fn
			d.Detail = "In the simulation, " + ex + "."
		case "returns-differently":
			d.Title = "Returns something different: " + fn
			d.Detail = "In the simulation, " + ex + "."
		case "new-open":
			d.Title = "New function anyone can call: " + fn
			d.Detail = "In the simulation, " + ex + ". Check what it changes."
		}
		out = append(out, d)
	}
	// Calls that ran in one version but could not be read in the other (a
	// result too large, a run that hit its limit): never compared, so say so,
	// or a hostile realm could hide its accepted path behind a flood of output.
	var lost []string
	reasons := map[string]bool{}
	for _, k := range sortedKeys(nw.Outcomes) {
		n, o := nw.Outcomes[k], old.Outcomes[k]
		if o == nil || n.Ran == o.Ran {
			continue
		}
		bad := n
		if n.Ran {
			bad = o
		}
		lost = append(lost, describe(bad.Call))
		if bad.Error != "" {
			reasons[clip(bad.Error, 60)] = true
		}
	}
	if len(lost) > 0 {
		var rs []string
		for r := range reasons {
			rs = append(rs, r)
		}
		sort.Strings(rs)
		d := Diff{Severity: analyze.Medium, Func: "", Kind: "not-compared",
			Title:  fmt.Sprintf("%d simulated calls ran in one version only", len(lost)),
			Detail: fmt.Sprintf("These calls produced a result in one version and none in the other, so they were not compared: %s.", strings.Join(clipList(lost, 3), "; "))}
		if len(rs) > 0 {
			d.Detail += " Reason: " + strings.Join(clipList(rs, 2), "; ") + "."
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

func startCoins(v *Version) int64 {
	if v.Coins < DefaultCoins {
		return DefaultCoins
	}
	return v.Coins
}

func outsider(p Persona) bool { return p.Name == "stranger" || p.Name == "realm" }

func describe(c Call) string {
	s := c.Persona.Name
	if c.ArgSet != "none" && c.ArgSet != "" {
		s += " with " + c.ArgSet + " arguments (" + clip(strings.Join(c.Args, ", "), 80) + ")"
	}
	if len(c.Pre) > 0 {
		var steps []string
		for _, p := range c.Pre {
			steps = append(steps, p.Persona.Name+" called "+p.Func)
		}
		s += " right after " + strings.Join(steps, ", then ")
	}
	if c.Clock != nil {
		s += " at " + c.Clock.Label
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "nothing"
	}
	return s
}

// Table says, per function and persona, whether any call went through in
// each version: who can call what.
func Table(r *Result) (funcs []string, rows map[string]map[string][2]string) {
	rows = map[string]map[string][2]string{}
	mark := func(side *Side, i int) {
		if side == nil {
			return
		}
		for _, o := range side.Outcomes {
			if len(o.Call.Pre) > 0 {
				continue // the table is for calls on a fresh realm
			}
			f := o.Call.Func
			if rows[f] == nil {
				rows[f] = map[string][2]string{}
			}
			cell := rows[f][o.Call.Persona.Name]
			v := cell[i]
			switch {
			case o.OK:
				v = "yes"
			case o.Ran && v != "yes":
				v = "no"
			case !o.Ran && v == "":
				v = "?"
			}
			cell[i] = v
			rows[f][o.Call.Persona.Name] = cell
		}
	}
	mark(r.Old, 0)
	mark(r.New, 1)
	funcs = sortedKeys(rows)
	return
}
