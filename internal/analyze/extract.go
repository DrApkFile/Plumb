// Package analyze reads the shape of a Gno package (its callable functions,
// guards, imports, constants, hard-coded addresses and money movements) and
// compares two versions of it, returning the changes a reviewer should read
// first.
//
// It is a reading aid, not an auditor: every finding is a place to read, and
// a clean result does not mean the new version is safe.
package analyze

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Guard is a statement that refuses some calls: an assert-style call, or an
// `if` whose body panics or returns an error.
type Guard struct {
	Text     string   // normalised: "if <cond>" or "call <name>"
	Words    string   // sorted identifiers of the condition, to pair a changed guard with its old form
	Identity bool     // about who is calling (caller, owner, admin, permissions, ...)
	Idents   []string // raw identifiers in the condition (to learn which variables hold authority)
	Ext      bool     // found in an imported package, not in this one
	Pkg      string   // for a call into an imported package: its path
	// Ordered: names compared with < > <= >= in the condition (limits);
	// Switch: a name checked on its own (if paused, if !cfg.open).
	Ordered []string
	Switch  string
	// Strong: the check reads the caller itself (cur.Previous(), a local or
	// helper that holds it, a strongly named check call), not only a word
	// like "permission" in its error.
	Strong bool
}

// CallArg is a plain name passed to a local helper.
type CallArg struct {
	Callee string
	Pos    int
	Name   string
}

// Func is one function or method.
type Func struct {
	Key      string // "Name", "Type.Name", or "init@file.gno" for init functions
	Name     string
	Recv     string
	Exported bool // name exported and, for a method, its type exported too
	Crossing bool // first parameter is `realm` (or old-style crossing())
	Sig      string
	File     string
	Line     int

	// CallerCalls: calls into imported packages that are given the caller
	// (acl.Gate(caller)); when the package is not read, such a call may be the check.
	CallerCalls []string
	// Pred: for a function that returns one bool, its returned condition(s)
	// (isOwner -> "a == owner"), so a check that calls it changes when it does.
	Pred string
	// Times: Unix times written in the body as time.Date(...) or as large
	// numbers; CmpLits: string and number literals compared anywhere.
	Times   []int64
	CmpLits []string
	// PayParams: parameters of this function used as the amount it pays.
	PayParams []string
	Params    []string
	RetBool   bool // returns exactly one bool
	// BodyNorm: the body without comments or layout, parameters by position,
	// so two versions compare equal only when the code does the same thing.
	BodyNorm string
	// LocalAlias: locals that hold a package value or a pointer to it
	// (p := cfg, p := &owner): a write through the local writes the value.
	LocalAlias map[string]string
	// DerefCalls: helpers whose result is written through (*ownerRef() = x);
	// RetAddrs: package values a helper returns the address of (return &owner).
	DerefCalls []string
	RetAddrs   []string
	// CallArgs: plain names passed to local helpers, by position, and
	// ParamWrites: positions of parameters this function writes into
	// (set[a] = true), so enroll(stewards, a) writes stewards.
	CallArgs    []CallArg
	ParamWrites []int
	// MathIdents: names used in + - * / % arithmetic.
	MathIdents  map[string]bool
	PtrTaken    []string
	preds       []string
	Calls       map[string]bool   // called names: "SendCoins" and "banker.SendCoins" (and coin method values)
	Bare        map[string]bool   // plain calls f(...) to a name that is not an import
	Recv1       map[string]bool   // method calls x.M(...) where x is a local name or a call, not an import
	RecvCalls   map[string]bool   // "x.M" for method calls on a plain name x (to follow package variables into imports)
	PkgCalls    map[string]string // "alias.Name" -> import path, for calls into imported packages
	Idents      map[string]bool   // identifiers used in the body
	Addrs       map[string]bool   // address literals in the body
	Assigns     map[string]bool   // root names written to (x = .., x.f = .., x[k]++, x.Set(..))
	SetVals     map[string]string // simple `name = value` assignments, value normalised
	Guards      []Guard
	CoinSites   int    // places in the body that send, issue or remove coins
	ResultTypes string // result types as written (pointer results only)
	Origin      bool   // calls OriginCaller
	Previous    bool   // calls Previous / PreviousRealm
	Callback    bool   // takes a func-typed or interface-typed parameter
	ReturnRef   bool   // returns a pointer or map
	Approx      bool   // read by the fallback scanner, not the parser

	Builds      map[string]bool // types built with a composite literal (T{...}, &T{...})
	RecvWrites  []string        // writes through the receiver or a local that holds it
	RetMethods  map[string]bool // methods returned as values (return x.M)
	DenomIdents map[string]bool // names used as a coin's denomination
	LoopNums    map[string]int  // numbers in loop bounds
	OpSeqs      map[string]int  // per statement: its target and operators in order
	RecvVar     string          // receiver parameter name of a method
	RecvPtr     bool            // pointer receiver
	PayTo       map[string]bool // root names of where coins or tokens are sent
	Nums        map[string]int  // number literals outside checks and messages
	Denoms      map[string]int  // coin denomination literals ("ugnot", "ibc/..")
	Ops         map[string]int  // arithmetic and comparison operators outside checks
}

// Value is a package-level constant or variable.
type Value struct {
	Name     string
	Text     string // the initialiser as written, whitespace collapsed
	Type     string
	Exported bool
	Ref      bool // pointer, slice or map type
	File     string
	Line     int
}

// Loc is a place in a file.
type Loc struct {
	File       string
	Line       int
	RenderOnly bool // the literal only appears inside Render (display text)
}

// Shape is the shape of one package version.
type Shape struct {
	Path       string
	IsRealm    bool
	GnoVersion string
	Funcs      map[string]*Func
	Imports    map[string]Loc
	Consts     map[string]*Value
	Vars       map[string]*Value
	Addrs      map[string]Loc
	// Unparsed lists files the Go parser could not read (for example newer
	// Gno syntax); their functions come from a simpler line scanner.
	Unparsed []string

	names map[string][]*Func // bare name -> functions, sorted by key

	// memo caches results of walks over the call graph (keyed by function and
	// question), since the same helpers are asked about many times.
	memoGuards map[*Func][]Guard
	memoReach  map[reachKey][2]string
	memoOrigin map[*Func]bool

	// charge: package variables and constants that decide who is in charge or
	// where money goes, learned from their names and from how they are used.
	charge map[string]string
	// settings: package variables and constants that act as a limit, a fee
	// or a switch, learned from how the code uses them: compared with a
	// value in a check (amount > maxPerDay), checked on their own as a
	// switch (if paused), or used in a function that moves funds.
	settings map[string]string
	// Types: named types declared in the package and what they are built on
	// (type ID uint64), so the simulator can pass values of them.
	Types map[string]string

	// Ext holds imported packages that were read too (path -> shape), so
	// checks and payments can be followed into them. Nil when not loaded.
	Ext map[string]*Shape
	// Aliases maps import aliases to paths, across files.
	Aliases map[string]string
	// FuncVars: package-level variables that hold a function literal
	// (var isAdmin = func(a address) bool {...}).
	FuncVars map[string]*Func
	sens     map[string]string
	// handedOut: types whose values other code can reach (exported pointer
	// results or variables).
	handedOut map[string]bool
	stored    map[string]bool
	// renames: old name -> new name for variables renamed between versions
	// (set on the new version's shape during Compare).
	renames map[string]string
	// callerFuncs: package functions that return the caller.
	callerFuncs map[string]bool
	// callerParams: per package function, the parameters that some call
	// site in this package gives the caller (gate(who), who := caller).
	callerParams map[string]map[string]bool
	// denomVars: package variables used as a coin's denomination.
	denomVars map[string]bool
	// payReach: functions reached from an entry function that pays.
	payReach map[*Func]bool
}

type reachKey struct {
	f    *Func
	what string
}

// byName indexes functions and methods by bare name (built once).
func (s *Shape) byName() map[string][]*Func {
	if s.names != nil {
		return s.names
	}
	s.names = map[string][]*Func{}
	for _, k := range sortedKeys(s.Funcs) {
		f := s.Funcs[k]
		s.names[f.Name] = append(s.names[f.Name], f)
	}
	return s.names
}

// Inits returns the package's init functions, in file order.
func (s *Shape) Inits() []*Func {
	var out []*Func
	for _, k := range sortedKeys(s.Funcs) {
		if s.Funcs[k].Name == "init" && s.Funcs[k].Recv == "" {
			out = append(out, s.Funcs[k])
		}
	}
	return out
}

// IsTestFile reports whether a file is a test or filetest, which never ship
// in the deployed package logic.
func IsTestFile(name string) bool {
	return strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno")
}

// AddrRe matches a gno.land bech32 address (g1 + 38 data characters).
var AddrRe = regexp.MustCompile(`\bg1[02-9ac-hj-np-z]{38}\b`)

var (
	// CheckCallRe: calls that guard a function (assert/require/only helpers,
	// permission wrappers, authz helpers).
	CheckCallRe = regexp.MustCompile(`(?i)^(assert\w*|only\w+|require\w*|check(owner|admin|auth|caller|role|access|permission|member)\w*|isusercall|isorigincall|withpermission|haspermission|checkpermission|doby\w+|doas\w+|authorize\w*|mustbe\w+)$`)

	// identityRe: words that mark a condition as being about who is calling.
	identityRe = regexp.MustCompile(`(?i)^(caller|sender|signer|owner|owners|admin|admins|authority|operator|guardian|governor|council|member|members|minter|whitelist|allowlist|previous|previousrealm|origincaller|currentrealm|isuser|isusercall|isorigincall|author|creator|poster)$|owner|admin|perm|role|caller|authori`)

	// refusalRe: an error or message that says the caller is not allowed.
	refusalRe = regexp.MustCompile(`(?i)(unauthori|forbidden|notallowed|not allowed|permission|onlyowner|only the|access denied|notowner|not owner|notadmin)`)

	// mutatorRe: method names that usually change the receiver.
	mutatorRe = regexp.MustCompile(`^(Set|Remove|Delete|Append|Push|Pop|Insert|Put|Clear|Add|Inc|Dec|Store|Update|Replace)\w*$`)

	coinNames = map[string]bool{"SendCoins": true, "IssueCoin": true, "RemoveCoin": true}

	// qualRe strips the package names that moved around in Gno's standard
	// library (std -> chain, runtime, banker, unsafe), so a move is not a change.
	qualRe = regexp.MustCompile(`\b(std|chain|runtime|banker|unsafe)\.`)

	errPassRe   = regexp.MustCompile(`^\(?\s*err\w*\s*!=\s*nil\s*\)?$`)
	errReturnRe = regexp.MustCompile(`return\s+(Err|err[A-Z]|errors\.|ufmt\.Errorf|fmt\.Errorf)`)
)

// normCode normalises code text for comparing guards and values.
// crossCallRe: the old call form cross(F)(args), written today F(cross, args).
var crossCallRe = regexp.MustCompile(`\bcross\(([\w.]+)\)\(`)

func normCode(s string) string {
	s = crossCallRe.ReplaceAllString(s, "$1(cross, ")
	s = strings.ReplaceAll(s, "(cross, )", "(cross)")
	s = crossArgRe.ReplaceAllString(s, "cross") // susers.Register(cross(cur), ..) reads as (cross, ..)
	s = strings.ReplaceAll(s, "std.Address(", "address(")
	s = qualRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "cur.Previous()", "PreviousRealm()")
	return strings.Join(strings.Fields(s), " ")
}

var crossArgRe = regexp.MustCompile(`\bcross\((?:cur|rlm|r|realm|_)\)`)

var goWords = map[string]bool{"nil": true, "true": true, "false": true, "len": true, "string": true, "int": true,
	"int64": true, "uint64": true, "address": true, "err": true, "ok": true}

// Extract reads the non-test .gno files of a package.
func Extract(pkgPath string, files map[string]string, gnoVersion string) *Shape {
	sh := &Shape{
		Path:       pkgPath,
		IsRealm:    isRealmPath(pkgPath),
		GnoVersion: gnoVersion,
		Funcs:      map[string]*Func{},
		Imports:    map[string]Loc{},
		Consts:     map[string]*Value{},
		Vars:       map[string]*Value{},
		Addrs:      map[string]Loc{},
		Aliases:    map[string]string{},
	}
	names := make([]string, 0, len(files))
	for n := range files {
		if strings.HasSuffix(n, ".gno") && !IsTestFile(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)

	// First pass: parse, and learn which package types are function or
	// interface types (for callback parameters declared with a named type).
	type parsed struct {
		name string
		src  string
		fset *token.FileSet
		f    *ast.File
	}
	var good []parsed
	callbackTypes := map[string]bool{}
	exportedTypes := map[string]bool{}
	for _, name := range names {
		src := files[name]
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			sh.Unparsed = append(sh.Unparsed, name)
			scanFallback(sh, name, src)
			continue
		}
		good = append(good, parsed{name, src, fset, f})
		for _, d := range f.Decls {
			if gd, isGen := d.(*ast.GenDecl); isGen && gd.Tok == token.TYPE {
				for _, s := range gd.Specs {
					ts := s.(*ast.TypeSpec)
					exportedTypes[ts.Name.Name] = ts.Name.IsExported()
					if id, ok := ts.Type.(*ast.Ident); ok {
						if sh.Types == nil {
							sh.Types = map[string]string{}
						}
						sh.Types[ts.Name.Name] = id.Name
					}
					switch ts.Type.(type) {
					case *ast.FuncType, *ast.InterfaceType:
						callbackTypes[ts.Name.Name] = true
					}
				}
			}
		}
	}
	// Package functions that return the caller (func who(cur realm) address
	// { return cur.Previous().Address() }): calling one reads the caller.
	callerFuncs := map[string]bool{}
	for _, p := range good {
		for _, d := range p.f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv != nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if rs, ok := n.(*ast.ReturnStmt); ok {
					for _, r := range rs.Results {
						s, e := p.fset.Position(r.Pos()).Offset, p.fset.Position(r.End()).Offset
						if s >= 0 && e <= len(p.src) && s < e && callerExprRe.MatchString(p.src[s:e]) {
							callerFuncs[fd.Name.Name] = true
						}
					}
				}
				return true
			})
		}
	}
	funcDecls := map[string]*ast.FuncDecl{}
	for _, p := range good {
		for _, d := range p.f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Body != nil {
				funcDecls[fd.Name.Name] = fd
			}
		}
	}
	callerParams := map[string]map[string]bool{}
	for round := 0; round < 3; round++ {
		for _, p := range good {
			src := func(n ast.Node) string {
				s, e := p.fset.Position(n.Pos()).Offset, p.fset.Position(n.End()).Offset
				if s >= 0 && e <= len(p.src) && s < e {
					return p.src[s:e]
				}
				return ""
			}
			for _, d := range p.f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				locals := map[string]bool{}
				if fd.Recv == nil {
					for n := range callerParams[fd.Name.Name] {
						locals[n] = true
					}
				}
				isCaller := func(e ast.Expr) bool {
					if callerValueRe.MatchString(strings.TrimSpace(src(e))) {
						return true
					}
					switch t := e.(type) {
					case *ast.Ident:
						return locals[t.Name]
					case *ast.CallExpr:
						if id, ok := t.Fun.(*ast.Ident); ok && callerFuncs[id.Name] {
							return true
						}
					}
					return false
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					switch t := n.(type) {
					case *ast.FuncLit:
						return false
					case *ast.AssignStmt:
						if t.Tok == token.DEFINE && len(t.Lhs) == len(t.Rhs) {
							for i, l := range t.Lhs {
								if id, ok := l.(*ast.Ident); ok && isCaller(t.Rhs[i]) {
									locals[id.Name] = true
								}
							}
						}
					case *ast.ReturnStmt:
						if fd.Recv == nil && len(t.Results) == 1 && isCaller(t.Results[0]) {
							callerFuncs[fd.Name.Name] = true
						}
					case *ast.CallExpr:
						id, ok := t.Fun.(*ast.Ident)
						if !ok || funcDecls[id.Name] == nil {
							break
						}
						names := paramNames(funcDecls[id.Name])
						for i, a := range t.Args {
							if i < len(names) && names[i] != "_" && isCaller(a) {
								if callerParams[id.Name] == nil {
									callerParams[id.Name] = map[string]bool{}
								}
								callerParams[id.Name][names[i]] = true
							}
						}
					}
					return true
				})
			}
		}
	}
	sh.callerFuncs = callerFuncs
	sh.callerParams = callerParams
	for _, p := range good {
		extractFile(sh, p.fset, p.f, p.name, p.src, callbackTypes, exportedTypes)
	}
	sh.finish()
	return sh
}

// finish learns, from how they are used, which variables hold authority: a
// package variable or constant compared with the caller in a check, or used
// as the place coins are sent, is "in charge" whatever its name. Checks that
// compare against such a variable are then checks on the caller.
func (sh *Shape) finish() {
	sh.charge = map[string]string{}
	isPkg := func(n string) bool {
		if v, ok := sh.Vars[n]; ok {
			return !isErrorVar(v)
		}
		_, ok := sh.Consts[n]
		return ok
	}
	for n := range sh.Vars {
		if chargeRe.MatchString(n) && !isErrorVar(sh.Vars[n]) {
			sh.charge[n] = "name"
		}
	}
	for n := range sh.Consts {
		if chargeRe.MatchString(n) {
			sh.charge[n] = "name"
		}
	}
	for _, k := range sortedKeys(sh.Funcs) {
		f := sh.Funcs[k]
		for _, g := range f.Guards {
			if !g.Strong {
				continue
			}
			for _, id := range g.Idents {
				if isPkg(id) {
					if _, had := sh.charge[id]; !had {
						sh.charge[id] = "compared with the caller in " + f.Key
					}
				}
			}
		}
		for _, to := range sortedKeys(f.PayTo) {
			if isPkg(to) {
				if _, had := sh.charge[to]; !had {
					sh.charge[to] = "receives coins in " + f.Key
				}
			}
		}
	}
	for _, f := range sh.Funcs {
		for i, g := range f.Guards {
			for _, id := range g.Idents {
				if _, c := sh.charge[id]; c && isPkg(id) && !emptyCheckRe.MatchString(g.Text) {
					f.Guards[i].Identity, f.Guards[i].Strong = true, true
				}
			}
		}
	}
	sh.learnSettings()
	// A coin named through a constant counts as that coin; one named
	// through a variable makes the variable a setting.
	sh.denomVars = map[string]bool{}
	for _, f := range sh.Funcs {
		for id := range f.DenomIdents {
			if c := sh.Consts[id]; c != nil && strings.HasPrefix(c.Text, `"`) {
				f.Denoms[strings.Trim(c.Text, `"`)]++
			} else if _, ok := sh.Vars[id]; ok {
				sh.denomVars[id] = true
			}
		}
	}
	// Types whose values leave the package or live in its state.
	sh.handedOut, sh.stored = map[string]bool{}, map[string]bool{}
	typeWord := regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	for _, v := range sh.Vars {
		for _, w := range typeWord.FindAllString(v.Type+" "+v.Text, -1) {
			sh.stored[w] = true
			if v.Exported {
				sh.handedOut[w] = true
			}
		}
	}
	// A type built inside a function that writes the realm's state is
	// most likely stored there (posts.Set(id, &Post{...})).
	for _, f := range sh.Funcs {
		writesState := false
		for v := range f.Assigns {
			if _, ok := sh.Vars[v]; ok {
				writesState = true
			}
		}
		if writesState {
			// items[id] = newBox(..): types built in the helpers it calls too.
			walk(sh, f, func(g *Func, _ int, in *Shape) {
				if in == sh {
					for t := range g.Builds {
						sh.stored[t] = true
					}
				}
			})
		}
	}
	for _, f := range sh.Funcs {
		if !f.Exported || f.ResultTypes == "" {
			continue
		}
		for _, w := range typeWord.FindAllString(f.ResultTypes, -1) {
			sh.handedOut[w] = true
			sh.stored[w] = true
		}
	}
}

// DenomVar reports whether a package variable names the coin a payment uses.
func (sh *Shape) DenomVar(name string) bool { return sh != nil && sh.denomVars[name] }

// Charge reports why a package variable or constant counts as deciding who
// is in charge ("" when it does not).
func (sh *Shape) Charge(name string) string {
	if sh == nil {
		return ""
	}
	return sh.charge[name]
}

// Setting says why a package name acts as a limit, fee or switch, learned
// from use ("" when it does not).
func (sh *Shape) Setting(name string) string {
	if sh == nil {
		return ""
	}
	return sh.settings[name]
}

var (
	orderedCmpRe = regexp.MustCompile(`([A-Za-z_][\w.]*)\s*(?:<=|>=|<|>)\s*([A-Za-z_][\w.]*)`)
	switchCondRe = regexp.MustCompile(`^if !?([A-Za-z_]\w*)$`)
)

// learnSettings fills sh.settings from the checks and the paying code.
func (sh *Shape) learnSettings() {
	sh.settings = map[string]string{}
	isPkg := func(n string) bool {
		_, v := sh.Vars[n]
		_, c := sh.Consts[n]
		return v || c
	}
	for _, k := range sortedKeys(sh.Funcs) {
		f := sh.Funcs[k]
		for _, g := range f.Guards {
			if g.Switch != "" && isPkg(g.Switch) {
				if _, had := sh.settings[g.Switch]; !had {
					sh.settings[g.Switch] = "a switch checked in " + f.Key
				}
			}
			for _, n := range g.Ordered {
				if isPkg(n) && !goWords[n] {
					if _, had := sh.settings[n]; !had {
						sh.settings[n] = "a limit compared in " + f.Key
					}
				}
			}
			if m := switchCondRe.FindStringSubmatch(g.Text); m != nil && isPkg(m[1]) {
				if _, had := sh.settings[m[1]]; !had {
					sh.settings[m[1]] = "a switch checked in " + f.Key
				}
			}
			for _, m := range orderedCmpRe.FindAllStringSubmatch(g.Text, -1) {
				for _, n := range m[1:] {
					if isPkg(n) && !goWords[n] {
						if _, had := sh.settings[n]; !had {
							sh.settings[n] = "a limit compared in " + f.Key
						}
					}
				}
			}
		}
	}
}

// isRealmPath: realms live under /r/ (and the chain's /e/ ephemeral paths).
func isRealmPath(p string) bool {
	parts := strings.Split(p, "/")
	return len(parts) > 1 && (parts[1] == "r" || parts[1] == "e")
}

func extractFile(sh *Shape, fset *token.FileSet, f *ast.File, name, src string, callbackTypes, exportedTypes map[string]bool) {
	text := func(n ast.Node) string {
		if n == nil {
			return ""
		}
		s, e := fset.Position(n.Pos()).Offset, fset.Position(n.End()).Offset
		if s < 0 || e > len(src) || s > e {
			return ""
		}
		return strings.Join(strings.Fields(src[s:e]), " ")
	}
	line := func(n ast.Node) int { return fset.Position(n.Pos()).Line }

	imports := map[string]string{} // alias -> path
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, "\"`")
		if _, seen := sh.Imports[p]; !seen {
			sh.Imports[p] = Loc{File: name, Line: line(imp)}
		}
		alias := path.Base(p)
		if imp.Name != nil {
			alias = imp.Name.Name
		} else if strings.HasPrefix(alias, "v") && len(alias) > 1 && strings.Trim(alias[1:], "0123456789") == "" {
			// versioned path: gno.land/p/nt/avl/v0 is imported as avl
			alias = path.Base(path.Dir(p))
		}
		imports[alias] = p
		sh.Aliases[alias] = p
	}

	// Address literals: string literals only (never comments), noting those
	// that only appear inside Render.
	addLit := func(lit *ast.BasicLit, inRender bool) {
		for _, a := range AddrRe.FindAllString(lit.Value, -1) {
			loc, seen := sh.Addrs[a]
			switch {
			case !seen:
				sh.Addrs[a] = Loc{File: name, Line: line(lit), RenderOnly: inRender}
			case loc.RenderOnly && !inRender:
				sh.Addrs[a] = Loc{File: name, Line: line(lit)}
			}
		}
	}

	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			ast.Inspect(d, func(n ast.Node) bool {
				if lit, isLit := n.(*ast.BasicLit); isLit && lit.Kind == token.STRING {
					addLit(lit, false)
				}
				return true
			})
			if d.Tok != token.CONST && d.Tok != token.VAR {
				continue
			}
			for _, s := range d.Specs {
				vs := s.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if n.Name == "_" {
						continue
					}
					v := &Value{Name: n.Name, Type: text(vs.Type), Exported: n.IsExported(), File: name, Line: line(n)}
					if i < len(vs.Values) {
						v.Text = text(vs.Values[i])
						if fl, isLit := vs.Values[i].(*ast.FuncLit); isLit && d.Tok == token.VAR && fl.Body != nil {
							fv := newFunc(n.Name, name, line(n))
							fv.Key = n.Name
							for _, f := range fl.Type.Params.List {
								for _, pn := range f.Names {
									fv.Params = append(fv.Params, pn.Name)
								}
							}
							fv.BodyNorm = bodyNorm(fset, fl.Body, fv.Params)
							if sh.FuncVars == nil {
								sh.FuncVars = map[string]*Func{}
							}
							sh.FuncVars[n.Name] = fv
						}
					}
					v.Ref = isRefType(vs.Type) || (vs.Type == nil && i < len(vs.Values) && isRefExpr(vs.Values[i]))
					if d.Tok == token.CONST {
						sh.Consts[n.Name] = v
					} else {
						sh.Vars[n.Name] = v
					}
				}
			}
		case *ast.FuncDecl:
			fn := newFunc(d.Name.Name, name, line(d))
			fn.Exported = d.Name.IsExported()
			if d.Recv != nil && len(d.Recv.List) > 0 {
				fn.Recv = recvName(d.Recv.List[0].Type)
				_, fn.RecvPtr = d.Recv.List[0].Type.(*ast.StarExpr)
				if len(d.Recv.List[0].Names) > 0 {
					fn.RecvVar = d.Recv.List[0].Names[0].Name
				}
				if e, known := exportedTypes[fn.Recv]; known {
					fn.Exported = fn.Exported && e
				} else {
					fn.Exported = fn.Exported && ast.IsExported(fn.Recv)
				}
			}
			fn.Key = fn.Name
			switch {
			case fn.Recv != "":
				fn.Key = fn.Recv + "." + fn.Name
			case fn.Name == "init":
				// A package may have several init functions, one per file or more.
				fn.Key = "init@" + name
				for i := 2; sh.Funcs[fn.Key] != nil; i++ {
					fn.Key = "init@" + name + "#" + itoa(i)
				}
			}
			fn.Sig = sigText(d.Type, text)
			fn.Params = paramNames(d)
			if rs := d.Type.Results; rs != nil && len(rs.List) == 1 && len(rs.List[0].Names) <= 1 {
				if id, ok := rs.List[0].Type.(*ast.Ident); ok && id.Name == "bool" {
					fn.RetBool = true
				}
			}
			if ps := d.Type.Params; ps != nil && len(ps.List) > 0 {
				if id, isId := ps.List[0].Type.(*ast.Ident); isId && id.Name == "realm" {
					fn.Crossing = true
				}
				for _, p := range ps.List {
					switch t := p.Type.(type) {
					case *ast.FuncType, *ast.InterfaceType:
						fn.Callback = true
					case *ast.Ident:
						if callbackTypes[t.Name] {
							fn.Callback = true
						}
					}
				}
			}
			if rs := d.Type.Results; rs != nil {
				for _, r := range rs.List {
					// Pointers and maps only: a returned slice is usually a
					// fresh copy, and flagging every one is noise.
					if isPtrOrMap(r.Type) {
						fn.ReturnRef = true
						fn.ResultTypes += " " + text(r.Type)
					}
				}
			}
			if d.Body != nil {
				if len(d.Body.List) > 0 {
					if es, isExpr := d.Body.List[0].(*ast.ExprStmt); isExpr {
						if ce, isCall := es.X.(*ast.CallExpr); isCall {
							if id, isId := ce.Fun.(*ast.Ident); isId && id.Name == "crossing" {
								fn.Crossing = true
							}
						}
					}
				}
				var cp map[string]bool
				if fn.Recv == "" {
					cp = sh.callerParams[fn.Name]
				}
				readBody(fn, d.Body, imports, text, isRenderName(fn.Name), addLit, sh.callerFuncs, cp)
				fn.BodyNorm = bodyNorm(fset, d.Body, fn.Params)
				// Only a map, slice or pointer parameter carries a write back.
				var refParams []bool
				if d.Type.Params != nil {
					for _, f := range d.Type.Params.List {
						n := len(f.Names)
						if n == 0 {
							n = 1
						}
						_, arr := f.Type.(*ast.ArrayType)
						for j := 0; j < n; j++ {
							refParams = append(refParams, arr || isPtrOrMap(f.Type))
						}
					}
				}
				for i, p := range fn.Params {
					if p != "_" && fn.Assigns[p] && i < len(refParams) && refParams[i] {
						fn.ParamWrites = append(fn.ParamWrites, i)
					}
				}
				// Parameters by position ($1, $2), so a renamed parameter or a
				// caller passed differently reads the same.
				pred := strings.Join(fn.preds, " || ")
				for i, p := range fn.Params {
					if p != "_" && identRe.MatchString(p) {
						pred = regexp.MustCompile(`\b`+regexp.QuoteMeta(p)+`\b`).ReplaceAllString(pred, "$$"+strconv.Itoa(i+1))
					}
				}
				fn.Pred = pred
			}
			sh.Funcs[fn.Key] = fn
		}
	}
}

// isRenderName: Render and its helpers (renderX) build page text only.
func isRenderName(name string) bool {
	return name == "Render" || strings.HasPrefix(name, "render")
}

func newFunc(name, file string, line int) *Func {
	return &Func{Name: name, File: file, Line: line,
		Calls: map[string]bool{}, Bare: map[string]bool{}, Recv1: map[string]bool{}, RecvCalls: map[string]bool{}, PkgCalls: map[string]string{},
		Idents: map[string]bool{}, Addrs: map[string]bool{}, Assigns: map[string]bool{}, SetVals: map[string]string{},
		PayTo: map[string]bool{}, Nums: map[string]int{}, Denoms: map[string]int{}, Ops: map[string]int{}, Builds: map[string]bool{}, RetMethods: map[string]bool{}, DenomIdents: map[string]bool{}, OpSeqs: map[string]int{}, LoopNums: map[string]int{}}
}

func readBody(fn *Func, body *ast.BlockStmt, imports map[string]string, text func(ast.Node) string, inRender bool, addLit func(*ast.BasicLit, bool), callerFuncs, callerParams map[string]bool) {
	isCallerCall := func(e ast.Expr) bool {
		if ce, ok := e.(*ast.CallExpr); ok {
			if id, ok := ce.Fun.(*ast.Ident); ok && callerFuncs[id.Name] {
				return true
			}
		}
		return false
	}
	// recvAliases: the receiver and locals that hold it (x := b).
	recvAliases := map[string]bool{}
	if fn.RecvVar != "" {
		recvAliases[fn.RecvVar] = true
	}
	// callerLocals: local names that hold the caller (x := cur.Previous().Address()).
	callerLocals := map[string]bool{}
	var paramLocal map[string]string
	retAddr := map[ast.Node]bool{}
	for n := range callerParams {
		callerLocals[n] = true
	}
	// Locals that hold the caller, found before the guards are read so a
	// guard written with one reads the same as the inline form.
	ast.Inspect(body, func(n ast.Node) bool {
		// Only new locals (x := ...): `owner = caller` sets a package
		// variable, which is the holder, not the caller.
		if as, ok := n.(*ast.AssignStmt); ok && as.Tok == token.DEFINE && len(as.Lhs) == len(as.Rhs) {
			for i, l := range as.Lhs {
				if id, ok := l.(*ast.Ident); ok && (callerValueRe.MatchString(strings.TrimSpace(text(as.Rhs[i]))) || isCallerCall(as.Rhs[i])) {
					callerLocals[id.Name] = true
				}
				if id, ok := l.(*ast.Ident); ok {
					if rid, ok := as.Rhs[i].(*ast.Ident); ok && callerLocals[rid.Name] {
						callerLocals[id.Name] = true
					} else if ok && !goWords[rid.Name] && rid.Name != id.Name && !contains(fn.Params, rid.Name) {
						// A local copy of a package value (current := owner)
						// reads as the value itself in a check.
						callerLocals["="+id.Name+"="+rid.Name] = true
						if fn.LocalAlias == nil {
							fn.LocalAlias = map[string]string{}
						}
						fn.LocalAlias[id.Name] = rid.Name
					}
					if u, isU := as.Rhs[i].(*ast.UnaryExpr); isU && u.Op == token.AND {
						if r := rootIdent(u.X); r != "" && r != id.Name {
							if fn.LocalAlias == nil {
								fn.LocalAlias = map[string]string{}
							}
							fn.LocalAlias[id.Name] = r
						}
					}
					// A local computed from a parameter (amt := parts).
					ast.Inspect(as.Rhs[i], func(x ast.Node) bool {
						if pid, isId := x.(*ast.Ident); isId && contains(fn.Params, pid.Name) && pid.Name != "_" {
							if paramLocal == nil {
								paramLocal = map[string]string{}
							}
							paramLocal[id.Name] = pid.Name
						}
						return true
					})
				}
			}
		}
		return true
	})
	ifPaths, callPaths, stmtCalls := guardPaths(body, text, callerLocals)
	guardConds := map[ast.Node]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, l := range n.Lhs {
					id, ok := l.(*ast.Ident)
					if !ok {
						continue
					}
					if n.Tok == token.DEFINE && (callerValueRe.MatchString(strings.TrimSpace(text(n.Rhs[i]))) || isCallerCall(n.Rhs[i])) {
						callerLocals[id.Name] = true
					}
					r := n.Rhs[i]
					if u, ok := r.(*ast.UnaryExpr); ok && u.Op == token.AND {
						r = u.X
					}
					if rid, ok := r.(*ast.Ident); ok && recvAliases[rid.Name] {
						recvAliases[id.Name] = true
					}
				}
			}
			if n.Tok != token.DEFINE {
				for _, l := range n.Lhs {
					if r := rootIdent(l); recvAliases[r] && r != "" {
						fn.RecvWrites = append(fn.RecvWrites, text(l))
					}
				}
			}
			if n.Tok != token.DEFINE {
				for _, l := range n.Lhs {
					if st, isStar := l.(*ast.StarExpr); isStar {
						if ce, isCall := st.X.(*ast.CallExpr); isCall {
							if fid, isId := ce.Fun.(*ast.Ident); isId {
								fn.DerefCalls = append(fn.DerefCalls, fid.Name)
							}
						}
					}
				}
				for i, l := range n.Lhs {
					r := rootIdent(l)
					if r == "" {
						continue
					}
					fn.Assigns[r] = true
					if n.Tok == token.ASSIGN && len(n.Lhs) == len(n.Rhs) {
						fn.SetVals[text(l)] = normCode(text(n.Rhs[i]))
					}
				}
			}
		case *ast.IncDecStmt:
			if r := rootIdent(n.X); r != "" {
				fn.Assigns[r] = true
				if recvAliases[r] {
					fn.RecvWrites = append(fn.RecvWrites, text(n.X))
				}
			}
		case *ast.UnaryExpr:
			// &owner: the variable can be written through the pointer, here
			// or by whoever is given it.
			if n.Op == token.AND && !retAddr[n] {
				if r := rootIdent(n.X); r != "" {
					if _, lit := n.X.(*ast.CompositeLit); !lit {
						fn.Assigns[r] = true
						fn.PtrTaken = append(fn.PtrTaken, r)
					}
				}
			}
		case *ast.BinaryExpr:
			if n.Op == token.ADD || n.Op == token.SUB || n.Op == token.MUL || n.Op == token.QUO || n.Op == token.REM {
				for _, side := range []ast.Expr{n.X, n.Y} {
					if r := rootIdent(side); r != "" {
						if fn.MathIdents == nil {
							fn.MathIdents = map[string]bool{}
						}
						fn.MathIdents[r] = true
					}
				}
			}
			if n.Op == token.EQL || n.Op == token.NEQ || n.Op == token.LSS || n.Op == token.GTR || n.Op == token.LEQ || n.Op == token.GEQ {
				for _, side := range []ast.Expr{n.X, n.Y} {
					if bl, ok := side.(*ast.BasicLit); ok && (bl.Kind == token.STRING || bl.Kind == token.INT) && len(fn.CmpLits) < 32 {
						fn.CmpLits = append(fn.CmpLits, bl.Value)
					}
				}
			}
		case *ast.ReturnStmt:
			if fn.RetBool && len(n.Results) == 1 {
				fn.preds = append(fn.preds, normCode(text(n.Results[0])))
			}
			if len(n.Results) == 1 {
				if u, isU := n.Results[0].(*ast.UnaryExpr); isU && u.Op == token.AND {
					if r := rootIdent(u.X); r != "" {
						fn.RetAddrs = append(fn.RetAddrs, r)
						// Handing out the address is not a write here: the
						// caller that writes through it is (*ownerRef() = x).
						retAddr[u] = true
					}
				}
			}
			// return box.setOwner: a method handed out as a value.
			for _, r := range n.Results {
				if se, ok := r.(*ast.SelectorExpr); ok {
					if id, ok := se.X.(*ast.Ident); ok {
						if _, imported := imports[id.Name]; !imported {
							fn.RetMethods[se.Sel.Name] = true
						}
					}
				}
			}
		case *ast.IfStmt:
			if g, isGuard := guardOf(n, text, callerLocals, callerFuncs); isGuard {
				if p := ifPaths[n]; p != "" && g.Identity {
					// A check on the caller that runs only under another condition.
					g.Text = "if " + p + " && " + strings.TrimPrefix(g.Text, "if ")
				}
				fn.Guards = append(fn.Guards, g)
				guardConds[n.Cond] = true
				if n.Init != nil {
					guardConds[n.Init] = true
				}
			}
		case *ast.SelectorExpr:
			// A coin function taken as a value (pay := b.SendCoins) moves coins too.
			if coinNames[n.Sel.Name] {
				fn.Calls[n.Sel.Name] = true
				fn.CoinSites++
			}
		case *ast.CallExpr:
			// cross(f)(args), the older way to call a crossing function,
			// reads as a call to f.
			funExpr := n.Fun
			if ce, ok := funExpr.(*ast.CallExpr); ok && len(ce.Args) == 1 {
				if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "cross" {
					funExpr = ce.Args[0]
				}
			}
			switch fun := funExpr.(type) {
			case *ast.Ident:
				fn.Calls[fun.Name] = true
				if _, imported := imports[fun.Name]; !imported {
					fn.Bare[fun.Name] = true
					for i, a := range n.Args {
						if id, isId := a.(*ast.Ident); isId && len(fn.CallArgs) < 64 {
							fn.CallArgs = append(fn.CallArgs, CallArg{fun.Name, i, id.Name})
						}
					}
				}
				if CheckCallRe.MatchString(fun.Name) {
					g := callGuard(fun.Name, n, text, callerLocals, callerFuncs)
					if p := callPaths[n]; p != "" && g.Identity {
						g.Text = "if " + p + " && " + g.Text
					}
					fn.Guards = append(fn.Guards, g)
				}
				if fun.Name == "delete" && len(n.Args) > 0 {
					if r := rootIdent(n.Args[0]); r != "" {
						fn.Assigns[r] = true
					}
				}
			case *ast.SelectorExpr:
				name := fun.Sel.Name
				// A read-only banker only reads balances.
				if name == "NewBanker" && len(n.Args) > 0 && strings.Contains(text(n.Args[0]), "Readonly") {
					name = "NewBankerReadonly"
				}
				fn.Calls[name] = true
				if x, ok := fun.X.(*ast.Ident); ok && x.Name == "time" && name == "Date" && len(n.Args) >= 3 {
					if t, ok := dateOf(n.Args); ok {
						fn.Times = append(fn.Times, t)
					}
				}
				payArg := -1
				switch {
				case name == "SendCoins" && len(n.Args) >= 3:
					payArg = 2
				case (name == "Transfer" || name == "Mint") && len(n.Args) >= 2:
					payArg = len(n.Args) - 1
				case name == "TransferFrom" && len(n.Args) >= 3:
					payArg = len(n.Args) - 1
				}
				if payArg >= 0 {
					ast.Inspect(n.Args[payArg], func(x ast.Node) bool {
						if id, ok := x.(*ast.Ident); ok {
							for _, p := range fn.Params {
								if p == id.Name && p != "_" {
									fn.PayParams = append(fn.PayParams, p)
								}
							}
							if p := paramLocal[id.Name]; p != "" && !contains(fn.PayParams, p) {
								fn.PayParams = append(fn.PayParams, p)
							}
						}
						return true
					})
				}
				switch {
				case name == "SendCoins" && len(n.Args) >= 2:
					fn.PayTo[rootIdent(n.Args[1])] = true
				case (name == "Transfer" || name == "Mint") && len(n.Args) >= 1:
					fn.PayTo[rootIdent(n.Args[0])] = true
				case name == "TransferFrom" && len(n.Args) >= 2:
					fn.PayTo[rootIdent(n.Args[1])] = true
				}
				switch x := fun.X.(type) {
				case *ast.Ident:
					fn.Calls[x.Name+"."+name] = true
					if p, imported := imports[x.Name]; imported {
						fn.PkgCalls[x.Name+"."+name] = p
					} else {
						fn.Recv1[name] = true
						fn.RecvCalls[x.Name+"."+name] = true
					}
				case *ast.CallExpr:
					// getBanker().SendCoins(...)
					fn.Recv1[name] = true
				}
				switch name {
				case "OriginCaller":
					fn.Origin = true
				case "Previous", "PreviousRealm":
					fn.Previous = true
				}
				if CheckCallRe.MatchString(name) {
					g := callGuard(name, n, text, callerLocals, callerFuncs)
					if r := rootIdent(fun.X); r != "" {
						if p, imported := imports[r]; !imported {
							// Ownable.AssertOwnedBy: the receiver holds authority.
							g.Idents = append(g.Idents, r)
						} else if !isStdlibPath(p) {
							// guard.AssertOwner(...): a check in another package.
							g.Pkg = p
						}
					}
					if p := callPaths[n]; p != "" && g.Identity {
						g.Text = "if " + p + " && " + g.Text
					}
					fn.Guards = append(fn.Guards, g)
				}
				if x, ok := fun.X.(*ast.Ident); ok && stmtCalls[n] && !buildCallRe.MatchString(name) {
					target := ""
					if p, imported := imports[x.Name]; imported && !isStdlibPath(p) {
						target = p + "." + name
					} else if !imported {
						// staff.Gate(caller) on a package variable built from an
						// import; resolved against the package's variables later.
						target = "var:" + x.Name + "." + name
					}
					if target != "" {
						for _, a := range n.Args {
							if callerValueRe.MatchString(strings.TrimSpace(text(a))) || isCallerLocal(a, callerLocals) || isCallerCall(a) {
								fn.CallerCalls = append(fn.CallerCalls, target)
								break
							}
						}
					}
				}
				if mutatorRe.MatchString(name) {
					if r := rootIdent(fun.X); r != "" {
						fn.Assigns[r] = true
						if recvAliases[r] {
							fn.RecvWrites = append(fn.RecvWrites, text(fun))
						}
					}
				}
			}
		case *ast.Ident:
			fn.Idents[n.Name] = true
		case *ast.CompositeLit:
			if id, ok := n.Type.(*ast.Ident); ok {
				fn.Builds[id.Name] = true
			}
		case *ast.BasicLit:
			if n.Kind == token.STRING {
				for _, a := range AddrRe.FindAllString(n.Value, -1) {
					fn.Addrs[a] = true
				}
				addLit(n, inRender)
			}
		}
		return true
	})
	delete(fn.PayTo, "")
	if !inRender {
		readMaths(fn, body, guardConds)
	}
}

// strongCheckRe: check calls whose name alone says they are about who calls.
var strongCheckRe = regexp.MustCompile(`(?i)^(assert(ed)?(owner|owned|admin|caller|auth|perm|role|member|origin|current|previous|onlyadmin|is(owner|admin))\w*|only\w+|authorize\w*|withpermission|haspermission|checkpermission|isusercall|isorigincall|doby\w+|doas\w+|mustbe(owner|admin|caller|member)\w*|check(owner|admin|auth|caller|role|access|permission|member)\w*|require(owner|admin|caller|auth|role|member|origin)\w*)$`)

// callGuard turns a check-named call into a guard. A generic assertion
// (require(x > 0, ..), assert(ok)) is a check on the caller only when its
// arguments are about the caller.
func callGuard(name string, ce *ast.CallExpr, text func(ast.Node) string, callerLocals, callerFuncs map[string]bool) Guard {
	g := Guard{Text: "call " + name, Words: name, Identity: strongCheckRe.MatchString(name)}
	g.Strong = g.Identity
	for _, a := range ce.Args {
		ast.Inspect(a, func(x ast.Node) bool {
			switch t := x.(type) {
			case *ast.FuncLit:
				// A closure handed to a check (DoByPrevious(..., func(){...}))
				// is the work it guards, not part of the check; one that
				// returns a bool (authorize(func() bool { return caller == owner }))
				// is the check itself.
				if pred := predicateOf(t, text); pred != nil {
					g.Text += "(func: " + normCaller(normCode(text(pred)), callerLocals) + ")"
					ast.Inspect(pred, func(y ast.Node) bool {
						switch u := y.(type) {
						case *ast.Ident:
							if callerWordRe.MatchString(u.Name) || callerLocals[u.Name] {
								g.Identity, g.Strong = true, true
							}
						case *ast.BinaryExpr:
							if u.Op == token.EQL || u.Op == token.NEQ {
								g.Idents = append(g.Idents, rootIdent(u.X), rootIdent(u.Y))
							}
						}
						return true
					})
					if callerExprRe.MatchString(text(pred)) {
						g.Identity, g.Strong = true, true
					}
				}
				return false
			case *ast.Ident:
				if callerWordRe.MatchString(t.Name) || callerLocals[t.Name] {
					g.Identity, g.Strong = true, true
				}
				if !amountNameRe.MatchString(lastWord(t.Name)) {
					g.Idents = append(g.Idents, t.Name)
				}
			case *ast.CallExpr:
				if id, ok := t.Fun.(*ast.Ident); ok && callerFuncs[id.Name] {
					g.Identity, g.Strong = true, true
				}
			}
			return true
		})
		if callerExprRe.MatchString(text(a)) {
			g.Identity, g.Strong = true, true
		}
	}
	return g
}

// amountNameRe: names of amounts and limits, which a check can take beside
// the caller without being a list of who may act.
var amountNameRe = regexp.MustCompile(`(?i)^(amount|amounts|balance|balances|fee|fees|price|prices|limit|limits|min|minimum|max|maximum|cap|count|deposit|threshold|duration|delay|timeout|bps|rate|total|supply)$`)

// emptyCheckRe: a check that the holder is set (owner == ""), which lets
// anyone through once it is.
var emptyCheckRe = regexp.MustCompile(`^if (?:.* && )?(?:[\w.]+ (?:==|!=) (?:""|nil|0|false|true|address\(""\))|(?:""|nil|0) (?:==|!=) [\w.]+|len\([\w.]+\) (?:==|!=|<|<=|>|>=) \d+|![\w.]+\.IsValid\(\)|[\w.]+\.IsZero\(\))$`)

// lastWord: the last word of a camelCase or snake_case name, which names
// what it holds (approvedAccounts -> Accounts, minFee -> Fee).
func lastWord(name string) string {
	name = strings.TrimRight(name, "_0123456789")
	if i := strings.LastIndexByte(name, '_'); i >= 0 && i < len(name)-1 {
		return name[i+1:]
	}
	for i := len(name) - 1; i > 0; i-- {
		if name[i] >= 'A' && name[i] <= 'Z' && name[i-1] >= 'a' && name[i-1] <= 'z' {
			return name[i:]
		}
	}
	return name
}

// predicateOf: the returned condition of a closure that returns one bool.
func predicateOf(fl *ast.FuncLit, text func(ast.Node) string) ast.Expr {
	rs := fl.Type.Results
	if rs == nil || len(rs.List) != 1 || len(rs.List[0].Names) > 1 {
		return nil
	}
	if id, ok := rs.List[0].Type.(*ast.Ident); !ok || id.Name != "bool" {
		return nil
	}
	var out ast.Expr
	parts := []string{}
	ast.Inspect(fl.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) == 1 {
			if out == nil {
				out = r.Results[0]
			}
			parts = append(parts, text(r.Results[0]))
		}
		return true
	})
	if len(parts) > 1 {
		// Several returns: compare them all, joined.
		return &ast.BasicLit{Kind: token.STRING, Value: strings.Join(parts, " || ")}
	}
	return out
}

func isCallerLocal(e ast.Expr, callerLocals map[string]bool) bool {
	id, ok := e.(*ast.Ident)
	return ok && callerLocals[id.Name]
}

// paramNames lists a function's parameter names in order ("_" for unnamed).
func paramNames(fd *ast.FuncDecl) []string {
	var out []string
	if fd.Type.Params == nil {
		return out
	}
	for _, f := range fd.Type.Params.List {
		if len(f.Names) == 0 {
			out = append(out, "_")
		}
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

// callerValueRe: an expression that is the caller itself (its realm or its
// address), not one that only uses it.
var callerValueRe = regexp.MustCompile(`^(?:(?:runtime|std)\.)?(?:\w+\.Previous|PreviousRealm)\(\)(?:\.Address\(\)|\.PkgPath\(\))?$|^(?:(?:runtime|std)\.)?OriginCaller\(\)$`)

// callerTextRe: the ways code spells the caller's address inline.
var callerTextRe = regexp.MustCompile(`\b(?:(?:runtime|std)\.)?(?:\w+\.Previous|PreviousRealm)\(\)\.Address\(\)|\b(?:(?:runtime|std)\.)?OriginCaller\(\)`)

// normCaller writes the caller the same way however the code holds it
// (inline, or in a local or a helper parameter given the caller).
func normCaller(s string, callerLocals map[string]bool) string {
	s = callerTextRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Contains(m, "OriginCaller") {
			return "origincaller"
		}
		return "caller"
	})
	for n := range callerLocals {
		if n == "caller" {
			continue
		}
		if strings.HasPrefix(n, "=") {
			if parts := strings.SplitN(n[1:], "=", 2); len(parts) == 2 {
				s = regexp.MustCompile(`\b`+regexp.QuoteMeta(parts[0])+`\b`).ReplaceAllString(s, parts[1])
			}
			continue
		}
		s = regexp.MustCompile(`\b`+regexp.QuoteMeta(n)+`\b`).ReplaceAllString(s, "caller")
	}
	return s
}

// guardPaths finds, for checks inside a function body, the conditions they
// run under: enclosing if/else branches, switch cases, and early returns
// before them (if done { return }). A check that gains such a condition runs
// only some of the time.
func guardPaths(body *ast.BlockStmt, text func(ast.Node) string, callerLocals map[string]bool) (map[*ast.IfStmt]string, map[*ast.CallExpr]string, map[*ast.CallExpr]bool) {
	ifs := map[*ast.IfStmt]string{}
	calls := map[*ast.CallExpr]string{}
	stmts := map[*ast.CallExpr]bool{} // calls made as statements, whose result is not kept
	cond := func(e ast.Node) string { return normCaller(normCode(text(e)), callerLocals) }
	var walk func(list []ast.Stmt, path []string)
	walk = func(list []ast.Stmt, path []string) {
		pre := append([]string(nil), path...)
		for _, st := range list {
			switch s := st.(type) {
			case *ast.IfStmt:
				if len(pre) > 0 {
					ifs[s] = strings.Join(pre, " && ")
				}
				if s.Init != nil {
					if es, ok := s.Init.(*ast.ExprStmt); ok {
						if ce, ok := es.X.(*ast.CallExpr); ok && len(pre) > 0 {
							calls[ce] = strings.Join(pre, " && ")
						}
					}
					// if err := acl.Gate(caller); err != nil: the call is the check.
					if as, ok := s.Init.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
						if ce, ok := as.Rhs[0].(*ast.CallExpr); ok {
							stmts[ce] = true
						}
					}
				}
				c := cond(s.Cond)
				walk(s.Body.List, append(append([]string(nil), pre...), c))
				switch e := s.Else.(type) {
				case *ast.BlockStmt:
					walk(e.List, append(append([]string(nil), pre...), "!("+c+")"))
				case *ast.IfStmt:
					walk([]ast.Stmt{e}, append(append([]string(nil), pre...), "!("+c+")"))
				}
				if s.Else == nil && earlyExit(s, text) && !plainFlowRe.MatchString(c) {
					pre = append(pre, "!("+c+")")
				}
			case *ast.ExprStmt:
				if ce, ok := s.X.(*ast.CallExpr); ok {
					stmts[ce] = true
					if len(pre) > 0 {
						calls[ce] = strings.Join(pre, " && ")
					}
				}
			case *ast.BlockStmt:
				walk(s.List, pre)
			case *ast.ForStmt:
				walk(s.Body.List, pre)
			case *ast.RangeStmt:
				walk(s.Body.List, pre)
			case *ast.LabeledStmt:
				walk([]ast.Stmt{s.Stmt}, pre)
			case *ast.SwitchStmt:
				tag := ""
				if s.Tag != nil {
					tag = cond(s.Tag)
				}
				for _, c := range s.Body.List {
					cc := c.(*ast.CaseClause)
					var es []string
					for _, e := range cc.List {
						es = append(es, cond(e))
					}
					label := "default"
					if len(es) > 0 {
						label = strings.Join(es, ",")
					}
					walk(cc.Body, append(append([]string(nil), pre...), "case("+tag+":"+label+")"))
				}
			}
		}
	}
	walk(body.List, nil)
	return ifs, calls, stmts
}

// buildCallRe: calls that build or look up a value rather than decide
// whether to go on.
var buildCallRe = regexp.MustCompile(`^(New\w*|Must\w*|Make\w*|Construct\w*|Get\w*|Find\w*|Parse\w*|Format\w*|Render\w*|String|Sprintf)$`)

// plainFlowRe: early returns that only handle a missing value or an error
// (if err != nil, if !found, if x == nil); they are ordinary flow, not a way
// around the checks after them.
var plainFlowRe = regexp.MustCompile(`^(?:!?\w+|\w+ (?:==|!=) nil|err != nil|!\w+\.\w+\(.*\)|len\(\w+\) == 0)$`)

// earlyExit: an if whose body leaves the function quietly (return with no
// error and no panic), so code after it runs only when its condition fails.
func earlyExit(s *ast.IfStmt, text func(ast.Node) string) bool {
	if len(s.Body.List) == 0 {
		return false
	}
	r, ok := s.Body.List[len(s.Body.List)-1].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	for _, x := range r.Results {
		if isErrorExpr(x) {
			return false
		}
		if id, ok := x.(*ast.Ident); ok && (id.Name == "err" || strings.HasSuffix(id.Name, "Err")) {
			return false
		}
	}
	bad := false
	ast.Inspect(s.Body, func(n ast.Node) bool {
		if ce, ok := n.(*ast.CallExpr); ok {
			if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "panic" {
				bad = true
			}
		}
		return !bad
	})
	return !bad
}

// callerWordRe: names that are about the caller wherever they appear.
var callerWordRe = regexp.MustCompile(`(?i)^(caller|sender|signer|previous|previousrealm|origincaller|isuser|isusercall|isorigincall|msgsender)$`)

// callerExprRe: an expression that yields the caller's identity.
var callerExprRe = regexp.MustCompile(`\b(PreviousRealm|Previous|OriginCaller)\(\)`)

// denomRe: string literals that read as coin denominations.
var denomRe = regexp.MustCompile(`^"(ugnot|ibc/[0-9A-Fa-f]{8,}|/[a-z0-9.]+/[a-z]/[^":]+:[A-Za-z0-9_]+)"$`)

// coinCtxRe: types and calls whose string arguments are denominations.
var coinCtxRe = regexp.MustCompile(`^(Coin|Coins|NewCoin|NewCoins|AmountOf|IssueCoin|RemoveCoin|ParseCoin|ParseCoins|GetCoins)$`)

// readMaths records number literals, coin denominations and operators in a
// body, leaving out the conditions of checks (compared as checks) and the
// arguments of panics and error constructors (messages).
func readMaths(fn *Func, body *ast.BlockStmt, skip map[ast.Node]bool) {
	coinLits := map[ast.Node]bool{}
	markIdents := func(n ast.Node) {
		ast.Inspect(n, func(x ast.Node) bool {
			if cl, ok := x.(*ast.CompositeLit); ok {
				// {denom, amount}: the first element names the coin.
				for _, e := range cl.Elts {
					if inner, ok := e.(*ast.CompositeLit); ok && len(inner.Elts) > 0 {
						if id, ok := inner.Elts[0].(*ast.Ident); ok {
							fn.DenomIdents[id.Name] = true
						}
					}
				}
				if len(cl.Elts) > 0 {
					if id, ok := cl.Elts[0].(*ast.Ident); ok {
						fn.DenomIdents[id.Name] = true
					}
				}
			}
			return true
		})
	}
	markStrings := func(n ast.Node) {
		ast.Inspect(n, func(x ast.Node) bool {
			if l, ok := x.(*ast.BasicLit); ok && l.Kind == token.STRING {
				coinLits[l] = true
			}
			return true
		})
	}
	tail := func(e ast.Expr) string {
		switch t := e.(type) {
		case *ast.Ident:
			return t.Name
		case *ast.SelectorExpr:
			return t.Sel.Name
		case *ast.ArrayType:
			if sel, ok := t.Elt.(*ast.SelectorExpr); ok {
				return sel.Sel.Name
			}
		}
		return ""
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch t := n.(type) {
		case *ast.CompositeLit:
			if coinCtxRe.MatchString(tail(t.Type)) {
				markStrings(t)
				markIdents(t)
			}
		case *ast.CallExpr:
			if coinCtxRe.MatchString(tail(t.Fun)) {
				for _, a := range t.Args {
					markStrings(a)
					markIdents(a)
					if id, ok := a.(*ast.Ident); ok {
						fn.DenomIdents[id.Name] = true
					}
				}
			}
			// strconv.Atoi("30"): a number written as text.
			switch tail(t.Fun) {
			case "Atoi", "ParseInt", "ParseUint", "ParseFloat":
				if len(t.Args) > 0 {
					if l, ok := t.Args[0].(*ast.BasicLit); ok && l.Kind == token.STRING {
						if v := strings.Trim(l.Value, "\"`"); v != "" && strings.Trim(v, "0123456789.-") == "" {
							fn.Nums[normNum(v)]++
						}
					}
				}
			}
		case *ast.ForStmt:
			// Loop bounds count as amounts only where money moves (compare).
			if t.Cond != nil {
				ast.Inspect(t.Cond, func(x ast.Node) bool {
					if l, ok := x.(*ast.BasicLit); ok && (l.Kind == token.INT || l.Kind == token.FLOAT) {
						if v := normNum(l.Value); v != "0" {
							fn.LoopNums[v]++
						}
					}
					return true
				})
			}
		}
		return true
	})
	// Per statement, its target and operators in order, so a - and a +
	// that trade places are seen even when the counts stay the same.
	seqOf := func(target string, nodes ...ast.Node) {
		var ops []string
		for _, n := range nodes {
			ast.Inspect(n, func(x ast.Node) bool {
				if skip[x] {
					return false
				}
				if b, ok := x.(*ast.BinaryExpr); ok {
					switch b.Op {
					case token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.SHL, token.SHR:
						ops = append(ops, b.Op.String())
					}
				}
				return true
			})
		}
		if len(ops) > 0 {
			fn.OpSeqs[target+":"+strings.Join(ops, "")]++
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if skip[n] {
			return false
		}
		switch t := n.(type) {
		case *ast.AssignStmt:
			var lhs []string
			for _, l := range t.Lhs {
				lhs = append(lhs, rootIdent(l))
			}
			op := ""
			if t.Tok != token.ASSIGN && t.Tok != token.DEFINE {
				op = strings.TrimSuffix(t.Tok.String(), "=")
			}
			rs := make([]ast.Node, len(t.Rhs))
			for i, r := range t.Rhs {
				rs[i] = r
			}
			seqOf(strings.Join(lhs, ",")+op, rs...)
			if op != "" {
				fn.OpSeqs[strings.Join(lhs, ",")+":"+op]++
			}
		case *ast.ReturnStmt:
			rs := make([]ast.Node, len(t.Results))
			for i, r := range t.Results {
				rs[i] = r
			}
			seqOf("return", rs...)
		}
		return true
	})
	ast.Inspect(body, func(n ast.Node) bool {
		if skip[n] {
			return false
		}
		switch t := n.(type) {
		case *ast.FuncLit:
			return true
		case *ast.ForStmt:
			// Loop counters (i := 0; i < n; i++) are machinery, not amounts.
			if t.Init != nil {
				skip[t.Init] = true
			}
			if t.Cond != nil {
				skip[t.Cond] = true
			}
			if t.Post != nil {
				skip[t.Post] = true
			}
		case *ast.CallExpr:
			name := ""
			switch f := t.Fun.(type) {
			case *ast.Ident:
				name = f.Name
			case *ast.SelectorExpr:
				name = f.Sel.Name
			}
			if name == "panic" || name == "New" || name == "Errorf" || name == "Sprintf" || name == "Println" || name == "Emit" || strings.HasPrefix(name, "Err") {
				return false
			}
		case *ast.BasicLit:
			switch t.Kind {
			case token.INT, token.FLOAT:
				// Zero is mostly "nothing" in returns and resets, not an amount.
				if v := normNum(t.Value); v != "0" {
					fn.Nums[v]++
				}
			case token.STRING:
				if denomRe.MatchString(t.Value) || coinLits[t] {
					fn.Denoms[strings.Trim(t.Value, `"`)]++
				}
			}
		case *ast.BinaryExpr:
			switch t.Op {
			case token.ADD, token.SUB, token.MUL, token.QUO, token.REM, token.SHL, token.SHR,
				token.LSS, token.LEQ, token.GTR, token.GEQ:
				fn.Ops[t.Op.String()]++
			}
		case *ast.AssignStmt:
			switch t.Tok {
			case token.ADD_ASSIGN, token.SUB_ASSIGN, token.MUL_ASSIGN, token.QUO_ASSIGN, token.REM_ASSIGN:
				fn.Ops[strings.TrimSuffix(t.Tok.String(), "=")]++
			}
		case *ast.IncDecStmt:
			if t.Tok == token.INC {
				fn.Ops["+"]++
			} else {
				fn.Ops["-"]++
			}
		}
		return true
	})
}

// normNum writes a number literal one way (10_000 and 10000 are the same).
func normNum(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, "_", ""))
	if len(s) > 1 && s[0] == '0' && s[1] >= '0' && s[1] <= '9' {
		return s // octal, kept as written
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0b") || strings.HasPrefix(s, "0o") || strings.ContainsAny(s, ".e") {
		return s
	}
	return strings.TrimLeft(s, "0") + map[bool]string{true: "0"}[strings.TrimLeft(s, "0") == ""]
}

// guardOf recognises an if-statement that refuses some calls: its body
// panics, or returns an error (not nil, not a plain false or zero). The
// guard is about identity when its condition mentions who is calling, or its
// refusal says so ("unauthorized").
func guardOf(n *ast.IfStmt, text func(ast.Node) string, callerLocals, callerFuncs map[string]bool) (Guard, bool) {
	stops, refuses := false, false
	ast.Inspect(n.Body, func(x ast.Node) bool {
		switch t := x.(type) {
		case *ast.FuncLit:
			return false
		case *ast.IfStmt:
			// A panic inside a nested if belongs to that check; this if is
			// only the condition it runs under.
			return false
		case *ast.CallExpr:
			if id, isId := t.Fun.(*ast.Ident); isId && id.Name == "panic" {
				stops = true
			}
		case *ast.ReturnStmt:
			for _, r := range t.Results {
				if isErrorExpr(r) {
					stops = true
				}
			}
		case *ast.Ident:
			if refusalRe.MatchString(t.Name) {
				refuses = true
			}
		case *ast.BasicLit:
			if refusalRe.MatchString(t.Value) {
				refuses = true
			}
		}
		return true
	})
	if !stops {
		return Guard{}, false
	}
	// `if err != nil { panic(err) }` only passes an earlier error on. With an
	// init statement (if err := check(x); err != nil) the call is the check.
	if n.Init == nil && !refuses && errPassRe.MatchString(text(n.Cond)) {
		return Guard{}, false
	}
	// if err := x.SetUserRoles(u); err != nil: the call changes state, it does
	// not decide whether the caller may go on.
	if n.Init != nil && !refuses && errPassRe.MatchString(text(n.Cond)) {
		if as, ok := n.Init.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
			if ce, ok := as.Rhs[0].(*ast.CallExpr); ok {
				name := ""
				switch f := ce.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				if mutatorRe.MatchString(name) {
					return Guard{}, false
				}
			}
		}
	}
	words := map[string]bool{}
	var idents []string
	identity := refuses
	strong := false
	var cond ast.Node = n.Cond
	condText := text(n.Cond)
	if n.Init != nil {
		cond = &ast.BlockStmt{List: []ast.Stmt{n.Init, &ast.ExprStmt{X: n.Cond}}}
		condText = text(n.Init) + "; " + condText
	}
	// A name like owner or admin marks a check on the caller only where it
	// is compared (==, !=), asked (owner.Has(x), isOwner(x)) or indexed
	// (members[x]); inside len(owner) it is not about who calls.
	directs := map[string]bool{}
	addDirect := func(e ast.Expr) {
		switch t := e.(type) {
		case *ast.Ident:
			directs[t.Name] = true
		case *ast.SelectorExpr:
			directs[t.Sel.Name] = true
			if r := rootIdent(t); r != "" {
				directs[r] = true
			}
		case *ast.IndexExpr:
			if r := rootIdent(t.X); r != "" {
				directs[r] = true
			}
		}
	}
	ast.Inspect(cond, func(x ast.Node) bool {
		switch t := x.(type) {
		case *ast.FuncLit:
			return false // a closure's body is not the condition
		case *ast.BinaryExpr:
			if t.Op == token.EQL || t.Op == token.NEQ {
				addDirect(t.X)
				addDirect(t.Y)
			}
		case *ast.UnaryExpr:
			addDirect(t.X)
		case *ast.CallExpr:
			switch f := t.Fun.(type) {
			case *ast.Ident:
				directs[f.Name] = true
				if callerFuncs[f.Name] {
					identity, strong = true, true
				}
			case *ast.SelectorExpr:
				directs[f.Sel.Name] = true
				if r := rootIdent(f.X); r != "" {
					directs[r] = true
				}
			}
		case *ast.IndexExpr:
			addDirect(t)
		}
		return true
	})
	ast.Inspect(cond, func(x ast.Node) bool {
		switch t := x.(type) {
		case *ast.FuncLit:
			return false
		case *ast.Ident:
			if callerLocals[t.Name] {
				words["caller"] = true
			} else if !goWords[t.Name] && !qualRe.MatchString(t.Name+".") {
				words[strings.ToLower(t.Name)] = true
			}
			if callerWordRe.MatchString(t.Name) || callerLocals[t.Name] {
				identity, strong = true, true
			} else if identityRe.MatchString(t.Name) && directs[t.Name] {
				identity = true
			}
		case *ast.SelectorExpr:
			if callerWordRe.MatchString(t.Sel.Name) {
				identity, strong = true, true
			} else if identityRe.MatchString(t.Sel.Name) && directs[t.Sel.Name] {
				identity = true
			}
		case *ast.BinaryExpr:
			// Only equality marks a variable as holding authority
			// (caller != boss); an ordered comparison (amount < limit)
			// is a setting.
			if t.Op == token.EQL || t.Op == token.NEQ {
				idents = append(idents, rootIdent(t.X), rootIdent(t.Y))
			}
		case *ast.CallExpr:
			// members.Has(caller), Ownable.Owned(): the receiver holds authority.
			if sel, ok := t.Fun.(*ast.SelectorExpr); ok {
				idents = append(idents, rootIdent(sel.X))
			}
		case *ast.IndexExpr:
			// members[caller]: the map holds authority.
			idents = append(idents, rootIdent(t.X))
		}
		return true
	})
	list := make([]string, 0, len(words))
	for w := range words {
		list = append(list, w)
	}
	sort.Strings(list)
	if callerExprRe.MatchString(condText) {
		identity, strong = true, true
	}
	var ordered []string
	sw := ""
	ast.Inspect(n.Cond, func(x ast.Node) bool {
		if _, ok := x.(*ast.FuncLit); ok {
			return false
		}
		if be, ok := x.(*ast.BinaryExpr); ok && (be.Op == token.LSS || be.Op == token.GTR || be.Op == token.LEQ || be.Op == token.GEQ) {
			for _, side := range []ast.Expr{be.X, be.Y} {
				ast.Inspect(side, func(y ast.Node) bool {
					switch t := y.(type) {
					case *ast.CallExpr:
						// f(x): the argument, not the function name; len(x)
						// is a count of x, not x as a limit.
						if id, ok := t.Fun.(*ast.Ident); ok && (id.Name == "len" || id.Name == "cap") {
							return false
						}
						for _, a := range t.Args {
							if r := rootIdent(a); r != "" {
								ordered = append(ordered, r)
							}
						}
						return false
					case *ast.SelectorExpr, *ast.IndexExpr, *ast.Ident:
						if r := rootIdent(t.(ast.Expr)); r != "" {
							ordered = append(ordered, r)
						}
						return false
					}
					return true
				})
			}
		}
		return true
	})
	c := n.Cond
	if u, ok := c.(*ast.UnaryExpr); ok && u.Op == token.NOT {
		c = u.X
	}
	switch c.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		sw = rootIdent(c)
	}
	norm := normCaller(normCode(condText), callerLocals)
	if norm != normCode(condText) {
		// The caller written inline reads as "caller", like a local holding it.
		var keep []string
		for _, w := range list {
			switch w {
			case "cur", "previous", "previousrealm", "address", "runtime", "std", "rlm", "r":
			default:
				keep = append(keep, w)
			}
		}
		keep = append(keep, "caller")
		sort.Strings(keep)
		list = dedupe(keep)
	}
	return Guard{Text: "if " + norm, Words: strings.Join(list, ","), Identity: identity, Idents: idents, Strong: strong, Ordered: ordered, Switch: sw}, true
}

func dedupe(l []string) []string {
	var out []string
	for i, w := range l {
		if i == 0 || w != l[i-1] {
			out = append(out, w)
		}
	}
	return out
}

// isErrorExpr: a returned value that reads as an error, not a plain value.
func isErrorExpr(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.Ident:
		return strings.HasPrefix(t.Name, "Err") || (strings.HasPrefix(t.Name, "err") && t.Name != "err")
	case *ast.SelectorExpr:
		return strings.HasPrefix(t.Sel.Name, "Err")
	case *ast.CallExpr:
		name := ""
		switch f := t.Fun.(type) {
		case *ast.Ident:
			name = f.Name
		case *ast.SelectorExpr:
			name = f.Sel.Name
		}
		return name == "New" || strings.Contains(name, "Err")
	}
	return false
}

// rootIdent returns the variable at the root of x, x.f, x[k], *x, (x).
func rootIdent(e ast.Expr) string {
	for {
		switch t := e.(type) {
		case *ast.Ident:
			if t.Name == "_" {
				return ""
			}
			return t.Name
		case *ast.SelectorExpr:
			e = t.X
		case *ast.IndexExpr:
			e = t.X
		case *ast.StarExpr:
			e = t.X
		case *ast.ParenExpr:
			e = t.X
		default:
			return ""
		}
	}
}

func recvName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return recvName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvName(t.X)
	case *ast.IndexListExpr:
		return recvName(t.X)
	}
	return ""
}

func isPtrOrMap(e ast.Expr) bool {
	switch e.(type) {
	case *ast.StarExpr, *ast.MapType:
		return true
	}
	return false
}

func isRefType(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.StarExpr, *ast.MapType:
		return true
	case *ast.ArrayType:
		return t.Len == nil
	}
	return false
}

func isRefExpr(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.UnaryExpr:
		return t.Op == token.AND
	case *ast.CompositeLit:
		return isRefType(t.Type)
	case *ast.CallExpr:
		if id, isId := t.Fun.(*ast.Ident); isId && (id.Name == "new" || id.Name == "make") {
			return true
		}
		// Constructor convention: avl.NewTree(), grc20.NewToken(...) return pointers.
		if sel, isSel := t.Fun.(*ast.SelectorExpr); isSel && strings.HasPrefix(sel.Sel.Name, "New") {
			return true
		}
	}
	return false
}

// sigText renders a signature by parameter and result types only, so renaming
// a parameter is not reported as a change.
func sigText(ft *ast.FuncType, text func(ast.Node) string) string {
	list := func(fl *ast.FieldList) []string {
		if fl == nil {
			return nil
		}
		var out []string
		for _, f := range fl.List {
			n := len(f.Names)
			if n == 0 {
				n = 1
			}
			for i := 0; i < n; i++ {
				out = append(out, normCode(text(f.Type)))
			}
		}
		return out
	}
	s := "(" + strings.Join(list(ft.Params), ", ") + ")"
	res := list(ft.Results)
	switch len(res) {
	case 0:
	case 1:
		s += " " + res[0]
	default:
		s += " (" + strings.Join(res, ", ") + ")"
	}
	return s
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// The fallback scanner reads function headers and bodies from raw text for
// files the Go parser rejects (for example Gno 0.10's `mut` qualifiers). It is
// less precise, and findings from it say so.
var (
	funcHeadRe = regexp.MustCompile(`(?m)^func\s*(\(\s*\w*\s*\*?\s*(\w+)[^)]*\)\s*)?(\w+)\s*\(`)
	importRe   = regexp.MustCompile(`"([\w./-]+)"`)
	callRe     = regexp.MustCompile(`\b(?:(\w+)\.)?(\w+)\s*\(`)
	identRe    = regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	ifGuardRe  = regexp.MustCompile(`\bif\s+([^{\n]+)\{([^}]*)\}`)
	assignRe   = regexp.MustCompile(`(?m)(?:^|[;{\s])([A-Za-z_][\w.]*(?:\[[^\]\n]*\])*)\s*(?:[-+*/%&|^]|<<|>>)?=[^=]\s*([^\n;]*)|(?:^|[;{\s])([A-Za-z_]\w*)(?:\.\w+|\[[^\]\n]*\])*\s*(?:\+\+|--)`)
	constRe    = regexp.MustCompile(`(?m)^\s*(?:const\s+|var\s+)?([A-Za-z_]\w*)\s*(?:[\w.\[\]*]+\s*)?=\s*(.+?)\s*(?://.*)?$`)
	varNameRe  = regexp.MustCompile(`(?m)^\s*(?:var\s+)?([A-Za-z_]\w*)(?:\s*,\s*[A-Za-z_]\w*)*\s+[\w.\[\]*]`)
)

func scanFallback(sh *Shape, name, src string) {
	clean := stripComments(src)
	lineOf := func(off int) int { return 1 + strings.Count(clean[:off], "\n") }

	for _, m := range AddrRe.FindAllStringIndex(clean, -1) {
		a := clean[m[0]:m[1]]
		if _, seen := sh.Addrs[a]; !seen {
			sh.Addrs[a] = Loc{File: name, Line: lineOf(m[0])}
		}
	}
	imports := map[string]string{}
	if i := strings.Index(clean, "import"); i >= 0 {
		seg := clean[i:]
		end := len(seg)
		if j := strings.Index(seg, "\nfunc "); j >= 0 {
			end = j
		}
		for _, m := range importRe.FindAllStringSubmatchIndex(seg[:end], -1) {
			p := seg[m[2]:m[3]]
			if _, seen := sh.Imports[p]; !seen {
				sh.Imports[p] = Loc{File: name, Line: lineOf(i + m[0])}
			}
			imports[path.Base(p)] = p
		}
	}
	for _, blk := range topBlocks(clean, "const") {
		for _, m := range constRe.FindAllStringSubmatch(blk, -1) {
			if m[1] == "const" {
				continue
			}
			sh.Consts[m[1]] = &Value{Name: m[1], Text: strings.Join(strings.Fields(m[2]), " "),
				Exported: ast.IsExported(m[1]), File: name}
		}
	}
	for _, blk := range topBlocks(clean, "var") {
		for _, m := range constRe.FindAllStringSubmatch(blk, -1) {
			if m[1] == "var" {
				continue
			}
			v := &Value{Name: m[1], Text: strings.Join(strings.Fields(m[2]), " "), Exported: ast.IsExported(m[1]), File: name}
			t := strings.TrimSpace(m[2])
			v.Ref = strings.Contains(t, ".New") || strings.HasPrefix(t, "&") || strings.HasPrefix(t, "make(") || strings.HasPrefix(t, "map[")
			sh.Vars[m[1]] = v
		}
		for _, m := range varNameRe.FindAllStringSubmatch(blk, -1) {
			if _, seen := sh.Vars[m[1]]; !seen && m[1] != "var" {
				sh.Vars[m[1]] = &Value{Name: m[1], Exported: ast.IsExported(m[1]), File: name}
			}
		}
	}

	for _, h := range funcHeadRe.FindAllStringSubmatchIndex(clean, -1) {
		recv := ""
		if h[4] >= 0 {
			recv = clean[h[4]:h[5]]
		}
		fname := clean[h[6]:h[7]]
		open := strings.IndexByte(clean[h[1]-1:], '(') + h[1] - 1
		closeP := matchClose(clean, open, '(', ')')
		if closeP < 0 {
			continue
		}
		params := clean[open+1 : closeP]
		bodyStart := strings.IndexByte(clean[closeP:], '{')
		if bodyStart < 0 {
			continue
		}
		bodyStart += closeP
		results := strings.TrimSpace(clean[closeP+1 : bodyStart])
		bodyEnd := matchClose(clean, bodyStart, '{', '}')
		if bodyEnd < 0 {
			bodyEnd = len(clean) - 1
		}
		body := clean[bodyStart : bodyEnd+1]
		fn := newFunc(fname, name, lineOf(h[0]))
		fn.Recv, fn.Approx = recv, true
		fn.Exported = ast.IsExported(fname) && (recv == "" || ast.IsExported(recv))
		fn.Key = fname
		switch {
		case recv != "":
			fn.Key = recv + "." + fname
		case fname == "init":
			fn.Key = "init@" + name
			for i := 2; sh.Funcs[fn.Key] != nil; i++ {
				fn.Key = "init@" + name + "#" + itoa(i)
			}
		}
		firstParam := strings.TrimSpace(strings.SplitN(params, ",", 2)[0])
		fs := strings.Fields(firstParam)
		fn.Crossing = len(fs) > 0 && fs[len(fs)-1] == "realm" || strings.Contains(body[:min(len(body), 40)], "crossing()")
		fn.Callback = strings.Contains(params, "func(") || strings.Contains(params, "interface")
		fn.ReturnRef = strings.HasPrefix(strings.TrimPrefix(results, "("), "*") || strings.Contains(results, " *") ||
			strings.Contains(results, "map[")
		fn.Sig = "(" + strings.Join(strings.Fields(params), " ") + ")"
		if results != "" {
			fn.Sig += " " + strings.Join(strings.Fields(results), " ")
		}
		for _, m := range callRe.FindAllStringSubmatch(body, -1) {
			c := m[2]
			if c == "NewBanker" && strings.Contains(body, "BankerTypeReadonly") && !strings.Contains(body, "BankerTypeRealmSend") && !strings.Contains(body, "BankerTypeRealmIssue") && !strings.Contains(body, "BankerTypeOriginSend") {
				c = "NewBankerReadonly"
			}
			fn.Calls[c] = true
			if m[1] != "" {
				fn.Calls[m[1]+"."+c] = true
				if p, imported := imports[m[1]]; imported {
					fn.PkgCalls[m[1]+"."+c] = p
				} else {
					fn.Recv1[c] = true
				}
				if mutatorRe.MatchString(c) {
					fn.Assigns[m[1]] = true
				}
			} else {
				fn.Bare[c] = true
			}
			if CheckCallRe.MatchString(c) {
				fn.Guards = append(fn.Guards, Guard{Text: "call " + c, Words: c, Identity: true})
			}
			switch c {
			case "OriginCaller":
				fn.Origin = true
			case "Previous", "PreviousRealm":
				fn.Previous = true
			}
		}
		for cn := range coinNames {
			if k := strings.Count(body, "."+cn); k > 0 {
				fn.Calls[cn] = true
				fn.CoinSites += k
			}
		}
		for _, id := range identRe.FindAllString(body, -1) {
			fn.Idents[id] = true
		}
		for _, a := range AddrRe.FindAllString(body, -1) {
			fn.Addrs[a] = true
		}
		for _, m := range assignRe.FindAllStringSubmatch(body, -1) {
			switch {
			case m[1] != "":
				root := m[1]
				if i := strings.IndexAny(root, ".["); i >= 0 {
					root = root[:i]
				}
				fn.Assigns[root] = true
				fn.SetVals[m[1]] = normCode(m[2])
			case m[3] != "":
				fn.Assigns[m[3]] = true
			}
		}
		for _, m := range ifGuardRe.FindAllStringSubmatch(body, -1) {
			if !strings.Contains(m[2], "panic(") && !errReturnRe.MatchString(m[2]) {
				continue
			}
			words := map[string]bool{}
			identity := refusalRe.MatchString(m[2])
			for _, id := range identRe.FindAllString(m[1], -1) {
				if !goWords[id] {
					words[strings.ToLower(id)] = true
				}
				if identityRe.MatchString(id) {
					identity = true
				}
			}
			list := make([]string, 0, len(words))
			for w := range words {
				list = append(list, w)
			}
			sort.Strings(list)
			fn.Guards = append(fn.Guards, Guard{Text: "if " + normCode(m[1]), Words: strings.Join(list, ","), Identity: identity})
		}
		sh.Funcs[fn.Key] = fn
	}
}

// stripComments blanks out // and /* */ comments but keeps string contents
// and every newline, so line numbers stay right.
func stripComments(src string) string {
	b := []byte(src)
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '"' || b[i] == '\'':
			q := b[i]
			for i++; i < len(b) && b[i] != q && b[i] != '\n'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case b[i] == '`':
			for i++; i < len(b) && b[i] != '`'; i++ {
			}
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '/':
			for ; i < len(b) && b[i] != '\n'; i++ {
				b[i] = ' '
			}
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			for ; i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/'); i++ {
				if b[i] != '\n' {
					b[i] = ' '
				}
			}
			if i+1 < len(b) {
				b[i], b[i+1] = ' ', ' '
				i++
			}
		}
	}
	return string(b)
}

// matchClose finds the bracket closing the one at open, skipping strings.
func matchClose(s string, open int, o, c byte) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			q := s[i]
			for i++; i < len(s) && s[i] != q && s[i] != '\n'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case '`':
			for i++; i < len(s) && s[i] != '`'; i++ {
			}
		case o:
			depth++
		case c:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// topBlocks returns the text of top-level `kw (...)` blocks and `kw x = y` lines.
func topBlocks(s, kw string) []string {
	var out []string
	re := regexp.MustCompile(`(?m)^` + kw + `\s*(\(|\w)`)
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		if s[m[2]] == '(' {
			end := matchClose(s, m[2], '(', ')')
			if end > 0 {
				out = append(out, s[m[2]+1:end])
			}
		} else {
			end := strings.IndexByte(s[m[0]:], '\n')
			if end < 0 {
				end = len(s) - m[0]
			}
			out = append(out, s[m[0]:m[0]+end])
		}
	}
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

// pauseRe: switches whose current value matters (paused, halted, enabled).
var pauseRe = regexp.MustCompile(`(?i)(paus|halt|frozen|freeze|enabled|disabled|locked|stopped|emergency|shutdown)`)

// MaxWatch caps how many values are read from the chain for one package.
const MaxWatch = 24

// WatchList names the package-level variables and constants whose current
// on-chain value a reviewer wants beside the diff: who is in charge, fees,
// limits and similar settings, and pause switches. In-charge names come
// first.
func (sh *Shape) WatchList() []string {
	var first, rest []string
	seen := map[string]bool{}
	for _, n := range sortedKeys(sh.charge) {
		first, seen[n] = append(first, n), true
	}
	for _, n := range sortedKeys(sh.Vars) {
		if seen[n] || isErrorVar(sh.Vars[n]) {
			continue
		}
		if sh.Setting(n) != "" || policyNameRe.MatchString(n) || pauseRe.MatchString(n) {
			rest, seen[n] = append(rest, n), true
		}
	}
	for _, n := range sortedKeys(sh.Consts) {
		if !seen[n] && (sh.Setting(n) != "" || policyNameRe.MatchString(n)) {
			rest = append(rest, n)
		}
	}
	out := append(first, rest...)
	if len(out) > MaxWatch {
		out = out[:MaxWatch]
	}
	return out
}

// dateOf reads time.Date(year, month, day, ...) with number arguments (a
// month may be time.January..December) as a Unix time, in UTC.
func dateOf(args []ast.Expr) (int64, bool) {
	vals := make([]int, 6)
	months := map[string]int{"January": 1, "February": 2, "March": 3, "April": 4, "May": 5, "June": 6, "July": 7, "August": 8, "September": 9, "October": 10, "November": 11, "December": 12}
	for i := 0; i < 6 && i < len(args); i++ {
		switch a := args[i].(type) {
		case *ast.BasicLit:
			v, err := strconv.Atoi(strings.ReplaceAll(a.Value, "_", ""))
			if err != nil {
				return 0, false
			}
			vals[i] = v
		case *ast.SelectorExpr:
			m, ok := months[a.Sel.Name]
			if !ok {
				return 0, false
			}
			vals[i] = m
		default:
			if i < 3 {
				return 0, false
			}
		}
	}
	if vals[0] < 1970 || vals[0] > 2200 || vals[1] < 1 || vals[1] > 12 {
		return 0, false
	}
	return time.Date(vals[0], time.Month(vals[1]), vals[2], vals[3], vals[4], vals[5], 0, time.UTC).Unix(), true
}

// isStdlibPath: a gno standard library import ("chain/banker"), not a package
// published on chain.
func isStdlibPath(p string) bool {
	return !strings.Contains(strings.SplitN(p, "/", 2)[0], ".")
}

// bodyNorm prints a body without comments, layout or parameter names.
func bodyNorm(fset *token.FileSet, body *ast.BlockStmt, params []string) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, body); err != nil {
		return ""
	}
	out := normCode(buf.String())
	for i, p := range params {
		if p != "_" && p != "" && identRe.MatchString(p) {
			out = regexp.MustCompile(`\b`+regexp.QuoteMeta(p)+`\b`).ReplaceAllString(out, "$$p"+strconv.Itoa(i+1))
		}
	}
	return out
}
