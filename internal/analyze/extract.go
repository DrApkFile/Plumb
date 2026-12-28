// Package analyze reads the shape of a Gno package (its callable functions,
// imports, constants, hard-coded addresses and sensitive calls) and compares
// two versions of it, returning the changes a reviewer should look at first.
//
// It is a reading aid, not an auditor: every finding is a place to read, and
// a clean result does not mean the new version is safe.
package analyze

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strings"
)

// Func is one function or method.
type Func struct {
	Key      string // "Name" or "Type.Name"
	Name     string
	Recv     string
	Exported bool // name exported and, for a method, its type exported too
	Crossing bool // first parameter is `realm` (or old-style crossing())
	Sig      string
	File     string
	Line     int

	Calls     map[string]bool // called names: "SendCoins" and "banker.SendCoins"
	Idents    map[string]bool // identifiers used in the body
	Addrs     map[string]bool // address literals in the body
	Assigns   map[string]bool // root names written to (x = .., x.f = .., x[k]++, x.Set(..))
	Checks    []string        // guard checks: assert-style calls and `if <identity> { panic/return }`
	Callback  bool            // takes a func-typed parameter
	ReturnRef bool            // returns a pointer, slice or map
	Approx    bool            // read by the fallback scanner, not the parser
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
	File string
	Line int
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
	names      map[string][]*Func // bare function or method name -> functions, sorted by key

	// Unparsed lists files the Go parser could not read (for example newer
	// Gno syntax); their functions come from a simpler line scanner.
	Unparsed []string
}

// byName indexes functions and methods by bare name (built once).
func (s *Shape) byName() map[string][]*Func {
	if s.names != nil {
		return s.names
	}
	s.names = map[string][]*Func{}
	keys := make([]string, 0, len(s.Funcs))
	for k := range s.Funcs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := s.Funcs[k]
		s.names[f.Name] = append(s.names[f.Name], f)
	}
	return s.names
}

// IsTestFile reports whether a file is a test or filetest, which never ship
// in the deployed package logic.
func IsTestFile(name string) bool {
	return strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno")
}

// AddrRe matches a gno.land bech32 address (g1 + 38 data characters).
var AddrRe = regexp.MustCompile(`\bg1[02-9ac-hj-np-z]{38}\b`)

// Extract reads the non-test .gno files of a package.
func Extract(pkgPath string, files map[string]string, gnoVersion string) *Shape {
	info := &Shape{
		Path:       pkgPath,
		IsRealm:    isRealmPath(pkgPath),
		GnoVersion: gnoVersion,
		Funcs:      map[string]*Func{},
		Imports:    map[string]Loc{},
		Consts:     map[string]*Value{},
		Vars:       map[string]*Value{},
		Addrs:      map[string]Loc{},
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		if !strings.HasSuffix(name, ".gno") || IsTestFile(name) {
			continue
		}
		src := files[name]
		for _, m := range AddrRe.FindAllStringIndex(src, -1) {
			a := src[m[0]:m[1]]
			if _, ok := info.Addrs[a]; !ok {
				info.Addrs[a] = Loc{name, 1 + strings.Count(src[:m[0]], "\n")}
			}
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			info.Unparsed = append(info.Unparsed, name)
			scanFallback(info, name, src)
			continue
		}
		extractFile(info, fset, f, name, src)
	}
	return info
}

// isRealmPath: realms live under /r/ (and the chain's /e/ ephemeral paths).
func isRealmPath(p string) bool {
	parts := strings.Split(p, "/")
	return len(parts) > 1 && (parts[1] == "r" || parts[1] == "e")
}

func extractFile(info *Shape, fset *token.FileSet, f *ast.File, name, src string) {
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

	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, "\"`")
		if _, ok := info.Imports[p]; !ok {
			info.Imports[p] = Loc{name, line(imp)}
		}
	}

	exportedTypes := map[string]bool{}
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.TYPE {
			for _, s := range gd.Specs {
				ts := s.(*ast.TypeSpec)
				exportedTypes[ts.Name.Name] = ts.Name.IsExported()
			}
		}
	}

	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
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
					}
					v.Ref = isRefType(vs.Type) || (vs.Type == nil && i < len(vs.Values) && isRefExpr(vs.Values[i]))
					if d.Tok == token.CONST {
						info.Consts[n.Name] = v
					} else {
						info.Vars[n.Name] = v
					}
				}
			}
		case *ast.FuncDecl:
			fn := &Func{Name: d.Name.Name, File: name, Line: line(d),
				Calls: map[string]bool{}, Idents: map[string]bool{}, Addrs: map[string]bool{}, Assigns: map[string]bool{}}
			fn.Exported = d.Name.IsExported()
			if d.Recv != nil && len(d.Recv.List) > 0 {
				fn.Recv = recvName(d.Recv.List[0].Type)
				fn.Exported = fn.Exported && exportedOrUnknown(exportedTypes, fn.Recv)
			}
			fn.Key = fn.Name
			if fn.Recv != "" {
				fn.Key = fn.Recv + "." + fn.Name
			}
			fn.Sig = sigText(d.Type, text)
			if ps := d.Type.Params; ps != nil && len(ps.List) > 0 {
				if id, ok := ps.List[0].Type.(*ast.Ident); ok && id.Name == "realm" {
					fn.Crossing = true
				}
				for _, p := range ps.List {
					if _, ok := p.Type.(*ast.FuncType); ok {
						fn.Callback = true
					}
				}
			}
			if rs := d.Type.Results; rs != nil {
				for _, r := range rs.List {
					// Pointers and maps only: a returned slice is usually a
					// fresh copy, and flagging every one is noise.
					if isPtrOrMap(r.Type) {
						fn.ReturnRef = true
					}
				}
			}
			if d.Body != nil {
				// Old-style realms mark a crossing function with crossing().
				if len(d.Body.List) > 0 {
					if es, ok := d.Body.List[0].(*ast.ExprStmt); ok {
						if ce, ok := es.X.(*ast.CallExpr); ok {
							if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "crossing" {
								fn.Crossing = true
							}
						}
					}
				}
				ast.Inspect(d.Body, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.AssignStmt:
						if n.Tok != token.DEFINE {
							for _, l := range n.Lhs {
								if r := rootIdent(l); r != "" {
									fn.Assigns[r] = true
								}
							}
						}
					case *ast.IncDecStmt:
						if r := rootIdent(n.X); r != "" {
							fn.Assigns[r] = true
						}
					case *ast.IfStmt:
						if c := guardOf(n); c != "" {
							fn.Checks = append(fn.Checks, c)
						}
					case *ast.CallExpr:
						switch fun := n.Fun.(type) {
						case *ast.Ident:
							fn.Calls[fun.Name] = true
							if CheckCallRe.MatchString(fun.Name) {
								fn.Checks = append(fn.Checks, fun.Name+"()")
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
							if x, ok := fun.X.(*ast.Ident); ok {
								fn.Calls[x.Name+"."+name] = true
							}
							if CheckCallRe.MatchString(name) {
								fn.Checks = append(fn.Checks, name+"()")
							}
							if mutatorRe.MatchString(fun.Sel.Name) {
								if r := rootIdent(fun.X); r != "" {
									fn.Assigns[r] = true
								}
							}
						}
					case *ast.Ident:
						fn.Idents[n.Name] = true
					case *ast.BasicLit:
						if n.Kind == token.STRING {
							for _, a := range AddrRe.FindAllString(n.Value, -1) {
								fn.Addrs[a] = true
							}
						}
					}
					return true
				})
			}
			info.Funcs[fn.Key] = fn
		}
	}
}

// CheckCallRe: calls that guard a function (assert/require/only helpers,
// permission wrappers, authz helpers).
var CheckCallRe = regexp.MustCompile(`(?i)^(assert\w*|only\w+|require\w*|check(owner|admin|auth|caller|role|access|permission|member)\w*|isusercall|isorigincall|withpermission|haspermission|checkpermission|doby\w+|doas\w+|authorize\w*|mustbe\w+)$`)

// identityRe: words that mark a condition as being about who is calling.
var identityRe = regexp.MustCompile(`(?i)^(caller|sender|signer|owner|owners|admin|admins|authority|operator|guardian|governor|council|member|members|minter|whitelist|allowlist|previous|previousrealm|origincaller|currentrealm|isuser|isusercall|isorigincall|author|creator|poster)$|owner|admin|perm|role|caller|authori`)

// refusalRe: an error or message that says the caller is not allowed.
var refusalRe = regexp.MustCompile(`(?i)(unauthori|forbidden|notallowed|not allowed|permission|onlyowner|only the|access denied|notowner|not owner|notadmin)`)

// guardOf returns a short name for an if-statement that refuses some callers:
// its condition mentions who is calling, and its body panics or returns. The
// name is the sorted identity words, so renaming a package (std -> runtime)
// does not look like a removed check.
func guardOf(n *ast.IfStmt) string {
	words := map[string]bool{}
	ast.Inspect(n.Cond, func(x ast.Node) bool {
		switch t := x.(type) {
		case *ast.Ident:
			if identityRe.MatchString(t.Name) {
				words[strings.ToLower(t.Name)] = true
			}
		case *ast.SelectorExpr:
			if identityRe.MatchString(t.Sel.Name) {
				words[strings.ToLower(t.Sel.Name)] = true
			}
		}
		return true
	})
	stops, refuses := false, false
	ast.Inspect(n.Body, func(x ast.Node) bool {
		switch t := x.(type) {
		case *ast.CallExpr:
			if id, ok := t.Fun.(*ast.Ident); ok && id.Name == "panic" {
				stops = true
			}
		case *ast.ReturnStmt:
			stops = true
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
		return ""
	}
	if len(words) == 0 {
		if !refuses {
			return ""
		}
		words["refusal"] = true
	}
	list := make([]string, 0, len(words))
	for w := range words {
		list = append(list, w)
	}
	sort.Strings(list)
	return "if " + strings.Join(list, "/")
}

// mutatorRe: method names that usually change the receiver (avl.Tree.Set,
// list.Append, ...).
var mutatorRe = regexp.MustCompile(`^(Set|Remove|Delete|Append|Push|Pop|Insert|Put|Clear|Add|Inc|Dec|Store|Update|Replace)\w*$`)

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

func exportedOrUnknown(types map[string]bool, name string) bool {
	if e, ok := types[name]; ok {
		return e
	}
	// Type declared in another file of the package: judge by its name.
	return ast.IsExported(name)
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
		if id, ok := t.Fun.(*ast.Ident); ok && (id.Name == "new" || id.Name == "make") {
			return true
		}
		// Constructor convention: avl.NewTree(), grc20.NewToken(...) return pointers.
		if sel, ok := t.Fun.(*ast.SelectorExpr); ok && strings.HasPrefix(sel.Sel.Name, "New") {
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
				out = append(out, text(f.Type))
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

// The fallback scanner reads function headers and bodies from raw text for
// files the Go parser rejects (for example Gno 0.10's `mut` qualifiers). It is
// less precise, and findings from it say so.
var (
	funcHeadRe = regexp.MustCompile(`(?m)^func\s*(\(\s*\w*\s*\*?\s*(\w+)[^)]*\)\s*)?(\w+)\s*\(`)
	importRe   = regexp.MustCompile(`"([\w./-]+)"`)
	callRe     = regexp.MustCompile(`\b(?:(\w+)\.)?(\w+)\s*\(`)
	identRe    = regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	ifGuardRe  = regexp.MustCompile(`\bif\s+([^{\n]+)\{[^}]*\b(?:panic\(|return\b)`)
	assignRe   = regexp.MustCompile(`(?m)(?:^|[;{\s])([A-Za-z_]\w*)(?:\.\w+|\[[^\]\n]*\])*\s*(?:[-+*/%&|^]|<<|>>)?=[^=]|(?:^|[;{\s])([A-Za-z_]\w*)(?:\.\w+|\[[^\]\n]*\])*\s*(?:\+\+|--)`)
	constRe    = regexp.MustCompile(`(?m)^\s*(?:const\s+)?([A-Za-z_]\w*)\s*(?:[\w.\[\]*]+\s*)?=\s*(.+?)\s*(?://.*)?$`)
)

func scanFallback(info *Shape, name, src string) {
	clean := stripComments(src)
	lineOf := func(off int) int { return 1 + strings.Count(clean[:off], "\n") }

	// imports: single line or block
	if i := strings.Index(clean, "import"); i >= 0 {
		seg := clean[i:]
		end := len(seg)
		if j := strings.Index(seg, "\nfunc "); j >= 0 {
			end = j
		}
		for _, m := range importRe.FindAllStringSubmatchIndex(seg[:end], -1) {
			p := seg[m[2]:m[3]]
			if strings.Contains(p, "/") || !strings.Contains(p, " ") {
				if _, ok := info.Imports[p]; !ok {
					info.Imports[p] = Loc{name, lineOf(i + m[0])}
				}
			}
		}
	}
	// top-level const blocks
	for _, blk := range topBlocks(clean, "const") {
		for _, m := range constRe.FindAllStringSubmatch(blk, -1) {
			if m[1] == "const" {
				continue
			}
			info.Consts[m[1]] = &Value{Name: m[1], Text: strings.Join(strings.Fields(m[2]), " "),
				Exported: ast.IsExported(m[1]), File: name}
		}
	}

	heads := funcHeadRe.FindAllStringSubmatchIndex(clean, -1)
	for _, h := range heads {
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
		fn := &Func{Name: fname, Recv: recv, File: name, Line: lineOf(h[0]), Approx: true,
			Calls: map[string]bool{}, Idents: map[string]bool{}, Addrs: map[string]bool{}, Assigns: map[string]bool{}}
		fn.Exported = ast.IsExported(fname) && (recv == "" || ast.IsExported(recv))
		fn.Key = fname
		if recv != "" {
			fn.Key = recv + "." + fname
		}
		firstParam := strings.TrimSpace(strings.SplitN(params, ",", 2)[0])
		fs := strings.Fields(firstParam)
		fn.Crossing = len(fs) > 0 && fs[len(fs)-1] == "realm" || strings.Contains(body[:min(len(body), 40)], "crossing()")
		fn.Callback = strings.Contains(params, "func(")
		fn.ReturnRef = strings.HasPrefix(strings.TrimPrefix(results, "("), "*") || strings.Contains(results, " *") ||
			strings.Contains(results, "map[")
		fn.Sig = "(" + strings.Join(strings.Fields(params), " ") + ")"
		if results != "" {
			fn.Sig += " " + strings.Join(strings.Fields(results), " ")
		}
		for _, m := range callRe.FindAllStringSubmatch(body, -1) {
			if m[2] == "NewBanker" && strings.Contains(body, "BankerTypeReadonly") && !strings.Contains(body, "BankerTypeRealmSend") && !strings.Contains(body, "BankerTypeRealmIssue") && !strings.Contains(body, "BankerTypeOriginSend") {
				m[2] = "NewBankerReadonly"
			}
			fn.Calls[m[2]] = true
			if m[1] != "" {
				fn.Calls[m[1]+"."+m[2]] = true
			}
		}
		for _, id := range identRe.FindAllString(body, -1) {
			fn.Idents[id] = true
		}
		for _, m := range assignRe.FindAllStringSubmatch(body, -1) {
			if m[1] != "" {
				fn.Assigns[m[1]] = true
			} else if m[2] != "" {
				fn.Assigns[m[2]] = true
			}
		}
		for _, m := range callRe.FindAllStringSubmatch(body, -1) {
			if m[1] != "" && mutatorRe.MatchString(m[2]) {
				fn.Assigns[m[1]] = true
			}
		}
		for _, a := range AddrRe.FindAllString(body, -1) {
			fn.Addrs[a] = true
		}
		for _, m := range callRe.FindAllStringSubmatch(body, -1) {
			if CheckCallRe.MatchString(m[2]) {
				fn.Checks = append(fn.Checks, m[2]+"()")
			}
		}
		for _, m := range ifGuardRe.FindAllStringSubmatch(body, -1) {
			words := map[string]bool{}
			for _, id := range identRe.FindAllString(m[1], -1) {
				if identityRe.MatchString(id) {
					words[strings.ToLower(id)] = true
				}
			}
			if len(words) > 0 {
				list := make([]string, 0, len(words))
				for w := range words {
					list = append(list, w)
				}
				sort.Strings(list)
				fn.Checks = append(fn.Checks, "if "+strings.Join(list, "/"))
			}
		}
		info.Funcs[fn.Key] = fn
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
