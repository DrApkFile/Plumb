// Package source loads the files of a Gno package, either from a local
// directory or from a gno.land node over RPC (the vm/qfile query that gnoweb's
// $source view also uses).
package source

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Package is a set of files under one name.
type Package struct {
	// Name is what the user typed, cleaned: a package path or a directory.
	Name string
	// Path is the package path when known (from the chain, or from a local
	// gnomod.toml); empty otherwise.
	Path string
	// Remote is true when the files came from a node.
	Remote bool
	Files  map[string]string
}

// FileNames returns the file names in sorted order.
func (p *Package) FileNames() []string {
	names := make([]string, 0, len(p.Files))
	for n := range p.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Limits on what we read, so a hostile node or a wrong directory cannot make
// the tool read gigabytes.
const (
	MaxFiles    = 500
	MaxFileSize = 2 << 20  // 2 MiB, well above gno.land's own per-file limits
	MaxTotal    = 32 << 20 // per package
	maxRPCBody  = 8 << 20
)

// badName reports a file name that is not a plain name, or holds control or
// hidden characters that could disturb a terminal or a reader.
func badName(name string) bool {
	if name == "" || name == "." || name == ".." || name != path.Base(name) || strings.ContainsAny(name, "/\\") {
		return true
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f) || (c >= 0x200b && c <= 0x200f) ||
			(c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) || c == 0x2060 || c == 0xfeff || c == 0x061c {
			return true
		}
	}
	return false
}

// IsLocal reports whether arg names something on disk. A path that exists is
// local; so is anything starting with ".", "/" or "~".
func IsLocal(arg string) bool {
	if strings.HasPrefix(arg, ".") || strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "~") {
		return true
	}
	if _, err := os.Stat(arg); err == nil {
		return true
	}
	return false
}

// PkgPathFromArg turns what a user may paste into a package path:
//
//	gno.land/r/demo/foo          -> gno.land/r/demo/foo
//	https://gno.land/r/demo/foo  -> gno.land/r/demo/foo
//	https://gno.land/r/demo/foo$source&file=foo.gno -> gno.land/r/demo/foo
//	r/demo/foo, /r/demo/foo      -> gno.land/r/demo/foo
//
// gnoweb serves every network's packages under paths that start /r/ or /p/,
// while the package path itself always starts with the chain domain
// (gno.land), so a URL from a testnet's gnoweb maps the same way. Pass domain
// to use a chain domain other than gno.land.
func PkgPathFromArg(arg, domain string) (string, error) {
	if domain == "" {
		domain = "gno.land"
	}
	s := strings.TrimSpace(arg)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("cannot read %q as a URL: %w", arg, err)
		}
		// gnoweb puts $source, $help and the like in the path itself.
		s = u.Path
	}
	// gnoweb's view selectors and the realm render argument come after $ and :
	if i := strings.IndexAny(s, "$:?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimPrefix(s, "/")
	switch {
	case strings.HasPrefix(s, domain+"/"):
	case strings.HasPrefix(s, "r/"), strings.HasPrefix(s, "p/"):
		s = domain + "/" + s
	default:
		return "", fmt.Errorf("%q is not a local directory or a package path like %s/r/<namespace>/<name>", arg, domain)
	}
	if strings.Contains(s, "..") || strings.ContainsAny(s, " \t\n\\") {
		return "", fmt.Errorf("%q is not a valid package path", arg)
	}
	return s, nil
}

// HostOf returns the host of a pasted web address, or "".
func HostOf(arg string) string {
	if !strings.HasPrefix(arg, "http://") && !strings.HasPrefix(arg, "https://") {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(arg))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// LoadDir reads the package files of a directory: .gno files, gnomod.toml,
// README/LICENSE. It does not descend into subdirectories, because in Gno a
// subdirectory is a different package.
func LoadDir(dir string) (*Package, error) {
	if strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, dir[2:])
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	p := &Package{Name: filepath.Clean(dir), Files: map[string]string{}}
	total := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !IsPackageFile(name) {
			continue
		}
		if badName(name) {
			return nil, fmt.Errorf("%s: refusing a file name with control or hidden characters (%q)", dir, name)
		}
		full := filepath.Join(dir, name)
		// A link could point anywhere on this machine (a secret, the
		// environment), and its target would be printed in the report.
		info, err := os.Lstat(full)
		if err != nil {
			return nil, err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symbolic link; plumb reads only plain files", full)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		f, err := os.Open(full)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		if len(b) > MaxFileSize {
			return nil, fmt.Errorf("%s is larger than %d bytes", full, MaxFileSize)
		}
		p.Files[name] = string(b)
		total += len(b)
		if total > MaxTotal {
			return nil, fmt.Errorf("%s holds more than %d bytes of package files", dir, MaxTotal)
		}
		if len(p.Files) > MaxFiles {
			return nil, fmt.Errorf("%s holds more than %d package files", dir, MaxFiles)
		}
	}
	if len(p.Files) == 0 {
		return nil, fmt.Errorf("%s holds no .gno files", dir)
	}
	if mod, ok := p.Files["gnomod.toml"]; ok {
		p.Path = ModulePath(mod)
	}
	return p, nil
}

// IsPackageFile reports whether a file name belongs in a package listing.
func IsPackageFile(name string) bool {
	switch {
	case strings.HasSuffix(name, ".gno"), name == "gnomod.toml", name == "gno.mod":
		return true
	case name == "README.md", name == "README", name == "LICENSE", name == "LICENSE.md":
		return true
	}
	return false
}

// ModulePath reads `module = "..."` from gnomod.toml (or `module x` from the
// older gno.mod format) without a TOML dependency.
func ModulePath(mod string) string {
	for _, line := range strings.Split(mod, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "module") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "module"))
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
		rest = strings.Trim(rest, `"' `)
		if rest != "" {
			return rest
		}
	}
	return ""
}

// Creator reads the deployer address that the chain records in the
// `[addpkg]` section of a deployed package's gnomod.toml.
func Creator(mod string) string {
	in := false
	for _, line := range strings.Split(mod, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in = line == "[addpkg]"
			continue
		}
		if in && strings.HasPrefix(line, "creator") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "creator"))
			if !strings.HasPrefix(rest, "=") {
				continue // creator_name = ..., not the deployer
			}
			rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
			return strings.Trim(rest, `"' `)
		}
	}
	return ""
}

// GnoVersion reads `gno = "0.9"` from gnomod.toml.
func GnoVersion(mod string) string {
	for _, line := range strings.Split(mod, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gno ") || strings.HasPrefix(line, "gno=") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "gno"))
			rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
			return strings.Trim(rest, `"' `)
		}
	}
	return ""
}

// Client reads packages from a gno.land node's JSON-RPC endpoint.
type Client struct {
	Remote string // e.g. https://rpc.gno.land:443
	HTTP   *http.Client
	Height int64 // 0 = latest
}

// ErrNotFound means the node has no package at that path.
var ErrNotFound = errors.New("package not found")

// Query runs one abci_query and returns the decoded Data bytes.
func (c *Client) Query(ctx context.Context, qpath string, data []byte) ([]byte, error) {
	params := map[string]any{"path": qpath, "data": base64.StdEncoding.EncodeToString(data)}
	if c.Height > 0 {
		params["height"] = fmt.Sprint(c.Height)
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "plumb", "method": "abci_query", "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Remote, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{
			Timeout: 30 * time.Second,
			// Never follow a redirect: it could silently move the read to
			// another node or from https to http.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", c.Remote, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxRPCBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRPCBody {
		return nil, fmt.Errorf("%s sent more than %d bytes", c.Remote, maxRPCBody)
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return nil, fmt.Errorf("%s answered with a redirect (HTTP %d) to %q; plumb does not follow redirects, pass the final address with -remote", c.Remote, res.StatusCode, res.Header.Get("Location"))
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered HTTP %d", c.Remote, res.StatusCode)
	}
	var out struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
		Result *struct {
			Response struct {
				ResponseBase struct {
					Error json.RawMessage `json:"Error"`
					Data  []byte          `json:"Data"`
					Log   string          `json:"Log"`
				} `json:"ResponseBase"`
			} `json:"response"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s did not answer with JSON-RPC: %w", c.Remote, err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("%s: %s %s", c.Remote, out.Error.Message, out.Error.Data)
	}
	if out.Result == nil {
		return nil, fmt.Errorf("%s gave an empty answer", c.Remote)
	}
	rb := out.Result.Response.ResponseBase
	// A failed query is still HTTP 200; the failure sits in ResponseBase.Error.
	if len(rb.Error) > 0 && string(rb.Error) != "null" {
		msg := rb.Log
		if msg == "" {
			msg = string(rb.Error)
		}
		if strings.Contains(msg, "not available") || strings.Contains(msg, "not found") ||
			strings.Contains(string(rb.Error), "InvalidPackageError") || strings.Contains(string(rb.Error), "InvalidFileError") {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, firstLine(msg))
		}
		return nil, fmt.Errorf("query %s failed: %s", qpath, firstLine(msg))
	}
	return rb.Data, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// LoadRemote fetches every file of a package from the node.
func (c *Client) LoadRemote(ctx context.Context, pkgPath string) (*Package, error) {
	listing, err := c.Query(ctx, "vm/qfile", []byte(pkgPath))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%s: no package at this path on %s", pkgPath, c.Remote)
		}
		return nil, err
	}
	p := &Package{Name: pkgPath, Path: pkgPath, Remote: true, Files: map[string]string{}}
	total := 0
	for _, name := range strings.Split(strings.TrimSpace(string(listing)), "\n") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		// File names come from the node: refuse anything that is not a plain
		// file name, so output paths can never escape or mislead.
		if badName(name) {
			return nil, fmt.Errorf("%s listed a strange file name %q", c.Remote, name)
		}
		if len(p.Files) >= MaxFiles {
			return nil, fmt.Errorf("%s lists more than %d files", pkgPath, MaxFiles)
		}
		body, err := c.Query(ctx, "vm/qfile", []byte(pkgPath+"/"+name))
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", pkgPath, name, err)
		}
		if len(body) > MaxFileSize {
			return nil, fmt.Errorf("%s/%s is larger than %d bytes", pkgPath, name, MaxFileSize)
		}
		p.Files[name] = string(body)
		total += len(body)
		if total > MaxTotal {
			return nil, fmt.Errorf("%s is larger than %d bytes in total", pkgPath, MaxTotal)
		}
	}
	if len(p.Files) == 0 {
		return nil, fmt.Errorf("%s has no files", pkgPath)
	}
	return p, nil
}

// Load reads arg as a local directory or a package path.
func (c *Client) Load(ctx context.Context, arg, domain string) (*Package, error) {
	if IsLocal(arg) {
		return LoadDir(arg)
	}
	pp, err := PkgPathFromArg(arg, domain)
	if err != nil {
		return nil, err
	}
	return c.LoadRemote(ctx, pp)
}

// MaxDeps caps how many imported packages are read for one package, imports
// of imports included; MaxDepDepth caps how many levels down.
const (
	MaxDeps     = 120
	MaxDepDepth = 6
)

// importPathRe: what a package path may look like before plumb reads it from
// disk or a node. It keeps "..", backslashes and odd characters out, since an
// import path comes from the code being reviewed.
var importPathRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]*(/[A-Za-z0-9_][A-Za-z0-9_.\-]*)+$`)

// IsStdlib reports whether an import is part of Gno's standard library (its
// first element has no dot), which plumb does not read.
func IsStdlib(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return !strings.Contains(first, ".")
}

// FindTree returns the folder that holds dir's package tree, laid out by
// package path the way gno's examples/ folder is (TREE/gno.land/p/...): dir
// must end with the package's own path. It returns "" otherwise.
func FindTree(dir, pkgPath string) string {
	if pkgPath == "" || !importPathRe.MatchString(pkgPath) {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	slash := filepath.ToSlash(abs)
	if !strings.HasSuffix(slash, "/"+pkgPath) {
		return ""
	}
	return filepath.FromSlash(strings.TrimSuffix(slash, "/"+pkgPath))
}

// Deps reads the packages that a package imports, from a local tree or from
// the node, with the same limits as any package.
type Deps struct {
	Client *Client
	// UseNode allows reading imports from the node.
	UseNode bool
	// Trees are local package trees to look in first.
	Trees []string
	cache map[string]*Package
	errs  map[string]error
}

// Load reads one imported package. Standard library packages and malformed
// paths are refused.
func (d *Deps) Load(ctx context.Context, pkgPath string, trees []string) (*Package, error) {
	if IsStdlib(pkgPath) {
		return nil, errors.New("standard library")
	}
	if !importPathRe.MatchString(pkgPath) || strings.Contains(pkgPath, "..") {
		return nil, fmt.Errorf("refusing an odd import path %q", pkgPath)
	}
	key := strings.Join(trees, "|") + "|" + pkgPath
	if d.cache == nil {
		d.cache, d.errs = map[string]*Package{}, map[string]error{}
	}
	if p, ok := d.cache[key]; ok {
		return p, d.errs[key]
	}
	p, err := d.load(ctx, pkgPath, trees)
	d.cache[key], d.errs[key] = p, err
	return p, err
}

// FromNode lists the imported packages that were read from the node (not
// from a local tree), by path.
func (d *Deps) FromNode() []*Package {
	var out []*Package
	seen := map[string]bool{}
	for _, p := range d.cache {
		if p != nil && p.Remote && !seen[p.Path] {
			seen[p.Path] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (d *Deps) load(ctx context.Context, pkgPath string, trees []string) (*Package, error) {
	for _, t := range append(append([]string{}, trees...), d.Trees...) {
		dir := filepath.Join(t, filepath.FromSlash(pkgPath))
		rel, err := filepath.Rel(t, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		if st, err := os.Lstat(dir); err == nil && st.IsDir() {
			p, err := LoadDir(dir)
			if err != nil {
				return nil, err
			}
			p.Path = pkgPath
			return p, nil
		}
	}
	if !d.UseNode || d.Client == nil {
		return nil, ErrNotFound
	}
	return d.Client.LoadRemote(ctx, pkgPath)
}
