package source

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPkgPathFromArg(t *testing.T) {
	good := map[string]string{
		"gno.land/r/demo/foo":                                   "gno.land/r/demo/foo",
		"https://gno.land/r/demo/foo":                           "gno.land/r/demo/foo",
		"https://gno.land/r/demo/foo/":                          "gno.land/r/demo/foo",
		"https://gno.land/r/demo/foo$source&file=foo.gno":       "gno.land/r/demo/foo",
		"https://test12.testnets.gno.land/r/imara/v2:some/page": "gno.land/r/imara/v2",
		"r/demo/foo":          "gno.land/r/demo/foo",
		"/p/nt/avl/v0":        "gno.land/p/nt/avl/v0",
		" gno.land/p/demo/x ": "gno.land/p/demo/x",
	}
	for in, want := range good {
		got, err := PkgPathFromArg(in, "")
		if err != nil || got != want {
			t.Errorf("PkgPathFromArg(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "example.com/x", "gno.land/r/../p/x", "r/a b", "hello"} {
		if got, err := PkgPathFromArg(bad, ""); err == nil {
			t.Errorf("PkgPathFromArg(%q) = %q, want an error", bad, got)
		}
	}
	if got, _ := PkgPathFromArg("r/x/y", "example.land"); got != "example.land/r/x/y" {
		t.Errorf("custom domain: got %q", got)
	}
}

func TestModuleAndVersion(t *testing.T) {
	mod := "# comment\nmodule = \"gno.land/r/imara/v3\"\ngno = \"0.9\"\n"
	if got := ModulePath(mod); got != "gno.land/r/imara/v3" {
		t.Errorf("ModulePath = %q", got)
	}
	if got := GnoVersion(mod); got != "0.9" {
		t.Errorf("GnoVersion = %q", got)
	}
	deployed := mod + "\n[addpkg]\n  creator = \"g1tpq0klxwkd5m48hahagwnstrvqepaz7rzw4t0l\"\n"
	if got := Creator(deployed); got != "g1tpq0klxwkd5m48hahagwnstrvqepaz7rzw4t0l" {
		t.Errorf("Creator = %q", got)
	}
	if got := Creator("[other]\ncreator = \"x\"\n"); got != "" {
		t.Errorf("Creator outside [addpkg] = %q", got)
	}
	if got := ModulePath("module gno.land/p/old\n"); got != "gno.land/p/old" {
		t.Errorf("old gno.mod: %q", got)
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.gno", "package a\n")
	write("a_test.gno", "package a\n")
	write("gnomod.toml", "module = \"gno.land/r/x/a\"\n")
	write("notes.txt", "ignored")
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	write("sub/b.gno", "package b\n")
	p, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.FileNames(), ","); got != "a.gno,a_test.gno,gnomod.toml" {
		t.Errorf("files = %s", got)
	}
	if p.Path != "gno.land/r/x/a" {
		t.Errorf("path = %q", p.Path)
	}
	if _, err := LoadDir(t.TempDir()); err == nil {
		t.Error("empty dir should fail")
	}
}

// fakeNode answers abci_query vm/qfile the way a gno.land node does.
func fakeNode(t *testing.T, pkgs map[string]map[string]string, hook func(path string) string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Method string
			Params struct{ Path, Data string }
		}
		if err := json.Unmarshal(b, &req); err != nil || req.Method != "abci_query" || req.Params.Path != "vm/qfile" {
			http.Error(w, "bad request", 400)
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(req.Params.Data)
		q := string(raw)
		if hook != nil {
			if ans := hook(q); ans != "" {
				_, _ = w.Write([]byte(ans))
				return
			}
		}
		answer := func(data string) {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"x","result":{"response":{"ResponseBase":{"Error":null,"Data":"` +
				base64.StdEncoding.EncodeToString([]byte(data)) + `","Events":null,"Log":"","Info":""},"Key":null,"Value":null,"Proof":null,"Height":"0"}}}`))
		}
		fail := func(log string) {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"x","result":{"response":{"ResponseBase":{"Error":{"@type":"/vm.InvalidPackageError"},"Data":null,"Log":` +
				mustJSON(log) + `}}}}`))
		}
		if files, ok := pkgs[q]; ok {
			var names []string
			for n := range files {
				names = append(names, n)
			}
			answer(strings.Join(sortStrings(names), "\n"))
			return
		}
		i := strings.LastIndex(q, "/")
		if files, ok := pkgs[q[:i]]; ok {
			if body, ok := files[q[i+1:]]; ok {
				answer(body)
				return
			}
		}
		fail("package \"" + q + "\" is not available")
	}))
}

func mustJSON(s string) string { b, _ := json.Marshal(s); return string(b) }

func sortStrings(s []string) []string {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s
}

func TestLoadRemote(t *testing.T) {
	srv := fakeNode(t, map[string]map[string]string{
		"gno.land/r/demo/foo": {"foo.gno": "package foo\n", "gnomod.toml": "module = \"gno.land/r/demo/foo\"\n"},
	}, nil)
	defer srv.Close()
	c := &Client{Remote: srv.URL}
	p, err := c.Load(context.Background(), "https://gno.land/r/demo/foo$source", "")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Remote || p.Path != "gno.land/r/demo/foo" || p.Files["foo.gno"] != "package foo\n" || len(p.Files) != 2 {
		t.Fatalf("unexpected package %+v", p)
	}
	_, err = c.Load(context.Background(), "gno.land/r/demo/missing", "")
	if err == nil || !strings.Contains(err.Error(), "no package at this path") {
		t.Fatalf("missing package: %v", err)
	}
}

func TestLoadRemoteRefusesStrangeNames(t *testing.T) {
	for _, evil := range []string{"../../etc/passwd", "a/b.gno", ".."} {
		srv := fakeNode(t, nil, func(q string) string {
			if q == "gno.land/r/x/y" {
				return `{"jsonrpc":"2.0","id":"x","result":{"response":{"ResponseBase":{"Error":null,"Data":"` +
					base64.StdEncoding.EncodeToString([]byte("ok.gno\n"+evil)) + `"}}}}`
			}
			return `{"jsonrpc":"2.0","id":"x","result":{"response":{"ResponseBase":{"Error":null,"Data":"` +
				base64.StdEncoding.EncodeToString([]byte("package y")) + `"}}}}`
		})
		_, err := (&Client{Remote: srv.URL}).LoadRemote(context.Background(), "gno.land/r/x/y")
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "strange file name") {
			t.Errorf("name %q: want refusal, got %v", evil, err)
		}
	}
}

func TestQueryErrors(t *testing.T) {
	cases := map[string]string{
		`{"jsonrpc":"2.0","id":"x","error":{"code":-32603,"message":"Internal error","data":"boom"}}`: "Internal error",
		`not json`:                   "did not answer with JSON-RPC",
		`{"jsonrpc":"2.0","id":"x"}`: "empty answer",
		`{"jsonrpc":"2.0","id":"x","result":{"response":{"ResponseBase":{"Error":{"msg":"x"},"Log":"out of gas"}}}}`: "out of gas",
	}
	for body, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
		_, err := (&Client{Remote: srv.URL}).Query(context.Background(), "vm/qfile", []byte("x"))
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("body %q: got %v, want %q", body, err, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer srv.Close()
	if _, err := (&Client{Remote: srv.URL}).Query(context.Background(), "vm/qfile", nil); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Errorf("502: %v", err)
	}
}

// A hostile or broken node must not make the tool read without limit.
func TestRemoteLimits(t *testing.T) {
	ans := func(data []byte) string {
		return `{"jsonrpc":"2.0","id":"x","result":{"response":{"ResponseBase":{"Error":null,"Data":"` + base64.StdEncoding.EncodeToString(data) + `"}}}}`
	}
	// too many files
	var names []string
	for i := 0; i <= MaxFiles; i++ {
		names = append(names, "f"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+itoaT(i)+".gno")
	}
	srv := fakeNode(t, nil, func(q string) string {
		if q == "gno.land/r/x/y" {
			return ans([]byte(strings.Join(names, "\n")))
		}
		return ans([]byte("package y"))
	})
	_, err := (&Client{Remote: srv.URL}).LoadRemote(context.Background(), "gno.land/r/x/y")
	srv.Close()
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("too many files: %v", err)
	}
	// one file too large
	srv = fakeNode(t, nil, func(q string) string {
		if q == "gno.land/r/x/y" {
			return ans([]byte("big.gno"))
		}
		return ans(make([]byte, MaxFileSize+1))
	})
	_, err = (&Client{Remote: srv.URL}).LoadRemote(context.Background(), "gno.land/r/x/y")
	srv.Close()
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("large file: %v", err)
	}
	// answer body too large
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","result":"`))
		chunk := []byte(strings.Repeat("A", 1<<20))
		for i := 0; i < 10; i++ {
			_, _ = w.Write(chunk)
		}
	}))
	_, err = (&Client{Remote: srv.URL}).Query(context.Background(), "vm/qfile", []byte("x"))
	srv.Close()
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("large body: %v", err)
	}
}

func itoaT(i int) string {
	s := ""
	if i == 0 {
		return "0"
	}
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}

func TestDeps(t *testing.T) {
	tree := t.TempDir()
	pkg := filepath.Join(tree, "gno.land", "p", "x", "own")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(pkg, "own.gno"), []byte("package own\n"), 0o644)
	realm := filepath.Join(tree, "gno.land", "r", "x", "v")
	os.MkdirAll(realm, 0o755)
	if got := FindTree(realm, "gno.land/r/x/v"); got != tree {
		t.Fatalf("FindTree = %q, want %q", got, tree)
	}
	if got := FindTree(realm, "gno.land/r/other"); got != "" {
		t.Fatalf("FindTree with the wrong path = %q", got)
	}
	d := &Deps{}
	p, err := d.Load(context.Background(), "gno.land/p/x/own", []string{tree})
	if err != nil || p.Files["own.gno"] == "" || p.Path != "gno.land/p/x/own" {
		t.Fatalf("Load = %+v, %v", p, err)
	}
	for _, bad := range []string{"gno.land/../../etc", "gno.land/p/x/../../../secret", `gno.land\p`, "gno.land/p/x y", "/etc/passwd", "chain/banker"} {
		if _, err := d.Load(context.Background(), bad, []string{tree}); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
	// Not in the tree and the node not allowed: not found, nothing fetched.
	if _, err := d.Load(context.Background(), "gno.land/p/x/missing", []string{tree}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if !IsStdlib("chain/runtime") || IsStdlib("gno.land/p/nt/avl/v0") {
		t.Fatal("IsStdlib")
	}
}

func TestLoadDirRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("token=hunter2"), 0o600)
	os.WriteFile(filepath.Join(dir, "a.gno"), []byte("package a\n"), 0o644)
	if err := os.Symlink(secret, filepath.Join(dir, "README.md")); err != nil {
		t.Skip("no symlinks here")
	}
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a link was followed: %v", err)
	}
}
