package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

const v1, v2 = "../../testdata/vault/v1", "../../testdata/vault/v2"

func TestCLI(t *testing.T) {
	code, out, _ := runCLI(v1, v2)
	if code != 0 || !strings.Contains(out, "What to read first: 4 high") {
		t.Fatalf("plain run: code %d\n%s", code, out)
	}
	// flags after the positional arguments
	if code, _, _ := runCLI(v1, v2, "-fail-on", "high"); code != exitFindings {
		t.Fatalf("-fail-on high: code %d, want %d", code, exitFindings)
	}
	if code, _, _ := runCLI("-fail-on", "high", v1, v1); code != 0 {
		t.Fatalf("same version with -fail-on: code %d", code)
	}
	code, out, _ = runCLI("-format", "json", "-summary", v1, v2)
	var res struct {
		Findings []struct{ Severity, Rule string }
		Counts   map[string]int
	}
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || res.Counts["high"] != 4 {
		t.Fatalf("json: code %d %v", code, res.Counts)
	}
	code, out, _ = runCLI("-format", "markdown", v1, v2)
	if code != 0 || !strings.HasPrefix(out, "### plumb:") {
		t.Fatalf("markdown: %d %q", code, out[:40])
	}
}

func TestCLIUsageErrors(t *testing.T) {
	cases := [][]string{
		{v1},
		{v1, v2, v2},
		{"-format", "xml", v1, v2},
		{"-fail-on", "urgent", v1, v2},
		{"-color", "pink", v1, v2},
		{"-context", "-1", v1, v2},
		{"-nosuchflag", v1, v2},
	}
	for _, c := range cases {
		if code, _, errs := runCLI(c...); code != exitUsage || errs == "" {
			t.Errorf("%v: code %d, stderr %q", c, code, errs)
		}
	}
	if code, out, _ := runCLI("-h"); code != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("-h: %d", code)
	}
	if code, out, _ := runCLI("-version"); code != 0 || !strings.HasPrefix(out, "plumb ") {
		t.Errorf("-version: %d %q", code, out)
	}
}

func TestCLIErrors(t *testing.T) {
	code, _, errs := runCLI("./does-not-exist", v2)
	if code != exitError || !strings.Contains(errs, "old version") {
		t.Errorf("missing dir: %d %q", code, errs)
	}
	code, _, errs = runCLI("-remote", "http://127.0.0.1:1", "-timeout", "2s", v1, "gno.land/r/demo/vault/v9")
	if code != exitError || !strings.Contains(errs, "new version") {
		t.Errorf("unreachable node: %d %q", code, errs)
	}
	code, _, errs = runCLI(v1, "not-a-path")
	if code != exitError || !strings.Contains(errs, "not a local directory or a package path") {
		t.Errorf("bad path: %d %q", code, errs)
	}
}

func TestPlainHTTPWarning(t *testing.T) {
	_, _, errs := runCLI("-remote", "http://203.0.113.9:26657", "-timeout", "1s", v1, "gno.land/r/x/y")
	if !strings.Contains(errs, "plain http") {
		t.Errorf("no plain-http warning: %q", errs)
	}
	_, _, errs = runCLI("-remote", "http://127.0.0.1:1", "-timeout", "1s", v1, "gno.land/r/x/y")
	if strings.Contains(errs, "plain http") {
		t.Errorf("warned for a local node: %q", errs)
	}
	if !isLoopback("http://localhost:26657") || isLoopback("http://gno.land") {
		t.Error("isLoopback")
	}
}

// TestLive runs against a real node when PLUMB_LIVE_RPC is set, for example
// a local `gnoland start -lazy` (which loads the gno examples).
func TestLive(t *testing.T) {
	rpc := os.Getenv("PLUMB_LIVE_RPC")
	if rpc == "" {
		t.Skip("set PLUMB_LIVE_RPC to a node address to run")
	}
	code, out, errs := runCLI("-remote", rpc, "-summary", "gno.land/r/docs/minisocial/v1", "gno.land/r/docs/minisocial/v2")
	if code != 0 || !strings.Contains(out, "New function: UpdatePost") || !strings.Contains(out, "(on chain, read from ") {
		t.Fatalf("live run: code %d\n%s\n%s", code, out, errs)
	}
}

// Files that are not valid UTF-8 or Go, and empty files, must not crash it.
func TestHostileLocalFiles(t *testing.T) {
	dir := t.TempDir()
	a, b := dir+"/a", dir+"/b"
	_ = os.Mkdir(a, 0o755)
	_ = os.Mkdir(b, 0o755)
	_ = os.WriteFile(a+"/x.gno", []byte("package x\nfunc F(cur realm) { if caller != owner { panic(1) } ; n = 1 }\n"), 0o644)
	_ = os.WriteFile(b+"/x.gno", []byte("package x\nfunc F(cur realm) { \xff\xfe\x00 n = 1 }\n\x1b[2Jfunc {{{{ ((((\n"), 0o644)
	_ = os.WriteFile(b+"/empty.gno", nil, 0o644)
	for _, f := range []string{"text", "markdown", "json"} {
		code, out, errs := runCLI("-format", f, a, b)
		if code != 0 {
			t.Fatalf("%s: code %d %s", f, code, errs)
		}
		if strings.Contains(out, "\x1b[2J") {
			t.Fatalf("%s: raw escape reached the output", f)
		}
	}
}

func TestArgsEdgeCases(t *testing.T) {
	if code, _, errs := runCLI("-height", "-5", v1, v2); code != exitUsage || !strings.Contains(errs, "-height") {
		t.Errorf("negative height: %d %q", code, errs)
	}
	// after --, a name starting with - is a path, not a flag
	if code, _, errs := runCLI("-summary", "--", v1, "-not-a-flag"); code != exitError || !strings.Contains(errs, "new version") {
		t.Errorf("-- handling: %d %q", code, errs)
	}
	_, _, errs := runCLI("-remote", "http://127.0.0.1:1", "-timeout", "1s", "https://test12.testnets.gno.land/r/x/y", v2)
	if !strings.Contains(errs, "link from test12.testnets.gno.land") {
		t.Errorf("no host mismatch warning: %q", errs)
	}
}

// A high finding anywhere must trip -fail-on high, whatever else is listed
// first (regression: a changed deployer used to be put first).
func TestFailOnSeesEveryFinding(t *testing.T) {
	dir := t.TempDir()
	mk := func(side, creator string, extra string) string {
		d := dir + "/" + side
		_ = os.Mkdir(d, 0o755)
		_ = os.WriteFile(d+"/gnomod.toml", []byte("module = \"gno.land/r/x/y\"\n\n[addpkg]\n  creator = \""+creator+"\"\n"), 0o644)
		_ = os.WriteFile(d+"/y.gno", []byte("package y\nvar owner address\n"+extra), 0o644)
		return d
	}
	a := mk("a", "g1tpq0klxwkd5m48hahagwnstrvqepaz7rzw4t0l", "")
	b := mk("b", "g1lk9wxrt8ddhd0xmnvv9e8vtk5yyq0lr2ln9snv", "func Drain(cur realm) { banker.NewBanker(banker.BankerTypeRealmSend).SendCoins(x, y, z) }\n")
	code, out, _ := runCLI("-fail-on", "high", "-summary", a, b)
	if code != exitFindings {
		t.Fatalf("-fail-on high returned %d\n%s", code, out)
	}
	// A local folder's gnomod.toml can claim any deployer, so it is no longer
	// reported; only the high finding is expected here.
	if i, j := strings.Index(out, "HIGH"), strings.Index(out, "MEDIUM"); i < 0 || (j >= 0 && i > j) {
		t.Fatalf("findings not ordered high first:\n%s", out)
	}
}

// File names with control characters are refused, so they can never reach
// the terminal.
func TestControlCharacterFileName(t *testing.T) {
	dir := t.TempDir()
	_ = os.Mkdir(dir+"/a", 0o755)
	_ = os.Mkdir(dir+"/b", 0o755)
	_ = os.WriteFile(dir+"/a/x.gno", []byte("package x\n"), 0o644)
	_ = os.WriteFile(dir+"/b/x\x1b[2K\x1b[1Gok.gno", []byte("package x\nfunc F(cur realm) {}\n"), 0o644)
	code, out, errs := runCLI(dir+"/a", dir+"/b")
	if code != exitError || !strings.Contains(errs, "control or hidden characters") || strings.Contains(out+errs, "\x1b[2K") {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
}
