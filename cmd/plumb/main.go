// Command plumb compares two versions of a Gno package (a realm or a pure
// package) and shows what changed, with the changes a user or reviewer should
// read first at the top.
//
//	plumb [flags] OLD NEW
//
// OLD and NEW are each a local directory or a package path on chain
// (gno.land/r/ns/name/v2, r/ns/name/v2, or a gnoweb URL).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/DrApkFile/plumb/internal/analyze"
	"github.com/DrApkFile/plumb/internal/report"
	"github.com/DrApkFile/plumb/internal/sim"
	"github.com/DrApkFile/plumb/internal/source"
)

const (
	toolName      = "plumb"
	defaultRemote = "https://rpc.gno.land:443"
	exitFindings  = 3
	exitUsage     = 2
	exitError     = 1
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, `%s compares two versions of a gno.land package and shows the risky changes first.

Usage:
  %s [flags] OLD NEW

OLD and NEW are each a local directory, or a package on chain:
  gno.land/r/demo/vault/v1    r/demo/vault/v1    https://gno.land/r/demo/vault/v1

Examples:
  %s gno.land/r/demo/vault/v1 gno.land/r/demo/vault/v2
  %s gno.land/r/demo/vault/v1 ./vault              # before you deploy v2
  %s -format markdown -summary OLD NEW > review.md
  %s -fail-on high gno.land/r/me/app/v1 ./app      # in CI

Flags:
`, toolName, toolName, toolName, toolName, toolName, toolName)
	fs.SetOutput(w)
	fs.PrintDefaults()
	fmt.Fprintf(w, `
Exit codes: 0 done, %d findings at or above -fail-on, %d bad arguments, %d error.
Findings are places to read, not verdicts; a clean result does not mean safe.
`, exitFindings, exitUsage, exitError)
}

func run(args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(stderr, "%s: internal error, no result was produced: %s\nPlease report this with the two versions you compared.\n", toolName, report.Safe(fmt.Sprint(r)))
			code = exitError
		}
	}()
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	remote := fs.String("remote", envOr("PLUMB_REMOTE", defaultRemote), "node RPC address used for on-chain packages (env PLUMB_REMOTE)")
	domain := fs.String("domain", "gno.land", "chain domain that package paths start with")
	format := fs.String("format", "text", "output: text, markdown or json")
	summary := fs.Bool("summary", false, "show the findings and file list only, no line diffs")
	ctxLines := fs.Int("context", 3, "lines of context around each change")
	tests := fs.Bool("tests", false, "also show line diffs of test files")
	failOn := fs.String("fail-on", "none", "exit with code 3 when a finding is at or above: high, medium, low, info or none")
	colorMode := fs.String("color", "auto", "color text output: auto, always or never")
	height := fs.Int64("height", 0, "read on-chain packages at this block height (0 = latest)")
	timeout := fs.Duration("timeout", 60*time.Second, "time limit for reading from the node")
	showVersion := fs.Bool("version", false, "print the version and exit")
	readState := fs.Bool("state", true, "for on-chain realms, also show the coins they hold and current values of who is in charge, fees, limits and pause switches (read-only queries)")
	simulate := fs.Bool("simulate", false, "also run both versions in a local GnoVM with generated calls from several callers, and report what behaves differently (needs the gno command; nothing is signed or sent)")
	gnoBin := fs.String("gno", "", "gno command used by -simulate (default: gno on PATH); use the version that matches the chain")
	simCalls := fs.Int("sim-calls", 300, "most generated calls per version for -simulate")
	simKeep := fs.String("sim-keep", "", "keep the simulation's work folder at this path (for reading the generated tests)")
	checkRemote := fs.String("check-remote", "", "comma-separated other nodes (up to 3) to read the same on-chain code and values from; a difference is reported")
	simDepth := fs.Int("sim-depth", 4, "most calls in a row for -simulate, counting the one under test (1 to 4)")
	depsMode := fs.String("deps", "auto", "read imported packages to follow checks and payments into them: auto (a local package tree, or the node when a version is on chain), node, off, or a folder laid out like gno's examples/")

	// Allow flags before, between and after the two positional arguments;
	// everything after a bare "--" is positional.
	var pos, after []string
	rest := args
	for i, a := range args {
		if a == "--" {
			rest, after = args[:i], args[i+1:]
			break
		}
	}
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				usage(stdout, fs)
				return 0
			}
			fmt.Fprintf(stderr, "%s: %v\nRun '%s -h' for help.\n", toolName, err, toolName)
			return exitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	pos = append(pos, after...)

	if *showVersion {
		fmt.Fprintf(stdout, "%s %s\n", toolName, version)
		return 0
	}
	if len(pos) != 2 {
		fmt.Fprintf(stderr, "%s: need exactly two versions to compare (OLD NEW), got %d\nRun '%s -h' for help.\n", toolName, len(pos), toolName)
		return exitUsage
	}
	threshold, failEnabled, err := analyze.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintf(stderr, "%s: -fail-on: %v\n", toolName, err)
		return exitUsage
	}
	switch *format {
	case "text", "markdown", "md", "json":
	default:
		fmt.Fprintf(stderr, "%s: -format must be text, markdown or json\n", toolName)
		return exitUsage
	}
	if *height < 0 {
		fmt.Fprintf(stderr, "%s: -height must be 0 (latest) or a block height\n", toolName)
		return exitUsage
	}
	if *ctxLines < 0 || *ctxLines > 1000 {
		fmt.Fprintf(stderr, "%s: -context must be between 0 and 1000\n", toolName)
		return exitUsage
	}
	useColor := false
	switch *colorMode {
	case "always":
		useColor = true
	case "never":
	case "auto":
		useColor = isTerminal(stdout) && os.Getenv("NO_COLOR") == ""
	default:
		fmt.Fprintf(stderr, "%s: -color must be auto, always or never\n", toolName)
		return exitUsage
	}

	if strings.HasPrefix(*remote, "http://") && !isLoopback(*remote) && (!source.IsLocal(pos[0]) || !source.IsLocal(pos[1])) {
		fmt.Fprintf(stderr, "%s: warning: %s is plain http, so anyone on the network path could change the code you are shown. Prefer https.\n", toolName, *remote)
	}

	// A pasted gnoweb link names a network; plumb reads from -remote only.
	for _, a := range pos {
		if h := source.HostOf(a); h != "" && h != "gno.land" && h != "www.gno.land" && !strings.Contains(*remote, h) {
			fmt.Fprintf(stderr, "%s: warning: %s is a link from %s, but plumb reads packages from %s. Pass that network's node with -remote if you meant it.\n", toolName, a, h, *remote)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := &source.Client{Remote: *remote, Height: *height}
	oldP, err := client.Load(ctx, pos[0], *domain)
	if err != nil {
		fmt.Fprintf(stderr, "%s: old version: %s\n", toolName, report.Safe(err.Error()))
		return exitError
	}
	newP, err := client.Load(ctx, pos[1], *domain)
	if err != nil {
		fmt.Fprintf(stderr, "%s: new version: %s\n", toolName, report.Safe(err.Error()))
		return exitError
	}

	opts := report.Options{Context: *ctxLines, IncludeTests: *tests, Tool: toolName, Version: version, Node: *remote, Height: *height, DepsCtx: ctx}
	if *checkRemote != "" {
		nodes := strings.Split(*checkRemote, ",")
		if len(nodes) > 3 {
			fmt.Fprintf(stderr, "%s: -check-remote takes at most 3 nodes\n", toolName)
			return exitUsage
		}
		for _, n := range nodes {
			n = strings.TrimSpace(n)
			if !strings.HasPrefix(n, "https://") && !strings.HasPrefix(n, "http://") {
				fmt.Fprintf(stderr, "%s: -check-remote: %q is not an http(s) address\n", toolName, n)
				return exitUsage
			}
			if strings.TrimRight(n, "/") == strings.TrimRight(*remote, "/") {
				fmt.Fprintf(stderr, "%s: warning: -check-remote %s is the same node as -remote; it confirms nothing.\n", toolName, n)
			}
			if strings.HasPrefix(n, "http://") && !isLoopback(n) {
				fmt.Fprintf(stderr, "%s: warning: %s is plain http, so its answer could be changed on the way. Prefer https.\n", toolName, n)
			}
			opts.Check = append(opts.Check, &source.Client{Remote: n, Height: *height})
		}
	}
	if *readState {
		opts.State = client
	}
	switch *depsMode {
	case "off":
		opts.DepsHint = "-deps off"
	case "auto":
		opts.Deps = &source.Deps{Client: client, UseNode: oldP.Remote || newP.Remote}
		if !opts.Deps.UseNode {
			opts.DepsHint = "use -deps node to read them from " + *remote
		}
	case "node":
		opts.Deps = &source.Deps{Client: client, UseNode: true}
	default:
		st, err := os.Stat(*depsMode)
		if err != nil || !st.IsDir() {
			fmt.Fprintf(stderr, "%s: -deps must be auto, node, off or a folder\n", toolName)
			return exitUsage
		}
		opts.Deps = &source.Deps{Client: client, Trees: []string{*depsMode}}
	}
	res := report.Build(oldP, newP, opts)
	if *simulate {
		if *simDepth < 1 || *simDepth > 4 {
			fmt.Fprintf(stderr, "%s: -sim-depth must be between 1 and 4\n", toolName)
			return exitUsage
		}
		if *simCalls < 1 || *simCalls > 2000 {
			fmt.Fprintf(stderr, "%s: -sim-calls must be between 1 and 2000\n", toolName)
			return exitUsage
		}
		sctx, scancel := context.WithTimeout(context.Background(), *timeout+10*time.Minute)
		defer scancel()
		d := opts.Deps
		if d == nil {
			d = &source.Deps{Client: client, UseNode: oldP.Remote || newP.Remote}
		}
		scfg := sim.Config{Gno: *gnoBin, MaxCalls: *simCalls, Keep: *simKeep, MaxDepth: *simDepth}
		if oldP.Remote || newP.Remote {
			// Try calls at the chain's own time and height too.
			if h, t, err := client.Status(sctx); err == nil {
				scfg.Height, scfg.Now = h, t
			}
		}
		report.Simulate(sctx, res, oldP, newP, d, scfg)
	}
	switch *format {
	case "json":
		if err := report.JSON(stdout, res, *summary); err != nil {
			fmt.Fprintf(stderr, "%s: %s\n", toolName, report.Safe(err.Error()))
			return exitError
		}
	case "markdown", "md":
		report.Markdown(stdout, res, *summary)
	default:
		report.Text(stdout, res, useColor, *summary)
	}
	if top, any := res.Highest(); failEnabled && any && top >= threshold {
		return exitFindings
	}
	return 0
}

func isLoopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
