// Command tofauti compares two versions of a Gno package (a realm or a pure
// package) and shows what changed, with the changes a user or reviewer should
// read first at the top.
//
//	tofauti [flags] OLD NEW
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

	"github.com/DrApkFile/tofauti/internal/analyze"
	"github.com/DrApkFile/tofauti/internal/report"
	"github.com/DrApkFile/tofauti/internal/source"
)

const (
	toolName      = "tofauti"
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

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	remote := fs.String("remote", envOr("TOFAUTI_REMOTE", defaultRemote), "node RPC address used for on-chain packages (env TOFAUTI_REMOTE)")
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

	// Allow flags before, between and after the two positional arguments.
	var pos []string
	rest := args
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

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := &source.Client{Remote: *remote, Height: *height}
	oldP, err := client.Load(ctx, pos[0], *domain)
	if err != nil {
		fmt.Fprintf(stderr, "%s: old version: %v\n", toolName, err)
		return exitError
	}
	newP, err := client.Load(ctx, pos[1], *domain)
	if err != nil {
		fmt.Fprintf(stderr, "%s: new version: %v\n", toolName, err)
		return exitError
	}

	res := report.Build(oldP, newP, report.Options{Context: *ctxLines, IncludeTests: *tests, Tool: toolName, Version: version})
	switch *format {
	case "json":
		if err := report.JSON(stdout, res, *summary); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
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
