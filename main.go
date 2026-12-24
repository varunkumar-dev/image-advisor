// Command image-advisor recommends container images, on the command line or as
// an MCP server.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/varunkumar-dev/image-advisor/data"
	"github.com/varunkumar-dev/image-advisor/internal/advisor"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/mcpserver"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
	"github.com/varunkumar-dev/image-advisor/internal/snapshot"
)

var version = "dev"

const usage = `image-advisor recommends a container image from live vulnerability data.

Usage:
  image-advisor recommend --family python [options]   recommend an image
  image-advisor mcp [--data file]                      run as an MCP server
  image-advisor scan --out file [options]              rebuild the scan data (needs Trivy)
  image-advisor version

Run a command with -h to see its options.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "image-advisor:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return nil
	}
	switch args[0] {
	case "recommend":
		return recommend(ctx, args[1:], out)
	case "mcp":
		return serve(ctx, args[1:])
	case "scan":
		return scan(ctx, args[1:])
	case "version", "--version":
		fmt.Fprintln(out, version)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q; run image-advisor help", args[0])
}

func load(path string) (advisor.Advisor, error) {
	b := data.Snapshot
	if path != "" {
		var err error
		if b, err = os.ReadFile(path); err != nil {
			return advisor.Advisor{}, err
		}
	}
	s, err := snapshot.Decode(b)
	return advisor.Advisor{Data: s, Live: live.New(&http.Client{Timeout: 15 * time.Second}), Now: time.Now}, err
}

func parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	return nil
}

func recommend(ctx context.Context, args []string, out io.Writer) error {
	var r model.Request
	f := flag.NewFlagSet("recommend", flag.ContinueOnError)
	f.StringVar(&r.UseCase, "use-case", "", "what the image is for")
	f.StringVar(&r.Family, "family", "", "image family, such as python or node")
	f.StringVar(&r.Version, "version", "", "runtime version, such as 3.13 (default newest supported)")
	arch := f.String("arch", "amd64", "processor types, separated by commas")
	f.StringVar(&r.Libc, "libc", "any", "glibc, musl or any")
	f.StringVar(&r.OS, "os", "any", "distribution, such as debian")
	f.StringVar(&r.NeedsShell, "needs-shell", "unknown", "yes, no or unknown")
	sources := f.String("sources", "official,verified", "allowed publishers, separated by commas")
	f.IntVar(&r.MaxCandidates, "max-candidates", 5, "images to compare, 1 to 10")
	f.Float64Var(&r.MaxSizeMB, "max-size-mb", 0, "largest compressed download (0 = no limit)")
	f.StringVar(&r.Priority, "priority", "security", "security, balanced or size")
	f.BoolVar(&r.Offline, "offline", false, "use saved data only")
	asJSON := f.Bool("json", false, "print the full answer as JSON")
	path := f.String("data", "", "scan data file (default built in)")
	asOf := f.String("as-of", "", "answer as of this date, YYYY-MM-DD; needs --offline")
	if err := parse(f, args); err != nil {
		return err
	}
	r.Arch, r.Sources = strings.Split(*arch, ","), strings.Split(*sources, ",")
	a, err := load(*path)
	if err != nil {
		return err
	}
	if *asOf != "" {
		t, err := time.Parse("2006-01-02", *asOf)
		if err != nil {
			return errors.New("--as-of must look like 2026-12-24")
		}
		if !r.Offline {
			return errors.New("--as-of needs --offline, because live data is always current")
		}
		a.Now = func() time.Time { return t }
	}
	res, err := a.Recommend(ctx, r)
	if err != nil {
		return err
	}
	if *asJSON {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		return e.Encode(res)
	}
	printText(out, res)
	return nil
}

func printText(w io.Writer, r model.Result) {
	if r.Pick == nil {
		fmt.Fprintln(w, r.Message)
	} else {
		fmt.Fprintf(w, "Use: %s\n\n", r.Pick.Pinned)
		fmt.Fprintf(w, "%-24s %6s %9s %7s %8s %11s  %s\n", "IMAGE", "SCORE", "SIZE MB", "VULNS", "FIXABLE", "REBUILT", "SUPPORTED UNTIL")
		all := append([]model.Scored{*r.Pick}, r.RunnersUp...)
		for _, s := range append(all, r.OtherCompared...) {
			fmt.Fprintf(w, "%-24s %6.1f %9.1f %7d %8d %11s  %s\n", s.Image, s.Score, s.SizeMB, s.Vulns.Total, s.Vulns.Fixable, s.Rebuilt, s.Supported)
		}
	}
	for _, x := range r.Rejected {
		if x.Filter != "version" {
			fmt.Fprintf(w, "Rejected %s: %s\n", x.Image, x.Reason)
		}
	}
	for _, x := range r.Warnings {
		fmt.Fprintf(w, "Warning: %s\n", x)
	}
	fmt.Fprintf(w, "\nScanned %s with %s. Live checks: %s.\n", r.Freshness.ScannedAt, r.Freshness.Scanner, orNone(r.Freshness.LiveChecked))
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func serve(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("mcp", flag.ContinueOnError)
	path := f.String("data", "", "scan data file (default built in)")
	if err := parse(f, args); err != nil {
		return err
	}
	a, err := load(*path)
	if err != nil {
		return err
	}
	return mcpserver.New(a, version).Run(ctx, &mcp.StdioTransport{})
}

func scan(ctx context.Context, args []string) error {
	cache, _ := os.UserCacheDir()
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	out := f.String("out", "", "file to write (required)")
	trivy := f.String("trivy", "trivy", "path to Trivy")
	dir := f.String("trivy-cache", filepath.Join(cache, "trivy"), "Trivy cache folder")
	db := f.String("trivy-db", "", "mirror for Trivy's database")
	mirror := f.String("mirror", "", "registry to pull Docker Hub images from, such as mirror.gcr.io")
	parallel := f.Int("parallel", 4, "images to scan at once")
	if err := parse(f, args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	h := &http.Client{Timeout: 60 * time.Second}
	b := snapshot.Builder{Trivy: *trivy, CacheDir: *dir, DBRepo: *db, Mirror: *mirror, Parallel: *parallel,
		HTTP: h, OSV: osv.New(h), KEV: live.New(h).KEV, Now: time.Now(),
		Log: func(s string, v ...any) { fmt.Fprintf(os.Stderr, s+"\n", v...) }}
	if err := json.Unmarshal(data.Catalog, &b.Catalog); err != nil {
		return err
	}
	s, err := b.Build(ctx)
	if err != nil {
		return err
	}
	z, err := snapshot.Encode(s)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, z, 0o644)
}
