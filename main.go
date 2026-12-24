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
	"slices"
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
	"github.com/varunkumar-dev/image-advisor/internal/store"
)

var version = "dev"

const usage = `image-advisor recommends a container image from live vulnerability data.

Usage:
  image-advisor recommend --family python [options]   recommend an image
  image-advisor mcp [--data place]                     run as an MCP server
  image-advisor list [--data place]                    show which images are covered
  image-advisor scan --out folder [options]            rebuild the scan data (needs Trivy)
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
	case "list":
		return list(ctx, args[1:], out)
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

// load opens the scan data: an https address, a folder, a single file, or the
// copy built into the program.
func load(ctx context.Context, place string) (advisor.Advisor, error) {
	h := &http.Client{Timeout: 15 * time.Second}
	a := advisor.Advisor{Live: live.New(h), Now: time.Now}
	if place == "" {
		place = os.Getenv("IMAGE_ADVISOR_DATA")
	}
	var err error
	if place == "" {
		a.Data, err = store.Folder(data.Files)
		return a, err
	}
	if strings.Contains(place, "://") {
		cache, _ := os.UserCacheDir()
		a.Data, err = store.Open(ctx, place, filepath.Join(cache, "image-advisor"), h)
		return a, err
	}
	info, err := os.Stat(place)
	if err != nil {
		return a, err
	}
	if info.IsDir() {
		a.Data, err = store.Folder(os.DirFS(place))
		return a, err
	}
	b, err := os.ReadFile(place)
	if err != nil {
		return a, err
	}
	s, err := snapshot.Decode(b)
	a.Data = store.Single{Data: s}
	return a, err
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
	f.StringVar(&r.Family, "family", "", "Docker Official Image name, such as python or postgres")
	f.StringVar(&r.Version, "version", "", "runtime version, such as 3.13 (default newest supported)")
	f.StringVar(&r.Variant, "variant", "", "kind of build, such as jre or fpm (default the plain image)")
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
	path := f.String("data", "", "scan data: https address, folder or file (default built in)")
	asOf := f.String("as-of", "", "answer as of this date, YYYY-MM-DD; needs --offline")
	if err := parse(f, args); err != nil {
		return err
	}
	r.Arch, r.Sources = strings.Split(*arch, ","), strings.Split(*sources, ",")
	a, err := load(ctx, *path)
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
		fmt.Fprintf(w, "%-34s %6s %9s %7s %8s %11s  %s\n", "IMAGE", "SCORE", "SIZE MB", "VULNS", "FIXABLE", "REBUILT", "SUPPORTED UNTIL")
		all := append([]model.Scored{*r.Pick}, r.RunnersUp...)
		for _, s := range append(all, r.OtherCompared...) {
			fmt.Fprintf(w, "%-34s %6.1f %9.1f %7d %8d %11s  %s\n", s.Image, s.Score, s.SizeMB, s.Vulns.Total, s.Vulns.Fixable, orUnknown(s.Rebuilt), orUnknown(s.Supported))
		}
	}
	for _, x := range r.Rejected {
		if x.Filter != "version" && x.Filter != "variant" {
			fmt.Fprintf(w, "Rejected %s: %s\n", x.Image, x.Reason)
		}
	}
	if len(r.OtherVariants) > 0 {
		fmt.Fprintf(w, "Other variants: %s\n", strings.Join(r.OtherVariants, ", "))
	}
	for _, x := range r.Warnings {
		fmt.Fprintf(w, "Warning: %s\n", x)
	}
	fmt.Fprintf(w, "\nScanned %s with %s. Live checks: %s.\n", r.Freshness.ScannedAt, r.Freshness.Scanner, orNone(r.Freshness.LiveChecked))
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func serve(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("mcp", flag.ContinueOnError)
	path := f.String("data", "", "scan data: https address, folder or file (default built in)")
	if err := parse(f, args); err != nil {
		return err
	}
	a, err := load(ctx, *path)
	if err != nil {
		return err
	}
	return mcpserver.New(a, version).Run(ctx, &mcp.StdioTransport{})
}

// list prints the coverage of the scan data as a Markdown table.
func list(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("list", flag.ContinueOnError)
	place := f.String("data", "", "scan data: https address, folder or file (default built in)")
	if err := parse(f, args); err != nil {
		return err
	}
	a, err := load(ctx, *place)
	if err != nil {
		return err
	}
	var rows strings.Builder
	count := map[string]int{}
	for _, name := range a.Data.Names() {
		s, err := a.Data.Family(ctx, name)
		if err != nil {
			return err
		}
		status, note := coverage(s, name)
		count[status]++
		fmt.Fprintf(&rows, "| `%s` | %s | %s |\n", name, status, note)
	}
	fmt.Fprintf(out, "%d images: %d supported, %d partly supported, %d not supported yet, %d deprecated, %d with no Linux build.\n\n", len(a.Data.Names()),
		count[covered], count[partly], count[uncovered], count[deprecated], count[noBuild])
	fmt.Fprintf(out, "| Image | Status | Notes |\n| --- | --- | --- |\n%s", rows.String())
	return nil
}

const (
	covered    = "supported"
	partly     = "partly supported"
	uncovered  = "not supported yet"
	deprecated = "deprecated"
	noBuild    = "no Linux build"
)

func coverage(s model.Snapshot, name string) (status, note string) {
	fam := s.Families[name]
	if fam.Deprecated {
		return deprecated, strings.Join(fam.Alternatives, ", ")
	}
	var versions, notes []string
	dated := false
	for _, i := range s.Images {
		if i.Family != name {
			continue
		}
		versions = append(versions, i.Version)
		for _, c := range fam.Cycles {
			dated = dated || (c.Name == i.Version && c.EOL != "")
		}
	}
	slices.Sort(versions)
	versions = slices.DeleteFunc(slices.Compact(versions), func(v string) bool { return v == "" })
	if len(versions) > 0 {
		notes = append(notes, "versions "+strings.Join(versions, ", "))
	}
	if len(s.Images) > 0 && !dated {
		notes = append(notes, "no support dates published")
	}
	var reasons []string
	for _, u := range s.Unsupported {
		reasons = append(reasons, "`"+strings.TrimPrefix(u.Image, name+":")+"`: "+u.Reason)
	}
	switch {
	case len(s.Images) == 0 && len(reasons) == 0:
		return noBuild, ""
	case len(s.Images) == 0:
		return uncovered, s.Unsupported[0].Reason
	case len(reasons) > 0:
		return partly, strings.Join(append(notes, reasons...), "; ")
	}
	return covered, strings.Join(notes, "; ")
}

func scan(ctx context.Context, args []string) error {
	cache, _ := os.UserCacheDir()
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	out := f.String("out", "", "data folder to write (required)")
	trivy := f.String("trivy", "trivy", "path to Trivy")
	dir := f.String("trivy-cache", filepath.Join(cache, "trivy"), "Trivy cache folder")
	db := f.String("trivy-db", "", "mirror for Trivy's database")
	java := f.String("trivy-java-db", "", "mirror for Trivy's Java database")
	mirrors := f.String("mirrors", "mirror.gcr.io/library,public.ecr.aws/docker/library", "registries to pull from before Docker Hub, separated by commas")
	only := f.String("family", "", "images to scan, separated by commas (default all)")
	parallel := f.Int("parallel", 4, "images to scan at once")
	if err := parse(f, args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	h := &http.Client{Timeout: 60 * time.Second}
	b := snapshot.Builder{Trivy: *trivy, CacheDir: *dir, DBRepo: *db, JavaRepo: *java, Mirrors: split(*mirrors), Parallel: *parallel, Only: split(*only),
		HTTP: h, OSV: osv.New(h), KEV: live.New(h).KEV, Now: time.Now(),
		Log: func(s string, v ...any) { fmt.Fprintf(os.Stderr, s+"\n", v...) }}
	return b.Build(ctx, func(name string, s model.Snapshot) error { return store.Save(*out, name, s) })
}

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}
