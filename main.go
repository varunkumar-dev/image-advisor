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
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/varunkumar-dev/image-advisor/internal/advisor"
	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/mcpserver"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/polite"
	"github.com/varunkumar-dev/image-advisor/internal/update"
)

// version is set when a release is built. Other builds use what Go recorded
// from the source folder: its tag, or its commit time and ID.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		version = strings.TrimPrefix(info.Main.Version, "v")
	}
}

const usage = `image-advisor recommends a container image from live vulnerability data.

Usage:
  image-advisor recommend --family python [options]   recommend an image
  image-advisor mcp                                    run as an MCP server
  image-advisor update                                 replace this program with the newest release
  image-advisor version

recommend exits with 0 when it recommends one or two images, 2 when no image fits the
request, 3 when one might but could not be checked, and 1 for any other problem.

Run a command with -h to see its options.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		var none noPick
		if errors.As(err, &none) {
			os.Exit(int(none))
		}
		fmt.Fprintln(os.Stderr, "image-advisor:", err)
		os.Exit(1)
	}
}

// noPick is the exit code for an answer without a recommendation. The answer has
// already been printed and says why.
type noPick int

const (
	nothingFits noPick = 2
	notChecked  noPick = 3 // one that could not be checked might fit
)

func (n noPick) Error() string { return "no image was recommended" }

func outcome(r model.Result) error {
	if len(r.Recommendations) > 0 {
		return nil
	}
	if slices.ContainsFunc(r.Rejected, func(x model.Rejected) bool { return x.Filter == "cannot-check" }) {
		return notChecked
	}
	return nothingFits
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
	case "update":
		return install(ctx, args[1:], out)
	case "version", "--version":
		fmt.Fprintln(out, version)
		return nil
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return nil
	}
	return fmt.Errorf("unknown command %q; run image-advisor help", args[0])
}

const (
	// AI coding agents often give up on a tool after a minute. A download that takes
	// longer carries on, so the next request finds it ready.
	mcpTimeout = 50 * time.Second
	cliTimeout = 5 * time.Minute
	// A release is about 30 MB, so this is enough for a slow connection.
	updateTimeout = 15 * time.Minute
)

func client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &polite.Transport{Base: http.DefaultTransport, Pause: 300 * time.Millisecond}}
}

func newAdvisor(timeout time.Duration) *advisor.Advisor {
	dir := os.Getenv("IMAGE_ADVISOR_CACHE")
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		}
		dir = filepath.Join(base, "image-advisor")
	}
	web := client(30 * time.Second)
	saved := cache.New(dir)
	program, _ := os.Executable() // without it, the notice only has the program's name
	updates := &update.Checker{HTTP: web, Cache: saved, URL: update.LatestURL, Version: version, Program: program}
	return &advisor.Advisor{Source: live.New(web, saved), Now: time.Now, Timeout: timeout, UpdateNotice: updates.Notice}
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
	f.StringVar(&r.Version, "version", "", "runtime version, such as 3.13; 3.13.2 allows only that exact one (default newest supported)")
	f.StringVar(&r.Variant, "variant", "", "kind of build, such as jre or fpm; slim and alpine builds are always included (default the plain image)")
	arch := f.String("arch", "amd64", "processor types, separated by commas")
	f.StringVar(&r.Libc, "libc", "any", "glibc, musl or any")
	f.StringVar(&r.OS, "os", "any", "distribution, such as debian")
	f.StringVar(&r.NeedsShell, "needs-shell", "unknown", "yes, no or unknown")
	sources := f.String("sources", "official,verified", "allowed publishers, separated by commas")
	f.IntVar(&r.MaxCandidates, "max-candidates", 5, "images to show, 1 to 10; recommendations are always shown")
	f.Float64Var(&r.MaxSizeMB, "max-size-mb", 0, "largest compressed download (0 = no limit)")
	f.StringVar(&r.Priority, "priority", "security", "security, balanced or size")
	f.BoolVar(&r.Offline, "offline", false, "use only what earlier requests saved")
	f.BoolVar(&r.ShadowEPSS, "epss", false, "include shadow-mode FIRST EPSS scores (does not affect ranking)")
	asJSON := f.Bool("json", false, "print the full answer as JSON")
	if err := parse(f, args); err != nil {
		return err
	}
	r.Arch, r.Sources = strings.Split(*arch, ","), strings.Split(*sources, ",")
	res, err := newAdvisor(cliTimeout).Recommend(ctx, r)
	if err != nil {
		return err
	}
	if *asJSON {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		if err := e.Encode(res); err != nil {
			return err
		}
		return outcome(res)
	}
	printText(out, res)
	return outcome(res)
}

func printText(w io.Writer, r model.Result) {
	if len(r.Recommendations) == 0 {
		fmt.Fprintln(w, r.Message)
	} else {
		var all []model.Scored
		for n, p := range r.Recommendations {
			if n > 0 {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "FROM %s\n\n%s\n%s\nThe exact build that was checked: %s\n", p.Image, p.Why, p.Summary, p.Pinned)
			// Only recommendations get this line, to keep the text short. The
			// JSON answer has it for every image that has CVEs.
			if p.Vulns.EPSS != nil {
				printEPSS(w, *p.Vulns.EPSS)
			}
			all = append(all, p.Scored)
		}
		if r.HowToChoose != "" {
			fmt.Fprintf(w, "\nHow to choose: %s\n\n", r.HowToChoose)
		}
		fmt.Fprintf(w, "Checked for %s. The image can cover other processor types, which were not checked.\n\n", strings.Join(r.Arch, " and "))
		fmt.Fprintf(w, "%-34s %6s %9s %7s %8s %7s %11s  %-15s  %s\n", "IMAGE", "SCORE", "SIZE MB", "VULNS", "FIXABLE", "NO FIX", "REBUILT", "SUPPORTED UNTIL", "LINUX UNTIL")
		for _, s := range slices.Concat(all, r.RunnersUp, r.OtherCompared) {
			fmt.Fprintf(w, "%-34s %6.1f %9.1f %7d %8d %7d %11s  %-15s  %s\n", s.Image, s.Score, s.SizeMB, s.Vulns.Total, s.Vulns.Fixable, s.Vulns.Unfixed, orUnknown(s.Rebuilt), orUnknown(s.Supported), orUnknown(s.OSSupported))
		}
	}
	for _, x := range r.Rejected {
		fmt.Fprintf(w, "Rejected %s: %s\n", x.Image, x.Reason)
	}
	if len(r.OtherVariants) > 0 {
		fmt.Fprintf(w, "Other variants: %s\n", strings.Join(r.OtherVariants, ", "))
	}
	for _, x := range r.Warnings {
		fmt.Fprintf(w, "Warning: %s\n", x)
	}
	if len(r.NextSteps) > 1 { // the first one repeats what is at the top
		fmt.Fprintf(w, "Next: %s\n", strings.Join(r.NextSteps[1:], " "))
	}
	fmt.Fprintf(w, "\nChecked %s. Oldest data used: %s.\n", r.Freshness.CheckedAt, r.Freshness.OldestData)
	if r.UpdateNotice != "" {
		fmt.Fprintf(w, "\n%s\n", r.UpdateNotice)
	}
}

func printEPSS(w io.Writer, e model.EPSSSummary) {
	date := ""
	if e.Date != "" {
		date = " (" + e.Date + ")"
	}
	missing := ""
	if e.Missing > 0 {
		missing = fmt.Sprintf(", %d unavailable", e.Missing)
	}
	fmt.Fprintf(w, "Shadow EPSS%s: %d scored%s, max %.1f%% (fixable %.1f%%, unfixed %.1f%%), %d high-risk (>=10%%). Does not affect score.\n",
		date, e.Scored, missing, e.MaxScore*100, e.MaxFixable*100, e.MaxUnfixed*100, e.HighRisk)
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func install(ctx context.Context, args []string, out io.Writer) error {
	if err := parse(flag.NewFlagSet("update", flag.ContinueOnError), args); err != nil {
		return err
	}
	program, err := os.Executable()
	if err != nil {
		return err
	}
	i := &update.Installer{HTTP: client(updateTimeout), URL: update.LatestURL, Files: update.FilesURL, Version: version, Program: program, OS: runtime.GOOS, Arch: runtime.GOARCH}
	return i.Run(ctx, out)
}

func serve(ctx context.Context, args []string) error {
	if err := parse(flag.NewFlagSet("mcp", flag.ContinueOnError), args); err != nil {
		return err
	}
	return mcpserver.New(newAdvisor(mcpTimeout), version).Run(ctx, &mcp.StdioTransport{})
}
