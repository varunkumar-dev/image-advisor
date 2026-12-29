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
	"strconv"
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

// textWidth is where sentences are broken, so that a terminal doesn't break them
// in the middle of a word.
const textWidth = 80

// printText writes the answer for a person. What only an AI agent needs, such as
// next_steps, and the scores are in the JSON answer.
func printText(w io.Writer, r model.Result) {
	checked, full := "Checked", "Use --json for the full answer."
	if len(r.Recommendations) == 0 {
		printWrapped(w, "", "", r.Message)
	} else {
		var all []model.Scored
		for _, p := range r.Recommendations {
			// This line can be pasted into a Dockerfile as it is.
			fmt.Fprintf(w, "FROM %s\n", p.Image)
			printWrapped(w, "  ", "  ", p.Why)
			for _, x := range vulnLines(p.Scored) {
				printWrapped(w, "  - ", "    ", x)
			}
			fmt.Fprintln(w)
			all = append(all, p.Scored)
		}
		if r.HowToChoose != "" {
			printWrapped(w, "How to choose: ", "", r.HowToChoose)
			fmt.Fprintln(w)
		}
		printTable(w, slices.Concat(all, r.RunnersUp, r.OtherCompared))
		checked += " for " + strings.Join(r.Arch, " and ") + " only,"
		full = "Use --json for the full answer, with the scores."
	}
	if len(r.Rejected)+len(r.OtherVariants)+len(r.Warnings) > 0 {
		fmt.Fprintln(w)
	}
	for _, x := range r.Rejected {
		printWrapped(w, "Rejected ", "  ", x.Image+": "+x.Reason)
	}
	if len(r.OtherVariants) > 0 {
		printWrapped(w, "Other variants: ", "  ", strings.Join(r.OtherVariants, ", "))
	}
	for _, x := range r.Warnings {
		printWrapped(w, "Warning: ", "  ", x)
	}
	fmt.Fprintln(w)
	if len(r.Recommendations) > 0 {
		fmt.Fprintln(w, "To pin the exact build that was checked:")
		for _, p := range r.Recommendations {
			fmt.Fprintf(w, "  %s\n", p.Pinned)
		}
		fmt.Fprintln(w)
	}
	printWrapped(w, "", "", fmt.Sprintf("%s on %s. The oldest data used is from %s. %s", checked, minute(r.Freshness.CheckedAt), minute(r.Freshness.OldestData), full))
	if r.UpdateNotice != "" { // not wrapped, because it holds a command to copy
		fmt.Fprintf(w, "\n%s\n", r.UpdateNotice)
	}
}

// vulnLines says what is known about the vulnerabilities in a recommended image.
func vulnLines(s model.Scored) []string {
	v := s.Vulns
	var out []string
	if v.Total == 0 {
		out = append(out, "No known vulnerabilities were found in the software listed for it")
	}
	if v.Fixable > 0 {
		line := fmt.Sprintf("%s can be fixed by an update (%d critical or high)", vulnerabilities(v.Fixable), v.FixableCritHigh)
		if v.PartlyFixable > 0 {
			line += fmt.Sprintf(". For %d, the fix does not cover every package or processor type that is affected", v.PartlyFixable)
		}
		out = append(out, line)
	}
	// One that is only partly fixed counts as fixable, but also as critical or
	// high without a fix. It must not go missing when nothing else lacks a fix.
	partly := v.PartlyFixable > 0 && v.UnfixedCritHigh > 0
	if v.Unfixed > 0 {
		line := vulnerabilities(v.Unfixed) + " have no fix yet"
		if v.Unfixed == 1 {
			line = "1 vulnerability has no fix yet"
		}
		if !partly {
			line += fmt.Sprintf(" (%d critical or high)", v.UnfixedCritHigh)
		}
		out = append(out, line)
	}
	if partly {
		out = append(out, fmt.Sprintf("Critical or high with no fix yet, or one that does not cover everything: %d", v.UnfixedCritHigh))
	}
	if alpine(s) {
		out = append(out, "Alpine mostly does not list the ones with no fix, so there can be more")
	}
	if len(v.KnownExploited) > 0 {
		out = append(out, "Used in attacks: "+strings.Join(v.KnownExploited, ", "))
	} else if v.Total > 0 {
		out = append(out, "None are known to be used in attacks")
	}
	// Images without CVEs have no EPSS line.
	if v.EPSS != nil {
		out = append(out, epssLine(*v.EPSS))
	}
	return out
}

func vulnerabilities(n int) string {
	if n == 1 {
		return "1 vulnerability"
	}
	return fmt.Sprintf("%d vulnerabilities", n)
}

// alpine also covers an image that is Alpine on only some processor types.
func alpine(s model.Scored) bool { return strings.Contains(s.OS, "alpine") }

func printTable(w io.Writer, images []model.Scored) {
	width := len("IMAGE")
	for _, s := range images {
		width = max(width, len(s.Image))
	}
	fmt.Fprintf(w, "%-*s  %7s  %7s  %6s  %-10s  %-15s  %s\n", width, "IMAGE", "SIZE MB", "FIXABLE", "NO FIX", "REBUILT", "SUPPORTED UNTIL", "LINUX UNTIL")
	for _, s := range images {
		noFix := strconv.Itoa(s.Vulns.Unfixed)
		if alpine(s) { // a plain 0 would look better than what is known
			noFix = "?"
			if s.Vulns.Unfixed > 0 {
				noFix = fmt.Sprintf("%d+", s.Vulns.Unfixed)
			}
		}
		line := fmt.Sprintf("%-*s  %7.1f  %7d  %6s  %-10s  %-15s  %-11s", width, s.Image, s.SizeMB, s.Vulns.Fixable, noFix, orUnknown(s.Rebuilt), orUnknown(s.Supported), orUnknown(s.OSSupported))
		if len(s.Vulns.KnownExploited) > 0 {
			line += "  ! used in attacks"
		}
		fmt.Fprintln(w, strings.TrimRight(line, " "))
	}
}

// printWrapped writes text in lines of up to textWidth. The first one starts with
// first, and the others with rest. A longer word gets a line of its own.
func printWrapped(w io.Writer, first, rest, text string) {
	line, empty := first, true
	for _, word := range strings.Fields(text) {
		if !empty && len(line)+1+len(word) > textWidth {
			fmt.Fprintln(w, line)
			line, empty = rest, true
		}
		if !empty {
			line += " "
		}
		line, empty = line+word, false
	}
	fmt.Fprintln(w, line)
}

// minute shortens a time in the answer to the minute.
func minute(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return orUnknown(at)
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func epssLine(e model.EPSSSummary) string {
	date := ""
	if e.Date != "" {
		date = " (" + e.Date + ")"
	}
	missing := ""
	if e.Missing > 0 {
		missing = fmt.Sprintf(", %d unavailable", e.Missing)
	}
	return fmt.Sprintf("Shadow EPSS%s: %d scored%s, max %.1f%% (fixable %.1f%%, unfixed %.1f%%), %d high-risk (>=10%%). Does not affect score.",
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
