package advisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/vex"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
)

func advise(s Source) *Advisor {
	return &Advisor{Source: s, Now: func() time.Time { return now }, Timeout: 20 * time.Second}
}

func reason(r model.Result, image string) string {
	for _, x := range r.Rejected {
		if x.Image == image {
			return x.Filter + ": " + x.Reason
		}
	}
	return ""
}

func TestRecommendLive(t *testing.T) {
	w := livetest.New(t)
	res, err := advise(w.Client(t.TempDir())).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || res.Pick == nil {
		t.Fatalf("%v %+v", err, res)
	}
	if res.Pick.Image != "python:3.13-alpine" || !strings.HasPrefix(res.Pick.Pinned, "python:3.13-alpine@sha256:") || res.Pick.Vulns.Total != 0 {
		t.Fatalf("pick %+v", res.Pick)
	}
	if len(res.RunnersUp) != 1 || res.RunnersUp[0].Image != "python:3.13-slim" || res.RunnersUp[0].Vulns.FixableCritHigh != 1 || res.RunnersUp[0].Vulns.Fixable != 1 {
		t.Fatalf("runners-up %+v", res.RunnersUp)
	}
	// Debian testing has no vulnerability data. It must not look clean.
	if got := reason(res, "python:3.13"); !strings.HasPrefix(got, "cannot-check: ") || !strings.Contains(got, "debian forky") {
		t.Fatalf("python:3.13 %q", got)
	}
	if len(res.Freshness.Sources) != 6 || res.Freshness.CheckedAt != "2026-12-24T18:00:00Z" || res.Freshness.OldestData == "" {
		t.Fatalf("freshness %+v", res.Freshness)
	}
}

func TestOneUnreadableImageIsListed(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	c.Generate = func(context.Context, string) ([]byte, error) { return nil, errors.New("broken layer") }
	res, err := advise(c).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || res.Pick.Image != "python:3.13-slim" || !strings.Contains(reason(res, "python:3.13-alpine"), "broken layer") ||
		!strings.Contains(strings.Join(res.Warnings, "\n"), "1 of 3 images could not be looked up") {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestSlowImageIsReadyNextTime(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	inner, release := c.Generate, make(chan struct{})
	c.Generate = func(ctx context.Context, ref string) ([]byte, error) { <-release; return inner(ctx, ref) }
	a := advise(c)
	a.Timeout = 2 * time.Second
	res, err := a.Recommend(ctx, model.Request{Family: "python"})
	if err != nil || res.Pick == nil || res.Pick.Image != "python:3.13-slim" || !strings.Contains(reason(res, "python:3.13-alpine"), "ask again") {
		t.Fatalf("%v %+v", err, res)
	}
	close(release)
	a.Timeout = 20 * time.Second
	if res, err = a.Recommend(ctx, model.Request{Family: "python"}); err != nil || res.Pick.Image != "python:3.13-alpine" {
		t.Fatalf("%v %+v", err, res)
	}
}

// Whatever fails, an image is never recommended without its evidence.
func TestSourceFailures(t *testing.T) {
	for source, want := range map[string]string{"library": "error", "support": "error", "notes": "error", "registry": "no pick", "osv": "no pick", "osv details": "no pick", "kev": "clean", "kev and its copy": "error"} {
		w := livetest.New(t)
		w.Down(source, true)
		if source == "kev and its copy" {
			w.Down("kev", true)
			w.Down("kev copy", true)
		}
		res, err := advise(w.Client(t.TempDir())).Recommend(ctx, model.Request{Family: "python", Libc: "glibc"})
		got := "clean"
		switch {
		case err != nil:
			got = "error"
		case res.Pick == nil:
			got = "no pick"
		}
		if got != want {
			t.Errorf("%s down: %s, want %s (%v %+v)", source, got, want, err, res)
		}
	}
}

func TestSavedDataIsUsedOffline(t *testing.T) {
	w := livetest.New(t)
	a := advise(w.Client(t.TempDir()))
	if _, err := a.Recommend(ctx, model.Request{Family: "python", Offline: true}); err == nil {
		t.Fatal("answered offline without any data")
	}
	first, err := a.Recommend(ctx, model.Request{Family: "python"})
	if err != nil {
		t.Fatal(err)
	}
	n := w.Calls("registry") + w.Calls("osv") + w.Calls("library")
	res, err := a.Recommend(ctx, model.Request{Family: "python", Offline: true})
	if err != nil || res.Pick.Pinned != first.Pick.Pinned || !strings.Contains(res.Warnings[0], "Offline") {
		t.Fatalf("%v %+v", err, res)
	}
	if w.Calls("registry")+w.Calls("osv")+w.Calls("library") != n {
		t.Fatal("offline used the network")
	}
}

// aged makes the list of images look old and unreachable.
type aged struct {
	*live.Client
	at time.Time
}

func (a aged) Library(ctx context.Context) (map[string]string, cache.Info, error) {
	m, _, err := a.Client.Library(ctx)
	return m, cache.Info{At: a.at, Stale: true}, err
}

func TestOldDataIsNamedThenRefused(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	res, err := advise(aged{c, now.Add(-3 * 24 * time.Hour)}).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || !strings.Contains(strings.Join(res.Warnings, "\n"), "Docker's image list could not be reached") {
		t.Fatalf("%v %v", err, res.Warnings)
	}
	old := advise(aged{c, now.Add(-8 * 24 * time.Hour)})
	if _, err := old.Recommend(ctx, model.Request{Family: "python"}); !errors.Is(err, ErrStale) {
		t.Fatalf("over 7 days: %v", err)
	}
	if _, err := old.Recommend(ctx, model.Request{Family: "python", Offline: true}); err != nil {
		t.Fatalf("offline: %v", err)
	}
}

func TestDeprecatedFamilyNamesTheAlternative(t *testing.T) {
	res, err := advise(livetest.New(t).Client(t.TempDir())).Recommend(ctx, model.Request{Family: "openjdk"})
	if err != nil || res.Pick != nil || !strings.Contains(res.Message, "python") {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestUnknownFamily(t *testing.T) {
	a := advise(livetest.New(t).Client(t.TempDir()))
	for _, f := range []string{"", "cobol"} {
		if _, err := a.Recommend(ctx, model.Request{Family: f}); err == nil || !strings.Contains(err.Error(), "python") {
			t.Errorf("%q: %v", f, err)
		}
	}
}

func TestVersionStuckToTheNameGetsASuggestion(t *testing.T) {
	a := advise(livetest.New(t).Client(t.TempDir()))
	for f, want := range map[string]string{"python3.13": "try family python with version 3.13", "cobol85": "choose one of"} {
		if _, err := a.Recommend(ctx, model.Request{Family: f}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", f, err)
		}
	}
}

func TestDistributionWithoutDataIsNeverClean(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	c.Generate = func(context.Context, string) ([]byte, error) {
		return livetest.SBOM("pkg:apk/alpine/busybox@1?distro=alpine-3.9.1"), nil
	}
	res, err := advise(c).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || !strings.Contains(reason(res, "python:3.13-alpine"), "no vulnerability data for Alpine:v3.9") {
		t.Fatalf("%v %+v", err, res.Rejected)
	}
}

func TestOldDistributionIsRejected(t *testing.T) {
	res, err := advise(ended{livetest.New(t).Client(t.TempDir())}).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || !strings.Contains(reason(res, "python:3.13-alpine"), "out of support") {
		t.Fatalf("%v %+v", err, res.Rejected)
	}
}

type ended struct{ *live.Client }

func (e ended) Support(ctx context.Context) (map[string][]model.Cycle, cache.Info, error) {
	m, i, err := e.Client.Support(ctx)
	m["alpine"] = []model.Cycle{{Name: "3.25", EOL: "2020-11-01"}}
	return m, i, err
}

// two adds an older supported version, 3.12.
type two struct{ *live.Client }

func (o two) Library(ctx context.Context) (map[string]string, cache.Info, error) {
	m, i, err := o.Client.Library(ctx)
	m["python"] += "\nTags: 3.12.9, 3.12\nArchitectures: amd64\n"
	return m, i, err
}

func (o two) Support(ctx context.Context) (map[string][]model.Cycle, cache.Info, error) {
	m, i, err := o.Client.Support(ctx)
	m["python"] = append(m["python"], model.Cycle{Name: "3.12", EOL: "2098-01-01"})
	return m, i, err
}

func TestDefaultVersionStaysWhenItCannotBeChecked(t *testing.T) {
	w := livetest.New(t)
	w.Down("osv", true)
	res, err := advise(two{w.Client(t.TempDir())}).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || res.Pick != nil || len(res.Rejected) != 3 || reason(res, "python:3.12") != "" || !strings.Contains(res.Message, "cannot be checked") {
		t.Fatalf("%v %+v", err, res)
	}
}

// together answers only once both processor types have been asked for.
type together struct {
	*live.Client
	both *sync.WaitGroup
}

func (o together) Contents(ctx context.Context, repo, digest, arch string) (live.Contents, error) {
	o.both.Done()
	o.both.Wait()
	return o.Client.Contents(ctx, repo, digest, arch)
}

func TestProcessorTypesAreReadTogether(t *testing.T) {
	var both sync.WaitGroup
	both.Add(4) // two images, two processor types
	a := advise(together{livetest.New(t).Client(t.TempDir()), &both})
	var steps []int
	res, err := a.Recommend(WithProgress(ctx, func(done, total int) {
		if total != 2 {
			t.Errorf("total %d", total)
		}
		steps = append(steps, done)
	}), model.Request{Family: "python", Arch: []string{"amd64", "arm64"}})
	if err != nil || res.Pick == nil || res.Pick.Image != "python:3.13-slim" || res.Pick.Vulns.Total != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	if !slices.Equal(steps, []int{0, 1, 2}) {
		t.Fatalf("progress %v", steps)
	}
}

// partly has one image whose vulnerability details cannot all be read.
type partly struct{ *live.Client }

func (p partly) Vulns(ctx context.Context, pkgs []model.Package) ([]model.Vuln, bool, cache.Info, error) {
	v, _, i, err := p.Client.Vulns(ctx, pkgs)
	return v, !slices.ContainsFunc(pkgs, func(p model.Package) bool { return p.Ecosystem == "Debian:13" }), i, err
}

func TestMissingDetailsNeverHelp(t *testing.T) {
	res, err := advise(partly{livetest.New(t).Client(t.TempDir())}).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || res.Pick.Image != "python:3.13-alpine" || !strings.HasPrefix(reason(res, "python:3.13-slim"), "cannot-check: not every vulnerability detail") {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestEmptyListIsNeverClean(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	// The version of a program built from source is often unknown.
	c.Generate = func(context.Context, string) ([]byte, error) {
		return livetest.SBOM("pkg:golang/example.com/app@(devel)"), nil
	}
	res, err := advise(c).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || !strings.Contains(reason(res, "python:3.13-alpine"), "names no software") {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestPrivateNamesStayHere(t *testing.T) {
	w := livetest.New(t)
	if _, err := advise(w.Client(t.TempDir())).Recommend(ctx, model.Request{Family: "our-secret-app"}); err == nil {
		t.Fatal("no error")
	}
	if n := w.Calls("notes"); n != 0 {
		t.Fatalf("the name was sent %d times", n)
	}
}

// uneven makes the build for one processor type differ from the other.
type uneven struct {
	*live.Client
	odd string
}

func (u uneven) Contents(ctx context.Context, repo, digest, arch string) (live.Contents, error) {
	c, err := u.Client.Contents(ctx, repo, digest, arch)
	if arch == u.odd {
		c.OS, c.OSVersion, c.Libc, c.HasShell = "alpine", "3.9", "musl", false
	}
	return c, err
}

func (u uneven) Support(ctx context.Context) (map[string][]model.Cycle, cache.Info, error) {
	m, i, err := u.Client.Support(ctx)
	m["alpine"] = append(m["alpine"], model.Cycle{Name: "3.9", EOL: "2020-11-01"})
	return m, i, err
}

func TestEveryProcessorTypeHasToFit(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	for _, odd := range []string{"amd64", "arm64"} {
		img := model.Image{Repo: "python", Tag: "3.13-slim", Platforms: []model.Platform{{Arch: "amd64"}, {Arch: "arm64"}}}
		a := advise(uneven{c, odd})
		support, _, err := a.Source.Support(ctx)
		if err != nil {
			t.Fatal(err)
		}
		problem, err := a.fill(ctx, &img, []string{"amd64", "arm64"}, support, nil, nil, now, &evidence{stale: map[string]time.Time{}, used: map[string]bool{}})
		if err != nil || problem != "" || img.HasShell || !img.OSEnded || img.OS != "alpine and debian" || img.Libc != "glibc and musl" || img.Platforms[0].PackageCount == 0 || len(img.Platforms[0].Packages) == 0 {
			t.Errorf("%s: %v %q %+v", odd, err, problem, img)
		}
	}
}

func TestAnotherDistributionReleaseIsTried(t *testing.T) {
	// 3.13 itself is on Debian testing, which nobody can check.
	c := livetest.New(t).Client(t.TempDir())
	res, err := advise(other{c}).Recommend(ctx, model.Request{Family: "python", Libc: "glibc"})
	if err != nil || reason(res, "python:3.13") == "" || res.Pick == nil {
		t.Fatalf("%v %+v", err, res)
	}
	if got := []string{res.Pick.Image, res.RunnersUp[0].Image}; !slices.Contains(got, "python:3.13-bookworm") || slices.Contains(got, "python:3.13-ubi9") {
		t.Fatalf("compared %v", got)
	}
	// It is not needed when the usual build does.
	res, err = advise(other{c}).Recommend(ctx, model.Request{Family: "python", Libc: "musl"})
	if err != nil || reason(res, "python:3.13-bookworm") != "" {
		t.Fatalf("%v %+v", err, res.Rejected)
	}
}

// other adds builds of 3.13 on more distribution releases. The one on bookworm
// holds the same as 3.13-slim.
type other struct{ *live.Client }

func (o other) Library(ctx context.Context) (map[string]string, cache.Info, error) {
	m, i, err := o.Client.Library(ctx)
	m["python"] += "\nTags: 3.13.9-ubi9, 3.13-ubi9\nArchitectures: amd64\n\nTags: 3.13.9-bookworm, 3.13-bookworm\nArchitectures: amd64\n"
	return m, i, err
}

func (o other) Digest(ctx context.Context, repo, tag string) (string, cache.Info, error) {
	if tag == "3.13-bookworm" {
		tag = "3.13-slim"
	}
	return o.Client.Digest(ctx, repo, tag)
}

// agedSeverity makes part of the vulnerability data old.
type agedSeverity struct {
	*live.Client
	at time.Time
}

func (a agedSeverity) Vulns(ctx context.Context, pkgs []model.Package) ([]model.Vuln, bool, cache.Info, error) {
	v, ok, i, err := a.Client.Vulns(ctx, pkgs)
	return v, ok, i.Oldest(cache.Info{At: a.at, Stale: true}), err
}

func TestOldVulnerabilityDataIsNamedThenRefused(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	res, err := advise(agedSeverity{c, now.Add(-3 * 24 * time.Hour)}).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || !strings.Contains(strings.Join(res.Warnings, "\n"), "OSV could not be reached, so its data from 2026-12-21") || !strings.HasPrefix(res.Freshness.OldestData, "2026-12-21") {
		t.Fatalf("%v %v", err, res.Warnings)
	}
	if _, err := advise(agedSeverity{c, now.Add(-9 * 24 * time.Hour)}).Recommend(ctx, model.Request{Family: "python"}); !errors.Is(err, ErrStale) {
		t.Fatalf("over 7 days: %v", err)
	}
}

func TestOtherBuildsAreTriedAfterAnyRejection(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	// Nothing fits this size, so every build that might has to be named.
	res, err := advise(other{c}).Recommend(ctx, model.Request{Family: "python", MaxSizeMB: 0.01})
	if err != nil || res.Pick != nil || !strings.HasPrefix(reason(res, "python:3.13-bookworm"), "size: ") {
		t.Fatalf("%v %+v", err, res)
	}
}

// attacked has Python builds on several distribution releases. The tags that
// attacked accepts contain a vulnerability that is being used in attacks and has
// no fix. Reading a tag that slow accepts takes too long.
type attacked struct {
	*live.Client
	library        string
	attacked, slow func(tag string) bool
	mu             *sync.Mutex
	seen           map[string]bool
}

func (a attacked) Library(context.Context) (map[string]string, cache.Info, error) {
	return map[string]string{"python": a.library}, cache.Info{At: now}, nil
}

func (a attacked) Support(ctx context.Context) (map[string][]model.Cycle, cache.Info, error) {
	m, i, err := a.Client.Support(ctx)
	if m["python"] = nil; err == nil {
		for n := 30; n > 10; n-- {
			m["python"] = append(m["python"], model.Cycle{Name: fmt.Sprintf("3.%d", n), EOL: "2099-10-31"})
		}
	}
	return m, i, err
}

func (a attacked) Digest(_ context.Context, _, tag string) (string, cache.Info, error) {
	return tag, cache.Info{At: now}, nil
}

func (a attacked) Contents(ctx context.Context, _, tag, arch string) (live.Contents, error) {
	a.mu.Lock()
	a.seen[tag] = true
	a.mu.Unlock()
	if a.slow != nil && a.slow(tag) {
		<-ctx.Done()
		return live.Contents{}, ctx.Err()
	}
	var c live.Contents
	c.OS, c.OSVersion, c.Libc, c.HasShell = "debian", "13", "glibc", true
	c.Platform = model.Platform{Arch: arch, Digest: tag + arch, SizeMB: 40, Created: "2026-12-20"}
	c.Packages = []model.Package{{Name: tag}}
	return c, nil
}

func (a attacked) Vulns(_ context.Context, pkgs []model.Package) ([]model.Vuln, bool, cache.Info, error) {
	if a.attacked(pkgs[0].Name) {
		return []model.Vuln{{ID: "CVE-2020-1", Severity: "HIGH"}}, true, cache.Info{At: now}, nil
	}
	return nil, true, cache.Info{At: now}, nil
}

// An image that is being attacked is only recommended after looking for a better
// one on the other distribution releases.
func TestOtherBuildsAreTriedWhenOneIsAttacked(t *testing.T) {
	releases := []string{"trixie", "bookworm", "bullseye", "buster", "forky"}
	build := func(line, release string, usual bool) string {
		tags := "3." + line + ".1-" + release + ", 3." + line + "-" + release
		if usual {
			tags += ", 3." + line
		}
		return "Tags: " + tags + "\nArchitectures: amd64\n\n"
	}
	one, many := "", ""
	for n, r := range releases {
		one += build("13", r, n == 0)
	}
	for line := 13; line < 23; line++ {
		for n, r := range releases[:3] {
			many += build(fmt.Sprint(line), r, n == 0)
		}
	}
	is := func(tags ...string) func(string) bool {
		return func(t string) bool { return slices.Contains(tags, t) }
	}
	all := func(string) bool { return true }
	const flagged, unread = "The pick contains a known-exploited vulnerability", "might fit without a vulnerability that is being used in attacks"
	for _, c := range []struct {
		name, library, version string
		attacked, slow         func(string) bool
		pick                   string // empty for any that is attacked
		looked                 int
		warning                string
	}{
		{"usual one is clean", one, "", is(), nil, "3.13", 1, ""},
		{"next one is clean", one, "", is("3.13"), nil, "3.13-bookworm", 3, "2 more builds on other distribution releases might fit, but were not compared."},
		{"only the last one is clean", one, "", func(t string) bool { return t != "3.13-forky" }, nil, "3.13-forky", 5, ""},
		{"none is clean", one, "", all, nil, "", 5, ""},
		{"too many to look at", many, "3", all, nil, "", maxLookups, "18 more builds on other distribution releases " + unread + ", but were not compared."},
		{"others are slow", one, "", all, is("3.13-bookworm", "3.13-bullseye"), "", 3, "2 more builds on other distribution releases " + unread + ", but were not compared."},
	} {
		s := attacked{livetest.New(t).Client(t.TempDir()), c.library, c.attacked, c.slow, &sync.Mutex{}, map[string]bool{}}
		a := advise(s)
		if c.slow != nil {
			a.Timeout = 2 * time.Second
		}
		res, err := a.Recommend(ctx, model.Request{Family: "python", Version: c.version})
		if err != nil || res.Pick == nil {
			t.Fatalf("%s: %v %+v", c.name, err, res)
		}
		warnings := strings.Join(res.Warnings, "\n")
		if (c.pick != "" && res.Pick.Image != "python:"+c.pick) || strings.Contains(warnings, flagged) != (c.pick == "") {
			t.Errorf("%s: picked %s, %s", c.name, res.Pick.Image, warnings)
		}
		if len(s.seen) != c.looked {
			t.Errorf("%s: looked at %v", c.name, s.seen)
		}
		if !strings.Contains(warnings, c.warning) || (c.warning == "" && strings.Contains(warnings, "not compared")) {
			t.Errorf("%s: %s", c.name, warnings)
		}
		if c.name == "none is clean" && !strings.Contains(strings.Join(res.NextSteps, " "), "ask the user") {
			t.Errorf("%s: %v", c.name, res.NextSteps)
		}
	}
}

// Every build that might fit is named, also those of images that were left out.
func TestUntriedBuildsAreAllNamed(t *testing.T) {
	for _, lines := range []int{11, 12, 13, 15} {
		library := ""
		for n := 11; n < 11+lines; n++ {
			library += fmt.Sprintf("Tags: 3.%d-trixie, 3.%d\nArchitectures: amd64\n\nTags: 3.%d-bookworm\nArchitectures: amd64\n\n", n, n, n)
		}
		s := attacked{livetest.New(t).Client(t.TempDir()), library, func(string) bool { return false }, nil, &sync.Mutex{}, map[string]bool{}}
		res, err := advise(s).Recommend(ctx, model.Request{Family: "python", Version: "3", MaxSizeMB: 1})
		if err != nil || res.Pick != nil {
			t.Fatalf("%v %+v", err, res)
		}
		named := map[string]bool{}
		for _, x := range res.Rejected {
			if x.Filter == "cannot-check" {
				named[x.Image] = true
			}
		}
		if len(s.seen) != maxLookups || len(named) != 2*lines-maxLookups {
			t.Errorf("%d lines: looked at %d, named %d", lines, len(s.seen), len(named))
		}
		// With one that is good, the others do not matter.
		res, err = advise(s).Recommend(ctx, model.Request{Family: "python", Version: "3"})
		if err != nil || res.Pick == nil || strings.Contains(strings.Join(res.Warnings, " "), "distribution release") {
			t.Errorf("%d lines: %v %v", lines, err, res.Warnings)
		}
	}
}

// The date is unknown if it is for any processor type.
func TestLinuxSupportCoversEveryProcessorType(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	for _, x := range []struct{ eol, want string }{{"2098-01-01", "2098-01-01"}, {"", ""}} {
		s := uneven{c, "arm64"}
		support, _, err := s.Support(ctx)
		if err != nil {
			t.Fatal(err)
		}
		support["alpine"] = []model.Cycle{{Name: "3.9", EOL: x.eol}}
		img := model.Image{Repo: "python", Tag: "3.13-slim", Platforms: []model.Platform{{Arch: "amd64"}, {Arch: "arm64"}}}
		if _, err := advise(s).fill(ctx, &img, []string{"amd64", "arm64"}, support, nil, nil, now, &evidence{stale: map[string]time.Time{}, used: map[string]bool{}}); err != nil || img.OSEOL != x.want {
			t.Errorf("%q: got %q, %v", x.eol, img.OSEOL, err)
		}
	}
}

func TestUpdateCheckNeverHoldsUpAnAnswer(t *testing.T) {
	a := &Advisor{Source: livetest.New(t).Client(t.TempDir()), Now: time.Now, Timeout: time.Minute}
	a.UpdateNotice = func(context.Context) string { return "newer" }
	res, err := a.Recommend(context.Background(), model.Request{Family: "python"})
	if err != nil || res.UpdateNotice != "newer" {
		t.Fatalf("%v, notice %q", err, res.UpdateNotice)
	}
	// This one never gets an answer.
	a.UpdateNotice = func(ctx context.Context) string { <-ctx.Done(); return "" }
	start := time.Now()
	res, err = a.Recommend(context.Background(), model.Request{Family: "python"})
	if err != nil || res.Pick == nil || res.UpdateNotice != "" {
		t.Fatalf("%v, %+v", err, res)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	}
}

type withEPSS struct {
	*live.Client
	scores map[string]epss.Score
	err    error
}

func (w withEPSS) EPSS(context.Context, []string) (map[string]epss.Score, cache.Info, error) {
	if w.err != nil {
		var partial *epss.PartialError
		if errors.As(w.err, &partial) {
			return w.scores, cache.Info{At: now}, w.err
		}
		return nil, cache.Info{}, w.err
	}
	return w.scores, cache.Info{At: now}, nil
}

func TestEPSSShadowModeDoesNotChangeRanking(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	base, err := advise(c).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || base.Pick == nil {
		t.Fatalf("%v %+v", err, base)
	}
	if base.Pick.Vulns.EPSS != nil {
		t.Fatalf("EPSS present without ShadowEPSS: %+v", base.Pick.Vulns.EPSS)
	}

	s := withEPSS{
		Client: c,
		scores: map[string]epss.Score{
			"CVE-2026-1000": {CVE: "CVE-2026-1000", EPSS: 0.42, Percentile: 0.97, Date: "2026-12-27"},
		},
	}
	shadow, err := advise(s).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || shadow.Pick == nil {
		t.Fatalf("%v %+v", err, shadow)
	}
	if shadow.Pick.Image != base.Pick.Image || shadow.Pick.Score != base.Pick.Score || shadow.RunnersUp[0].Score != base.RunnersUp[0].Score {
		t.Fatalf("shadow EPSS altered ranking/score: base=%+v shadow=%+v", base.Pick, shadow.Pick)
	}
	e := shadow.RunnersUp[0].Vulns.EPSS
	if e == nil || e.Scored != 1 || e.MaxScore != 0.42 || e.MaxFixable != 0.42 || e.HighRisk != 1 || e.HighRiskFixable != 1 || e.Date != "2026-12-27" {
		t.Fatalf("unexpected EPSS summary: %+v", e)
	}
	if !slices.Contains(shadow.Freshness.Sources, "FIRST EPSS") {
		t.Fatalf("missing FIRST EPSS in freshness sources: %v", shadow.Freshness.Sources)
	}

	// EPSS failures must never fail a recommendation.
	down, err := advise(withEPSS{Client: c, err: errors.New("timeout")}).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || down.Pick == nil || down.Pick.Image != base.Pick.Image || !strings.Contains(strings.Join(down.Warnings, "\n"), "FIRST EPSS could not be reached") {
		t.Fatalf("EPSS failure broke recommendation: %v %+v", err, down)
	}

	// Partial EPSS preserves available scores and reports how many CVEs were unavailable.
	partSrc := withEPSS{
		Client: c,
		scores: map[string]epss.Score{},
		err:    &epss.PartialError{Missing: 1, MissingIDs: []string{"CVE-2026-1000"}, Err: cache.ErrOffline},
	}
	partRes, err := advise(partSrc).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || partRes.Pick == nil || partRes.RunnersUp[0].Vulns.EPSS == nil || partRes.RunnersUp[0].Vulns.EPSS.Missing != 1 || !slices.Contains(partRes.Freshness.Sources, "FIRST EPSS") {
		t.Fatalf("partial EPSS did not attach summary with Missing=1: err=%v runner=%+v sources=%v", err, partRes.RunnersUp, partRes.Freshness.Sources)
	}
	if !strings.Contains(strings.Join(partRes.Warnings, "\n"), "FIRST EPSS could not be reached for 1 CVE") {
		t.Fatalf("missing partial EPSS warning: %v", partRes.Warnings)
	}
}

func TestLocalVEXFile(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	digest, _, err := c.Digest(ctx, "python", "3.13-slim")
	if err != nil {
		t.Fatal(err)
	}
	vexPath := filepath.Join(t.TempDir(), "app.vex.json")
	doc := fmt.Sprintf(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.org/vex/local",
		"author": "test",
		"timestamp": "2026-12-24T00:00:00Z",
		"version": 1,
		"statements": [{
			"vulnerability": {"name": "CVE-2026-1000"},
			"products": [{"@id": "pkg:oci/python@%s"}],
			"status": "not_affected",
			"justification": "vulnerable_code_not_present"
		}]
	}`, digest)
	if err := os.WriteFile(vexPath, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := advise(c).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", VEXPath: vexPath})
	if err != nil || res.Pick == nil {
		t.Fatalf("%v %+v", err, res)
	}
	if res.Pick.Vulns.Total != 0 || !slices.Equal(res.Pick.Vulns.NotAffected, []string{"CVE-2026-1000"}) {
		t.Fatalf("VEX did not suppress CVE-2026-1000 cleanly: %+v", res.Pick.Vulns)
	}
	if !strings.Contains(res.Summary, "excluded as not_affected by OpenVEX") {
		t.Fatalf("summary misleadingly hid VEX exclusion: %q", res.Summary)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "OpenVEX excluded 1 vulnerability") {
		t.Fatalf("missing transparent VEX warning: %v", res.Warnings)
	}
	if !slices.Contains(res.Freshness.Sources, "OpenVEX") {
		t.Fatalf("matched OpenVEX missing from sources: %v", res.Freshness.Sources)
	}
	// Unmatched --vex (e.g. tag-only) warns and omits OpenVEX from sources.
	unmatchedPath := filepath.Join(t.TempDir(), "tag-only.vex.json")
	unmatchedDoc := `{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.org/vex/tag-only",
		"author": "test",
		"timestamp": "2026-12-24T00:00:00Z",
		"version": 1,
		"statements": [{
			"vulnerability": {"name": "CVE-2026-1000"},
			"products": [{"@id": "python:3.13-slim"}],
			"status": "not_affected",
			"justification": "vulnerable_code_not_present"
		}]
	}`
	if err := os.WriteFile(unmatchedPath, []byte(unmatchedDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	unmatchedRes, err := advise(c).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", VEXPath: unmatchedPath})
	if err != nil || unmatchedRes.Pick == nil {
		t.Fatalf("%v %+v", err, unmatchedRes)
	}
	if unmatchedRes.Pick.Vulns.Total != 1 || slices.Contains(unmatchedRes.Freshness.Sources, "OpenVEX") {
		t.Fatalf("unmatched VEX should not suppress or list OpenVEX source: vulns=%+v sources=%v", unmatchedRes.Pick.Vulns, unmatchedRes.Freshness.Sources)
	}
	if !strings.Contains(strings.Join(unmatchedRes.Warnings, "\n"), "No statement in the OpenVEX file matched") {
		t.Fatalf("missing unmatched VEX warning: %v", unmatchedRes.Warnings)
	}
	// A --vex file matching the image digest but naming no present vulnerability ID warns too.
	noFindingPath := filepath.Join(t.TempDir(), "no-finding.vex.json")
	noFindingDoc := fmt.Sprintf(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"timestamp": "2026-12-24T00:00:00Z",
		"statements": [{
			"vulnerability": {"name": "CVE-2026-9999"},
			"products": [{"@id": "pkg:oci/python@%s"}],
			"status": "not_affected",
			"justification": "vulnerable_code_not_present"
		}]
	}`, digest)
	if err := os.WriteFile(noFindingPath, []byte(noFindingDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	noFindingRes, err := advise(c).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", VEXPath: noFindingPath})
	if err != nil || noFindingRes.Pick == nil {
		t.Fatalf("%v %+v", err, noFindingRes)
	}
	if slices.Contains(noFindingRes.Freshness.Sources, "OpenVEX") || !strings.Contains(strings.Join(noFindingRes.Warnings, "\n"), "none of their vulnerability IDs matched any finding") {
		t.Fatalf("expected unmatched-finding warning and no OpenVEX source: sources=%v warnings=%v", noFindingRes.Freshness.Sources, noFindingRes.Warnings)
	}
	// Common digest-pinned formats (pkg:docker, repository_url without image name,
	// web-URI @id with identifiers.purl) are all accepted.
	for name, productJSON := range map[string]string{
		"pkg-docker":   fmt.Sprintf(`{"@id": "pkg:docker/python@%s"}`, digest),
		"vexctl-repo":  fmt.Sprintf(`{"@id": "pkg:oci/python@%s?repository_url=index.docker.io/library"}`, digest),
		"web-uri-purl": fmt.Sprintf(`{"@id": "https://example.org/products/python-3.13-slim", "identifiers": {"purl": "pkg:oci/python@%s"}}`, digest),
	} {
		p := filepath.Join(t.TempDir(), name+".vex.json")
		body := fmt.Sprintf(`{
			"@context": "https://openvex.dev/ns/v0.2.0",
			"timestamp": "2026-12-24T00:00:00Z",
			"statements": [{
				"vulnerability": {"name": "CVE-2026-1000"},
				"products": [%s],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			}]
		}`, productJSON)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := advise(c).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", VEXPath: p})
		if err != nil || got.Pick == nil || got.Pick.Vulns.Total != 0 || !slices.Contains(got.Freshness.Sources, "OpenVEX") {
			t.Errorf("%s: did not apply VEX: err=%v pick=%+v sources=%v warnings=%v", name, err, got.Pick, got.Freshness.Sources, got.Warnings)
		}
	}
	// A withdrawn not_affected statement (even retracted via tag, alias tag,
	// subcomponent, or bound web URI) must restore the KEV rejection.
	for name, retractProduct := range map[string]string{
		"tag":          `{"@id": "python:3.13-slim"}`,
		"alias-tag":    `{"@id": "python:3.13-slim-trixie"}`,
		"subcomponent": fmt.Sprintf(`{"@id": "pkg:oci/python@%s", "subcomponents": [{"@id": "pkg:deb/debian/openssl@3.5.4-1"}]}`, digest),
		"web-uri":      `{"@id": "https://example.org/products/python-3.13-slim"}`,
	} {
		p := filepath.Join(t.TempDir(), "retract-"+name+".vex.json")
		body := fmt.Sprintf(`{
			"@context": "https://openvex.dev/ns/v0.2.0",
			"timestamp": "2026-12-24T00:00:00Z",
			"statements": [
				{
					"vulnerability": {"name": "CVE-2026-1000"},
					"timestamp": "2026-12-24T01:00:00Z",
					"products": [{"@id": "https://example.org/products/python-3.13-slim", "identifiers": {"purl": "pkg:oci/python@%s"}}],
					"status": "not_affected",
					"justification": "vulnerable_code_not_present"
				},
				{
					"vulnerability": {"name": "CVE-2026-1000"},
					"timestamp": "2026-12-24T02:00:00Z",
					"products": [%s],
					"status": "affected"
				}
			]
		}`, digest, retractProduct)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := advise(reviewData{c}).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", VEXPath: p})
		if err != nil || got.Pick != nil || !strings.HasPrefix(reason(got, "python:3.13-slim"), "known-exploited:") {
			t.Errorf("retraction %s left KEV hidden: err=%v pick=%+v rejected=%+v", name, err, got.Pick, got.Rejected)
		}
	}
	if _, err := advise(c).Recommend(ctx, model.Request{Family: "python", VEXPath: filepath.Join(t.TempDir(), "missing.json")}); err == nil {
		t.Fatal("accepted missing VEX file")
	}
}

type staleDigestWithOCIVEX struct {
	*live.Client
	at time.Time
}

func (s staleDigestWithOCIVEX) Digest(ctx context.Context, repo, tag string) (string, cache.Info, error) {
	d, _, err := s.Client.Digest(ctx, repo, tag)
	return d, cache.Info{At: s.at, Stale: true}, err
}

func (s staleDigestWithOCIVEX) Contents(ctx context.Context, repo, digest, arch string) (live.Contents, error) {
	c, err := s.Client.Contents(ctx, repo, digest, arch)
	if err == nil && c.OS == "debian" {
		doc, perr := vex.Parse([]byte(fmt.Sprintf(`{
			"@context": "https://openvex.dev/ns/v0.2.0",
			"timestamp": "2026-12-24T00:00:00Z",
			"statements": [{
				"vulnerability": {"name": "CVE-2026-1000"},
				"products": [{"@id": "pkg:oci/%s@%s"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			}]
		}`, repo, digest)))
		if perr != nil {
			return c, perr
		}
		c.VEX = []vex.Document{doc}
	}
	return c, err
}

func TestStaleRegistryDoesNotBlameOpenVEX(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	res, err := advise(staleDigestWithOCIVEX{c, now.Add(-2 * 24 * time.Hour)}).Recommend(ctx, model.Request{Family: "python", Libc: "glibc"})
	if err != nil || res.Pick == nil {
		t.Fatalf("%v %+v", err, res)
	}
	warnings := strings.Join(res.Warnings, "\n")
	if !strings.Contains(warnings, "The image registry could not be reached") {
		t.Fatalf("missing registry stale warning: %v", res.Warnings)
	}
	if strings.Contains(warnings, "OpenVEX could not be reached") {
		t.Fatalf("false OpenVEX stale warning: %v", res.Warnings)
	}
	if !slices.Contains(res.Freshness.Sources, "OpenVEX") {
		t.Fatalf("missing OpenVEX source: %v", res.Freshness.Sources)
	}
}

type agedEPSS struct {
	*live.Client
	at    time.Time
	stale bool
}

func (a agedEPSS) EPSS(context.Context, []string) (map[string]epss.Score, cache.Info, error) {
	return map[string]epss.Score{
		"CVE-2026-1000": {CVE: "CVE-2026-1000", EPSS: 0.42, Date: a.at.UTC().Format("2006-01-02")},
	}, cache.Info{At: a.at, Stale: a.stale}, nil
}

func TestOfflineEPSSUpdatesOldestData(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	// Warm the cache so offline mode has saved registry/OSV/support data.
	if _, err := advise(c).Recommend(ctx, model.Request{Family: "python", Libc: "glibc"}); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-60 * 24 * time.Hour)
	wantPrefix := old.UTC().Format("2006-01-02")

	// Offline with 60-day-old EPSS must reflect that age in OldestData and offline warning.
	off, err := advise(agedEPSS{Client: c, at: old, stale: true}).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", Offline: true, ShadowEPSS: true})
	if err != nil || off.Pick == nil {
		t.Fatalf("%v %+v", err, off)
	}
	if !strings.HasPrefix(off.Freshness.OldestData, wantPrefix) {
		t.Fatalf("OldestData = %q, want prefix %q", off.Freshness.OldestData, wantPrefix)
	}
	if !strings.Contains(strings.Join(off.Warnings, "\n"), wantPrefix) {
		t.Fatalf("offline warning did not reflect EPSS age %s: %v", wantPrefix, off.Warnings)
	}
	if !slices.Contains(off.Freshness.Sources, "FIRST EPSS") {
		t.Fatalf("missing FIRST EPSS in sources: %v", off.Freshness.Sources)
	}

	// Online with >7d stale EPSS omits shadow data and must not taint OldestData or Sources.
	on, err := advise(agedEPSS{Client: c, at: old, stale: true}).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", ShadowEPSS: true})
	if err != nil || on.Pick == nil {
		t.Fatalf("%v %+v", err, on)
	}
	if strings.HasPrefix(on.Freshness.OldestData, wantPrefix) || slices.Contains(on.Freshness.Sources, "FIRST EPSS") {
		t.Fatalf("omitted stale EPSS polluted freshness: %+v", on.Freshness)
	}
}
