package advisor

import (
	"context"
	"errors"
	"fmt"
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

func recommended(r model.Result) []string {
	var out []string
	for _, i := range r.Recommendations {
		out = append(out, i.Image)
	}
	return out
}

func TestRecommendLive(t *testing.T) {
	w := livetest.New(t)
	res, err := advise(w.Client(t.TempDir())).Recommend(ctx, model.Request{Family: "python"})
	if err != nil || len(res.Recommendations) == 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if got := recommended(res); !slices.Equal(got, []string{"python:3.13-slim", "python:3.13-alpine"}) || res.HowToChoose == "" || len(res.RunnersUp) != 0 {
		t.Fatalf("recommended %v, runners-up %+v", got, res.RunnersUp)
	}
	slim, alpine := res.Recommendations[0], res.Recommendations[1]
	if !strings.HasPrefix(slim.Pinned, "python:3.13-slim@sha256:") || slim.Vulns.FixableCritHigh != 1 || slim.Vulns.Fixable != 1 {
		t.Fatalf("slim %+v", slim)
	}
	if !strings.HasPrefix(alpine.Pinned, "python:3.13-alpine@sha256:") || alpine.Vulns.Total != 0 {
		t.Fatalf("alpine %+v", alpine)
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
	if err != nil || !slices.Equal(recommended(res), []string{"python:3.13-slim"}) || !strings.Contains(reason(res, "python:3.13-alpine"), "broken layer") ||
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
	if err != nil || !slices.Equal(recommended(res), []string{"python:3.13-slim"}) || !strings.Contains(reason(res, "python:3.13-alpine"), "ask again") {
		t.Fatalf("%v %+v", err, res)
	}
	close(release)
	a.Timeout = 20 * time.Second
	if res, err = a.Recommend(ctx, model.Request{Family: "python"}); err != nil || !slices.Equal(recommended(res), []string{"python:3.13-slim", "python:3.13-alpine"}) {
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
		case len(res.Recommendations) == 0:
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
	if err != nil || res.Recommendations[0].Pinned != first.Recommendations[0].Pinned || !strings.Contains(res.Warnings[0], "Offline") {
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
	if err != nil || len(res.Recommendations) > 0 || !strings.Contains(res.Message, "python") {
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
	if err != nil || len(res.Recommendations) > 0 || len(res.Rejected) != 3 || reason(res, "python:3.12") != "" || !strings.Contains(res.Message, "cannot be checked") {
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
	if err != nil || len(res.Recommendations) == 0 || res.Recommendations[0].Image != "python:3.13-slim" || res.Recommendations[0].Vulns.Total != 1 {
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
	if err != nil || !slices.Equal(recommended(res), []string{"python:3.13-alpine"}) || !strings.HasPrefix(reason(res, "python:3.13-slim"), "cannot-check: not every vulnerability detail") {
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
		problem, err := a.fill(ctx, &img, []string{"amd64", "arm64"}, support, now, &evidence{stale: map[string]time.Time{}, used: map[string]bool{}})
		if err != nil || problem != "" || img.HasShell || !img.OSEnded || img.OS != "alpine and debian" || img.Libc != "glibc and musl" || img.Platforms[0].PackageCount == 0 || len(img.Platforms[0].Packages) == 0 {
			t.Errorf("%s: %v %q %+v", odd, err, problem, img)
		}
	}
}

func TestAnotherDistributionReleaseIsTried(t *testing.T) {
	// 3.13 itself is on Debian testing, which nobody can check.
	c := livetest.New(t).Client(t.TempDir())
	res, err := advise(other{c}).Recommend(ctx, model.Request{Family: "python", Libc: "glibc"})
	if err != nil || reason(res, "python:3.13") == "" || len(res.Recommendations) == 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if got := []string{res.Recommendations[0].Image, res.RunnersUp[0].Image}; !slices.Contains(got, "python:3.13-bookworm") || slices.Contains(got, "python:3.13-ubi9") {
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
	if err != nil || len(res.Recommendations) > 0 || !strings.HasPrefix(reason(res, "python:3.13-bookworm"), "size: ") {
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
	const flagged, unread = "It contains a known-exploited vulnerability with no fix yet", "might fit without a vulnerability that is being used in attacks"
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
		if err != nil || len(res.Recommendations) == 0 {
			t.Fatalf("%s: %v %+v", c.name, err, res)
		}
		warnings := strings.Join(res.Warnings, "\n")
		if (c.pick != "" && res.Recommendations[0].Image != "python:"+c.pick) || strings.Contains(warnings, " is recommended only because nothing better fits. "+flagged) != (c.pick == "") {
			t.Errorf("%s: picked %s, %s", c.name, res.Recommendations[0].Image, warnings)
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
		if err != nil || len(res.Recommendations) > 0 {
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
		if err != nil || len(res.Recommendations) == 0 || strings.Contains(strings.Join(res.Warnings, " "), "distribution release") {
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
		if _, err := advise(s).fill(ctx, &img, []string{"amd64", "arm64"}, support, now, &evidence{stale: map[string]time.Time{}, used: map[string]bool{}}); err != nil || img.OSEOL != x.want {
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
	if err != nil || len(res.Recommendations) == 0 || res.UpdateNotice != "" {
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
	if err != nil || len(base.Recommendations) == 0 {
		t.Fatalf("%v %+v", err, base)
	}
	if base.Recommendations[0].Vulns.EPSS != nil {
		t.Fatalf("EPSS present without ShadowEPSS: %+v", base.Recommendations[0].Vulns.EPSS)
	}

	s := withEPSS{
		Client: c,
		scores: map[string]epss.Score{
			"CVE-2026-1000": {CVE: "CVE-2026-1000", EPSS: 0.42, Percentile: 0.97, Date: "2026-12-27"},
		},
	}
	shadow, err := advise(s).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || len(shadow.Recommendations) == 0 {
		t.Fatalf("%v %+v", err, shadow)
	}
	if shadow.Recommendations[0].Image != base.Recommendations[0].Image || shadow.Recommendations[0].Score != base.Recommendations[0].Score || shadow.Recommendations[1].Score != base.Recommendations[1].Score {
		t.Fatalf("shadow EPSS altered ranking/score: base=%+v shadow=%+v", base.Recommendations[0], shadow.Recommendations[0])
	}
	e := shadow.Recommendations[0].Vulns.EPSS
	if e == nil || e.Scored != 1 || e.MaxScore != 0.42 || e.MaxFixable != 0.42 || e.HighRisk != 1 || e.HighRiskFixable != 1 || e.Date != "2026-12-27" {
		t.Fatalf("unexpected EPSS summary: %+v", e)
	}
	if !slices.Contains(shadow.Freshness.Sources, "FIRST EPSS") {
		t.Fatalf("missing FIRST EPSS in freshness sources: %v", shadow.Freshness.Sources)
	}

	// EPSS failures must never fail a recommendation.
	down, err := advise(withEPSS{Client: c, err: errors.New("timeout")}).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || len(down.Recommendations) == 0 || down.Recommendations[0].Image != base.Recommendations[0].Image || !strings.Contains(strings.Join(down.Warnings, "\n"), "FIRST EPSS could not be reached") {
		t.Fatalf("EPSS failure broke recommendation: %v %+v", err, down)
	}

	// Partial EPSS preserves available scores and reports how many CVEs were unavailable.
	partSrc := withEPSS{
		Client: c,
		scores: map[string]epss.Score{},
		err:    &epss.PartialError{Missing: 1, MissingIDs: []string{"CVE-2026-1000"}, Err: cache.ErrOffline},
	}
	partRes, err := advise(partSrc).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || len(partRes.Recommendations) == 0 || partRes.Recommendations[0].Vulns.EPSS == nil || partRes.Recommendations[0].Vulns.EPSS.Missing != 1 || !slices.Contains(partRes.Freshness.Sources, "FIRST EPSS") {
		t.Fatalf("partial EPSS did not attach summary with Missing=1: err=%v recommended=%+v sources=%v", err, partRes.Recommendations, partRes.Freshness.Sources)
	}
	if !strings.Contains(strings.Join(partRes.Warnings, "\n"), "FIRST EPSS could not be reached for 1 CVE") {
		t.Fatalf("missing partial EPSS warning: %v", partRes.Warnings)
	}
}

type staleDigest struct {
	*live.Client
	at time.Time
}

func (s staleDigest) Digest(ctx context.Context, repo, tag string) (string, cache.Info, error) {
	d, _, err := s.Client.Digest(ctx, repo, tag)
	return d, cache.Info{At: s.at, Stale: true}, err
}

func TestStaleRegistryIsNamed(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	res, err := advise(staleDigest{c, now.Add(-2 * 24 * time.Hour)}).Recommend(ctx, model.Request{Family: "python", Libc: "glibc"})
	if err != nil || len(res.Recommendations) == 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "The image registry could not be reached") {
		t.Fatalf("missing registry stale warning: %v", res.Warnings)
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
	if err != nil || len(off.Recommendations) == 0 {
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
	if err != nil || len(on.Recommendations) == 0 {
		t.Fatalf("%v %+v", err, on)
	}
	if strings.HasPrefix(on.Freshness.OldestData, wantPrefix) || slices.Contains(on.Freshness.Sources, "FIRST EPSS") {
		t.Fatalf("omitted stale EPSS polluted freshness: %+v", on.Freshness)
	}
}

// eachLibc has Python builds on several Debian and Alpine releases. change can
// alter what is inside one, or make reading it fail.
type eachLibc struct {
	attacked
	change func(tag string, c *live.Contents) error
}

func (e eachLibc) Contents(ctx context.Context, repo, tag, arch string) (live.Contents, error) {
	c, err := e.attacked.Contents(ctx, repo, tag, arch)
	if strings.Contains(tag, "alpine") {
		c.OS, c.OSVersion, c.Libc = "alpine", "3.25", "musl"
	}
	if err == nil && e.change != nil {
		err = e.change(tag, &c)
	}
	return c, err
}

// A clean image with one C library does not end the search for one with the
// other. Without this, an image is missing from the answer although it is there.
func TestOtherBuildsAreTriedForEachLibc(t *testing.T) {
	build := func(line string, glibc, musl int) string {
		out := ""
		for n, release := range []string{"trixie", "bookworm", "bullseye", "buster"}[:glibc] {
			out += "Tags: 3." + line + ".1-" + release + ", 3." + line + "-" + release
			if n == 0 {
				out += ", 3." + line
			}
			out += "\nArchitectures: amd64\n\n"
		}
		for n, release := range []string{"alpine3.25", "alpine3.24", "alpine3.23", "alpine3.22"}[:musl] {
			out += "Tags: 3." + line + ".1-" + release + ", 3." + line + "-" + release
			if n == 0 {
				out += ", 3." + line + "-alpine"
			}
			out += "\nArchitectures: amd64\n\n"
		}
		return out
	}
	is := func(tags ...string) func(string) bool {
		return func(t string) bool { return slices.Contains(tags, t) }
	}
	glibc := func(t string) bool { return !strings.Contains(t, "alpine") }
	big := func(tags ...string) func(string, *live.Contents) error {
		return func(t string, c *live.Contents) error {
			if slices.Contains(tags, t) {
				c.Platform.SizeMB = 500
			}
			return nil
		}
	}
	unread := func(tags ...string) func(string, *live.Contents) error {
		return func(t string, c *live.Contents) error {
			if slices.Contains(tags, t) {
				return errors.New("broken layer")
			}
			return nil
		}
	}
	all, five := build("13", 4, 4), ""
	for line := 13; line < 18; line++ {
		five += build(fmt.Sprint(line), 3, 1)
	}
	for _, c := range []struct {
		name, library string
		req           model.Request
		attacked      func(string) bool
		change        func(string, *live.Contents) error
		best          []string
		looked        int
		warning       string
	}{
		{"both are clean", all, model.Request{}, is(), nil, []string{"3.13", "3.13-alpine"}, 2, ""},
		{"glibc is attacked", all, model.Request{}, is("3.13"), nil, []string{"3.13-bookworm", "3.13-alpine"}, 4, "1 more build on another distribution release might fit, but was not compared."},
		{"musl is attacked", all, model.Request{}, is("3.13-alpine"), nil, []string{"3.13", "3.13-alpine3.23"}, 4, "1 more build on another distribution release might fit, but was not compared."},
		{"both are attacked", all, model.Request{}, is("3.13", "3.13-alpine"), nil, []string{"3.13-bookworm", "3.13-alpine3.23"}, 6, "2 more builds on other distribution releases might fit, but were not compared."},
		{"only the third other glibc one fits", all, model.Request{MaxSizeMB: 50}, is(), big("3.13", "3.13-bookworm", "3.13-bullseye"), []string{"3.13-buster", "3.13-alpine"}, 5, ""},
		{"only the third other musl one fits", all, model.Request{MaxSizeMB: 50}, is(), big("3.13-alpine", "3.13-alpine3.24", "3.13-alpine3.23"), []string{"3.13", "3.13-alpine3.22"}, 5, ""},
		{"only the third other glibc one is clean", all, model.Request{MaxSizeMB: 50}, is("3.13-bookworm", "3.13-bullseye"), big("3.13"), []string{"3.13-buster", "3.13-alpine"}, 5, ""},
		{"the usual glibc one cannot be read", all, model.Request{}, is("3.13-bookworm", "3.13-bullseye"), unread("3.13"), []string{"3.13-buster", "3.13-alpine"}, 5, ""},
		{"the usual musl one cannot be read", all, model.Request{}, is("3.13-alpine3.24", "3.13-alpine3.23"), unread("3.13-alpine"), []string{"3.13", "3.13-alpine3.22"}, 5, ""},
		{"every glibc one is attacked", all, model.Request{}, glibc, nil, []string{"3.13-alpine"}, 5, ""},
		{"too many to look at", five, model.Request{Version: "3"}, glibc, nil, []string{"3.13-alpine"}, maxLookups, "8 more builds on other distribution releases might fit without a vulnerability that is being used in attacks, but were not compared."},
		{"musl was asked for", all, model.Request{Libc: "musl"}, is("3.13"), nil, []string{"3.13-alpine"}, 2, ""},
		{"alpine was asked for", all, model.Request{OS: "alpine"}, is("3.13"), nil, []string{"3.13-alpine"}, 2, ""},
		{"an image without a C library does not count as glibc", all, model.Request{}, is("3.13-alpine"), func(t string, c *live.Contents) error {
			if t == "3.13" {
				c.OS, c.OSVersion, c.Libc = "scratch", "", "none"
			}
			return nil
		}, []string{"3.13"}, 2, ""},
	} {
		s := eachLibc{attacked{livetest.New(t).Client(t.TempDir()), c.library, c.attacked, nil, &sync.Mutex{}, map[string]bool{}}, c.change}
		c.req.Family = "python"
		res, err := advise(s).Recommend(ctx, c.req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := []string{}
		for _, tag := range c.best {
			want = append(want, "python:"+tag)
		}
		if got := recommended(res); !slices.Equal(got, want) {
			t.Errorf("%s: recommended %v, want %v", c.name, got, want)
		}
		if len(s.seen) != c.looked {
			t.Errorf("%s: looked at %v", c.name, s.seen)
		}
		if warnings := strings.Join(res.Warnings, "\n"); !strings.Contains(warnings, c.warning) || (c.warning == "" && strings.Contains(warnings, "not compared")) {
			t.Errorf("%s: %s", c.name, warnings)
		}
	}
}

// found gives every image the same vulnerabilities and counts the requests for
// EPSS scores.
type found struct {
	withEPSS
	vulns []model.Vuln
	asked *int
}

func (f found) Vulns(context.Context, []model.Package) ([]model.Vuln, bool, cache.Info, error) {
	return f.vulns, true, cache.Info{At: now}, nil
}

func (f found) EPSS(ctx context.Context, cves []string) (map[string]epss.Score, cache.Info, error) {
	*f.asked++
	return f.withEPSS.EPSS(ctx, cves)
}

func TestOfflineWithoutSavedEPSS(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	c.EPSSClient = &epss.Client{HTTP: c.HTTP, Base: "http://127.0.0.1:1", Cache: c.Cache}
	if _, err := advise(c).Recommend(ctx, model.Request{Family: "python"}); err != nil {
		t.Fatal(err)
	}
	res, err := advise(c).Recommend(ctx, model.Request{Family: "python", Offline: true, ShadowEPSS: true})
	if err != nil || len(res.Recommendations) != 2 {
		t.Fatalf("%v %+v", err, res)
	}
	warnings := strings.Join(res.Warnings, "\n")
	if !strings.Contains(warnings, "FIRST EPSS shadow data is unavailable offline; shadow EPSS data was omitted.") || strings.Contains(warnings, "could not be reached") {
		t.Errorf("warnings: %s", warnings)
	}
	if res.Recommendations[0].Vulns.EPSS != nil || slices.Contains(res.Freshness.Sources, "FIRST EPSS") {
		t.Errorf("summary %+v, sources %v", res.Recommendations[0].Vulns.EPSS, res.Freshness.Sources)
	}
	// With the network, the source is what failed.
	res, err = advise(c).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || !strings.Contains(strings.Join(res.Warnings, "\n"), "FIRST EPSS could not be reached; shadow EPSS data was omitted.") {
		t.Errorf("%v %v", err, res.Warnings)
	}
}

// An image without CVEs gets no summary, whatever it is shown with.
func TestOnlyImagesWithCVEsHaveEPSS(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	scores := map[string]epss.Score{"CVE-2026-1000": {CVE: "CVE-2026-1000", EPSS: 0.42, Date: "2026-12-24"}}
	for libc, want := range map[string][]bool{"any": {true, false}, "glibc": {true}, "musl": {false}} {
		res, err := advise(withEPSS{Client: c, scores: scores}).Recommend(ctx, model.Request{Family: "python", Libc: libc, ShadowEPSS: true})
		if err != nil || len(res.Recommendations) != len(want) {
			t.Fatalf("%s: %v %+v", libc, err, res)
		}
		for n, i := range res.Recommendations {
			if (i.Vulns.EPSS != nil) != want[n] {
				t.Errorf("%s: %s has %+v", libc, i.Image, i.Vulns.EPSS)
			}
		}
		if slices.Contains(res.Freshness.Sources, "FIRST EPSS") != slices.Contains(want, true) {
			t.Errorf("%s: sources %v", libc, res.Freshness.Sources)
		}
	}
}

func TestVulnerabilitiesThatAreNotCVEsHaveNoEPSS(t *testing.T) {
	asked := 0
	s := found{withEPSS{Client: livetest.New(t).Client(t.TempDir())}, []model.Vuln{{ID: "GHSA-aaaa-bbbb-cccc", Severity: "HIGH"}, {ID: "TEMP-0000000-1"}}, &asked}
	res, err := advise(s).Recommend(ctx, model.Request{Family: "python", ShadowEPSS: true})
	if err != nil || len(res.Recommendations) != 2 {
		t.Fatalf("%v %+v", err, res)
	}
	for _, i := range res.Recommendations {
		if i.Vulns.Total != 2 || i.Vulns.EPSS != nil {
			t.Errorf("%s: %+v", i.Image, i.Vulns)
		}
	}
	if asked != 0 || slices.Contains(res.Freshness.Sources, "FIRST EPSS") || strings.Contains(strings.Join(res.Warnings, " "), "EPSS") {
		t.Errorf("asked %d times, sources %v, warnings %v", asked, res.Freshness.Sources, res.Warnings)
	}
}

func TestEPSSIgnoresTheCaseOfAnID(t *testing.T) {
	asked := 0
	scores := map[string]epss.Score{"CVE-2026-1000": {CVE: "CVE-2026-1000", EPSS: 0.42, Date: "2026-12-24"}}
	s := found{withEPSS{Client: livetest.New(t).Client(t.TempDir()), scores: scores}, []model.Vuln{{ID: "cve-2026-1000", Fixable: true}, {ID: "CVE-2026-1000"}}, &asked}
	res, err := advise(s).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", ShadowEPSS: true})
	if err != nil || len(res.Recommendations) != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	if e := res.Recommendations[0].Vulns.EPSS; e == nil || e.Scored != 1 || e.Missing != 0 || e.MaxFixable != 0.42 || e.MaxUnfixed != 0.42 || e.HighRisk != 1 {
		t.Errorf("%+v", e)
	}
	missing := summarizeEPSS(s.vulns, nil, map[string]bool{"CVE-2026-1000": true})
	if missing == nil || missing.Scored != 0 || missing.Missing != 1 {
		t.Errorf("%+v", missing)
	}
}
