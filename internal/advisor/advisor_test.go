package advisor

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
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
	for source, want := range map[string]string{"library": "error", "support": "error", "notes": "error", "registry": "no pick", "osv": "no pick", "kev": "warning", "osv details": "warning"} {
		w := livetest.New(t)
		w.Down(source, true)
		res, err := advise(w.Client(t.TempDir())).Recommend(ctx, model.Request{Family: "python", Libc: "glibc"})
		got := "clean"
		switch {
		case err != nil:
			got = "error"
		case res.Pick == nil:
			got = "no pick"
		case strings.Contains(strings.Join(res.Warnings, "\n"), "CISA") || strings.Contains(strings.Join(res.Warnings, "\n"), "detail could be read"):
			got = "warning"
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
