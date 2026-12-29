package advisor

import (
	"context"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

type reviewData struct{ *live.Client }

func (s reviewData) EPSS(context.Context, []string) (map[string]epss.Score, cache.Info, error) {
	return map[string]epss.Score{"CVE-2026-1000": {EPSS: 0.4}}, cache.Info{At: now.Add(-8 * 24 * time.Hour), Stale: true}, nil
}

func TestReviewStaleEPSSIsOptional(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	a := advise(struct {
		Source
		EPSSSource
	}{c, reviewData{c}})
	for _, flag := range []bool{false, true} {
		res, err := a.Recommend(ctx, model.Request{Family: "python", ShadowEPSS: flag})
		if err != nil || len(res.Recommendations) == 0 {
			t.Errorf("epss=%v pick=%v error=%v", flag, len(res.Recommendations) > 0, err)
		}
	}
}

type reviewOS struct {
	*live.Client
	eol string
}

func (s reviewOS) Support(ctx context.Context) (map[string][]model.Cycle, cache.Info, error) {
	m, i, e := s.Client.Support(ctx)
	m["debian"] = []model.Cycle{{Name: "13", EOL: "2027-01-24"}, {Name: "12", EOL: s.eol}}
	return m, i, e
}

func (s reviewOS) Contents(ctx context.Context, repo, digest, arch string) (live.Contents, error) {
	c, err := s.Client.Contents(ctx, repo, digest, arch)
	if arch == "arm64" {
		c.OSVersion = "12"
	}
	return c, err
}

func TestReviewEOLPerPlatform(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	for _, eol := range []string{"2029-01-01", ""} {
		single := map[string]float64{}
		for _, arch := range [][]string{{"amd64"}, {"arm64"}, {"amd64", "arm64"}} {
			res, err := advise(reviewOS{c, eol}).Recommend(ctx, model.Request{Family: "python", Arch: arch, Libc: "glibc"})
			if err != nil || len(res.Recommendations) == 0 {
				t.Fatalf("%v %+v", err, res.Rejected)
			}
			if len(arch) == 1 {
				single[arch[0]] = res.Recommendations[0].Score
				continue
			}
			for _, name := range arch {
				if got := res.Recommendations[0].ScoreByArch[name]; got != single[name] {
					t.Errorf("arm64 EOL=%q, %s scored %.1f alone but %.1f when combined", eol, name, single[name], got)
				}
			}
		}
	}
}
