package advisor

import (
	"context"
	"fmt"
	"os"
	"strings"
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

func (s reviewData) KEV(context.Context) ([]string, cache.Info, error) {
	return []string{"CVE-2026-1000"}, cache.Info{At: now}, nil
}

func TestReviewStaleEPSSIsOptional(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	a := advise(struct {
		Source
		EPSSSource
	}{c, reviewData{c}})
	for _, flag := range []bool{false, true} {
		res, err := a.Recommend(ctx, model.Request{Family: "python", ShadowEPSS: flag})
		if err != nil || res.Pick == nil {
			t.Errorf("epss=%v pick=%v error=%v", flag, res.Pick != nil, err)
		}
	}
}

func TestReviewVEXRequiresBuildIdentity(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	a := advise(reviewData{c})
	req := model.Request{Family: "python", Libc: "glibc"}
	res, err := a.Recommend(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Pick != nil || !strings.HasPrefix(reason(res, "python:3.13-slim"), "known-exploited:") {
		t.Fatalf("fixture: expected KEV rejection, got %+v", res)
	}
	for _, p := range []string{"registry.example.org/other/python:3.13-slim", "python:3.13-slim"} {
		path := t.TempDir() + "/vex.json"
		if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/1","timestamp":"2026-12-21T00:00:00Z","author":"test","version":1,"statements":[{"products":[{"@id":%q}],"vulnerability":{"name":"CVE-2026-1000"},"status":"not_affected","justification":"vulnerable_code_not_present"}]}`, p)), 0600); err != nil {
			t.Fatal(err)
		}
		req.VEXPath = path
		// A different repository or a mutable tag alone cannot establish
		// applicability for this digest, especially for a fixable KEV.
		rr, err := a.Recommend(ctx, req)
		if err == nil && rr.Pick != nil {
			t.Errorf("assertion for %s allowed %s with a fixable KEV", p, rr.Pick.Pinned)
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
			if err != nil || res.Pick == nil {
				t.Fatalf("%v %+v", err, res.Rejected)
			}
			if len(arch) == 1 {
				single[arch[0]] = res.Pick.Score
				continue
			}
			for _, name := range arch {
				if got := res.Pick.ScoreByArch[name]; got != single[name] {
					t.Errorf("arm64 EOL=%q, %s scored %.1f alone but %.1f when combined", eol, name, single[name], got)
				}
			}
		}
	}
}
