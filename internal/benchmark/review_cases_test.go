package main

import (
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/engine"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestReviewShadowHonorsRejections(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	im := model.Image{Family: "python", Repo: "python", Tag: "3.15", Publisher: "official", Version: "3.15", Libc: "glibc", Digest: "sha256:index", Platforms: []model.Platform{{Arch: "amd64", SizeMB: 10, Created: "2026-12-25", Digest: "sha256:d"}}}
	req, _ := engine.Normalize(model.Request{Family: "python", Version: "3.15"})
	cycles := []model.Cycle{{Name: "3.15", EOL: "2030-01-01"}}
	check := func(i model.Image, kev []string) {
		s := model.Snapshot{Families: map[string]model.Family{"python": {Repo: "python", Cycles: cycles}}, Images: []model.Image{i}, KEV: kev}
		r, err := engine.Recommend(s, req, now)
		if err != nil || len(r.Rejected) != 1 {
			t.Fatalf("fixture: %v %+v", err, r)
		}
		pick, pts := shadowEPSSPick(s.Images, cycles, kev, map[string]epss.Score{}, now)
		if pick != "" {
			t.Errorf("current reject=%v shadow=%s (%v)", r.Rejected, pick, pts)
		}
	}
	im.OSEnded = true
	check(im, nil)
	im.OSEnded = false
	im.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-2026-1234", Fixable: true, Severity: "CRITICAL"}}
	check(im, []string{"CVE-2026-1234"})
}

func TestReviewScannerKeepsSeverityWithFixState(t *testing.T) {
	grype, err := parseGrype([]byte(`{"matches":[{"artifact":{"name":"a"},"vulnerability":{"id":"CVE-2026-1234","severity":"CRITICAL","fix":{"state":"not-fixed"}}},{"artifact":{"name":"b"},"vulnerability":{"id":"CVE-2026-1234","severity":"LOW","fix":{"state":"fixed"}}}]}`))
	if err != nil || len(grype) == 0 {
		t.Fatalf("grype parse: %v %v", grype, err)
	}
	for _, f := range grype {
		if f.Severity == "CRITICAL" && f.Fixable {
			t.Errorf("attributed a low-severity fix to a critical unfixed occurrence: %+v", f)
		}
	}
}
