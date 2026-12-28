package main

import (
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/engine"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestRecheckShadowTies(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	a := model.Image{Family: "python", Repo: "python", Tag: "a", Version: "3.15", Publisher: "official", Libc: "glibc", Digest: "sha256:a", OS: "debian", OSEOL: "2030-01-01", Platforms: []model.Platform{{Arch: "amd64", Digest: "sha256:amd", SizeMB: 10, Created: "2026-12-24"}}}
	z := a
	z.Tag, z.Digest = "z", "sha256:z"
	cycles := []model.Cycle{{Name: "3.15", EOL: "2030-01-01"}}
	for _, imgs := range [][]model.Image{{a, z}, {z, a}} {
		s := model.Snapshot{Images: imgs, Families: map[string]model.Family{"python": {Repo: "python", Cycles: cycles}}}
		req, err := engine.Normalize(model.Request{Family: "python", Version: "3.15"})
		if err != nil {
			t.Fatal(err)
		}
		r, err := engine.Recommend(s, req, now)
		if err != nil || len(r.Recommendations) == 0 {
			t.Fatalf("fixture: %v %+v", err, r)
		}
		pick, score := shadowEPSSPick(imgs, cycles, nil, map[string]epss.Score{}, now)
		if pick != r.Recommendations[0].Image {
			t.Errorf("without vulnerabilities, current=%s %.1f shadow=%s %.1f (%s first)", r.Recommendations[0].Image, r.Recommendations[0].Score, pick, score, imgs[0].Tag)
		}
	}
}

func TestRecheckScannerEnvelope(t *testing.T) {
	for scanner, parse := range map[string]func([]byte) ([]Finding, error){"trivy": parseTrivy, "grype": parseGrype} {
		control := map[string]string{"trivy": `{"Results":[]}`, "grype": `{"matches":[]}`}
		if f, err := parse([]byte(control[scanner])); err != nil || len(f) > 0 {
			t.Fatalf("%s valid empty scan: %v %+v", scanner, err, f)
		}
		for _, data := range []string{`null`, `{}`, `{"error":"scan incomplete"}`} {
			if f, err := parse([]byte(data)); err == nil {
				t.Errorf("%s treated %s as a scan with %d findings", scanner, data, len(f))
			}
		}
	}
}

func TestRecheckMissingEPSSChangesWinner(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	build := func(tag string, size float64, vs ...model.Vuln) rawItem {
		pin := PinnedImage{Family: "python", Repo: "python", Tag: tag, Version: "3.15", Arch: "amd64"}
		img := model.Image{Family: pin.Family, Repo: pin.Repo, Tag: tag, Version: pin.Version, Publisher: "official", Libc: "glibc", Digest: "sha256:" + tag, OS: "debian", OSEOL: "2030-01-01", Platforms: []model.Platform{{Arch: pin.Arch, Digest: "sha256:amd" + tag, SizeMB: size, Created: "2026-12-24", Vulns: vs}}}
		return rawItem{img: img, pinned: pin, osv: vs}
	}
	small := build("small", 10, model.Vuln{ID: "CVE-2026-1000", Fixable: true, Severity: "HIGH"}, model.Vuln{ID: "CVE-2026-2000", Fixable: true, Severity: "HIGH"})
	clean := build("clean", 100)
	// The only score returned is unrelated to this family. A partial API
	// response must not give the small image two zero-risk observations.
	scores := map[string]epss.Score{"CVE-2026-3000": {CVE: "CVE-2026-3000", EPSS: 0.45}}
	stats := computeEPSSStats(small.osv, scores)
	fp := buildFamilyPicks([]string{"python"}, map[string][]rawItem{"python": {small, clean}}, nil, map[string][]model.Cycle{"python": {{Name: "3.15", EOL: "2030-01-01"}}}, nil, scores, now.Format(time.RFC3339), now)
	if len(fp) != 1 || fp[0].CurrentPick != "python:clean" || stats.Scored != 0 || stats.Unscored != 2 {
		t.Fatalf("fixture: %+v %+v", fp, stats)
	}
	if fp[0].ShadowEPSSPick != "" && fp[0].ShadowEPSSPick != fp[0].CurrentPick {
		t.Errorf("0/2 CVEs scored, yet the shadow winner changed: %+v", fp[0])
	}
}
