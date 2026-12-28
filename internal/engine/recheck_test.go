package engine

import (
	"strings"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestRecheckCompatibilityFallback(t *testing.T) {
	a, b, g := small("a", nil), small("b", nil), small("g", nil)
	a.Libc, b.Libc = "musl", "musl"
	a.OS, b.OS = "alpine", "alpine"
	a.Platforms[0].SizeMB = 5
	b.Platforms[0].SizeMB = 15
	g.Platforms[0].SizeMB = 500
	id := "CVE-2026-1000"
	g.Platforms[0].Vulns = []model.Vuln{{ID: id, Severity: "HIGH", Fixable: true}}
	g.Platforms[0].NotAffected = []string{id}
	s := snap(a, b, g)
	s.KEV = []string{id}
	res := run(t, s, model.Request{MaxCandidates: 1})
	if res.Pick == nil || res.Pick.Image != "python:a" {
		t.Fatalf("fixture: %+v", res)
	}
	warnings := strings.Join(res.Warnings, " ")
	if strings.Contains(warnings, g.Pinned()) && !strings.Contains(warnings, id) {
		t.Errorf("compatibility fallback omits its VEX-excluded KEV: warnings=%q, next steps=%v", warnings, res.NextSteps)
	}
}

func TestRecheckMixedSupportWarning(t *testing.T) {
	i := small("slim", nil)
	i.OSEOL = ""
	i.Platforms[0].OSEOL = "2030-01-01"
	b := i.Platforms[0]
	b.Arch = "arm64"
	b.OSEOL = ""
	i.Platforms[0].Vulns = []model.Vuln{
		{ID: "CVE-2026-1000", Severity: "CRITICAL", Fixable: true},
		{ID: "CVE-2026-1001", Severity: "CRITICAL", Fixable: true},
	}
	i.Platforms = append(i.Platforms, b)
	res := run(t, snap(i), model.Request{Arch: []string{"amd64", "arm64"}})
	if res.Pick == nil || res.Pick.ScoredArch != "amd64" {
		t.Fatalf("fixture: %+v", res.Pick)
	}
	if res.Pick.Breakdown.Support > 0 && strings.Contains(strings.Join(res.Warnings, " "), "it scores 0 for support") {
		t.Errorf("scored arch %s gets %.1f support, but warning says zero: %v", res.Pick.ScoredArch, res.Pick.Breakdown.Support, res.Warnings)
	}
}
