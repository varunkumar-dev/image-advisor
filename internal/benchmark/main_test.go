package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestParseGrypeAndCompare(t *testing.T) {
	raw := []byte(`{"matches":[
		{"vulnerability":{"id":"GHSA-1234","severity":"Critical","fix":{"state":"fixed"}},"relatedVulnerabilities":[{"id":"CVE-2026-1001"}],"matchDetails":[{"type":"exact-direct-match"}],"artifact":{"name":"openssl"}},
		{"vulnerability":{"id":"CVE-2026-1002","severity":"Negligible","fix":{"state":"wont-fix"}},"matchDetails":[{"type":"exact-direct-match"}],"artifact":{"name":"tar"}},
		{"vulnerability":{"id":"CVE-2026-1003","severity":"High","fix":{"state":"not-fixed"}},"matchDetails":[{"type":"cpe-match"}],"artifact":{"name":"sqlite3"}}
	]}`)
	findings, err := parseGrype(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("got %d findings: %+v", len(findings), findings)
	}
	if findings[0].ID != "CVE-2026-1001" || findings[0].Severity != "CRITICAL" || !findings[0].Fixable {
		t.Fatalf("finding[0] = %+v", findings[0])
	}
	if !findings[1].Negligible || findings[1].Severity != "LOW" || findings[1].FixState != "wont-fix" {
		t.Fatalf("finding[1] = %+v", findings[1])
	}
	if !findings[2].CPEMatch || findings[2].Fixable {
		t.Fatalf("finding[2] = %+v", findings[2])
	}

	osv := []model.Vuln{
		{ID: "CVE-2026-1001", Severity: "CRITICAL", Fixable: true},
		{ID: "CVE-2026-1002", Severity: "LOW", Fixable: false},
		{ID: "TEMP-0000000-1", Severity: "UNKNOWN", Fixable: false}, // ignored in permanent-ID comparison
	}
	cmp := compareScanner("grype", osv, findings)
	if cmp.ScannerTotal != 3 || cmp.Shared != 2 || cmp.ScannerOnly != 1 || cmp.ScannerWontFix != 1 || cmp.ScannerNegligible != 1 || cmp.ScannerCPEMatches != 1 {
		t.Fatalf("cmp = %+v", cmp)
	}
	if cmp.SeverityAgree != 2 || cmp.SeverityAgreePct != 100 || cmp.SharedFixable != 1 || cmp.FalseFixable != 0 {
		t.Fatalf("cmp = %+v", cmp)
	}
}

func TestParseTrivy(t *testing.T) {
	raw := []byte(`{"Results":[{"Vulnerabilities":[
		{"VulnerabilityID":"CVE-2026-2001","Severity":"HIGH","FixedVersion":"1.2.3","PkgName":"curl"},
		{"VulnerabilityID":"CVE-2026-2002","Severity":"LOW","Status":"will_not_fix","PkgName":"tar"}
	]}]}`)
	findings, err := parseTrivy(raw)
	if err != nil || len(findings) != 2 {
		t.Fatalf("%v %+v", err, findings)
	}
	if !findings[0].Fixable || findings[1].Fixable || findings[1].FixState != "wont-fix" {
		t.Fatalf("%+v", findings)
	}
	// Preserve severity per (ID, Fixable) state on Trivy too.
	mixed, err := parseTrivy([]byte(`{"Results":[{"Vulnerabilities":[
		{"VulnerabilityID":"CVE-2026-3000","Severity":"CRITICAL","FixedVersion":"","PkgName":"a"},
		{"VulnerabilityID":"CVE-2026-3000","Severity":"LOW","FixedVersion":"1.2","PkgName":"b"}
	]}]}`))
	if err != nil || len(mixed) != 2 {
		t.Fatalf("mixed trivy: %v %+v", err, mixed)
	}
	for _, f := range mixed {
		if f.Severity == "CRITICAL" && f.Fixable {
			t.Fatalf("merged low fix onto critical unfixed finding: %+v", f)
		}
	}
}

func TestComputeEPSSStatsAndMarkdown(t *testing.T) {
	vulns := []model.Vuln{
		{ID: "CVE-2026-1001", Severity: "HIGH", Fixable: true},
		{ID: "CVE-2026-1002", Severity: "LOW", Fixable: false},
		{ID: "CVE-2026-1003", Severity: "HIGH", Fixable: false},
	}
	scores := map[string]epss.Score{
		"CVE-2026-1001": {CVE: "CVE-2026-1001", EPSS: 0.02, Date: "2026-12-27"},
		"CVE-2026-1002": {CVE: "CVE-2026-1002", EPSS: 0.002, Date: "2026-12-27"},
		"CVE-2026-1003": {CVE: "CVE-2026-1003", EPSS: 0.25, Date: "2026-12-27"},
	}
	st := computeEPSSStats(vulns, scores)
	if st.Scored != 3 || st.MaxScore != 0.25 || st.MaxFixable != 0.02 || st.HighRisk != 1 || st.HighRiskUnfixed != 1 || st.UnfixedBelow1Pct != 1 {
		t.Fatalf("stats = %+v", st)
	}
	md := renderMarkdown(Report{
		GeneratedAt: "2026-12-28T00:00:00Z",
		CapturedAt:  "2026-12-28",
		Scanners:    []string{"grype"},
		Images:      []ImageReport{{Family: "python", Image: "python:3.15-slim", OS: "debian", OSVersion: "13", SizeMB: 44.6, PackageCount: 107, OSVPackages: 81, OSVPermanent: 100, OSVFixable: 3, EPSS: st, Scanners: map[string]ScannerComparison{"grype": {Scanner: "grype", ScannerTotal: 100, Shared: 98, RecallPct: 98}}}},
		Families:    []FamilyPick{{Family: "python", CurrentPick: "python:3.15-slim", CurrentScore: 91.3, GrypeFixablePick: "python:3.15-slim", GrypeFixableScore: 91.3}},
	})
	if !strings.Contains(md, "Aggregate vs. grype") || !strings.Contains(md, "Shadow FIRST EPSS Summary") || !strings.Contains(md, "python:3.15-slim") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}
}

func TestCorpusFileIsValid(t *testing.T) {
	b, err := os.ReadFile("../../testdata/benchmark-digests.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Corpus
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Images) < 20 || c.Mirror == "" {
		t.Fatalf("unexpected corpus: %d images, mirror=%q", len(c.Images), c.Mirror)
	}
	for _, img := range c.Images {
		if !strings.HasPrefix(img.IndexDigest, "sha256:") || !strings.HasPrefix(img.PlatformDigest, "sha256:") {
			t.Errorf("unpinned digest for %+v", img)
		}
	}
}
