package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/sbom"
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

func TestRenderMarkdownScannerErrorAndIncompleteFamily(t *testing.T) {
	asOf := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	cycles := map[string][]model.Cycle{
		"python": {{Name: "3.15", EOL: "2030-10-31"}},
		"nginx":  {{Name: "1.31", EOL: "2028-04-30"}},
		"golang": {{Name: "1.27", EOL: "2028-02-28"}, {Name: "1.26", EOL: "2027-02-28"}},
	}
	mkImg := func(fam, tag, ver, osName, libc string) model.Image {
		return model.Image{
			Family: fam, Repo: fam, Tag: tag, Version: ver,
			Digest: "sha256:" + tag, OS: osName, OSVersion: "13", OSEOL: "2030-06-30",
			Libc: libc, HasShell: true, Publisher: "official",
			Platforms: []model.Platform{{Arch: "amd64", Digest: "sha256:p-" + tag, OS: osName, OSEOL: "2030-06-30", SizeMB: 40, Created: "2026-12-25"}},
		}
	}
	byFamily := map[string][]rawItem{
		"python": {
			{
				pinned:  PinnedImage{Family: "python", Repo: "python", Tag: "3.15-slim", Version: "3.15", Arch: "amd64"},
				img:     mkImg("python", "3.15-slim", "3.15", "debian", "glibc"),
				scanned: map[string][]Finding{"grype": {}},
				report:  ImageReport{Family: "python", Image: "python:3.15-slim", OS: "debian", OSVersion: "13", Scanners: map[string]ScannerComparison{"grype": {Scanner: "grype"}}},
			},
			{
				pinned:  PinnedImage{Family: "python", Repo: "python", Tag: "3.15-alpine", Version: "3.15", Arch: "amd64"},
				scanned: map[string][]Finding{},
				report:  ImageReport{Family: "python", Image: "python:3.15-alpine", Error: "contents: registry timeout"},
			},
		},
		"nginx": {
			{
				pinned:  PinnedImage{Family: "nginx", Repo: "nginx", Tag: "1.31", Version: "1.31", Arch: "amd64"},
				img:     mkImg("nginx", "1.31", "1.31", "debian", "glibc"),
				scanned: map[string][]Finding{"grype": {}},
				report:  ImageReport{Family: "nginx", Image: "nginx:1.31", OS: "debian", OSVersion: "13", Scanners: map[string]ScannerComparison{"grype": {Scanner: "grype", ScannerTotal: 10, Shared: 10, RecallPct: 100, SeverityAgree: 10, SeverityAgreePct: 100}}},
			},
			{
				pinned:  PinnedImage{Family: "nginx", Repo: "nginx", Tag: "1.31-alpine", Version: "1.31", Arch: "amd64"},
				img:     mkImg("nginx", "1.31-alpine", "1.31", "alpine", "musl"),
				scanned: map[string][]Finding{},
				report: ImageReport{
					Family:        "nginx",
					Image:         "nginx:1.31-alpine",
					OS:            "alpine",
					OSVersion:     "3.24",
					Scanners:      map[string]ScannerComparison{},
					ScannerErrors: map[string]string{"grype": "exit status 1\nregistry timeout"},
				},
			},
		},
		"golang": {
			{
				pinned:  PinnedImage{Family: "golang", Repo: "golang", Tag: "1.27", Version: "1.27", Arch: "amd64"},
				img:     mkImg("golang", "1.27", "1.27", "debian", "glibc"),
				scanned: map[string][]Finding{"grype": {}},
				report:  ImageReport{Family: "golang", Image: "golang:1.27", OS: "debian", OSVersion: "13", Scanners: map[string]ScannerComparison{"grype": {Scanner: "grype"}}},
			},
			{
				pinned:  PinnedImage{Family: "golang", Repo: "golang", Tag: "1.26-alpine", Version: "1.26", Arch: "arm64"},
				img:     mkImg("golang", "1.26-alpine", "1.26", "alpine", "musl"),
				scanned: map[string][]Finding{"grype": {}},
				report:  ImageReport{Family: "golang", Image: "golang:1.26-alpine", OS: "alpine", OSVersion: "3.25", Scanners: map[string]ScannerComparison{"grype": {Scanner: "grype"}}},
			},
		},
	}

	picks := buildFamilyPicks([]string{"python", "nginx", "golang"}, byFamily, []string{"grype"}, cycles, nil, nil, "2026-12-28T00:00:00Z", asOf)
	if len(picks) != 4 {
		t.Fatalf("got %d picks: %+v", len(picks), picks)
	}
	if picks[0].Family != "python" || picks[0].Incomplete == "" || picks[0].CurrentPick != "" {
		t.Fatalf("partial family should be marked incomplete without a pick: %+v", picks[0])
	}
	if p := picks[1]; p.Family != "nginx" || p.Libc != "glibc" || p.Incomplete != "" || p.CurrentPick == "" || p.GrypeIncomplete != "" || p.GrypeFixablePick != "nginx:1.31" {
		t.Fatalf("a failed grype scan of the musl image should not matter for glibc: %+v", p)
	}
	if p := picks[2]; p.Family != "nginx" || p.Libc != "musl" || p.Incomplete != "" || p.CurrentPick == "" || p.GrypeIncomplete == "" || p.GrypeFixablePick != "" {
		t.Fatalf("a failed grype scan should keep the current pick and mark grype incomplete: %+v", p)
	}
	if picks[3].Family != "golang" || picks[3].Incomplete != "mixed versions, architectures in corpus" || picks[3].CurrentPick != "" {
		t.Fatalf("mixed family should be marked incomplete instead of dropped: %+v", picks[3])
	}

	md := renderMarkdown(Report{
		GeneratedAt: "2026-12-28T00:00:00Z",
		CapturedAt:  "2026-12-28",
		Scanners:    []string{"grype"},
		Images:      []ImageReport{byFamily["python"][0].report, byFamily["python"][1].report, byFamily["nginx"][0].report, byFamily["nginx"][1].report},
		Families:    picks,
	})
	if !strings.Contains(md, "ERROR: exit status 1 registry timeout | n/a | n/a") {
		t.Fatalf("failed grype scan was not rendered as ERROR:\n%s", md)
	}
	if strings.Contains(md, "| `nginx:1.31-alpine` | alpine 3.24 | 0.0 | 0 (0) | 0 / 0 | 0 / 0") {
		t.Fatalf("failed grype scan rendered as 0 / 0:\n%s", md)
	}
	if !strings.Contains(md, "- **Scanner errors (grype):** 1 image failed") {
		t.Fatalf("missing scanner errors summary:\n%s", md)
	}
	if !strings.Contains(md, "| `python` | - | incomplete (1 of 2 images failed lookup) |") {
		t.Fatalf("missing incomplete family row:\n%s", md)
	}
	if !strings.Contains(md, "incomplete (1 of 1 images failed grype scan)") {
		t.Fatalf("missing incomplete grype column:\n%s", md)
	}
	if !strings.Contains(md, "| `golang` | - | incomplete (mixed versions, architectures in corpus) |") {
		t.Fatalf("missing mixed family row:\n%s", md)
	}
}

// The sizes are the ones that image-advisor itself shows.
func TestSizesMatchTheAnswer(t *testing.T) {
	for size, want := range map[float64]string{44.512345: "44.6", 419.912345: "420.0", 44.6: "44.6", 40: "40.0"} {
		r := ImageReport{Image: "python:x"}
		r.describe(live.Contents{Platform: model.Platform{SizeMB: size}, Contents: sbom.Contents{OS: "debian", OSVersion: "13", Libc: "glibc", PackageCount: 2}},
			[]model.Vuln{{ID: "CVE-2026-1001", Severity: "HIGH"}, {ID: "TEMP-0000000-1", Fixable: true}})
		if r.OS != "debian" || r.PackageCount != 2 || r.OSVTotal != 2 || r.OSVPermanent != 1 || r.OSVFixable != 1 || r.OSVUnfixedCH != 1 {
			t.Fatalf("%+v", r)
		}
		if md := renderMarkdown(Report{Images: []ImageReport{r}}); !strings.Contains(md, "| `python:x` | debian 13 | "+want+" |") {
			t.Errorf("%v MB:\n%s", size, md)
		}
	}
}

// Images are only compared within one C library, or among those without any.
func TestFamilyPicksForEachLibc(t *testing.T) {
	asOf := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	item := func(tag, system, libc string, size float64, scanned bool) rawItem {
		it := rawItem{pinned: PinnedImage{Family: "nats", Repo: "nats", Tag: tag, Version: "2.14", Arch: "amd64"}, scanned: map[string][]Finding{},
			img: model.Image{Family: "nats", Repo: "nats", Tag: tag, Version: "2.14", Digest: "sha256:" + tag, OS: system, OSEOL: "2030-06-30", Libc: libc, Publisher: "official",
				Platforms: []model.Platform{{Arch: "amd64", Digest: "sha256:p-" + tag, OS: system, OSEOL: "2030-06-30", SizeMB: size, Created: "2026-12-25"}}}}
		if scanned {
			it.scanned["grype"] = []Finding{}
		}
		return it
	}
	group := []rawItem{item("2.14", "scratch", "none", 20, true), item("2.14-alpine", "alpine", "musl", 30, false), item("2.14-alpine-slim", "alpine", "musl", 20, true),
		item("2.14-trixie", "debian", "glibc", 90, true), item("2.14-slim", "debian", "glibc", 40, true)}
	picks := buildFamilyPicks([]string{"nats"}, map[string][]rawItem{"nats": group}, []string{"grype"}, map[string][]model.Cycle{"nats": {{Name: "2.14", EOL: "2030-01-01"}}}, nil, nil, "2026-12-28T00:00:00Z", asOf)
	var got []string
	for _, p := range picks {
		got = append(got, strings.Join([]string{p.Libc, p.CurrentPick, p.GrypeFixablePick, p.GrypeIncomplete}, "|"))
	}
	want := []string{"glibc|nats:2.14-slim|nats:2.14-slim|", "musl|nats:2.14-alpine-slim||1 of 2 images failed grype scan", "none|nats:2.14|nats:2.14|"}
	if !slices.Equal(got, want) {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
	if md := renderMarkdown(Report{Families: picks}); !strings.Contains(md, "| `nats` | none | `nats:2.14` (") {
		t.Errorf("no row for the image without a C library:\n%s", md)
	}
}

func TestCorpusDatePinsEvaluationDate(t *testing.T) {
	fallback := time.Date(2027, 6, 15, 14, 30, 0, 0, time.UTC)
	if got := corpusDate("2026-12-28", fallback); got != time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC) {
		t.Errorf("date string: got %v", got)
	}
	if got := corpusDate("2026-12-28T18:00:00Z", fallback); got != time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC) {
		t.Errorf("rfc3339: got %v", got)
	}
	if got := corpusDate("", fallback); got != time.Date(2027, 6, 15, 0, 0, 0, 0, time.UTC) {
		t.Errorf("fallback: got %v", got)
	}
}
