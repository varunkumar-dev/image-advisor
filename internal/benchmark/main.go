// Command benchmark compares image-advisor's live SBOM + OSV pipeline against
// external scanners (Grype and Trivy) and shadow-mode FIRST EPSS on a corpus of
// fixed, immutable image digests.
//
// Run from the repository root:
//
//	go run ./internal/benchmark
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/engine"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/official"
	"github.com/varunkumar-dev/image-advisor/internal/polite"
)

// Corpus is the fixed-digest input file.
type Corpus struct {
	CapturedAt string        `json:"captured_at"`
	Mirror     string        `json:"mirror"`
	Images     []PinnedImage `json:"images"`
}

// PinnedImage is one immutable image build in the benchmark corpus.
type PinnedImage struct {
	Family         string `json:"family"`
	Repo           string `json:"repo"`
	Tag            string `json:"tag"`
	Version        string `json:"version"`
	Variant        string `json:"variant,omitempty"`
	IndexDigest    string `json:"index_digest"`
	PlatformDigest string `json:"platform_digest"`
	Arch           string `json:"arch"`
}

func (p PinnedImage) Ref() string { return p.Repo + ":" + p.Tag }

// Finding is a normalized vulnerability reported by an external scanner.
type Finding struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
	Fixable    bool   `json:"fixable"`
	FixState   string `json:"fix_state,omitempty"` // fixed, not-fixed, wont-fix, unknown
	Negligible bool   `json:"negligible,omitempty"`
	CPEMatch   bool   `json:"cpe_match,omitempty"`
	Package    string `json:"package,omitempty"`
}

// ScannerComparison compares OSV against one external scanner on one image.
type ScannerComparison struct {
	Scanner           string   `json:"scanner"`
	ScannerTotal      int      `json:"scanner_total"`
	ScannerFixable    int      `json:"scanner_fixable"`
	ScannerUnfixed    int      `json:"scanner_unfixed"`
	ScannerWontFix    int      `json:"scanner_wont_fix,omitempty"`
	ScannerNegligible int      `json:"scanner_negligible,omitempty"`
	ScannerCPEMatches int      `json:"scanner_cpe_matches,omitempty"`
	OSVTotal          int      `json:"osv_total"`
	OSVFixable        int      `json:"osv_fixable"`
	Shared            int      `json:"shared"`
	RecallPct         float64  `json:"recall_pct"`
	OSVOnly           int      `json:"osv_only"`
	ScannerOnly       int      `json:"scanner_only"`
	SharedFixable     int      `json:"shared_fixable"`
	FalseFixable      int      `json:"false_fixable"`  // OSV says fixable, scanner does not
	MissedFixable     int      `json:"missed_fixable"` // scanner says fixable, OSV does not
	SeverityAgree     int      `json:"severity_agree"`
	SeverityAgreePct  float64  `json:"severity_agree_pct"`
	SampleMissed      []string `json:"sample_missed,omitempty"`
	SampleFalseFix    []string `json:"sample_false_fix,omitempty"`
}

// EPSSStats summarizes FIRST EPSS distribution on one image's CVEs.
type EPSSStats struct {
	Scored           int     `json:"scored"`
	Unscored         int     `json:"unscored"`
	MaxScore         float64 `json:"max_score"`
	MaxFixable       float64 `json:"max_fixable"`
	MaxUnfixed       float64 `json:"max_unfixed"`
	HighRisk         int     `json:"high_risk"`          // >= 10%
	HighRiskFixable  int     `json:"high_risk_fixable"`  // >= 10%
	HighRiskUnfixed  int     `json:"high_risk_unfixed"`  // >= 10%
	UnfixedBelow1Pct int     `json:"unfixed_below_1pct"` // < 1%
	UnfixedScored    int     `json:"unfixed_scored"`
	Date             string  `json:"date,omitempty"`
}

// ImageReport holds all observations for one pinned image.
type ImageReport struct {
	Family        string                       `json:"family"`
	Image         string                       `json:"image"`
	OS            string                       `json:"os"`
	OSVersion     string                       `json:"os_version"`
	Libc          string                       `json:"libc"`
	SizeMB        float64                      `json:"size_mb"`
	Rebuilt       string                       `json:"rebuilt"`
	PackageCount  int                          `json:"package_count"`
	OSVPackages   int                          `json:"osv_packages"`
	OSVTotal      int                          `json:"osv_total"`
	OSVPermanent  int                          `json:"osv_permanent"`
	OSVFixable    int                          `json:"osv_fixable"`
	OSVUnfixedCH  int                          `json:"osv_unfixed_crit_high"`
	EPSS          *EPSSStats                   `json:"epss,omitempty"`
	Scanners      map[string]ScannerComparison `json:"scanners"`
	ScannerErrors map[string]string            `json:"scanner_errors,omitempty"`
	Error         string                       `json:"error,omitempty"`
}

// FamilyPick compares the recommendation for one C library under different
// scoring inputs. Libc is empty when the family is incomplete.
type FamilyPick struct {
	Family             string  `json:"family"`
	Libc               string  `json:"libc,omitempty"`
	Incomplete         string  `json:"incomplete,omitempty"`
	GrypeIncomplete    string  `json:"grype_incomplete,omitempty"`
	CurrentPick        string  `json:"current_pick,omitempty"`
	CurrentScore       float64 `json:"current_score,omitempty"`
	CurrentRunnerUp    string  `json:"current_runner_up,omitempty"`
	CurrentRunnerScore float64 `json:"current_runner_score,omitempty"`
	GrypeFixablePick   string  `json:"grype_fixable_pick,omitempty"`
	GrypeFixableScore  float64 `json:"grype_fixable_score,omitempty"`
	ShadowEPSSPick     string  `json:"shadow_epss_pick,omitempty"`
	ShadowEPSSScore    float64 `json:"shadow_epss_score,omitempty"`
	GrypeEPSSPick      string  `json:"grype_epss_pick,omitempty"`
	GrypeEPSSScore     float64 `json:"grype_epss_score,omitempty"`
}

// Report is the full benchmark output.
type Report struct {
	GeneratedAt string        `json:"generated_at"`
	CapturedAt  string        `json:"captured_at"`
	Scanners    []string      `json:"scanners"`
	Images      []ImageReport `json:"images"`
	Families    []FamilyPick  `json:"families"`
}

type rawItem struct {
	pinned  PinnedImage
	img     model.Image
	osv     []model.Vuln
	scanned map[string][]Finding
	report  ImageReport
}

func main() {
	var (
		corpusPath = flag.String("corpus", "testdata/benchmark-digests.json", "path to fixed-digest corpus JSON")
		scanners   = flag.String("scanners", "auto", "comma-separated scanners: auto, grype, trivy")
		families   = flag.String("family", "", "optional comma-separated family filter")
		cacheDir   = flag.String("cache", "", "cache directory (default user cache dir)")
		useEPSS    = flag.Bool("epss", true, "query FIRST EPSS in shadow mode")
		jsonOut    = flag.String("json", "", "optional path to write JSON report")
		mdOut      = flag.String("md", "", "optional path to write Markdown report (default stdout)")
	)
	flag.Parse()

	if err := run(*corpusPath, *scanners, *families, *cacheDir, *useEPSS, *jsonOut, *mdOut, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		os.Exit(1)
	}
}

func resolveScanners(spec string) ([]string, error) {
	if strings.TrimSpace(spec) == "" || spec == "auto" {
		var out []string
		for _, name := range []string{"grype", "trivy"} {
			if _, err := exec.LookPath(name); err == nil {
				out = append(out, name)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("no external scanners found on PATH (install grype and/or trivy)")
		}
		return out, nil
	}
	var out []string
	for _, s := range strings.Split(spec, ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if s != "grype" && s != "trivy" {
			return nil, fmt.Errorf("unknown scanner %q (want grype or trivy)", s)
		}
		if _, err := exec.LookPath(s); err != nil {
			return nil, fmt.Errorf("scanner %q not found on PATH", s)
		}
		out = append(out, s)
	}
	return out, nil
}

func run(corpusPath, scannerSpec, familyFilter, cacheDir string, useEPSS bool, jsonOut, mdOut string, stdout io.Writer) error {
	b, err := os.ReadFile(corpusPath)
	if err != nil {
		return err
	}
	var corpus Corpus
	if err := json.Unmarshal(b, &corpus); err != nil {
		return fmt.Errorf("read corpus: %w", err)
	}
	activeScanners, err := resolveScanners(scannerSpec)
	if err != nil {
		return err
	}
	var wantedFamilies []string
	if familyFilter != "" {
		for _, f := range strings.Split(familyFilter, ",") {
			if f = strings.TrimSpace(f); f != "" {
				wantedFamilies = append(wantedFamilies, f)
			}
		}
	}
	var todo []PinnedImage
	for _, img := range corpus.Images {
		if len(wantedFamilies) == 0 || slices.Contains(wantedFamilies, img.Family) {
			todo = append(todo, img)
		}
	}
	if len(todo) == 0 {
		return errors.New("no images matched filter")
	}

	if cacheDir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		}
		cacheDir = filepath.Join(base, "image-advisor-benchmark")
	}
	ctx := context.Background()
	web := &http.Client{Timeout: 45 * time.Second, Transport: &polite.Transport{Base: http.DefaultTransport, Pause: 150 * time.Millisecond}}
	client := live.New(web, cache.New(cacheDir))

	support, _, err := client.Support(ctx)
	if err != nil {
		return fmt.Errorf("read support dates: %w", err)
	}
	kev, _, err := client.KEV(ctx)
	if err != nil {
		return fmt.Errorf("read CISA KEV: %w", err)
	}
	asOf := corpusDate(corpus.CapturedAt, time.Now().UTC())
	today := asOf.Format("2006-01-02")
	distributions := map[string]string{"debian": "debian", "alpine": "alpine", "ubuntu": "ubuntu", "rocky": "rockylinux", "almalinux": "almalinux"}

	items := make([]rawItem, len(todo))
	allCVEs := map[string]bool{}
	for idx, p := range todo {
		fmt.Fprintf(os.Stderr, "[%d/%d] %s (%s)...\n", idx+1, len(todo), p.Ref(), p.Arch)
		it := rawItem{
			pinned:  p,
			scanned: map[string][]Finding{},
			report:  ImageReport{Family: p.Family, Image: p.Ref(), Scanners: map[string]ScannerComparison{}},
		}
		contents, err := client.Contents(ctx, p.Repo, p.IndexDigest, p.Arch)
		if err != nil {
			it.report.Error = "contents: " + err.Error()
			items[idx] = it
			continue
		}
		if contents.Problem != "" {
			it.report.Error = "sbom: " + contents.Problem
			items[idx] = it
			continue
		}
		if contents.Platform.Digest != p.PlatformDigest {
			it.report.Error = fmt.Sprintf("digest mismatch: index %s resolved %s to %s, want %s", p.IndexDigest, p.Arch, contents.Platform.Digest, p.PlatformDigest)
			items[idx] = it
			continue
		}
		vulns, complete, _, err := client.Vulns(ctx, contents.Packages)
		if err != nil || !complete {
			it.report.Error = fmt.Sprintf("osv: complete=%v err=%v", complete, err)
			items[idx] = it
			continue
		}
		it.osv = vulns
		for _, v := range vulns {
			allCVEs[v.ID] = true
		}
		line := official.Line(contents.OSVersion, support[distributions[contents.OS]])
		plat := contents.Platform
		plat.OS = contents.OS
		plat.OSEOL = line.EOL
		plat.PackageCount = contents.PackageCount
		plat.Packages = contents.Packages
		plat.Vulns = vulns
		it.img = model.Image{
			Family:    p.Family,
			Repo:      p.Repo,
			Tag:       p.Tag,
			Version:   p.Version,
			Variant:   p.Variant,
			Digest:    p.IndexDigest,
			OS:        contents.OS,
			OSVersion: contents.OSVersion,
			OSEnded:   line.Over(today),
			OSEOL:     line.EOL,
			Libc:      contents.Libc,
			HasShell:  contents.HasShell,
			Publisher: "official",
			Platforms: []model.Platform{plat},
		}

		it.report.describe(contents, vulns)

		ref := corpus.Mirror + "/" + p.Repo + "@" + p.PlatformDigest
		for _, sc := range activeScanners {
			var findings []Finding
			switch sc {
			case "grype":
				findings, err = runGrype(ctx, ref, p.Arch)
			case "trivy":
				findings, err = runTrivy(ctx, ref, p.Arch)
			}
			if err != nil {
				if it.report.ScannerErrors == nil {
					it.report.ScannerErrors = map[string]string{}
				}
				it.report.ScannerErrors[sc] = err.Error()
				continue
			}
			it.scanned[sc] = findings
			for _, f := range findings {
				allCVEs[f.ID] = true
			}
			it.report.Scanners[sc] = compareScanner(sc, vulns, findings)
		}
		items[idx] = it
	}

	var epssMap map[string]epss.Score
	if useEPSS && len(allCVEs) > 0 {
		ids := make([]string, 0, len(allCVEs))
		for id := range allCVEs {
			ids = append(ids, id)
		}
		fmt.Fprintf(os.Stderr, "Fetching FIRST EPSS scores for %d unique IDs...\n", len(ids))
		epssMap, _, err = client.EPSS(ctx, ids)
		if err != nil {
			var partial *epss.PartialError
			if errors.As(err, &partial) {
				fmt.Fprintf(os.Stderr, "warning: EPSS partial (%v)\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "warning: EPSS fetch failed: %v\n", err)
			}
		}
	}

	byFamily := map[string][]rawItem{}
	var familyOrder []string
	for i := range items {
		if items[i].report.Error == "" && epssMap != nil {
			items[i].report.EPSS = computeEPSSStats(items[i].osv, epssMap)
		}
		f := items[i].pinned.Family
		if _, seen := byFamily[f]; !seen {
			familyOrder = append(familyOrder, f)
		}
		byFamily[f] = append(byFamily[f], items[i])
	}

	rep := Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		CapturedAt:  corpus.CapturedAt,
		Scanners:    activeScanners,
		Images:      make([]ImageReport, 0, len(items)),
	}
	for _, it := range items {
		rep.Images = append(rep.Images, it.report)
	}

	rep.Families = buildFamilyPicks(familyOrder, byFamily, activeScanners, support, kev, epssMap, rep.GeneratedAt, asOf)

	if jsonOut != "" {
		jb, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(jsonOut, append(jb, '\n'), 0o644); err != nil {
			return err
		}
	}
	md := renderMarkdown(rep)
	if mdOut != "" {
		return os.WriteFile(mdOut, []byte(md), 0o644)
	}
	_, err = io.WriteString(stdout, md)
	return err
}

// describe fills in what image-advisor found in an image. The size is rounded as
// in its answers, so that the two can be compared.
func (r *ImageReport) describe(c live.Contents, vulns []model.Vuln) {
	r.OS, r.OSVersion, r.Libc = c.OS, c.OSVersion, c.Libc
	r.SizeMB = engine.ShownMB(c.Platform.SizeMB)
	r.Rebuilt = c.Platform.Created
	r.PackageCount = c.PackageCount
	r.OSVPackages = len(c.Packages)
	r.OSVTotal = len(dedupOSV(vulns))
	r.OSVPermanent, r.OSVFixable, r.OSVUnfixedCH = countOSV(vulns)
}

func runGrype(ctx context.Context, ref, arch string) ([]Finding, error) {
	cmd := exec.CommandContext(ctx, "grype", "registry:"+ref, "--platform", "linux/"+arch, "-o", "json")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return parseGrype(out.Bytes())
}

func parseGrype(data []byte) ([]Finding, error) {
	var doc struct {
		Matches []struct {
			Vulnerability struct {
				ID       string `json:"id"`
				Severity string `json:"severity"`
				Fix      struct {
					State string `json:"state"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Related []struct {
				ID string `json:"id"`
			} `json:"relatedVulnerabilities"`
			Details []struct {
				Type    string `json:"type"`
				Matcher string `json:"matcher"`
			} `json:"matchDetails"`
			Artifact struct {
				Name string `json:"name"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse grype json: %w", err)
	}
	if doc.Matches == nil {
		return nil, errors.New("parse grype json: missing matches array")
	}
	type stateKey struct {
		id      string
		fixable bool
	}
	byState := map[stateKey]Finding{}
	for _, m := range doc.Matches {
		id := m.Vulnerability.ID
		if !strings.HasPrefix(id, "CVE-") {
			for _, rel := range m.Related {
				if strings.HasPrefix(rel.ID, "CVE-") {
					id = rel.ID
					break
				}
			}
		}
		sev, neg := normSeverity(m.Vulnerability.Severity)
		fixState := strings.ToLower(strings.TrimSpace(m.Vulnerability.Fix.State))
		fixable := fixState == "fixed"
		cpe := false
		for _, d := range m.Details {
			if strings.Contains(strings.ToLower(d.Type), "cpe") {
				cpe = true
			}
		}
		k := stateKey{id: id, fixable: fixable}
		cur, seen := byState[k]
		if !seen {
			byState[k] = Finding{
				ID:         id,
				Severity:   sev,
				Fixable:    fixable,
				FixState:   fixState,
				Negligible: neg,
				CPEMatch:   cpe,
				Package:    m.Artifact.Name,
			}
			continue
		}
		if severityRank[sev] > severityRank[cur.Severity] {
			cur.Severity = sev
		}
		if cur.FixState != "wont-fix" && fixState == "wont-fix" {
			cur.FixState = "wont-fix"
		}
		cur.Negligible = cur.Negligible && neg
		cur.CPEMatch = cur.CPEMatch || cpe
		byState[k] = cur
	}
	return sortedFindings(byState), nil
}

func runTrivy(ctx context.Context, ref, arch string) ([]Finding, error) {
	cmd := exec.CommandContext(ctx, "trivy", "image", "--platform", "linux/"+arch, "--format", "json", "--quiet", ref)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return parseTrivy(out.Bytes())
}

func parseTrivy(data []byte) ([]Finding, error) {
	var doc struct {
		Results []struct {
			Vulnerabilities []struct {
				ID           string `json:"VulnerabilityID"`
				Severity     string `json:"Severity"`
				FixedVersion string `json:"FixedVersion"`
				Status       string `json:"Status"`
				PkgName      string `json:"PkgName"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse trivy json: %w", err)
	}
	if doc.Results == nil {
		return nil, errors.New("parse trivy json: missing Results array")
	}
	type stateKey struct {
		id      string
		fixable bool
	}
	byState := map[stateKey]Finding{}
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			sev, neg := normSeverity(v.Severity)
			fixable := strings.TrimSpace(v.FixedVersion) != ""
			fixState := strings.ToLower(strings.TrimSpace(v.Status))
			if fixable {
				fixState = "fixed"
			} else if fixState == "will_not_fix" || fixState == "end_of_life" {
				fixState = "wont-fix"
			}
			k := stateKey{id: v.ID, fixable: fixable}
			cur, seen := byState[k]
			if !seen {
				byState[k] = Finding{ID: v.ID, Severity: sev, Fixable: fixable, FixState: fixState, Negligible: neg, Package: v.PkgName}
				continue
			}
			if severityRank[sev] > severityRank[cur.Severity] {
				cur.Severity = sev
			}
			if cur.FixState != "wont-fix" && fixState == "wont-fix" {
				cur.FixState = "wont-fix"
			}
			cur.Negligible = cur.Negligible && neg
			byState[k] = cur
		}
	}
	return sortedFindings(byState), nil
}

var severityRank = map[string]int{"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

func normSeverity(s string) (sev string, negligible bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL", false
	case "HIGH":
		return "HIGH", false
	case "MEDIUM", "MODERATE":
		return "MEDIUM", false
	case "LOW":
		return "LOW", false
	case "NEGLIGIBLE":
		return "LOW", true
	default:
		return "UNKNOWN", false
	}
}

func sortedFindings[K comparable](m map[K]Finding) []Finding {
	out := make([]Finding, 0, len(m))
	for _, f := range m {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Fixable && !out[j].Fixable
	})
	return out
}

func isPermanent(id string) bool { return !strings.HasPrefix(id, "TEMP-") }

func dedupOSV(vulns []model.Vuln) map[string]model.Vuln {
	out := map[string]model.Vuln{}
	for _, v := range vulns {
		cur, seen := out[v.ID]
		if !seen {
			out[v.ID] = v
			continue
		}
		if severityRank[v.Severity] > severityRank[cur.Severity] {
			cur.Severity = v.Severity
		}
		cur.Fixable = cur.Fixable || v.Fixable
		out[v.ID] = cur
	}
	return out
}

func countOSV(vulns []model.Vuln) (permanent, fixable, unfixedCritHigh int) {
	byID := dedupOSV(vulns)
	unfixedSevere := map[string]bool{}
	for _, v := range vulns {
		if !v.Fixable && v.Severe() {
			unfixedSevere[v.ID] = true
		}
	}
	for id, v := range byID {
		if isPermanent(id) {
			permanent++
		}
		if v.Fixable {
			fixable++
		}
	}
	return permanent, fixable, len(unfixedSevere)
}

func compareScanner(name string, osvVulns []model.Vuln, findings []Finding) ScannerComparison {
	osvMap := map[string]model.Vuln{}
	for id, v := range dedupOSV(osvVulns) {
		if isPermanent(id) {
			osvMap[id] = v
		}
	}
	scanMap := map[string]Finding{}
	for _, f := range findings {
		if !isPermanent(f.ID) {
			continue
		}
		cur, seen := scanMap[f.ID]
		if !seen {
			scanMap[f.ID] = f
			continue
		}
		if severityRank[f.Severity] > severityRank[cur.Severity] {
			cur.Severity = f.Severity
		}
		cur.Fixable = cur.Fixable || f.Fixable
		if cur.Fixable {
			cur.FixState = "fixed"
		} else if cur.FixState != "wont-fix" && f.FixState == "wont-fix" {
			cur.FixState = "wont-fix"
		}
		cur.Negligible = cur.Negligible && f.Negligible
		cur.CPEMatch = cur.CPEMatch || f.CPEMatch
		scanMap[f.ID] = cur
	}
	c := ScannerComparison{Scanner: name}
	for _, f := range scanMap {
		c.ScannerTotal++
		if f.Fixable {
			c.ScannerFixable++
		} else {
			c.ScannerUnfixed++
			if f.FixState == "wont-fix" {
				c.ScannerWontFix++
			}
		}
		if f.Negligible {
			c.ScannerNegligible++
		}
		if f.CPEMatch {
			c.ScannerCPEMatches++
		}
	}
	for _, v := range osvMap {
		c.OSVTotal++
		if v.Fixable {
			c.OSVFixable++
		}
	}
	var missed, falseFix []string
	for id, f := range scanMap {
		v, ok := osvMap[id]
		if !ok {
			c.ScannerOnly++
			if f.Fixable {
				c.MissedFixable++
			}
			missed = append(missed, id)
			continue
		}
		c.Shared++
		if v.Severity == f.Severity {
			c.SeverityAgree++
		}
		switch {
		case v.Fixable && f.Fixable:
			c.SharedFixable++
		case v.Fixable && !f.Fixable:
			c.FalseFixable++
			falseFix = append(falseFix, id)
		case !v.Fixable && f.Fixable:
			c.MissedFixable++
		}
	}
	for id, v := range osvMap {
		if _, ok := scanMap[id]; !ok {
			c.OSVOnly++
			if v.Fixable {
				c.FalseFixable++
				falseFix = append(falseFix, id)
			}
		}
	}
	if c.ScannerTotal > 0 {
		c.RecallPct = round1(100 * float64(c.Shared) / float64(c.ScannerTotal))
	}
	if c.Shared > 0 {
		c.SeverityAgreePct = round1(100 * float64(c.SeverityAgree) / float64(c.Shared))
	}
	sort.Strings(missed)
	sort.Strings(falseFix)
	if len(missed) > 5 {
		missed = missed[:5]
	}
	if len(falseFix) > 5 {
		falseFix = falseFix[:5]
	}
	c.SampleMissed, c.SampleFalseFix = missed, falseFix
	return c
}

func computeEPSSStats(vulns []model.Vuln, scores map[string]epss.Score) *EPSSStats {
	type st struct{ fixable, unfixed bool }
	seen := map[string]st{}
	for _, v := range vulns {
		s := seen[v.ID]
		if v.Fixable {
			s.fixable = true
		} else {
			s.unfixed = true
		}
		seen[v.ID] = s
	}
	out := &EPSSStats{}
	for id, s := range seen {
		sc, ok := scores[id]
		if !ok {
			if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
				out.Unscored++
			}
			continue
		}
		out.Scored++
		if sc.Date > out.Date {
			out.Date = sc.Date
		}
		out.MaxScore = max(out.MaxScore, sc.EPSS)
		if sc.EPSS >= epss.HighRiskThreshold {
			out.HighRisk++
		}
		if s.fixable {
			out.MaxFixable = max(out.MaxFixable, sc.EPSS)
			if sc.EPSS >= epss.HighRiskThreshold {
				out.HighRiskFixable++
			}
		}
		if s.unfixed {
			out.UnfixedScored++
			out.MaxUnfixed = max(out.MaxUnfixed, sc.EPSS)
			if sc.EPSS >= epss.HighRiskThreshold {
				out.HighRiskUnfixed++
			}
			if sc.EPSS < 0.01 {
				out.UnfixedBelow1Pct++
			}
		}
	}
	return out
}

func withScannerVulns(snap model.Snapshot, group []rawItem, scanner string) model.Snapshot {
	out := snap
	out.Images = slices.Clone(snap.Images)
	byRef := map[string][]model.Vuln{}
	for _, it := range group {
		var vs []model.Vuln
		for _, f := range it.scanned[scanner] {
			vs = append(vs, model.Vuln{ID: f.ID, Severity: f.Severity, Fixable: f.Fixable})
		}
		byRef[it.img.Ref()] = vs
	}
	for i := range out.Images {
		out.Images[i].Platforms = slices.Clone(out.Images[i].Platforms)
		out.Images[i].Platforms[0].Vulns = byRef[out.Images[i].Ref()]
	}
	return out
}

// shadowEPSSPick evaluates a counterfactual shadow formula that weights each
// (ID, fixable) state by its FIRST EPSS exploitation probability while honoring
// production eligibility filters (engine.Fits), KEV-free priority, and the
// production non-security categories. Like the engine, it only ranks images with
// the same C library, so the caller passes one group at a time.
func shadowEPSSPick(imgs []model.Image, cycles []model.Cycle, kev []string, scores map[string]epss.Score, asOf time.Time) (string, float64) {
	if len(imgs) == 0 || len(imgs[0].Platforms) == 0 {
		return "", 0
	}
	fam := imgs[0].Family
	arch := imgs[0].Platforms[0].Arch
	snap := model.Snapshot{
		KEV:      kev,
		Images:   imgs,
		Families: map[string]model.Family{fam: {Repo: fam, Cycles: cycles, DefaultVariant: imgs[0].Variant}},
	}
	req, err := engine.Normalize(model.Request{Family: fam, Version: imgs[0].Version, Variant: imgs[0].Variant, Arch: []string{arch}})
	if err != nil {
		return "", 0
	}
	sevPts := map[string]float64{"CRITICAL": 8, "HIGH": 3, "MEDIUM": 1, "UNKNOWN": 1, "LOW": 0.2}
	type cand struct {
		img      string
		size     float64
		attacked bool
		score    float64
	}
	var cands []cand
	for _, img := range imgs {
		if !engine.Fits(img, snap, req, asOf) {
			continue
		}
		p := img.Platforms[0]
		pen := 0.0
		exploited := map[string]bool{}
		// Preserve (ID, Fixable) states independently without cross-pollinating severities.
		type stateKey struct {
			id      string
			fixable bool
		}
		states := map[stateKey]string{}
		for _, v := range p.Vulns {
			k := stateKey{id: v.ID, fixable: v.Fixable}
			if old, seen := states[k]; !seen || severityRank[v.Severity] > severityRank[old] {
				states[k] = v.Severity
			}
			if slices.Contains(kev, v.ID) {
				exploited[v.ID] = true
			}
		}
		for k, sev := range states {
			pts := sevPts[sev]
			if pts == 0 {
				pts = 1
			}
			sc, scored := scores[k.id]
			if !scored {
				// Retain baseline penalties for CVEs without EPSS scores so
				// missing telemetry never makes an image look safer than baseline.
				if k.fixable {
					pen += pts
				}
				continue
			}
			e := sc.EPSS
			if k.fixable {
				pen += pts * (0.5 + 5*e)
			} else {
				pen += pts * (5 * e) // unfixed weighted purely by EPSS
			}
		}
		pen += 20.0 * float64(len(exploited))
		sec := 60.0 / (1 + pen/50.0)
		pkgCount := p.PackageCount
		if pkgCount == 0 {
			pkgCount = len(p.Packages)
		}
		pkg := 5.0 * clamp01(1-math.Log10(max(float64(pkgCount), 75)/75))
		reb := 0.0
		if t, err := time.Parse("2006-01-02", p.Created); err == nil {
			reb = 10.0 * clamp01((90-math.Floor(asOf.Sub(t).Hours()/24))/(90-14))
		}
		sup := 0.0
		for _, c := range cycles {
			if c.Name == img.Version {
				if t, err := time.Parse("2006-01-02", c.EOL); err == nil {
					s := clamp01(math.Floor(t.Sub(asOf).Hours()/24) / 30.4 / 24)
					platOS := p.OS
					if platOS == "" {
						platOS = img.OS
					}
					if platOS != "scratch" {
						osEOL := p.OSEOL
						if osEOL == "" {
							osEOL = img.OSEOL
						}
						if ot, err := time.Parse("2006-01-02", osEOL); err == nil {
							s = min(s, clamp01(math.Floor(ot.Sub(asOf).Hours()/24)/30.4/12))
						} else {
							s = 0
						}
					}
					sup = 10.0 * s
				}
			}
		}
		size := 10.0 * clamp01(1-math.Log10(max(p.SizeMB, 10)/10)/2)
		cands = append(cands, cand{img: img.Ref(), size: p.SizeMB, attacked: len(exploited) > 0, score: round1(sec + pkg + reb + sup + 5 + size)})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].attacked != cands[j].attacked {
			return !cands[i].attacked
		}
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		if cands[i].size != cands[j].size {
			return cands[i].size < cands[j].size
		}
		return cands[i].img < cands[j].img
	})
	if len(cands) == 0 {
		return "", 0
	}
	return cands[0].img, cands[0].score
}

func buildFamilyPicks(familyOrder []string, byFamily map[string][]rawItem, activeScanners []string, support map[string][]model.Cycle, kev []string, epssMap map[string]epss.Score, generatedAt string, asOf time.Time) []FamilyPick {
	var out []FamilyPick
	grypeEnabled := slices.Contains(activeScanners, "grype")
	for _, fam := range familyOrder {
		group := byFamily[fam]
		if len(group) == 0 {
			continue
		}
		version, variant, arch := group[0].pinned.Version, group[0].pinned.Variant, group[0].pinned.Arch
		var mixedVer, mixedVar, mixedArch bool
		failedImages := 0
		failedGrype := map[string]int{} // by C library
		libcs := []string{"glibc", "musl"}
		var imgs []model.Image
		for _, it := range group {
			if it.pinned.Version != version {
				mixedVer = true
			}
			if it.pinned.Variant != variant {
				mixedVar = true
			}
			if it.pinned.Arch != arch {
				mixedArch = true
			}
			if it.report.Error != "" {
				failedImages++
				continue
			}
			if grypeEnabled {
				if _, ok := it.scanned["grype"]; !ok {
					failedGrype[it.img.Libc]++
				}
			}
			if !slices.Contains(libcs, it.img.Libc) { // such as none, for scratch
				libcs = append(libcs, it.img.Libc)
			}
			imgs = append(imgs, it.img)
		}
		fp := FamilyPick{Family: fam}
		if mixedVer || mixedVar || mixedArch {
			var dims []string
			if mixedVer {
				dims = append(dims, "versions")
			}
			if mixedVar {
				dims = append(dims, "variants")
			}
			if mixedArch {
				dims = append(dims, "architectures")
			}
			fp.Incomplete = "mixed " + strings.Join(dims, ", ") + " in corpus"
			out = append(out, fp)
			continue
		}
		if failedImages > 0 {
			fp.Incomplete = fmt.Sprintf("%d of %d images failed lookup", failedImages, len(group))
			out = append(out, fp)
			continue
		}
		if arch == "" {
			arch = "amd64"
		}
		slices.Sort(libcs[2:])
		for _, libc := range libcs {
			same := slices.DeleteFunc(slices.Clone(imgs), func(i model.Image) bool { return i.Libc != libc })
			if len(same) == 0 {
				continue
			}
			fp := FamilyPick{Family: fam, Libc: libc}
			snap := model.Snapshot{
				CheckedAt: generatedAt,
				KEV:       kev,
				Images:    same,
				Families: map[string]model.Family{
					fam: {Repo: fam, Cycles: support[fam], DefaultVariant: variant},
				},
			}
			req, err := engine.Normalize(model.Request{Family: fam, Version: version, Variant: variant, Arch: []string{arch}})
			if err != nil {
				continue
			}
			if res, err := engine.Recommend(snap, req, asOf); err == nil && len(res.Recommendations) > 0 {
				fp.CurrentPick = res.Recommendations[0].Image
				fp.CurrentScore = res.Recommendations[0].Score
				if len(res.RunnersUp) > 0 {
					fp.CurrentRunnerUp = res.RunnersUp[0].Image
					fp.CurrentRunnerScore = res.RunnersUp[0].Score
				}
			}
			if grypeEnabled {
				if failed := failedGrype[libc]; failed > 0 {
					fp.GrypeIncomplete = fmt.Sprintf("%d of %d images failed grype scan", failed, len(same))
				} else {
					gSnap := withScannerVulns(snap, group, "grype")
					if res, err := engine.Recommend(gSnap, req, asOf); err == nil && len(res.Recommendations) > 0 {
						fp.GrypeFixablePick = res.Recommendations[0].Image
						fp.GrypeFixableScore = res.Recommendations[0].Score
					}
					if epssMap != nil {
						fp.GrypeEPSSPick, fp.GrypeEPSSScore = shadowEPSSPick(gSnap.Images, support[fam], kev, epssMap, asOf)
					}
				}
			}
			if epssMap != nil {
				fp.ShadowEPSSPick, fp.ShadowEPSSScore = shadowEPSSPick(same, support[fam], kev, epssMap, asOf)
			}
			out = append(out, fp)
		}
	}
	return out
}

func corpusDate(capturedAt string, fallback time.Time) time.Time {
	capturedAt = strings.TrimSpace(capturedAt)
	if t, err := time.Parse("2006-01-02", capturedAt); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, capturedAt); err == nil {
		return t.UTC().Truncate(24 * time.Hour)
	}
	return fallback.UTC().Truncate(24 * time.Hour)
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.TrimSpace(s)
}

func clamp01(v float64) float64 { return max(0, min(1, v)) }
func round1(v float64) float64  { return math.Round(v*10) / 10 }

func renderMarkdown(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fixed-Digest Benchmark Report (%s)\n\n", rep.CapturedAt)
	fmt.Fprintf(&b, "Generated: `%s` | Scanners: `%s` | Images: %d\n\n", rep.GeneratedAt, strings.Join(rep.Scanners, ", "), len(rep.Images))

	// Aggregate stats per scanner.
	for _, sc := range rep.Scanners {
		var totScan, totShared, totFixAgree, totFalseFix, totMissFix, totSevAgree, totWontFix, totNeg, totCPE int
		var alpineScan, alpineShared, alpineSevAgree, alpineOSVUnfix, alpineScanUnfix int
		var debScan, debShared, debSevAgree, debOSVUnfix, debScanUnfix int
		var scanErrors int
		for _, img := range rep.Images {
			if img.Error != "" {
				continue
			}
			if img.ScannerErrors[sc] != "" {
				scanErrors++
				continue
			}
			c, ok := img.Scanners[sc]
			if !ok {
				scanErrors++
				continue
			}
			totScan += c.ScannerTotal
			totShared += c.Shared
			totFixAgree += c.SharedFixable
			totFalseFix += c.FalseFixable
			totMissFix += c.MissedFixable
			totSevAgree += c.SeverityAgree
			totWontFix += c.ScannerWontFix
			totNeg += c.ScannerNegligible
			totCPE += c.ScannerCPEMatches
			if img.OS == "alpine" {
				alpineScan += c.ScannerTotal
				alpineShared += c.Shared
				alpineSevAgree += c.SeverityAgree
				alpineOSVUnfix += c.OSVTotal - c.OSVFixable
				alpineScanUnfix += c.ScannerUnfixed
			} else if img.OS == "debian" || img.OS == "ubuntu" {
				debScan += c.ScannerTotal
				debShared += c.Shared
				debSevAgree += c.SeverityAgree
				debOSVUnfix += c.OSVTotal - c.OSVFixable
				debScanUnfix += c.ScannerUnfixed
			}
		}
		pct := func(a, b int) float64 {
			if b == 0 {
				return 0
			}
			return round1(100 * float64(a) / float64(b))
		}
		fmt.Fprintf(&b, "## Aggregate vs. %s\n\n", sc)
		fmt.Fprintf(&b, "- **Permanent-ID recall:** %.1f%% (%d / %d) — Debian/Ubuntu: %.1f%% (%d / %d), Alpine: %.1f%% (%d / %d)\n",
			pct(totShared, totScan), totShared, totScan,
			pct(debShared, debScan), debShared, debScan,
			pct(alpineShared, alpineScan), alpineShared, alpineScan)
		fmt.Fprintf(&b, "- **Severity agreement on shared CVEs:** %.1f%% (%d / %d) — Debian/Ubuntu: %.1f%% (%d / %d), Alpine: %.1f%% (%d / %d)\n",
			pct(totSevAgree, totShared), totSevAgree, totShared,
			pct(debSevAgree, debShared), debSevAgree, debShared,
			pct(alpineSevAgree, alpineShared), alpineSevAgree, alpineShared)
		fmt.Fprintf(&b, "- **Fixable agreement:** %d shared fixable, %d OSV-only fixable (false-fixable), %d scanner-only fixable\n", totFixAgree, totFalseFix, totMissFix)
		fmt.Fprintf(&b, "- **Unfixed CVEs (Alpine):** OSV=%d vs. %s=%d | **(Debian/Ubuntu):** OSV=%d vs. %s=%d\n", alpineOSVUnfix, sc, alpineScanUnfix, debOSVUnfix, sc, debScanUnfix)
		fmt.Fprintf(&b, "- **Noise & applicability signals (%s):** %d `wont-fix`, %d `Negligible`, %d `cpe-match`\n", sc, totWontFix, totNeg, totCPE)
		if scanErrors > 0 {
			noun := "images"
			if scanErrors == 1 {
				noun = "image"
			}
			fmt.Fprintf(&b, "- **Scanner errors (%s):** %d %s failed and omitted from aggregates\n", sc, scanErrors, noun)
		}
		b.WriteString("\n")
	}

	// EPSS aggregate.
	var epssScored, epssHigh, epssHighUnfix, unfixScored, unfixBelow1 int
	for _, img := range rep.Images {
		if img.EPSS == nil {
			continue
		}
		epssScored += img.EPSS.Scored
		epssHigh += img.EPSS.HighRisk
		epssHighUnfix += img.EPSS.HighRiskUnfixed
		unfixScored += img.EPSS.UnfixedScored
		unfixBelow1 += img.EPSS.UnfixedBelow1Pct
	}
	if epssScored > 0 {
		pctLow := 0.0
		if unfixScored > 0 {
			pctLow = round1(100 * float64(unfixBelow1) / float64(unfixScored))
		}
		fmt.Fprintf(&b, "## Shadow FIRST EPSS Summary\n\n")
		fmt.Fprintf(&b, "- **Scored CVEs (across images):** %d | **High-risk (>=10%% EPSS):** %d (%d unfixed)\n", epssScored, epssHigh, epssHighUnfix)
		fmt.Fprintf(&b, "- **Unfixed CVEs below 1%% EPSS:** %.1f%% (%d / %d)\n\n", pctLow, unfixBelow1, unfixScored)
	}

	// Per-image table.
	b.WriteString("## Per-Image Results\n\n")
	primary := ""
	if len(rep.Scanners) > 0 {
		primary = rep.Scanners[0]
	}
	if primary != "" {
		fmt.Fprintf(&b, "| Image | OS | Size MB | Pkgs (OSV) | OSV Perm/Fix | %s Tot/Fix (WontFix/Neg/CPE) | Recall | Sev Agree | EPSS Max / >=10%% |\n", primary)
		b.WriteString("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	} else {
		b.WriteString("| Image | OS | Size MB | Pkgs (OSV) | OSV Perm/Fix | EPSS Max / >=10% |\n")
		b.WriteString("| --- | --- | ---: | ---: | ---: | ---: |\n")
	}
	for _, img := range rep.Images {
		if img.Error != "" {
			if primary != "" {
				fmt.Fprintf(&b, "| `%s` | ERROR: %s | - | - | - | - | - | - | - |\n", img.Image, mdCell(img.Error))
			} else {
				fmt.Fprintf(&b, "| `%s` | ERROR: %s | - | - | - | - |\n", img.Image, mdCell(img.Error))
			}
			continue
		}
		epssCol := "n/a"
		if img.EPSS != nil {
			epssCol = fmt.Sprintf("%.1f%% / %d", img.EPSS.MaxScore*100, img.EPSS.HighRisk)
		}
		if primary != "" {
			if errMsg := img.ScannerErrors[primary]; errMsg != "" {
				fmt.Fprintf(&b, "| `%s` | %s %s | %.1f | %d (%d) | %d / %d | ERROR: %s | n/a | n/a | %s |\n",
					img.Image, img.OS, img.OSVersion, img.SizeMB, img.PackageCount, img.OSVPackages,
					img.OSVPermanent, img.OSVFixable, mdCell(errMsg), epssCol)
			} else if c, ok := img.Scanners[primary]; !ok {
				fmt.Fprintf(&b, "| `%s` | %s %s | %.1f | %d (%d) | %d / %d | ERROR: no scanner result | n/a | n/a | %s |\n",
					img.Image, img.OS, img.OSVersion, img.SizeMB, img.PackageCount, img.OSVPackages,
					img.OSVPermanent, img.OSVFixable, epssCol)
			} else {
				fmt.Fprintf(&b, "| `%s` | %s %s | %.1f | %d (%d) | %d / %d | %d / %d (%d/%d/%d) | %.1f%% | %.1f%% | %s |\n",
					img.Image, img.OS, img.OSVersion, img.SizeMB, img.PackageCount, img.OSVPackages,
					img.OSVPermanent, img.OSVFixable,
					c.ScannerTotal, c.ScannerFixable, c.ScannerWontFix, c.ScannerNegligible, c.ScannerCPEMatches,
					c.RecallPct, c.SeverityAgreePct, epssCol)
			}
		} else {
			fmt.Fprintf(&b, "| `%s` | %s %s | %.1f | %d (%d) | %d / %d | %s |\n",
				img.Image, img.OS, img.OSVersion, img.SizeMB, img.PackageCount, img.OSVPackages,
				img.OSVPermanent, img.OSVFixable, epssCol)
		}
	}

	// Family picks table.
	if len(rep.Families) > 0 {
		b.WriteString("\n## Family Pick Comparison (Counterfactual Shadow Rules)\n\n")
		b.WriteString("| Family | C library | Current Pick (OSV Fixable) | Runner-Up | Grype Fixable Pick | Shadow EPSS (OSV) | Shadow EPSS (Grype) |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range rep.Families {
			if f.Incomplete != "" {
				fmt.Fprintf(&b, "| `%s` | - | incomplete (%s) | - | incomplete | incomplete | incomplete |\n", f.Family, mdCell(f.Incomplete))
				continue
			}
			cur := "none"
			if f.CurrentPick != "" {
				cur = fmt.Sprintf("`%s` (%.1f)", f.CurrentPick, f.CurrentScore)
			}
			runner := "-"
			if f.CurrentRunnerUp != "" {
				runner = fmt.Sprintf("`%s` (%.1f)", f.CurrentRunnerUp, f.CurrentRunnerScore)
			}
			gFix := "-"
			if f.GrypeIncomplete != "" {
				gFix = fmt.Sprintf("incomplete (%s)", mdCell(f.GrypeIncomplete))
			} else if f.GrypeFixablePick != "" {
				gFix = fmt.Sprintf("`%s` (%.1f)", f.GrypeFixablePick, f.GrypeFixableScore)
			}
			sEPSS := "-"
			if f.ShadowEPSSPick != "" {
				sEPSS = fmt.Sprintf("`%s` (%.1f)", f.ShadowEPSSPick, f.ShadowEPSSScore)
			}
			gEPSS := "-"
			if f.GrypeIncomplete != "" {
				gEPSS = "incomplete"
			} else if f.GrypeEPSSPick != "" {
				gEPSS = fmt.Sprintf("`%s` (%.1f)", f.GrypeEPSSPick, f.GrypeEPSSScore)
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s |\n",
				f.Family, f.Libc, cur, runner, gFix, sEPSS, gEPSS)
		}
	}
	return b.String()
}
