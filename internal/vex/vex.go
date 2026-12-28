// Package vex parses and evaluates OpenVEX v0.2.0 documents so machine-readable
// applicability statements (from OCI attestations or local VEX files) can
// transparently mark specific vulnerabilities as not_affected on an image.
package vex

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// PredicateType is the in-toto predicate type for OCI OpenVEX attestations.
const PredicateType = "https://openvex.dev/ns/v0.2.0"

// validJustifications are the five justifications permitted by OpenVEX v0.2.0.
var validJustifications = map[string]bool{
	"component_not_present":                             true,
	"vulnerable_code_not_present":                       true,
	"vulnerable_code_not_in_execute_path":               true,
	"vulnerable_code_cannot_be_controlled_by_adversary": true,
	"inline_mitigations_already_exist":                  true,
}

var validStatuses = map[string]bool{
	"not_affected":        true,
	"affected":            true,
	"fixed":               true,
	"under_investigation": true,
}

var officialHosts = map[string]bool{
	"docker.io":            true,
	"index.docker.io":      true,
	"registry-1.docker.io": true,
	"mirror.gcr.io":        true,
	"public.ecr.aws":       true,
}

var archAliases = map[string]string{
	"x86_64":  "amd64",
	"x64":     "amd64",
	"aarch64": "arm64",
	"arm64v8": "arm64",
}

// Document is a parsed OpenVEX v0.2.0 document.
type Document struct {
	Context    string      `json:"@context"`
	ID         string      `json:"@id"`
	Author     string      `json:"author"`
	Timestamp  string      `json:"timestamp"`
	Version    int         `json:"version"`
	Statements []Statement `json:"statements"`
}

// Statement is one OpenVEX applicability assertion.
type Statement struct {
	Vulnerability   Vulnerability `json:"vulnerability"`
	Timestamp       string        `json:"timestamp"`
	Products        []Product     `json:"products"`
	Status          string        `json:"status"`
	Justification   string        `json:"justification"`
	ImpactStatement string        `json:"impact_statement"`
}

// Vulnerability identifies the CVE/advisory a statement is about.
type Vulnerability struct {
	ID      string   `json:"@id"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases"`
}

// Subcomponent identifies a narrower component inside a product.
type Subcomponent struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
}

// Product identifies an image (by OCI purl or digest-pinned reference).
type Product struct {
	ID            string            `json:"@id"`
	Identifiers   map[string]string `json:"identifiers,omitempty"`
	Subcomponents []Subcomponent    `json:"subcomponents,omitempty"`
}

// Target describes one pinned image build being evaluated against VEX statements.
type Target struct {
	Repo           string
	Tag            string // retained for diagnostics; suppression requires a pinned digest
	Arch           string
	IndexDigest    string
	PlatformDigest string
}

// Parse reads and validates an OpenVEX v0.2.0 JSON document.
func Parse(data []byte) (Document, error) {
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return Document{}, fmt.Errorf("vex: %w", err)
	}
	if strings.TrimSpace(doc.Context) != PredicateType {
		return Document{}, fmt.Errorf("vex: unsupported @context %q (expected %s)", doc.Context, PredicateType)
	}
	return doc, nil
}

// LoadFile reads an OpenVEX JSON file from disk.
func LoadFile(path string) (Document, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Document{}, fmt.Errorf("vex: %w", err)
	}
	return Parse(b)
}

// NotAffected returns the sorted vulnerability IDs whose latest valid OpenVEX
// statement for target has status "not_affected". Suppression requires a
// digest-pinned canonical product match (without narrower subcomponents), a
// valid timestamp, and a valid OpenVEX justification or impact statement.
// Ambiguous equal-timestamp conflicts fail safe and retain the finding.
func NotAffected(docs []Document, target Target) []string {
	type decision struct {
		status    string
		valid     bool
		ambiguous bool
		ts        time.Time
	}
	latest := map[string]decision{}
	for _, doc := range docs {
		if strings.TrimSpace(doc.Context) != PredicateType {
			continue
		}
		docTS, docHasTS := parseTime(doc.Timestamp)
		for _, st := range doc.Statements {
			if !matchesAny(st.Products, target) {
				continue
			}
			ts, ok := parseTime(st.Timestamp)
			if !ok {
				if !docHasTS {
					continue // timestamp required for unambiguous precedence
				}
				ts = docTS
			}
			status := strings.ToLower(strings.TrimSpace(st.Status))
			if !validStatuses[status] {
				continue
			}
			just := strings.ToLower(strings.TrimSpace(st.Justification))
			impact := strings.TrimSpace(st.ImpactStatement)
			valid := false
			if status == "not_affected" {
				if just != "" && !validJustifications[just] {
					continue // reject unknown justification enum values
				}
				valid = just != "" || impact != ""
			}
			for _, id := range vulnIDs(st.Vulnerability) {
				cur, seen := latest[id]
				switch {
				case !seen || ts.After(cur.ts):
					latest[id] = decision{status: status, valid: valid, ts: ts}
				case ts.Equal(cur.ts):
					if cur.status != status || cur.valid != valid {
						cur.ambiguous = true
						latest[id] = cur
					}
				}
			}
		}
	}
	var out []string
	for id, d := range latest {
		if !d.ambiguous && d.status == "not_affected" && d.valid {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func vulnIDs(v Vulnerability) []string {
	var out []string
	add := func(s string) {
		s = normalizeVulnID(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(v.Name)
	for _, a := range v.Aliases {
		add(a)
	}
	if len(out) == 0 {
		if i := strings.LastIndex(v.ID, "/"); i >= 0 {
			add(v.ID[i+1:])
		} else {
			add(v.ID)
		}
	}
	return out
}

// normalizeVulnID uppercases CVE IDs, normalizes GHSA IDs to "GHSA-" plus
// lowercase suffix (matching OSV), and preserves other IDs verbatim.
func normalizeVulnID(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	upper := strings.ToUpper(s)
	if strings.HasPrefix(upper, "CVE-") {
		return upper
	}
	if strings.HasPrefix(upper, "GHSA-") {
		return "GHSA-" + strings.ToLower(s[len("GHSA-"):])
	}
	return s
}

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func matchesAny(products []Product, target Target) bool {
	for _, p := range products {
		if matchesProduct(p, target) {
			return true
		}
	}
	return false
}

// matchesProduct checks that a product statement applies cleanly to the whole
// target image build. Statements narrowed to subcomponents are not applied
// image-wide because image-advisor cannot prove no other package is affected.
// Every image identifier present on the product must agree and match target.
func matchesProduct(p Product, target Target) bool {
	if len(p.Subcomponents) > 0 {
		return false
	}
	var ids []string
	if id := strings.TrimSpace(p.ID); id != "" {
		ids = append(ids, id)
	}
	for k, v := range p.Identifiers {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "purl" || strings.HasPrefix(v, "pkg:") || strings.Contains(v, "@sha256:") || strings.Contains(v, "@sha256%3A") || strings.Contains(v, "@sha256%3a") {
			ids = append(ids, v)
		}
	}
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if !matchesID(id, target) {
			return false
		}
	}
	return true
}

func matchesID(raw string, target Target) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	// Strip fragment, keep query for purl qualifier checks.
	beforeFrag, _, _ := strings.Cut(raw, "#")
	base, rawQuery, hasQuery := strings.Cut(beforeFrag, "?")

	if strings.HasPrefix(base, "pkg:") {
		return matchesPURL(base, rawQuery, hasQuery, target)
	}
	if hasQuery {
		return false
	}
	return matchesImageRef(base, target)
}

func matchesPURL(base, rawQuery string, hasQuery bool, target Target) bool {
	rest, ok := strings.CutPrefix(base, "pkg:oci/")
	if !ok {
		return false
	}
	namePart, rawDigest, ok := strings.Cut(rest, "@")
	if !ok {
		return false // tag-only or unpinned purl cannot suppress
	}
	digest, err := url.PathUnescape(rawDigest)
	if err != nil {
		return false
	}
	if !digestMatches(digest, target) {
		return false
	}
	namePart, err = url.PathUnescape(namePart)
	if err != nil {
		return false
	}
	if !canonicalOfficialRepo(namePart, target.Repo) {
		return false
	}
	if !hasQuery || rawQuery == "" {
		return true
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return false
	}
	if repoURL := strings.TrimSpace(q.Get("repository_url")); repoURL != "" {
		if !canonicalOfficialRepo(repoURL, target.Repo) {
			return false
		}
	}
	if osVal := strings.ToLower(strings.TrimSpace(q.Get("os"))); osVal != "" && osVal != "linux" {
		return false
	}
	if archVal := normalizeArch(q.Get("arch")); archVal != "" && target.Arch != "" && archVal != normalizeArch(target.Arch) {
		return false
	}
	if platVal := strings.TrimSpace(q.Get("platform")); platVal != "" {
		osPart, archPart, hasSlash := strings.Cut(strings.ToLower(platVal), "/")
		if hasSlash {
			if osPart != "" && osPart != "linux" {
				return false
			}
			if a := normalizeArch(archPart); a != "" && target.Arch != "" && a != normalizeArch(target.Arch) {
				return false
			}
		}
	}
	return true
}

func matchesImageRef(ref string, target Target) bool {
	namePart, rawDigest, ok := strings.Cut(ref, "@")
	if !ok {
		return false // tag-only references cannot suppress findings
	}
	digest, err := url.PathUnescape(rawDigest)
	if err != nil {
		return false
	}
	if !digestMatches(digest, target) {
		return false
	}
	// Strip an optional :tag before the @digest (e.g. python:3.15-slim@sha256:...).
	if slash := strings.LastIndex(namePart, "/"); slash >= 0 {
		if colon := strings.LastIndex(namePart[slash+1:], ":"); colon >= 0 {
			namePart = namePart[:slash+1+colon]
		}
	} else if colon := strings.LastIndex(namePart, ":"); colon >= 0 {
		namePart = namePart[:colon]
	}
	return canonicalOfficialRepo(namePart, target.Repo)
}

func digestMatches(digest string, target Target) bool {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if !strings.HasPrefix(digest, "sha256:") || len(digest) <= len("sha256:") {
		return false
	}
	return (target.IndexDigest != "" && digest == strings.ToLower(target.IndexDigest)) ||
		(target.PlatformDigest != "" && digest == strings.ToLower(target.PlatformDigest))
}

func normalizeArch(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if a, ok := archAliases[s]; ok {
		return a
	}
	return s
}

// canonicalOfficialRepo reports whether namePart names the official Docker
// Library repository for repo, rejecting third-party registries or namespaces.
func canonicalOfficialRepo(namePart, repo string) bool {
	namePart = strings.Trim(strings.TrimSpace(namePart), "/")
	repo = strings.TrimSpace(repo)
	if repo == "" || namePart == "" {
		return false
	}
	if namePart == repo || namePart == "library/"+repo {
		return true
	}
	host, path, ok := strings.Cut(namePart, "/")
	if !ok || !officialHosts[strings.ToLower(host)] {
		return false
	}
	switch strings.ToLower(host) {
	case "public.ecr.aws":
		return path == "docker/library/"+repo
	default:
		return path == "library/"+repo
	}
}
