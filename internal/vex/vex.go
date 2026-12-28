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
	"x86_64":   "amd64",
	"x64":      "amd64",
	"aarch64":  "arm64",
	"arm64v8":  "arm64",
	"arm64/v8": "arm64",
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

// Product identifies an image (by OCI/Docker purl or digest-pinned reference).
type Product struct {
	ID            string            `json:"@id"`
	Identifiers   map[string]string `json:"identifiers,omitempty"`
	Hashes        map[string]string `json:"hashes,omitempty"`
	Subcomponents []Subcomponent    `json:"subcomponents,omitempty"`
}

// Target describes one pinned image build being evaluated against VEX statements.
type Target struct {
	Repo           string
	Tag            string   // primary tag; used for fail-safe cancellations (suppression requires a pinned digest)
	Tags           []string // all known alias tags of this build (e.g. 3.13-slim-trixie) for fail-safe cancellations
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

// MatchSummary reports whether docs contain at least one valid strict statement
// matching target (matchedBuild) and whether any such statement directly names
// (via its own vulnerability IDs) at least one ID in findingIDs (matchedFinding).
// Cross-statement aliases are not expanded here, matching NotAffected's strict
// suppression scope so OpenVEX is only reported as used when a statement can
// actually apply to a finding.
func MatchSummary(docs []Document, target Target, findingIDs []string) (matchedBuild, matchedFinding bool) {
	findings := map[string]bool{}
	for _, id := range findingIDs {
		if norm := normalizeVulnID(id); norm != "" {
			findings[norm] = true
		}
	}
	for _, doc := range docs {
		if strings.TrimSpace(doc.Context) != PredicateType {
			continue
		}
		for _, st := range doc.Statements {
			if _, hasTS, valid := statementTime(st.Timestamp, doc.Timestamp); !valid || !hasTS {
				continue
			}
			status := strings.ToLower(strings.TrimSpace(st.Status))
			if !validStatuses[status] {
				continue
			}
			if status == "not_affected" {
				just := strings.ToLower(strings.TrimSpace(st.Justification))
				impact := strings.TrimSpace(st.ImpactStatement)
				if (just != "" && !validJustifications[just]) || (just == "" && impact == "") {
					continue
				}
			}
			if !matchesAnyStrict(st.Products, target) {
				continue
			}
			matchedBuild = true
			if len(findings) > 0 {
				for _, id := range vulnIDs(st.Vulnerability) {
					if findings[id] {
						matchedFinding = true
						return true, true
					}
				}
			}
		}
	}
	return matchedBuild, matchedFinding
}

// MatchesAny reports whether at least one valid statement in docs strictly
// matches target (a digest-pinned canonical whole-product match).
func MatchesAny(docs []Document, target Target) bool {
	matchedBuild, _ := MatchSummary(docs, target, nil)
	return matchedBuild
}

// NotAffected returns the sorted vulnerability IDs whose latest valid OpenVEX
// statement for target has status "not_affected".
//
// Matching is deliberately asymmetric and fail-safe:
//   - Suppressing a finding ("not_affected") requires a strict digest-pinned
//     canonical whole-product match (no subcomponents), a valid timestamp, and
//     a valid OpenVEX justification or impact statement.
//   - Cancelling a suppression uses permissive matching for any valid
//     non-not_affected status ("affected", "under_investigation", or "fixed"
//     to err on the safe side), so a later retraction referencing any build
//     alias tag, subcomponent, bound product @id URI, or transitively linked
//     vulnerability alias always revokes the earlier exclusion.
func NotAffected(docs []Document, target Target) []string {
	find := buildAliasResolver(docs)
	// Record every product @id URI that strictly matched target so a later
	// retraction naming only that @id URI can cancel the prior suppression.
	boundIDs := map[string]bool{}
	for _, doc := range docs {
		if strings.TrimSpace(doc.Context) != PredicateType {
			continue
		}
		for _, st := range doc.Statements {
			for _, p := range st.Products {
				if id := strings.TrimSpace(p.ID); id != "" && matchesProductStrict(p, target) {
					boundIDs[id] = true
				}
			}
		}
	}

	type suppression struct {
		ids []string
		ts  time.Time
	}
	var suppressions []suppression
	// First pass: collect every valid strict not_affected statement.
	for _, doc := range docs {
		if strings.TrimSpace(doc.Context) != PredicateType {
			continue
		}
		for _, st := range doc.Statements {
			status := strings.ToLower(strings.TrimSpace(st.Status))
			if status != "not_affected" {
				continue
			}
			if !matchesAnyStrict(st.Products, target) {
				continue
			}
			ts, hasTS, valid := statementTime(st.Timestamp, doc.Timestamp)
			if !valid || !hasTS {
				continue
			}
			just := strings.ToLower(strings.TrimSpace(st.Justification))
			impact := strings.TrimSpace(st.ImpactStatement)
			if just != "" && !validJustifications[just] {
				continue
			}
			if just == "" && impact == "" {
				continue
			}
			if ids := vulnIDs(st.Vulnerability); len(ids) > 0 {
				suppressions = append(suppressions, suppression{ids: ids, ts: ts})
			}
		}
	}
	if len(suppressions) == 0 {
		return nil
	}

	// Second pass: any non-not_affected statement that could cover target at an
	// equal, later, missing, or malformed timestamp cancels any overlapping
	// suppression (including aliases transitively linked across statements) so
	// retractions fail safe.
	type retraction struct {
		ids   []string
		ts    time.Time
		hasTS bool
	}
	var retractions []retraction
	for _, doc := range docs {
		if strings.TrimSpace(doc.Context) != PredicateType {
			continue
		}
		for _, st := range doc.Statements {
			status := strings.ToLower(strings.TrimSpace(st.Status))
			if status == "not_affected" || !validStatuses[status] {
				continue
			}
			if !matchesAnyLoose(st.Products, target, boundIDs) {
				continue
			}
			ts, hasTS, valid := statementTime(st.Timestamp, doc.Timestamp)
			if !valid {
				hasTS = false
			}
			if ids := vulnIDs(st.Vulnerability); len(ids) > 0 {
				retractions = append(retractions, retraction{ids: ids, ts: ts, hasTS: hasTS})
			}
		}
	}

	kept := map[string]bool{}
	for _, sup := range suppressions {
		cancelled := false
		for _, ret := range retractions {
			if (!ret.hasTS || !ret.ts.Before(sup.ts)) && sharesAlias(sup.ids, ret.ids, find) {
				cancelled = true
				break
			}
		}
		if !cancelled {
			for _, id := range sup.ids {
				kept[id] = true
			}
		}
	}

	out := make([]string, 0, len(kept))
	for id := range kept {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// buildAliasResolver builds transitive vulnerability ID equivalence classes
// across every statement in docs so an alias linked in one statement connects
// statements that only name one of the IDs.
func buildAliasResolver(docs []Document) func(string) string {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		p, ok := parent[x]
		if !ok || p == x {
			return x
		}
		parent[x] = find(p)
		return parent[x]
	}
	union := func(a, b string) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}
	for _, doc := range docs {
		if strings.TrimSpace(doc.Context) != PredicateType {
			continue
		}
		for _, st := range doc.Statements {
			ids := vulnIDs(st.Vulnerability)
			for i := 1; i < len(ids); i++ {
				union(ids[0], ids[i])
			}
		}
	}
	return find
}

func sharesAlias(a, b []string, find func(string) string) bool {
	for _, x := range a {
		rx := find(x)
		for _, y := range b {
			if rx == find(y) {
				return true
			}
		}
	}
	return false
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
	if id := extractIDFromURI(v.ID); id != "" {
		upper := strings.ToUpper(id)
		if len(out) == 0 || strings.HasPrefix(upper, "CVE-") || strings.HasPrefix(upper, "GHSA-") {
			add(id)
		}
	}
	return out
}

func extractIDFromURI(raw string) string {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return ""
	}
	if i := strings.LastIndexAny(raw, "/:"); i >= 0 {
		return strings.TrimSpace(raw[i+1:])
	}
	return raw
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

// statementTime resolves a statement's effective timestamp. Document timestamps
// are inherited only when the statement's own timestamp is omitted; an explicit
// malformed statement timestamp is reported as valid=false so it can never
// authorize an exclusion.
func statementTime(stTS, docTS string) (ts time.Time, hasTS, valid bool) {
	if strings.TrimSpace(stTS) != "" {
		t, ok := parseTime(stTS)
		if !ok {
			return time.Time{}, false, false
		}
		return t, true, true
	}
	if strings.TrimSpace(docTS) != "" {
		t, ok := parseTime(docTS)
		if !ok {
			return time.Time{}, false, false
		}
		return t, true, true
	}
	return time.Time{}, false, true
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

func matchesAnyStrict(products []Product, target Target) bool {
	for _, p := range products {
		if matchesProductStrict(p, target) {
			return true
		}
	}
	return false
}

func matchesAnyLoose(products []Product, target Target, boundIDs map[string]bool) bool {
	for _, p := range products {
		if matchesProductLoose(p, target, boundIDs) {
			return true
		}
	}
	return false
}

// isProductLabel reports whether id is a generic URI/URN product label
// (http://, https://, urn:) rather than a container image reference.
func isProductLabel(id string) bool {
	lower := strings.ToLower(strings.TrimSpace(id))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "urn:")
}

// matchesProductStrict checks that a product statement applies cleanly to the
// whole target image build. Statements narrowed to subcomponents are excluded.
// A URI/URN @id is allowed as a label when a digest-pinned image identifier is
// present in identifiers; all image identifiers and SHA-256 hashes present must
// agree and match.
func matchesProductStrict(p Product, target Target) bool {
	if len(p.Subcomponents) > 0 {
		return false
	}
	if !hashesCompatibleStrict(p.Hashes, target) {
		return false
	}
	var ids []string
	if id := strings.TrimSpace(p.ID); id != "" && !isProductLabel(id) {
		ids = append(ids, id)
	}
	for k, v := range p.Identifiers {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "purl" || strings.HasPrefix(strings.ToLower(v), "pkg:") || strings.Contains(v, "@sha256:") || strings.Contains(v, "@sha256%3A") || strings.Contains(v, "@sha256%3a") {
			ids = append(ids, v)
		}
	}
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if !matchesIDStrict(id, target) {
			return false
		}
	}
	return true
}

// matchesProductLoose reports whether a non-not_affected statement could cover
// target — allowing tags, subcomponents, unpinned repo refs, SHA-256 product
// hashes, or a product @id URI previously bound to target.
func matchesProductLoose(p Product, target Target, boundIDs map[string]bool) bool {
	if hashesMatchLoose(p.Hashes, target) {
		return true
	}
	if id := strings.TrimSpace(p.ID); id != "" {
		if boundIDs[id] || matchesIDLoose(id, target) {
			return true
		}
	}
	for _, v := range p.Identifiers {
		if v = strings.TrimSpace(v); v != "" && matchesIDLoose(v, target) {
			return true
		}
	}
	return false
}

func isSHA256Key(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	return lk == "sha-256" || lk == "sha256"
}

func normalizeSHA256Hash(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "sha256:")
	if len(v) != 64 {
		return "", false
	}
	for _, c := range v {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	return "sha256:" + v, true
}

func hashesCompatibleStrict(hashes map[string]string, target Target) bool {
	for k, v := range hashes {
		if !isSHA256Key(k) {
			continue
		}
		d, ok := normalizeSHA256Hash(v)
		if !ok || !digestMatches(d, target) {
			return false
		}
	}
	return true
}

func hashesMatchLoose(hashes map[string]string, target Target) bool {
	for k, v := range hashes {
		if !isSHA256Key(k) {
			continue
		}
		if d, ok := normalizeSHA256Hash(v); ok && digestMatches(d, target) {
			return true
		}
	}
	return false
}

func matchesIDStrict(raw string, target Target) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	beforeFrag, frag, hasFrag := strings.Cut(raw, "#")
	if hasFrag && strings.TrimSpace(frag) != "" {
		return false // subpath-scoped PURLs cannot grant a whole-image exclusion
	}
	base, rawQuery, hasQuery := strings.Cut(beforeFrag, "?")

	if strings.HasPrefix(strings.ToLower(base), "pkg:") {
		return matchesPURLStrict(base, rawQuery, hasQuery, target)
	}
	if hasQuery {
		return false
	}
	return matchesImageRefStrict(base, target)
}

func matchesIDLoose(raw string, target Target) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if matchesIDStrict(raw, target) {
		return true
	}
	beforeFrag, _, _ := strings.Cut(raw, "#")
	base, rawQuery, hasQuery := strings.Cut(beforeFrag, "?")
	if strings.HasPrefix(strings.ToLower(base), "pkg:") {
		return matchesPURLLoose(base, rawQuery, hasQuery, target)
	}
	// Strip optional @digest or :tag and check canonical repo/tag.
	if namePart, rawDigest, ok := strings.Cut(base, "@"); ok {
		digest, err := url.PathUnescape(rawDigest)
		if err != nil || !digestMatches(digest, target) {
			return false
		}
		namePart = stripTag(namePart)
		return canonicalOfficialRepo(namePart, target.Repo)
	}
	if namePart, tag, ok := splitTag(base); ok {
		return canonicalOfficialRepo(namePart, target.Repo) && tagMatchesLoose(tag, target)
	}
	return canonicalOfficialRepo(base, target.Repo)
}

func tagMatchesLoose(tag string, target Target) bool {
	if target.Tag == "" && len(target.Tags) == 0 {
		return true
	}
	return tag == target.Tag || slices.Contains(target.Tags, tag)
}

func matchesPURLStrict(base, rawQuery string, hasQuery bool, target Target) bool {
	rest, ok := cutContainerPURL(base)
	if !ok {
		return false
	}
	namePart, rawDigest, ok := strings.Cut(rest, "@")
	if !ok {
		return false // tag-only or unpinned purl cannot suppress
	}
	digest, err := url.PathUnescape(rawDigest)
	if err != nil || !digestMatches(digest, target) {
		return false
	}
	namePart, err = url.PathUnescape(namePart)
	if err != nil || !canonicalOfficialRepo(namePart, target.Repo) {
		return false
	}
	return qualifiersMatch(rawQuery, hasQuery, target, true)
}

func matchesPURLLoose(base, rawQuery string, hasQuery bool, target Target) bool {
	rest, ok := cutContainerPURL(base)
	if !ok {
		return false
	}
	namePart, verPart, hasVer := strings.Cut(rest, "@")
	var err error
	if namePart, err = url.PathUnescape(namePart); err != nil || !canonicalOfficialRepo(namePart, target.Repo) {
		return false
	}
	if hasVer {
		ver, err := url.PathUnescape(verPart)
		if err != nil {
			return false
		}
		if strings.HasPrefix(strings.ToLower(ver), "sha256:") {
			if !digestMatches(ver, target) {
				return false
			}
		} else if !tagMatchesLoose(ver, target) {
			return false
		}
	} else if hasQuery && rawQuery != "" {
		if q, err := parseNormalizedQuery(rawQuery); err == nil {
			if tags := q["tag"]; len(tags) > 0 {
				matched := false
				for _, tag := range tags {
					if tagMatchesLoose(tag, target) {
						matched = true
						break
					}
				}
				if !matched {
					return false
				}
			}
		}
	}
	return qualifiersMatch(rawQuery, hasQuery, target, false)
}

func cutContainerPURL(base string) (string, bool) {
	lower := strings.ToLower(base)
	if strings.HasPrefix(lower, "pkg:oci/") {
		return base[len("pkg:oci/"):], true
	}
	if strings.HasPrefix(lower, "pkg:docker/") {
		return base[len("pkg:docker/"):], true
	}
	return "", false
}

// parseNormalizedQuery parses URL query qualifiers with lowercase keys per
// PURL specification and retains every non-empty value for each key.
func parseNormalizedQuery(rawQuery string) (map[string][]string, error) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for k, vals := range q {
		lk := strings.ToLower(strings.TrimSpace(k))
		for _, v := range vals {
			if v = strings.TrimSpace(v); v != "" {
				out[lk] = append(out[lk], v)
			}
		}
	}
	return out, nil
}

func qualifiersMatch(rawQuery string, hasQuery bool, target Target, strict bool) bool {
	if !hasQuery || rawQuery == "" {
		return true
	}
	q, err := parseNormalizedQuery(rawQuery)
	if err != nil {
		return false
	}
	checkAllOrAny := func(vals []string, pred func(string) bool) bool {
		if len(vals) == 0 {
			return true
		}
		if strict {
			for _, v := range vals {
				if !pred(v) {
					return false
				}
			}
			return true
		}
		for _, v := range vals {
			if pred(v) {
				return true
			}
		}
		return false
	}
	if !checkAllOrAny(q["repository_url"], func(v string) bool {
		return canonicalOfficialRepoURL(v, target.Repo)
	}) {
		return false
	}
	if !checkAllOrAny(q["os"], func(v string) bool {
		return strings.ToLower(v) == "linux"
	}) {
		return false
	}
	if archs := q["arch"]; len(archs) > 0 {
		if strict && target.Arch == "" {
			first := normalizeArch(archs[0])
			for _, v := range archs[1:] {
				if normalizeArch(v) != first {
					return false
				}
			}
		}
		if !checkAllOrAny(archs, func(v string) bool {
			a := normalizeArch(v)
			return target.Arch == "" || a == normalizeArch(target.Arch)
		}) {
			return false
		}
	}
	if plats := q["platform"]; len(plats) > 0 {
		if !checkAllOrAny(plats, func(v string) bool {
			osPart, archPart, hasSlash := strings.Cut(strings.ToLower(v), "/")
			if !hasSlash {
				return !strict
			}
			if osPart != "" && osPart != "linux" {
				return false
			}
			a := normalizeArch(archPart)
			return a != "" && (target.Arch == "" || a == normalizeArch(target.Arch))
		}) {
			return false
		}
	}
	return true
}

func matchesImageRefStrict(ref string, target Target) bool {
	namePart, rawDigest, ok := strings.Cut(ref, "@")
	if !ok {
		return false // tag-only references cannot suppress findings
	}
	digest, err := url.PathUnescape(rawDigest)
	if err != nil || !digestMatches(digest, target) {
		return false
	}
	return canonicalOfficialRepo(stripTag(namePart), target.Repo)
}

func stripTag(namePart string) string {
	if n, _, ok := splitTag(namePart); ok {
		return n
	}
	return namePart
}

func splitTag(ref string) (namePart, tag string, ok bool) {
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon > slash && colon > 0 && colon < len(ref)-1 {
		return ref[:colon], ref[colon+1:], true
	}
	return ref, "", false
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
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return path == repo || path == "library/"+repo
	default:
		return path == "library/"+repo
	}
}

// canonicalOfficialRepoURL accepts canonical official repository URLs both with
// and without the trailing image name (e.g. index.docker.io/library as emitted
// by vexctl, or index.docker.io/library/python).
func canonicalOfficialRepoURL(repoURL, repo string) bool {
	repoURL = strings.Trim(strings.TrimSpace(repoURL), "/")
	if canonicalOfficialRepo(repoURL, repo) {
		return true
	}
	if repoURL == "library" {
		return true
	}
	host, path, ok := strings.Cut(repoURL, "/")
	if !ok || !officialHosts[strings.ToLower(host)] {
		return false
	}
	switch strings.ToLower(host) {
	case "public.ecr.aws":
		return path == "docker/library"
	default:
		return path == "library"
	}
}
