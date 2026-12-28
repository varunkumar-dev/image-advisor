// Package vex parses and evaluates OpenVEX v0.2.0 documents so machine-readable
// applicability statements (from OCI attestations or local VEX files) can
// transparently mark specific vulnerabilities as not_affected on an image.
package vex

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// PredicateType is the in-toto predicate type for OCI OpenVEX attestations.
const PredicateType = "https://openvex.dev/ns/v0.2.0"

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

// Product identifies an image (by OCI purl, digest, or repo:tag).
type Product struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers"`
}

// Target describes one image build being evaluated against VEX statements.
type Target struct {
	Repo           string
	Tag            string
	IndexDigest    string
	PlatformDigest string
}

// Parse reads an OpenVEX JSON document.
func Parse(data []byte) (Document, error) {
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return Document{}, fmt.Errorf("vex: %w", err)
	}
	if !strings.Contains(doc.Context, "openvex.dev/ns") {
		return Document{}, fmt.Errorf("vex: unsupported @context %q (expected OpenVEX)", doc.Context)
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

// NotAffected returns the sorted vulnerability IDs whose latest applicable
// OpenVEX statement for target has status "not_affected" with a justification or
// impact statement (as required by the OpenVEX spec).
func NotAffected(docs []Document, target Target) []string {
	type decision struct {
		status string
		valid  bool
		ts     time.Time
		order  int
	}
	latest := map[string]decision{}
	seq := 0
	for _, doc := range docs {
		docTS := parseTime(doc.Timestamp)
		for _, st := range doc.Statements {
			seq++
			if !matchesAny(st.Products, target) {
				continue
			}
			ts := parseTime(st.Timestamp)
			if ts.IsZero() {
				ts = docTS
			}
			status := strings.ToLower(strings.TrimSpace(st.Status))
			valid := status == "not_affected" && (strings.TrimSpace(st.Justification) != "" || strings.TrimSpace(st.ImpactStatement) != "")
			for _, id := range vulnIDs(st.Vulnerability) {
				cur, seen := latest[id]
				if !seen || ts.After(cur.ts) || (ts.Equal(cur.ts) && seq > cur.order) {
					latest[id] = decision{status: status, valid: valid, ts: ts, order: seq}
				}
			}
		}
	}
	var out []string
	for id, d := range latest {
		if d.status == "not_affected" && d.valid {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func vulnIDs(v Vulnerability) []string {
	var out []string
	add := func(s string) {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(v.Name)
	for _, a := range v.Aliases {
		add(a)
	}
	if len(out) == 0 {
		// Fall back to the last path segment of @id if it looks like a CVE/GHSA.
		if i := strings.LastIndex(v.ID, "/"); i >= 0 {
			add(v.ID[i+1:])
		} else {
			add(v.ID)
		}
	}
	return out
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	return t
}

func matchesAny(products []Product, target Target) bool {
	for _, p := range products {
		if matchesProduct(p, target) {
			return true
		}
	}
	return false
}

func matchesProduct(p Product, target Target) bool {
	var ids []string
	if p.ID != "" {
		ids = append(ids, p.ID)
	}
	for _, v := range p.Identifiers {
		if v != "" {
			ids = append(ids, v)
		}
	}
	for _, id := range ids {
		if matchesID(id, target) {
			return true
		}
	}
	return false
}

func matchesID(id string, target Target) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	// Strip query/fragment from purls (e.g. ?repository_url=...).
	base, _, _ := strings.Cut(id, "?")
	base, _, _ = strings.Cut(base, "#")

	// Digest-pinned reference or pkg:oci/name@sha256:...
	if namePart, digest, ok := strings.Cut(base, "@"); ok {
		if digest == "" || (digest != target.IndexDigest && digest != target.PlatformDigest) {
			return false
		}
		return repoMatches(namePart, target.Repo)
	}
	// Tag reference such as python:3.15-slim or docker.io/library/python:3.15-slim.
	if target.Tag != "" {
		if namePart, tag, ok := strings.Cut(base, ":"); ok && !strings.Contains(tag, "/") {
			return tag == target.Tag && repoMatches(namePart, target.Repo)
		}
	}
	return false
}

func repoMatches(namePart, repo string) bool {
	if repo == "" {
		return true
	}
	namePart = strings.TrimPrefix(namePart, "pkg:oci/")
	namePart = strings.TrimPrefix(namePart, "docker.io/")
	namePart = strings.TrimPrefix(namePart, "index.docker.io/")
	namePart = strings.TrimPrefix(namePart, "library/")
	if namePart == repo {
		return true
	}
	// Handle mirror prefixes like mirror.gcr.io/library/python.
	return strings.HasSuffix(namePart, "/"+repo)
}
