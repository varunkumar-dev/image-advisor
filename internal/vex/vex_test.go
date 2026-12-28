package vex

import (
	"reflect"
	"testing"
)

func TestParseAndNotAffected(t *testing.T) {
	doc, err := Parse([]byte(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.org/vex/1",
		"author": "test",
		"timestamp": "2026-12-27T00:00:00Z",
		"version": 1,
		"statements": [
			{
				"vulnerability": {"name": "CVE-2026-119586"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256%3Aindex1?repository_url=index.docker.io/library/python&arch=amd64"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			},
			{
				"vulnerability": {"name": "GHSA-6v7p-g79w-8964"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "docker.io/library/python:3.15-slim@sha256:plat1"}],
				"status": "not_affected",
				"impact_statement": "CLI binary is absent"
			},
			{
				"vulnerability": {"name": "CVE-2026-2000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "python:3.15-slim"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-2001"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "ghcr.io/acme/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-2002"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{
					"@id": "pkg:oci/python@sha256:index1",
					"subcomponents": [{"@id": "pkg:golang/stdlib@1.24.6"}]
				}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_in_execute_path"
			},
			{
				"vulnerability": {"name": "CVE-2026-3000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:plat1"}],
				"status": "not_affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-3001"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:plat1"}],
				"status": "not_affected",
				"justification": "not_a_real_justification"
			},
			{
				"vulnerability": {"name": "CVE-2026-4000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:plat1"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_in_execute_path"
			},
			{
				"vulnerability": {"name": "CVE-2026-4000"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:plat1"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-4500"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:plat1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-4500"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:plat1"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-5000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/nginx@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-6000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1?arch=arm64"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-7000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{
					"@id": "pkg:oci/python@sha256:index1",
					"identifiers": {"purl": "pkg:oci/python@sha256:index1?repository_url=ghcr.io/acme/python"}
				}],
				"status": "not_affected",
				"justification": "component_not_present"
			}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Repo: "python", Tag: "3.15-slim", Arch: "amd64", IndexDigest: "sha256:index1", PlatformDigest: "sha256:plat1"}
	got := NotAffected([]Document{doc}, target)
	// Only CVE-2026-119586 (percent-encoded digest + official repo + matching arch)
	// and GHSA-6v7p-g79w-8964 (exact GHSA case preserved + canonical digest ref) apply.
	// Tag-only (2000), third-party repo (2001), subcomponent-scoped (2002),
	// missing justification (3000), invalid justification (3001), superseded (4000),
	// equal-timestamp conflict (4500), wrong repo (5000), wrong arch (6000),
	// and conflicting identifiers (7000) are all rejected.
	want := []string{"CVE-2026-119586", "GHSA-6v7p-g79w-8964"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseRejectsNonOpenVEX(t *testing.T) {
	for _, ctx := range []string{"https://example.org/other", "https://openvex.dev/ns/v0.1.0", ""} {
		if _, err := Parse([]byte(`{"@context":"` + ctx + `"}`)); err == nil {
			t.Errorf("accepted unsupported @context %q", ctx)
		}
	}
}

func TestWithdrawnVEXStatements(t *testing.T) {
	target := Target{
		Repo:           "python",
		Tag:            "3.15-slim",
		Tags:           []string{"3.15.1-slim-trixie", "3.15-slim-trixie", "3.15.1-slim", "3.15-slim"},
		Arch:           "amd64",
		IndexDigest:    "sha256:index1",
		PlatformDigest: "sha256:plat1",
	}
	doc, err := Parse([]byte(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.org/vex/retract",
		"author": "test",
		"timestamp": "2026-12-27T00:00:00Z",
		"version": 1,
		"statements": [
			{
				"vulnerability": {"name": "CVE-2026-101"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-101"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "python:3.15-slim"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-102"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-102"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{
					"@id": "pkg:oci/python@sha256:index1",
					"subcomponents": [{"@id": "pkg:golang/stdlib@1.24.6"}]
				}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-103"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{
					"@id": "https://example.org/products/python-3.15-slim",
					"identifiers": {"purl": "pkg:oci/python@sha256:index1"}
				}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-103"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "https://example.org/products/python-3.15-slim"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-104"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-104"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{
					"@id": "https://example.org/retraction/104",
					"identifiers": {"purl": "pkg:docker/python@3.15-slim"}
				}],
				"status": "under_investigation"
			},
			{
				"vulnerability": {"name": "CVE-2026-105"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-105"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "python:3.15-alpine"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-106"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-106"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "pkg:oci/python?tag=3.15-alpine"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-107"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-107"},
				"timestamp": "2026-12-27T03:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-108", "aliases": ["GHSA-aaaa-bbbb-cccc"]},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "GHSA-aaaa-bbbb-cccc"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "python:3.15-slim"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-109", "aliases": ["GHSA-1111-2222-3333"]},
				"timestamp": "2026-12-27T00:30:00Z",
				"products": [{"@id": "pkg:oci/nginx@sha256:other"}],
				"status": "under_investigation"
			},
			{
				"vulnerability": {"name": "CVE-2026-109"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "GHSA-1111-2222-3333"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "python:3.15-slim-trixie"}],
				"status": "affected"
			},
			{
				"vulnerability": {"name": "CVE-2026-110"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-110"},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "pkg:docker/python@3.15.1-slim-trixie"}],
				"status": "fixed"
			},
			{
				"vulnerability": {"name": "CVE-2026-111"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {
					"@id": "https://nvd.nist.gov/vuln/detail/CVE-2026-111",
					"name": "GHSA-9999-8888-7777"
				},
				"timestamp": "2026-12-27T02:00:00Z",
				"products": [{"@id": "python:3.15-slim"}],
				"status": "affected"
			}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	// Undated retraction in a separate document also cancels fail-safe.
	undated, err := Parse([]byte(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.org/vex/undated",
		"author": "test",
		"statements": [
			{
				"vulnerability": {"name": "CVE-2026-107"},
				"products": [{"@id": "python:3.15-slim"}],
				"status": "affected"
			}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	// Without the undated doc: 101–104 are withdrawn; 105 & 106 (other tags) and 107 (re-asserted later) remain.
	got := NotAffected([]Document{doc}, target)
	want := []string{"CVE-2026-105", "CVE-2026-106", "CVE-2026-107"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("withdrawn check: got %v, want %v", got, want)
	}
	// With the undated retraction: 107 is also cancelled.
	got = NotAffected([]Document{doc, undated}, target)
	want = []string{"CVE-2026-105", "CVE-2026-106"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("undated retraction: got %v, want %v", got, want)
	}
}

func TestCommonOpenVEXProductFormatsAndMatchesAny(t *testing.T) {
	target := Target{Repo: "python", Tag: "3.15-slim", Arch: "amd64", IndexDigest: "sha256:index1", PlatformDigest: "sha256:plat1"}
	doc, err := Parse([]byte(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"@id": "https://example.org/vex/formats",
		"author": "test",
		"timestamp": "2026-12-27T00:00:00Z",
		"version": 1,
		"statements": [
			{
				"vulnerability": {"name": "CVE-2026-201"},
				"products": [{"@id": "pkg:docker/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-202"},
				"products": [{"@id": "pkg:docker/library/python@sha256%3Aplat1?platform=linux/amd64"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-203"},
				"products": [{"@id": "pkg:oci/python@sha256:index1?repository_url=index.docker.io/library"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-204"},
				"products": [{
					"@id": "https://example.org/products/python-3.15-slim",
					"identifiers": {
						"purl": "pkg:oci/python@sha256%3Aindex1?repository_url=docker.io/library",
						"cpe23": "cpe:2.3:a:python:python:3.15:*:*:*:*:*:*:*"
					}
				}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-205"},
				"products": [{
					"@id": "urn:example:product:python-3.15-slim",
					"identifiers": {"purl": "pkg:oci/python@sha256:index1"}
				}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-295"},
				"products": [{"@id": "urn:example:product:python-3.15-slim"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-291"},
				"products": [{"@id": "pkg:docker/acme/python@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-292"},
				"products": [{"@id": "pkg:oci/python@sha256:index1?repository_url=index.docker.io/library/nginx"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-293"},
				"products": [{"@id": "https://example.org/products/python-3.15-slim"}],
				"status": "not_affected",
				"justification": "component_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-294"},
				"products": [{"@id": "pkg:docker/python@3.15-slim"}],
				"status": "not_affected",
				"justification": "component_not_present"
			}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	got := NotAffected([]Document{doc}, target)
	want := []string{"CVE-2026-201", "CVE-2026-202", "CVE-2026-203", "CVE-2026-204", "CVE-2026-205"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("formats: got %v, want %v", got, want)
	}
	if !MatchesAny([]Document{doc}, target) {
		t.Fatal("MatchesAny = false, want true")
	}

	tagOnly, err := Parse([]byte(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"timestamp": "2026-12-27T00:00:00Z",
		"statements": [
			{"vulnerability": {"name": "CVE-2026-300"}, "products": [{"@id": "python:3.15-slim"}], "status": "not_affected", "justification": "component_not_present"},
			{"vulnerability": {"name": "CVE-2026-301"}, "products": [{"@id": "pkg:oci/python@sha256:index1"}], "status": "not_affected"}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if MatchesAny([]Document{tagOnly}, target) {
		t.Fatal("MatchesAny returned true for tag-only / missing-justification statements")
	}
	// MatchSummary distinguishes matching a build from matching a present finding,
	// and must not report matchedFinding via an alias only declared on another statement
	// when NotAffected would not exclude that finding.
	if b, f := MatchSummary([]Document{doc}, target, []string{"CVE-2026-9999"}); !b || f {
		t.Fatalf("MatchSummary(unmatched finding) = (%v, %v), want (true, false)", b, f)
	}
	if b, f := MatchSummary([]Document{doc}, target, []string{"CVE-2026-201"}); !b || !f {
		t.Fatalf("MatchSummary(matched finding) = (%v, %v), want (true, true)", b, f)
	}
	crossAlias, err := Parse([]byte(`{
		"@context": "https://openvex.dev/ns/v0.2.0",
		"timestamp": "2026-12-27T00:00:00Z",
		"statements": [
			{"vulnerability": {"name": "CVE-2026-500", "aliases": ["GHSA-5555-6666-7777"]}, "products": [{"@id": "pkg:oci/nginx@sha256:other"}], "status": "under_investigation"},
			{"vulnerability": {"name": "GHSA-5555-6666-7777"}, "products": [{"@id": "pkg:oci/python@sha256:index1"}], "status": "not_affected", "justification": "component_not_present"}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := NotAffected([]Document{crossAlias}, target); !reflect.DeepEqual(got, []string{"GHSA-5555-6666-7777"}) {
		t.Fatalf("crossAlias NotAffected = %v", got)
	}
	if b, f := MatchSummary([]Document{crossAlias}, target, []string{"CVE-2026-500"}); !b || f {
		t.Fatalf("MatchSummary(cross-statement alias not excluded) = (%v, %v), want (true, false)", b, f)
	}
}
