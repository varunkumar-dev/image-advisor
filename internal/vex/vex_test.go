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
