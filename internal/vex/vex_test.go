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
				"products": [{"@id": "pkg:oci/python@sha256:index1?repository_url=index.docker.io/library/python"}],
				"status": "not_affected",
				"justification": "vulnerable_code_not_present"
			},
			{
				"vulnerability": {"name": "CVE-2026-2000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "python:3.15-slim"}],
				"status": "not_affected",
				"impact_statement": "CLI binary is absent"
			},
			{
				"vulnerability": {"name": "CVE-2026-3000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "python:3.15-slim"}],
				"status": "not_affected"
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
				"vulnerability": {"name": "CVE-2026-5000"},
				"timestamp": "2026-12-27T01:00:00Z",
				"products": [{"@id": "pkg:oci/nginx@sha256:index1"}],
				"status": "not_affected",
				"justification": "component_not_present"
			}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	target := Target{Repo: "python", Tag: "3.15-slim", IndexDigest: "sha256:index1", PlatformDigest: "sha256:plat1"}
	got := NotAffected([]Document{doc}, target)
	// CVE-2026-119586 (index digest match) and CVE-2026-2000 (tag match with impact statement) apply.
	// CVE-2026-3000 lacks justification/impact_statement; CVE-2026-4000 was superseded by a newer "affected";
	// CVE-2026-5000 is for nginx, not python.
	want := []string{"CVE-2026-119586", "CVE-2026-2000"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseRejectsNonOpenVEX(t *testing.T) {
	if _, err := Parse([]byte(`{"@context":"https://example.org/other"}`)); err == nil {
		t.Fatal("accepted non-OpenVEX document")
	}
}
