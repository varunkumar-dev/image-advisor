package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func server(t *testing.T, h http.HandlerFunc) *Client {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return &Client{HTTP: s.Client(), Base: s.URL}
}

func TestIDsFollowsPages(t *testing.T) {
	a, b := model.Package{Ecosystem: "Debian:13", Name: "a", Version: "1"}, model.Package{Ecosystem: "Debian:13", Name: "b", Version: "1"}
	calls := 0
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		var in struct{ Queries []query }
		json.NewDecoder(r.Body).Decode(&in)
		if calls == 1 {
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"X"}]},{"vulns":[{"id":"X"}],"next_page_token":"n"}]}`)
			return
		}
		if len(in.Queries) != 1 || in.Queries[0].PageToken != "n" || in.Queries[0].Package.Name != "b" {
			t.Errorf("second page query = %+v", in.Queries)
		}
		fmt.Fprint(w, `{"results":[{"vulns":[{"id":"Y"}]}]}`)
	})
	got, err := c.IDs(context.Background(), []model.Package{a, b})
	want := map[string][]model.Package{"X": {a, b}, "Y": {b}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", err, got)
	}
}

func TestIDsReportsErrors(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 503) })
	if _, err := c.IDs(context.Background(), []model.Package{{Name: "a"}}); err == nil {
		t.Fatal("a failed lookup looked like zero vulnerabilities")
	}
	c = server(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{}`) })
	if _, err := c.IDs(context.Background(), []model.Package{{Name: "a"}}); err == nil {
		t.Fatal("a short answer looked like zero vulnerabilities")
	}
}

func TestVulns(t *testing.T) {
	p := model.Package{Ecosystem: "Debian:13", Name: "pam", Version: "1"}
	recs := map[string]string{
		"DEBIAN-CVE-2026-1000": `{"upstream":["CVE-2026-1000"],"affected":[{"package":{"name":"pam","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"9"}]}]},{"package":{"name":"pam","ecosystem":"Debian:13"},"ranges":[{"events":[{"introduced":"0"}]}]}]}`,
		"CVE-2026-1000":        `{"severity":[{"score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`,
		"GHSA-x":               `{"aliases":["CVE-2026-2000"],"database_specific":{"severity":"MODERATE"},"affected":[{"package":{"name":"pam","ecosystem":"Debian:13"},"ranges":[{"events":[{"fixed":"9"}]}]}]}`,
		"GONE":                 `{"withdrawn":"2026-01-01T00:00:00Z"}`,
	}
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if b, ok := recs[r.URL.Path[len("/v1/vulns/"):]]; ok {
			fmt.Fprint(w, b)
			return
		}
		http.NotFound(w, r)
	})
	in := map[string][]model.Package{"DEBIAN-CVE-2026-1000": {p}, "GHSA-x": {p}, "GONE": {p}, "ALPINE-CVE-2026-3000": {p}}
	got, err := c.Vulns(context.Background(), in)
	want := map[string]model.Vuln{
		"DEBIAN-CVE-2026-1000": {ID: "CVE-2026-1000", Severity: "CRITICAL"},
		"GHSA-x":               {ID: "CVE-2026-2000", Severity: "MEDIUM", Fixable: true},
		"ALPINE-CVE-2026-3000": {ID: "CVE-2026-3000", Severity: "UNKNOWN"},
	}
	if err == nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("err %v got %+v", err, got)
	}
}
