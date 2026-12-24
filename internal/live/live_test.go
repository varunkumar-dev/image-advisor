package live

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
)

func client(t *testing.T, h http.HandlerFunc) *Client {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return &Client{HTTP: s.Client(), OSV: &osv.Client{HTTP: s.Client(), Base: s.URL}, KEVURL: s.URL + "/kev"}
}

func TestNewVulnsFetchesOnlyUnknownIDs(t *testing.T) {
	var fetched []string
	c := client(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"OLD"},{"id":"DEBIAN-CVE-2026-1111"},{"id":"GHSA-new"}]}]}`)
			return
		}
		fetched = append(fetched, r.URL.Path)
		fmt.Fprint(w, `{"aliases":["CVE-2026-2222"],"database_specific":{"severity":"HIGH"}}`)
	})
	p := model.Platform{Packages: []model.Package{{Name: "a"}}, OSVIDs: []string{"OLD"}, Vulns: []model.Vuln{{ID: "CVE-2026-1111"}}}
	got, err := c.NewVulns(context.Background(), p)
	if err != nil || !reflect.DeepEqual(got, []model.Vuln{{ID: "CVE-2026-2222", Severity: "HIGH"}}) {
		t.Fatalf("%v %+v", err, got)
	}
	if !reflect.DeepEqual(fetched, []string{"/v1/vulns/GHSA-new"}) {
		t.Fatalf("fetched %v", fetched)
	}
}

func TestKEV(t *testing.T) {
	body := `{"vulnerabilities":[{"cveID":"CVE-1"},{"cveID":"CVE-2"}]}`
	c := client(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) })
	if got, err := c.KEV(context.Background()); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", err, got)
	}
	for _, body = range []string{`{}`, `<html>`} {
		if _, err := c.KEV(context.Background()); err == nil {
			t.Fatalf("%q looked like an empty list", body)
		}
	}
}
