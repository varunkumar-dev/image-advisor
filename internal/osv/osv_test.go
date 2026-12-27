package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func server(t *testing.T, h http.HandlerFunc) *Client {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return &Client{HTTP: s.Client(), Base: s.URL, Cache: cache.New(t.TempDir())}
}

// named puts the ID in a record, as OSV does.
func named(id, body string) string { return fmt.Sprintf(`{"id":%q,`, id) + body[1:] }

func TestMatchesFollowsPages(t *testing.T) {
	a, b := model.Package{Ecosystem: "Debian:13", Name: "a", Version: "1"}, model.Package{Ecosystem: "Debian:13", Name: "b", Version: "1"}
	calls := 0
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		var in struct{ Queries []query }
		json.NewDecoder(r.Body).Decode(&in)
		if calls == 1 {
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"X","modified":"1"}]},{"vulns":[{"id":"X","modified":"1"}],"next_page_token":"n"}]}`)
			return
		}
		if len(in.Queries) != 1 || in.Queries[0].PageToken != "n" || in.Queries[0].Package.Name != "b" {
			t.Errorf("second page query = %+v", in.Queries)
		}
		fmt.Fprint(w, `{"results":[{"vulns":[{"id":"Y","modified":"1"}]}]}`)
	})
	got, err := c.matches(context.Background(), []model.Package{a, b})
	want := map[string]match{"X": {Modified: "1", Packages: []int{0, 1}}, "Y": {Modified: "1", Packages: []int{1}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", err, got)
	}
}

func TestFailuresAreNotZeroVulnerabilities(t *testing.T) {
	c := server(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 503) })
	if _, _, _, err := c.Vulns(context.Background(), []model.Package{{Name: "a"}}); err == nil {
		t.Fatal("a failed lookup looked like zero vulnerabilities")
	}
	c = server(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{}`) })
	if _, _, _, err := c.Vulns(context.Background(), []model.Package{{Name: "a"}}); err == nil {
		t.Fatal("a short answer looked like zero vulnerabilities")
	}
}

// A null is not an answer, so it must not be saved as no vulnerabilities.
func TestDamagedMatchesAreNotSaved(t *testing.T) {
	for _, damaged := range []string{`null`, `{"vulns":[null]}`, `{"vulns":[{"modified":"1"}]}`, `{"vulns":[{"id":"GHSA-1"}]}`} {
		row := damaged
		c := server(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/querybatch" {
				fmt.Fprintf(w, `{"results":[%s]}`, row)
				return
			}
			fmt.Fprint(w, named("GHSA-1", `{"affected":[{"package":{"name":"a","ecosystem":"npm"}}]}`))
		})
		pkgs := []model.Package{{Ecosystem: "npm", Name: "a", Version: "1"}}
		if v, _, _, err := c.Vulns(context.Background(), pkgs); err == nil {
			t.Fatalf("%s was read as %v", damaged, v)
		}
		row = `{"vulns":[{"id":"GHSA-1","modified":"1"}]}`
		if v, _, _, err := c.Vulns(context.Background(), pkgs); err != nil || len(v) != 1 {
			t.Fatalf("after %s: %v %v", damaged, v, err)
		}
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
		if id := r.URL.Path[len("/v1/vulns/"):]; recs[id] != "" {
			fmt.Fprint(w, named(id, recs[id]))
			return
		}
		http.NotFound(w, r)
	})
	in := map[string]match{"DEBIAN-CVE-2026-1000": {Packages: []int{0}}, "GHSA-x": {Packages: []int{0}}, "GONE": {Packages: []int{0}}, "ALPINE-CVE-2026-3000": {Packages: []int{0}}}
	got, _, err := c.details(context.Background(), in, []model.Package{p})
	want := []model.Vuln{
		{ID: "CVE-2026-1000", Severity: "CRITICAL"},
		{ID: "CVE-2026-2000", Severity: "MEDIUM", Fixable: true},
		{ID: "CVE-2026-3000", Severity: "UNKNOWN"},
	}
	// The error says that one record could not be read.
	if err == nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("err %v got %+v", err, got)
	}
}

func TestSameCVEFromTwoRecordsCountsOnce(t *testing.T) {
	p := []model.Package{{Ecosystem: "npm", Name: "a", Version: "1"}}
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"GHSA-1","modified":"1"},{"id":"GHSA-2","modified":"1"},{"id":"MAL-1","modified":"1"}]}]}`)
			return
		}
		sev := map[string]string{"/v1/vulns/GHSA-1": "HIGH", "/v1/vulns/GHSA-2": "LOW"}[r.URL.Path]
		fmt.Fprintf(w, `{"id":%q,"aliases":["CVE-2026-1"],"affected":[{"package":{"name":"a","ecosystem":"npm"}}],"database_specific":{"severity":%q}}`, r.URL.Path[len("/v1/vulns/"):], sev)
	})
	got, complete, _, err := c.Vulns(context.Background(), p)
	if err != nil || !complete || !reflect.DeepEqual(got, []model.Vuln{{ID: "CVE-2026-1", Severity: "HIGH"}}) {
		t.Fatalf("%v %v %+v", err, complete, got)
	}
}

func TestReleaseWithoutDataIsAnError(t *testing.T) {
	// OSV keeps a few old advisories for releases it no longer follows.
	for answer, want := range map[string]error{`{"vulns":[{"id":"DEBIAN-CVE-2010-1","modified":"1"}]}`: nil, `{"vulns":[{"id":"DSA-1","modified":"1"}]}`: ErrNoData, `{}`: ErrNoData} {
		c := server(t, func(w http.ResponseWriter, r *http.Request) {
			var in struct{ Queries []query }
			json.NewDecoder(r.Body).Decode(&in)
			if len(in.Queries) != 2 || in.Queries[1] != (query{Package: pkg{"openssl", "Debian:11"}, Version: "0"}) {
				t.Errorf("queries = %+v", in.Queries)
			}
			fmt.Fprintf(w, `{"results":[{},%s]}`, answer)
		})
		got, _, _, err := c.Vulns(context.Background(), []model.Package{{Ecosystem: "Debian:11", Name: "a", Version: "1"}})
		if !errors.Is(err, want) || len(got) != 0 {
			t.Errorf("%s: %v %v", answer, err, got)
		}
	}
}

// The severity can come from a second record. One that does not exist is fine,
// but one that cannot be read must not pass for a mild vulnerability.
func TestUnreadableSeverityIsReported(t *testing.T) {
	for status, complete := range map[int]bool{http.StatusNotFound: true, http.StatusServiceUnavailable: false} {
		calls := 0
		c := server(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/vulns/CVE-2026-1000" {
				calls++
				http.Error(w, "no", status)
				return
			}
			fmt.Fprint(w, `{"id":"DEBIAN-CVE-2026-1000","upstream":["CVE-2026-1000"],"affected":[{"package":{"name":"p","ecosystem":"Debian:13"}}]}`)
		})
		in := map[string]match{"DEBIAN-CVE-2026-1000": {Modified: "1", Packages: []int{0}}}
		for range 2 {
			if _, _, err := c.details(context.Background(), in, []model.Package{{Ecosystem: "Debian:13", Name: "p"}}); (err == nil) != complete {
				t.Errorf("%d: %v", status, err)
			}
		}
		// That there is no such record is saved, so it also holds offline.
		if complete && calls != 1 {
			t.Errorf("%d: asked %d times", status, calls)
		}
	}
}

// An answer that is not the record that was asked for says nothing about the
// vulnerability, so it must not make it look mild or withdrawn, or be saved.
func TestWrongRecordIsNotUsed(t *testing.T) {
	const good = `{"id":"DEBIAN-CVE-2026-1000","affected":[{"package":{"name":"p","ecosystem":"Debian:13"}}],"database_specific":{"severity":"HIGH"}}`
	for _, bad := range []string{`{}`, `{"id":"DEBIAN-CVE-2026-1000"}`, `{"id":"DEBIAN-CVE-2026-9","withdrawn":"2026-01-02T00:00:00Z"}`} {
		body := bad
		c := server(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
		in := map[string]match{"DEBIAN-CVE-2026-1000": {Modified: "1", Packages: []int{0}}}
		ask := func() ([]model.Vuln, error) {
			got, _, err := c.details(context.Background(), in, []model.Package{{Ecosystem: "Debian:13", Name: "p"}})
			return got, err
		}
		if got, err := ask(); err == nil || len(got) != 1 {
			t.Errorf("%s: %v %+v", bad, err, got)
		}
		body = good
		if got, err := ask(); err != nil || len(got) != 1 || got[0].Severity != "HIGH" {
			t.Errorf("after %s: %v %+v", bad, err, got)
		}
	}
}

// OSV can match a package that the record it gives does not name. That is not the
// same as a vulnerability with no fix.
func TestRecordHasToNameThePackage(t *testing.T) {
	record := func(ecosystem, name string) string {
		return fmt.Sprintf(`{"id":"GHSA-1","affected":[{"package":{"name":%q,"ecosystem":%q},"ranges":[{"events":[{"introduced":"0"},{"fixed":"9"}]}]}]}`, name, ecosystem)
	}
	for _, c := range []struct {
		name, ecosystem, pkg string
		first, second        string
		ok                   bool
	}{
		{"same", "npm", "a", record("npm", "a"), "", true},
		{"other name", "npm", "a", record("npm", "b"), record("npm", "b"), false},
		{"other ecosystem", "npm", "a", record("PyPI", "a"), record("PyPI", "a"), false},
		{"right the second time", "npm", "a", record("npm", "b"), record("npm", "a"), true},
		{"another spelling", "PyPI", "Ruamel_yaml", record("PyPI", "ruamel.yaml"), "", true},
	} {
		calls := 0
		s := server(t, func(w http.ResponseWriter, _ *http.Request) {
			if calls++; calls == 1 {
				fmt.Fprint(w, c.first)
			} else {
				fmt.Fprint(w, c.second)
			}
		})
		got, _, err := s.details(context.Background(), map[string]match{"GHSA-1": {Modified: "1", Packages: []int{0}}}, []model.Package{{Ecosystem: c.ecosystem, Name: c.pkg, Version: "1"}})
		if (err == nil) != c.ok || len(got) != 1 || got[0].Fixable != c.ok {
			t.Errorf("%s: %v %+v", c.name, err, got)
		}
	}
}

func TestFixInOnePackageOnly(t *testing.T) {
	recs := map[string]string{
		// One record for two packages, and another record of the same CVE for one of them.
		"GHSA-1": `{"aliases":["CVE-2026-1"],"database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"a","ecosystem":"npm"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2"}]}]},{"package":{"name":"b","ecosystem":"npm"}}]}`,
		"GHSA-2": `{"aliases":["CVE-2026-1"],"database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"name":"b","ecosystem":"npm"}}]}`,
		// The paid updates are for the same package as the free ones.
		"UBUNTU-CVE-2026-2000": `{"severity":[{"type":"Ubuntu","score":"high"}],"affected":[{"package":{"name":"p","ecosystem":"Ubuntu:22.04:LTS"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2"}]}]},{"package":{"name":"p","ecosystem":"Ubuntu:Pro:22.04:LTS"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3"}]}]}]}`,
	}
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[len("/v1/vulns/"):]
		fmt.Fprint(w, named(id, recs[id]))
	})
	in := map[string]match{"GHSA-1": {Packages: []int{0, 1}}, "GHSA-2": {Packages: []int{1}}, "UBUNTU-CVE-2026-2000": {Packages: []int{2, 3}}}
	got, _, err := c.details(context.Background(), in, []model.Package{{Ecosystem: "npm", Name: "a", Version: "1"}, {Ecosystem: "npm", Name: "b", Version: "1"},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "p", Version: "1"}, {Ecosystem: "Ubuntu:Pro:22.04:LTS", Name: "p", Version: "1"}})
	want := []model.Vuln{{ID: "CVE-2026-1", Severity: "HIGH", Fixable: true}, {ID: "CVE-2026-1", Severity: "CRITICAL"}, {ID: "CVE-2026-2000", Severity: "HIGH", Fixable: true}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
	}
}

func TestFixBelongsToTheInstalledVersion(t *testing.T) {
	const back = `{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"},{"introduced":"2.0.0"}]}`
	for _, c := range []struct {
		name, ecosystem, version, ranges string
		want                             bool
	}{
		{"before the first fix", "npm", "1.0.0", back, true},
		{"came back", "npm", "2.1.0", back, false},
		{"numbers, not letters", "npm", "1.0.10", `{"events":[{"introduced":"0"},{"fixed":"1.0.9"},{"introduced":"1.0.10"},{"fixed":"1.0.11"},{"introduced":"3.0.0"}]}`, true},
		{"events in any order", "npm", "2.1.0", `{"events":[{"introduced":"2.0.0"},{"fixed":"1.1.0"},{"introduced":"0"}]}`, false},
		{"another branch has none", "npm", "2.1.0", `{"events":[{"introduced":"0"},{"fixed":"1.1.0"}]},{"events":[{"introduced":"2.0.0"},{"last_affected":"2.1.0"}]}`, false},
		{"another branch is not ours", "npm", "1.0.0", `{"events":[{"introduced":"0"},{"fixed":"1.1.0"}]},{"events":[{"introduced":"2.0.0"},{"last_affected":"2.1.0"}]}`, true},
		{"past the last affected one", "npm", "3.0.0", `{"events":[{"introduced":"0"},{"last_affected":"2.0.0"}]},{"events":[{"introduced":"2.5.0"},{"fixed":"3.1.0"}]}`, true},
		{"overlapping, one without", "npm", "1.0.0", `{"events":[{"introduced":"0"},{"fixed":"1.1.0"}]},{"events":[{"introduced":"0.5.0"}]}`, false},
		{"commits are not versions", "PyPI", "1.0", `{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc"}]},{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}`, false},
		{"Debian order", "Debian:13", "1.0~rc1-1", `{"events":[{"introduced":"0"},{"fixed":"1.0-1"},{"introduced":"1.0-2"}]}`, true},
		{"Alpine order", "Alpine:v3.25", "1.2.3-r10", `{"events":[{"introduced":"0"},{"fixed":"1.2.3-r9"},{"introduced":"1.2.3-r10"}]}`, false},
		{"order unknown", "Elsewhere", "2.1.0", back, true},
		{"newer than every fix", "npm", "2.1.0", `{"events":[{"introduced":"0"},{"fixed":"1.1.0"}]}`, false},
		{"between two fixes", "npm", "2.1.0", `{"events":[{"introduced":"0"},{"fixed":"1.1.0"}]},{"events":[{"introduced":"3.0.0"},{"fixed":"3.1.0"}]}`, true},
		{"never fixed", "npm", "1.0.0", `{"events":[{"introduced":"0"}]}`, false},
	} {
		var r record
		body := fmt.Sprintf(`{"affected":[{"package":{"name":"p","ecosystem":%q},"ranges":[%s]}]}`, c.ecosystem, c.ranges)
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatal(err)
		}
		if got := hasFix(r, model.Package{Name: "p", Ecosystem: c.ecosystem, Version: c.version}); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// The severity record is saved for a day. An older one may only be used when it
// cannot be read again, and then its age has to be known.
func TestAgeOfSeverityIsReported(t *testing.T) {
	var down atomic.Bool
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"GHSA-1","modified":"1"}]}]}`)
		case r.URL.Path == "/v1/vulns/GHSA-1":
			fmt.Fprint(w, `{"id":"GHSA-1","aliases":["CVE-2026-1"],"affected":[{"package":{"name":"p","ecosystem":"npm"}}]}`)
		case down.Load():
			http.Error(w, "no", http.StatusServiceUnavailable)
		default:
			fmt.Fprint(w, `{"id":"CVE-2026-1","database_specific":{"severity":"HIGH"}}`)
		}
	})
	dir := t.TempDir()
	c.Cache = cache.New(dir)
	ask := func() cache.Info {
		t.Helper()
		found, complete, info, err := c.Vulns(context.Background(), []model.Package{{Ecosystem: "npm", Name: "p", Version: "1"}})
		if err != nil || !complete || len(found) != 1 || found[0].Severity != "HIGH" {
			t.Fatalf("%v %v %+v", err, complete, found)
		}
		return info
	}
	if i := ask(); i.Stale || time.Since(i.At) > time.Minute {
		t.Fatalf("new: %+v", i)
	}
	old := time.Now().Add(-9 * 24 * time.Hour)
	files, _ := filepath.Glob(filepath.Join(dir, "*", "*", "*"))
	aged := 0
	for _, f := range files {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), "HIGH") {
			aged++
			if err := os.Chtimes(f, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	if aged != 1 {
		t.Fatalf("aged %d files", aged)
	}
	down.Store(true)
	if i := ask(); !i.Stale || time.Since(i.At) < 8*24*time.Hour {
		t.Fatalf("old: %+v", i)
	}
	down.Store(false)
	if i := ask(); i.Stale || time.Since(i.At) > time.Minute {
		t.Fatalf("read again: %+v", i)
	}
}

func TestRecordKinds(t *testing.T) {
	recs := map[string]string{
		"ALSA-1":               `{"upstream":["CVE-2026-1000","CVE-2026-2000"],"affected":[{"package":{"name":"p","ecosystem":"E"},"ranges":[{"events":[{"fixed":"2"}]}]}]}`,
		"CVE-2026-1000":        `{"severity":[{"score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`,
		"ALBA-1":               `{"summary":"bug fix","affected":[{"package":{"name":"p","ecosystem":"E"}}]}`,
		"UBUNTU-CVE-2026-3000": `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},{"type":"Ubuntu","score":"medium"}],"affected":[{"package":{"name":"p","ecosystem":"Ubuntu:Pro:E"},"ranges":[{"events":[{"fixed":"2"}]}]}]}`,
		"DEBIAN-CVE-2026-4000": `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"name":"p","ecosystem":"E"},"ecosystem_specific":{"urgency":"unimportant"}}]}`,
		"DEBIAN-CVE-2026-5000": `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"name":"p","ecosystem":"E"},"ecosystem_specific":{"urgency":"not yet assigned"}}]}`,
	}
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if id := r.URL.Path[len("/v1/vulns/"):]; recs[id] != "" {
			fmt.Fprint(w, named(id, recs[id]))
			return
		}
		http.NotFound(w, r)
	})
	in := map[string]match{"ALSA-1": {Packages: []int{0}}, "ALBA-1": {Packages: []int{0}}, "UBUNTU-CVE-2026-3000": {Packages: []int{1}}, "DEBIAN-CVE-2026-4000": {Packages: []int{0}}, "DEBIAN-CVE-2026-5000": {Packages: []int{0}}}
	got, _, err := c.details(context.Background(), in, []model.Package{{Ecosystem: "E", Name: "p"}, {Ecosystem: "Ubuntu:Pro:E", Name: "p"}})
	want := []model.Vuln{
		{ID: "CVE-2026-1000", Severity: "CRITICAL", Fixable: true}, // one advisory, two vulnerabilities
		{ID: "CVE-2026-2000", Severity: "UNKNOWN", Fixable: true},
		{ID: "CVE-2026-3000", Severity: "MEDIUM"}, // Ubuntu's rating; the fix is for paying users
		{ID: "CVE-2026-4000", Severity: "LOW"},    // Debian calls it unimportant
		{ID: "CVE-2026-5000", Severity: "CRITICAL"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
	}
}

func TestUbuntuNotices(t *testing.T) {
	affected := func(release, cves string) string {
		return fmt.Sprintf(`{"package":{"name":"perl","ecosystem":"Ubuntu:%s"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2"}]}],"database_specific":{"cves_map":{"cves":[%s]}}}`, release, cves)
	}
	critical := `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`
	cve := func(id string) string {
		return fmt.Sprintf(`{"id":%q,"severity":[%s,{"type":"Ubuntu","score":"medium"}]}`, id, critical)
	}
	recs := map[string]string{
		// CVE-2026-2000 is only in the other release.
		"USN-1-1":              `{"upstream":["CVE-2026-1000","CVE-2026-2000","UBUNTU-CVE-2026-1000"],"affected":[` + affected("22.04:LTS", cve("CVE-2026-1000")+","+cve("CVE-2026-2000")) + "," + affected("26.04:LTS", cve("CVE-2026-1000")) + `]}`,
		"UBUNTU-CVE-2026-1000": `{"severity":[` + critical + `,{"type":"Ubuntu","score":"medium"}],"affected":[` + affected("26.04:LTS", "") + `]}`,
		// None of its CVEs are in this release.
		"USN-2-1": `{"upstream":["CVE-2026-3000"],"affected":[` + affected("22.04:LTS", cve("CVE-2026-3000")) + "," + affected("26.04:LTS", "") + `]}`,
		// Without lists per release, every CVE counts.
		"USN-3-1": `{"upstream":["CVE-2026-4000"],"affected":[` + affected("26.04:LTS", "") + `]}`,
		// A repair of an earlier update.
		"USN-1-2": `{"affected":[` + affected("26.04:LTS", "") + `]}`,
		// The severity in general, which must not replace Ubuntu's.
		"CVE-2026-1000": `{"severity":[` + critical + `]}`,
		"CVE-2026-4000": `{"summary":"no severity"}`,
	}
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if id := r.URL.Path[len("/v1/vulns/"):]; recs[id] != "" {
			fmt.Fprint(w, named(id, recs[id]))
			return
		}
		http.NotFound(w, r)
	})
	in := map[string]match{}
	for id := range recs {
		if !strings.HasPrefix(id, "CVE-") {
			in[id] = match{Packages: []int{0}}
		}
	}
	got, _, err := c.details(context.Background(), in, []model.Package{{Ecosystem: "Ubuntu:26.04:LTS", Name: "perl", Version: "1"}})
	want := []model.Vuln{{ID: "CVE-2026-1000", Severity: "MEDIUM", Fixable: true}, {ID: "CVE-2026-4000", Severity: "UNKNOWN", Fixable: true}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
	}
}

func TestDebianHighUrgencyUsesCVSSCritical(t *testing.T) {
	crit := `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`
	high := `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}`
	med := `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}`
	deb := func(urgency, sev string) string {
		if sev != "" {
			sev = `"severity":[` + sev + `],`
		}
		return fmt.Sprintf(`{%s"affected":[{"package":{"name":"p","ecosystem":"Debian:13"},"ecosystem_specific":{"urgency":%q}}]}`, sev, urgency)
	}
	recs := map[string]string{
		"DEBIAN-CVE-2026-1001": deb("high", crit),   // Debian ceiling + local CVSS >= 9 -> CRITICAL
		"DEBIAN-CVE-2026-1002": deb("high", high),   // Debian ceiling + local CVSS 7.5 -> HIGH
		"DEBIAN-CVE-2026-1003": deb("high", ""),     // no local CVSS, upstream >= 9 -> CRITICAL
		"CVE-2026-1003":        `{"severity":[` + crit + `]}`,
		"DEBIAN-CVE-2026-1004": deb("high", ""),     // no local CVSS, upstream medium -> keep Debian HIGH
		"CVE-2026-1004":        `{"severity":[` + med + `]}`,
		"DEBIAN-CVE-2026-1005": deb("medium", crit), // Debian explicit downgrade -> stay MEDIUM
		"UBUNTU-CVE-2026-1006": `{"severity":[` + crit + `,{"type":"Ubuntu","score":"high"}],"affected":[{"package":{"name":"p","ecosystem":"Ubuntu:24.04:LTS"}}]}`,
	}
	c := server(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[len("/v1/vulns/"):]
		if body := recs[id]; body != "" {
			fmt.Fprint(w, named(id, body))
			return
		}
		http.NotFound(w, r)
	})
	in := map[string]match{
		"DEBIAN-CVE-2026-1001": {Packages: []int{0}},
		"DEBIAN-CVE-2026-1002": {Packages: []int{0}},
		"DEBIAN-CVE-2026-1003": {Packages: []int{0}},
		"DEBIAN-CVE-2026-1004": {Packages: []int{0}},
		"DEBIAN-CVE-2026-1005": {Packages: []int{0}},
		"UBUNTU-CVE-2026-1006": {Packages: []int{1}},
	}
	pkgs := []model.Package{{Ecosystem: "Debian:13", Name: "p", Version: "1"}, {Ecosystem: "Ubuntu:24.04:LTS", Name: "p", Version: "1"}}
	got, _, err := c.details(context.Background(), in, pkgs)
	want := []model.Vuln{
		{ID: "CVE-2026-1001", Severity: "CRITICAL"},
		{ID: "CVE-2026-1002", Severity: "HIGH"},
		{ID: "CVE-2026-1003", Severity: "CRITICAL"},
		{ID: "CVE-2026-1004", Severity: "HIGH"},
		{ID: "CVE-2026-1005", Severity: "MEDIUM"},
		{ID: "CVE-2026-1006", Severity: "HIGH"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
	}
}
