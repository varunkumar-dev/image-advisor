package advisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/vex"
)

func TestRecheckVEXScope(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	a := advise(reviewData{c})
	req := model.Request{Family: "python", Libc: "glibc"}
	base, err := a.Recommend(ctx, req)
	if err != nil || base.Pick != nil || !strings.HasPrefix(reason(base, "python:3.13-slim"), "known-exploited:") {
		t.Fatalf("fixture: %v %+v", err, base)
	}
	index, _, err := c.Digest(ctx, "python", "3.13-slim")
	if err != nil {
		t.Fatal(err)
	}
	cont, err := c.Contents(ctx, "python", index, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	platform := cont.Platform.Digest
	product := func(pin string) string { return fmt.Sprintf(`{"@id":"pkg:oci/python@%s"}`, pin) }
	exclude := func(p, extra string) string {
		return fmt.Sprintf(`{"vulnerability":{"name":"CVE-2026-1000"},"products":[%s],"status":"not_affected","justification":"vulnerable_code_not_present"%s}`, p, extra)
	}
	retract := func(p string) string {
		return fmt.Sprintf(`{"vulnerability":{"name":"CVE-2026-1000"},"products":[%s],"status":"affected","timestamp":"2026-12-22T00:00:00Z","action_statement":"Update the image."}`, p)
	}
	doc := func(st string) []byte {
		return []byte(fmt.Sprintf(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex/1","timestamp":"2026-12-21T00:00:00Z","author":"test","version":1,"statements":[%s]}`, st))
	}
	pinned := exclude(product(platform), "")
	scopedProduct := fmt.Sprintf(`{"@id":"pkg:oci/python@%s","subcomponents":[{"@id":"pkg:generic/helper@1"}]}`, platform)
	for _, tc := range []struct {
		name, stmts string
		allow       bool
	}{
		{"whole-image-control", pinned, true},
		{"retracted-control", pinned + "," + retract(product(platform)), false},
		{"subcomponent-control", exclude(scopedProduct, ""), false},
		{"subpath", exclude(product(platform+"#usr/local/bin/helper"), ""), false},
		{"other-arch", exclude(product(index+"?Arch=arm64"), ""), false},
		{"ambiguous-arch", exclude(product(index+"?arch=amd64&arch=arm64"), ""), false},
		{"conflicting-hash", exclude(fmt.Sprintf(`{"@id":"pkg:oci/python@%s","hashes":{"sha-256":"%s"}}`, platform, strings.Repeat("b", 64)), ""), false},
		{"retracted-by-hash", pinned + "," + retract(fmt.Sprintf(`{"hashes":{"sha-256":"%s"}}`, strings.TrimPrefix(platform, "sha256:"))), false},
		{"malformed-statement-time", exclude(product(platform), `,"timestamp":"invalid"`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := req
			r.VEXPath = t.TempDir() + "/vex.json"
			if err := os.WriteFile(r.VEXPath, doc(tc.stmts), 0600); err != nil {
				t.Fatal(err)
			}
			res, err := a.Recommend(ctx, r)
			if tc.allow && (err != nil || res.Pick == nil || res.Pick.Image != "python:3.13-slim") {
				t.Fatalf("fixture: valid whole-image VEX did not apply: %v %+v", err, res)
			}
			if !tc.allow && err == nil && res.Pick != nil {
				t.Errorf("%s became eligible despite a fixable KEV, excluded=%v", res.Pick.Image, res.Pick.Vulns.NotAffected)
			}
		})
	}
	t.Run("legacy-cache", func(t *testing.T) {
		// 5a7f154 retained only @id and identifiers on products. After that
		// round trip the subcomponent-control above looks like a whole-image grant.
		var oldProduct struct {
			ID          string            `json:"@id"`
			Identifiers map[string]string `json:"identifiers"`
		}
		if err := json.Unmarshal([]byte(scopedProduct), &oldProduct); err != nil {
			t.Fatal(err)
		}
		oldBytes, err := json.Marshal(oldProduct)
		if err != nil {
			t.Fatal(err)
		}
		var legacy vex.Document
		if err := json.Unmarshal(doc(exclude(string(oldBytes), "")), &legacy); err != nil {
			t.Fatal(err)
		}
		cont.VEX = []vex.Document{legacy}
		b, err := json.Marshal(cont)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Cache.Put("contents/8/python@"+index+"/amd64", time.Now(), b); err != nil {
			t.Fatal(err)
		}
		res, err := a.Recommend(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if res.Pick != nil {
			t.Errorf("legacy v8 contents made %s eligible, excluded=%v", res.Pick.Image, res.Pick.Vulns.NotAffected)
		}
	})
}

func TestRecheckEPSSJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","data":[{"cve":"CVE-2026-1000","epss":"NaN","percentile":"0.5","date":"2026-12-24"}]}`)
	}))
	defer srv.Close()
	c := livetest.New(t).Client(t.TempDir())
	c.EPSSClient = &epss.Client{HTTP: srv.Client(), Base: srv.URL, Cache: c.Cache}
	res, err := advise(c).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", ShadowEPSS: true})
	if err != nil || res.Pick == nil {
		t.Fatalf("fixture: %v %+v", err, res)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Errorf("optional EPSS data broke JSON output: %v", err)
	}
}

type recheckMixedEPSS struct{ withEPSS }

func (m recheckMixedEPSS) Vulns(context.Context, []model.Package) ([]model.Vuln, bool, cache.Info, error) {
	return []model.Vuln{{ID: "CVE-2026-1000"}, {ID: "CVE-2026-2000"}}, true, cache.Info{At: now}, nil
}
func TestRecheckEPSSMixedDates(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	src := recheckMixedEPSS{withEPSS{Client: c, scores: map[string]epss.Score{
		"CVE-2026-1000": {CVE: "CVE-2026-1000", EPSS: 0.9, Date: "2026-12-23"},
		"CVE-2026-2000": {CVE: "CVE-2026-2000", EPSS: 0.01, Date: "2026-12-24"},
	}}}
	res, err := advise(src).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", ShadowEPSS: true})
	if err != nil || res.Pick == nil || res.Pick.Vulns.EPSS == nil {
		t.Fatalf("fixture: %v %+v", err, res)
	}
	s := res.Pick.Vulns.EPSS
	if s.MaxScore == 0.9 && s.Date == "2026-12-24" {
		t.Errorf("summary presents an older peak under the newer date: %+v", s)
	}
}
