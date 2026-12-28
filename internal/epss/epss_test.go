package epss

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
)

func TestScoresBatchesDeduplicatesAndCaches(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cves := strings.Split(r.URL.Query().Get("cve"), ",")
		if len(cves) > batchSize {
			t.Errorf("batch too large: %d", len(cves))
		}
		var rows []string
		for _, id := range cves {
			if id == "CVE-2026-9999" {
				continue // unscored CVE
			}
			rows = append(rows, fmt.Sprintf(`{"cve":%q,"epss":"0.12345","percentile":"0.85","date":"2026-12-27"}`, id))
		}
		fmt.Fprintf(w, `{"status":"OK","status-code":200,"data":[%s]}`, strings.Join(rows, ","))
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), Base: srv.URL, Cache: cache.New(t.TempDir())}
	ids := []string{"GHSA-xxxx-yyyy", "TEMP-0000000-1", "CVE-2026-9999", "cve-2026-1001", "CVE-2026-1001"}
	for i := 1002; i <= 1120; i++ {
		ids = append(ids, fmt.Sprintf("CVE-2026-%d", i))
	}
	got, _, err := c.Scores(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	if len(got) != 120 {
		t.Fatalf("scored = %d, want 120", len(got))
	}
	if s := got["CVE-2026-1001"]; s.EPSS != 0.12345 || s.Percentile != 0.85 || s.Date != "2026-12-27" {
		t.Fatalf("score = %+v", s)
	}
	if _, ok := got["CVE-2026-9999"]; ok {
		t.Fatal("unscored CVE unexpectedly present")
	}
	// Second call is served from cache.
	if _, _, err := c.Scores(context.Background(), ids); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("cache miss: calls = %d", calls.Load())
	}
}

func TestScoresRejectsInvalidResponses(t *testing.T) {
	for _, body := range []string{
		`{"status":"ERROR","data":[]}`,
		`{"status":"OK","data":[{"cve":"CVE-2026-1000","epss":"1.5","percentile":"0.5","date":"2026-12-27"}]}`,
		`{"status":"OK","data":[{"cve":"CVE-2026-1000","epss":"bad","percentile":"0.5","date":"2026-12-27"}]}`,
		`not-json`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, body)
		}))
		c := &Client{HTTP: srv.Client(), Base: srv.URL, Cache: cache.New(t.TempDir())}
		if _, _, err := c.Scores(context.Background(), []string{"CVE-2026-1000"}); err == nil {
			t.Errorf("accepted bad response %s", body)
		}
		srv.Close()
	}
}

func TestScoresEmptyOrNonCVE(t *testing.T) {
	c := &Client{HTTP: http.DefaultClient, Base: "http://127.0.0.1:1", Cache: cache.New(t.TempDir())}
	got, _, err := c.Scores(context.Background(), []string{"GHSA-1", "TEMP-1"})
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}
