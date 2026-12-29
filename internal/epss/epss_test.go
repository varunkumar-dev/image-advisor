package epss

import (
	"context"
	"errors"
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

func TestScoresOfflineSubsetAndIncrementalFetch(t *testing.T) {
	var calls atomic.Int32
	var lastBatch atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		cves := strings.Split(r.URL.Query().Get("cve"), ",")
		lastBatch.Store(int32(len(cves)))
		var rows []string
		for _, id := range cves {
			rows = append(rows, fmt.Sprintf(`{"cve":%q,"epss":"0.05","percentile":"0.70","date":"2026-12-27"}`, id))
		}
		fmt.Fprintf(w, `{"status":"OK","status-code":200,"data":[%s]}`, strings.Join(rows, ","))
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), Base: srv.URL, Cache: cache.New(t.TempDir())}
	all := make([]string, 250)
	for i := range all {
		all[i] = fmt.Sprintf("CVE-2026-%04d", 1000+i)
	}
	got, _, err := c.Scores(context.Background(), all)
	if err != nil || len(got) != 250 || calls.Load() != 3 {
		t.Fatalf("initial fetch: len=%d calls=%d err=%v", len(got), calls.Load(), err)
	}

	// Offline lookup for a strict subset (249 of 250) must reuse cached scores with zero HTTP calls.
	subset := all[1:]
	off, _, err := c.Scores(cache.Offline(context.Background()), subset)
	if err != nil || len(off) != 249 || calls.Load() != 3 {
		t.Fatalf("offline subset: len=%d calls=%d err=%v", len(off), calls.Load(), err)
	}

	// Online lookup adding 1 new CVE must only fetch the 1 missing CVE.
	plusOne := append(append([]string(nil), subset...), "CVE-2026-9998")
	inc, _, err := c.Scores(context.Background(), plusOne)
	if err != nil || len(inc) != 250 || calls.Load() != 4 || lastBatch.Load() != 1 {
		t.Fatalf("incremental fetch: len=%d calls=%d lastBatch=%d err=%v", len(inc), calls.Load(), lastBatch.Load(), err)
	}

	// Offline lookup adding 1 unseen CVE must still return the 250 saved scores
	// alongside a *PartialError naming the missing CVE.
	withUnseen := append(append([]string(nil), all...), "CVE-2026-9997")
	partOff, _, err := c.Scores(cache.Offline(context.Background()), withUnseen)
	var partial *PartialError
	if !errors.As(err, &partial) || partial.Missing != 1 || len(partOff) != 250 {
		t.Fatalf("offline partial: len=%d partial=%+v err=%v", len(partOff), partial, err)
	}

	// Online lookup with FIRST unreachable and 1 unseen CVE must still return the
	// 250 saved scores alongside a *PartialError.
	srv.Close()
	partDown, _, err := c.Scores(context.Background(), withUnseen)
	partial = nil
	if !errors.As(err, &partial) || partial.Missing != 1 || len(partDown) != 250 {
		t.Fatalf("online down partial: len=%d partial=%+v err=%v", len(partDown), partial, err)
	}
}
