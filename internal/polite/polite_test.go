package polite

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func serve(t *testing.T, h http.HandlerFunc) (*http.Client, string) {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return &http.Client{Transport: &Transport{Base: http.DefaultTransport, Pause: time.Millisecond}}, s.URL
}

func TestBusyServiceIsAskedAgain(t *testing.T) {
	for _, c := range []struct {
		status, failures, want int
		calls                  int32
	}{{503, 2, 200, 3}, {429, 1, 200, 2}, {500, 9, 500, 3}, {404, 9, 404, 1}} {
		var calls atomic.Int32
		h, url := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if b, _ := io.ReadAll(r.Body); string(b) != "question" {
				t.Errorf("try %d sent %q", calls.Load()+1, b)
			}
			if int(calls.Add(1)) <= c.failures {
				w.WriteHeader(c.status)
			}
		})
		resp, err := h.Post(url, "text/plain", strings.NewReader("question"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want || calls.Load() != c.calls {
			t.Errorf("%d: got %d after %d calls", c.status, resp.StatusCode, calls.Load())
		}
	}
}

func TestPauseEndsWithTheRequest(t *testing.T) {
	h, url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "4")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	start := time.Now()
	if _, err := h.Do(r); !errors.Is(err, context.Canceled) || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestLimitPerHost(t *testing.T) {
	var now, most atomic.Int32
	h, url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n := now.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(5 * time.Millisecond)
		now.Add(-1)
	})
	var wg sync.WaitGroup
	for range 3 * perHost {
		wg.Go(func() {
			resp, err := h.Get(url)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		})
	}
	wg.Wait()
	if most.Load() > perHost {
		t.Fatalf("%d at a time", most.Load())
	}
}

func TestLongWaitIsNotCutShort(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	for header, want := range map[string]time.Duration{"60": time.Minute, "Sat, 26 Dec 2026 00:01:00 GMT": time.Minute, "": 0, "soon": 0} {
		if got := retryAfter(header, now); got != want {
			t.Errorf("%q: %v", header, got)
		}
	}
	for _, header := range []string{"60", time.Now().Add(time.Minute).UTC().Format(http.TimeFormat)} {
		var calls atomic.Int32
		h, url := serve(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", header)
			w.WriteHeader(http.StatusTooManyRequests)
		})
		resp, err := h.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests || calls.Load() != 1 {
			t.Errorf("%s: %d after %d calls", header, resp.StatusCode, calls.Load())
		}
	}
}
