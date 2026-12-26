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
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	start := time.Now()
	if _, err := h.Do(r); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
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
