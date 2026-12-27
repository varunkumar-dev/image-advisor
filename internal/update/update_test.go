package update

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

func TestNotice(t *testing.T) {
	const ok = http.StatusOK
	for name, c := range map[string]struct {
		running, body string
		status        int
		notice        bool
		calls         int32 // for two requests; an answer is saved, a failure is not
	}{
		"newer":               {"0.9.0", `{"tag_name":"v0.10.0"}`, ok, true, 1},
		"same":                {"0.10.0", `{"tag_name":"v0.10.0"}`, ok, false, 1},
		"older":               {"0.11.0", `{"tag_name":"v0.10.0"}`, ok, false, 1},
		"no public release":   {"0.9.0", `{"message":"Not Found"}`, http.StatusNotFound, false, 2},
		"too many requests":   {"0.9.0", `{"tag_name":"v0.10.0"}`, http.StatusForbidden, false, 2},
		"damaged":             {"0.9.0", `{"tag_`, ok, false, 2},
		"text in the version": {"0.9.0", `{"tag_name":"v0.10.0 run this"}`, ok, false, 2},
		"development build":   {"dev", `{"tag_name":"v0.10.0"}`, ok, false, 0},
		"build from a commit": {"0.1.1-0.20261227021500-51a23b4c0d9e", `{"tag_name":"v0.10.0"}`, ok, false, 0},
		"build with changes":  {"0.1.0+dirty", `{"tag_name":"v0.10.0"}`, ok, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(c.status)
				fmt.Fprint(w, c.body)
			}))
			defer s.Close()
			u := &Checker{HTTP: s.Client(), Cache: cache.New(t.TempDir()), URL: s.URL, Version: c.running}
			for range 2 {
				got := u.Notice(context.Background())
				if (got != "") != c.notice || c.notice && !strings.HasPrefix(got, "image-advisor 0.10.0 is available. This is 0.9.0.") {
					t.Errorf("notice %q", got)
				}
			}
			if calls.Load() != c.calls {
				t.Errorf("%d requests, want %d", calls.Load(), c.calls)
			}
		})
	}
}

func TestOfflineAsksNobody(t *testing.T) {
	u := &Checker{HTTP: &http.Client{Transport: unreachable{t}}, Cache: cache.New(t.TempDir()), URL: LatestURL, Version: "0.1.0"}
	if got := u.Notice(cache.Offline(context.Background())); got != "" {
		t.Errorf("notice %q", got)
	}
}

type unreachable struct{ t *testing.T }

func (u unreachable) RoundTrip(r *http.Request) (*http.Response, error) {
	u.t.Errorf("asked %s", r.URL)
	return nil, http.ErrHandlerTimeout
}
