// Package polite makes HTTP requests that go easy on public services: only so
// many at a time, and with pauses when one is busy.
package polite

import (
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	tries    = 3
	perHost  = 40 // for the whole program, including lookups nobody waits for any more
	maxPause = 5 * time.Second
)

// Transport limits and repeats the requests that it passes on to Base.
type Transport struct {
	Base  http.RoundTripper
	Pause time.Duration // before the second try; it doubles after that

	mu    sync.Mutex
	hosts map[string]chan struct{}
}

func (t *Transport) slots(host string) chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hosts == nil {
		t.hosts = map[string]chan struct{}{}
	}
	if t.hosts[host] == nil {
		t.hosts[host] = make(chan struct{}, perHost)
	}
	return t.hosts[host]
}

// RoundTrip sends a request, and again after a dropped connection or an answer
// that says to come back later. Every request this program makes only reads.
func (t *Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	slots := t.slots(r.URL.Host)
	for try := 1; ; try++ {
		if try > 1 && r.GetBody != nil {
			body, err := r.GetBody()
			if err != nil {
				return nil, err
			}
			r = r.Clone(r.Context())
			r.Body = body
		}
		select {
		case slots <- struct{}{}:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		resp, err := t.Base.RoundTrip(r)
		repeatable := r.Body == nil || r.GetBody != nil
		if try == tries || !repeatable || r.Context().Err() != nil || (err == nil && !busy(resp.StatusCode)) {
			if err != nil {
				<-slots
				return nil, err
			}
			resp.Body = &body{ReadCloser: resp.Body, done: sync.OnceFunc(func() { <-slots })}
			return resp, nil
		}
		pause := t.Pause << (try - 1)
		pause += rand.N(pause/2 + 1)
		if err == nil {
			if s, bad := strconv.Atoi(resp.Header.Get("Retry-After")); bad == nil {
				pause = max(pause, time.Duration(s)*time.Second)
			}
			resp.Body.Close()
		}
		<-slots
		select {
		case <-time.After(min(pause, maxPause)):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
}

func busy(status int) bool { return status == http.StatusTooManyRequests || status >= 500 }

// body frees the slot once the answer has been read.
type body struct {
	io.ReadCloser
	done func()
}

func (b *body) Close() error {
	defer b.done()
	return b.ReadCloser.Close()
}
