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
	perHost  = 40 // over all requests through one Transport, including lookups nobody waits for any more
	maxPause = 5 * time.Second
)

// Transport limits and repeats the requests that it passes on to Base. Reading
// image contents from a registry does not go through it.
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
			pause = max(pause, retryAfter(resp.Header.Get("Retry-After"), time.Now()))
			// Asking sooner than told would only make things worse, so a long wait
			// is left to whoever asked. Saved data may do instead.
			end, limited := r.Context().Deadline()
			if pause > maxPause || limited && time.Until(end) < pause {
				resp.Body = &body{ReadCloser: resp.Body, done: sync.OnceFunc(func() { <-slots })}
				return resp, nil
			}
			resp.Body.Close()
		}
		<-slots
		select {
		case <-time.After(pause):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
}

// retryAfter reads a wait in seconds or until a date. It is 0 when there is none.
func retryAfter(header string, now time.Time) time.Duration {
	if s, err := strconv.ParseInt(header, 10, 32); err == nil {
		return time.Duration(s) * time.Second
	}
	if at, err := http.ParseTime(header); err == nil {
		return at.Sub(now)
	}
	return 0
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
