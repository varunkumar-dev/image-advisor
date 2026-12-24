package cache

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestGet(t *testing.T) {
	ctx, c, calls := context.Background(), New(t.TempDir()), 0
	var fail error
	get := func(ctx context.Context, ttl time.Duration) (string, Info, error) {
		b, i, err := c.Get(ctx, "k", ttl, func(context.Context) ([]byte, error) { calls++; return []byte("data"), fail })
		return string(b), i, err
	}
	if _, _, err := get(Offline(ctx), Forever); !errors.Is(err, ErrOffline) {
		t.Fatalf("offline with nothing saved: %v", err)
	}
	for range 2 {
		if b, i, err := get(ctx, time.Hour); err != nil || b != "data" || i.Stale {
			t.Fatalf("%q %+v %v", b, i, err)
		}
	}
	if calls != 1 {
		t.Fatalf("fetched %d times", calls)
	}
	fail = errors.New("down")
	if b, i, err := get(ctx, 0); err != nil || b != "data" || !i.Stale || calls != 2 {
		t.Fatalf("old data was not used: %q %+v %v", b, i, err)
	}
	if _, i, err := get(Offline(ctx), 0); err != nil || !i.Stale || calls != 2 {
		t.Fatalf("offline used the network: %+v %v", i, err)
	}
}

func TestSlowFetchFinishesForTheNextRequest(t *testing.T) {
	c, release := New(t.TempDir()), make(chan struct{})
	fetch := func(ctx context.Context) ([]byte, error) { <-release; return []byte("late"), ctx.Err() }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, _, err := c.Get(ctx, "k", Forever, fetch); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	close(release)
	if b, _, err := c.Get(context.Background(), "k", Forever, fetch); err != nil || string(b) != "late" {
		t.Fatalf("%q %v", b, err)
	}
}
