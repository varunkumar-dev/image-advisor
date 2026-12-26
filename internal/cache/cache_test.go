package cache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestNothingStartsAfterCancellation(t *testing.T) {
	c := New(t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	fetch := func(context.Context) ([]byte, error) { calls++; return []byte("x"), nil }
	if _, _, err := c.Get(ctx, "old", 0, fetch); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	cancel()
	if _, _, err := c.Get(ctx, "new", 0, fetch); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if b, i, err := c.Get(ctx, "old", 0, fetch); err != nil || !i.Stale || string(b) != "x" {
		t.Errorf("%q %+v %v", b, i, err)
	}
	if calls != 1 {
		t.Errorf("fetched %d times", calls)
	}
}

func TestCleanupOnlyRemovesOurOldFiles(t *testing.T) {
	dir := t.TempDir()
	hash := strings.Repeat("ab", 32)
	old := time.Now().Add(-2 * keep)
	put := func(path string, at time.Time) string {
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
		return path
	}
	gone := []string{put(ours+"/ab/"+hash, old), put(ours+"/ab/.tmp-1", old)}
	stay := []string{
		put(ours+"/ab/"+strings.Repeat("ab", 31)+"cd", time.Now()),
		put("notes.txt", old), put("project/src/main.go", old),
		put("ab/"+hash, old), // another program can name its files the same way
		put(ours+"/notes.txt", old), put(ours+"/ab/notes.txt", old), put(ours+"/cd/"+hash, old), put(ours+"/ab/cd/"+hash, old),
	}
	outside := put("elsewhere/"+hash, old)
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, ours, "ef")); err == nil {
		stay = append(stay, outside)
	}
	New(dir)
	for _, p := range gone {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was kept", p)
		}
	}
	for _, p := range stay {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
	// A folder that is really a link to somebody else's is left alone.
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(linked, ours)); err == nil {
		put("elsewhere/ab/"+hash, old)
		New(linked)
		if _, err := os.Stat(filepath.Join(dir, "elsewhere", "ab", hash)); err != nil {
			t.Error("cleanup followed a link")
		}
	}
}
