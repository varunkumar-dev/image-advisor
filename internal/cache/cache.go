// Package cache keeps downloaded data on disk, so repeated requests are quick
// and an unreachable source can be replaced by its last answer.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	// Forever is for data that cannot change, such as the contents of a digest.
	Forever = 1 << 62 * time.Nanosecond

	keep         = 30 * 24 * time.Hour
	fetchTimeout = 5 * time.Minute
)

// ErrOffline means that the data was never downloaded.
var ErrOffline = errors.New("not available offline")

// Info says how old an answer is.
type Info struct {
	At    time.Time
	Stale bool // past its lifetime, because the source could not be reached
}

// Cache is a folder of downloaded data.
type Cache struct {
	dir   string
	group singleflight.Group
}

// New opens a cache folder and removes data that is over 30 days old.
func New(dir string) *Cache {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if i, err := d.Info(); err == nil && time.Since(i.ModTime()) > keep {
			_ = os.Remove(p)
		}
		return nil
	})
	return &Cache{dir: dir}
}

type offlineKey struct{}

// Offline makes every Get in ctx use saved data of any age.
func Offline(ctx context.Context) context.Context { return context.WithValue(ctx, offlineKey{}, true) }

// Get returns saved data younger than ttl, or fetches it. When the fetch fails
// it returns the older data, marked as stale. A fetch carries on after ctx
// ends, so that a slow one is ready for the next request.
func (c *Cache) Get(ctx context.Context, key string, ttl time.Duration, fetch func(context.Context) ([]byte, error)) ([]byte, Info, error) {
	h := sha256.Sum256([]byte("v1/" + key))
	name := hex.EncodeToString(h[:])
	path := filepath.Join(c.dir, name[:2], name)
	old, at, found := read(path)
	if found && time.Since(at) < ttl {
		return old, Info{At: at}, nil
	}
	if ctx.Value(offlineKey{}) != nil {
		if !found {
			return nil, Info{}, ErrOffline
		}
		return old, Info{At: at, Stale: true}, nil
	}
	done := c.group.DoChan(key, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		b, err := fetch(ctx)
		if err == nil {
			_ = write(path, b) // the answer is good even if it cannot be saved
		}
		return b, err
	})
	err := ctx.Err()
	select {
	case r := <-done:
		if r.Err == nil {
			return r.Val.([]byte), Info{At: time.Now()}, nil
		}
		err = r.Err
	case <-ctx.Done():
		err = ctx.Err()
	}
	if found {
		return old, Info{At: at, Stale: true}, nil
	}
	return nil, Info{}, err
}

func read(path string) ([]byte, time.Time, bool) {
	i, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, false
	}
	b, err := os.ReadFile(path)
	return b, i.ModTime(), err == nil
}

// write replaces a file in one step, so readers never see half of it.
func write(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	t, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(b)
	if err := errors.Join(err, t.Close()); err != nil {
		return err
	}
	return os.Rename(t.Name(), path)
}
