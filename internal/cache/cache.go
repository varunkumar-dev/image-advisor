// Package cache keeps downloaded data on disk, so repeated requests are quick
// and an unreachable source can be replaced by its last answer.
package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	// Forever is for data that cannot change, such as the contents of a digest.
	Forever = 1 << 62 * time.Nanosecond

	// The folder can be shared, so everything goes in one of our own inside it.
	ours = "image-advisor-v1"

	keep         = 30 * 24 * time.Hour
	fetchTimeout = 5 * time.Minute
	clockSlack   = 5 * time.Minute // how far a saved time can be ahead of the clock
)

// ErrOffline means that the data was never downloaded.
var ErrOffline = errors.New("not available offline")

// Info says how old an answer is.
type Info struct {
	At    time.Time
	Stale bool // past its lifetime, because the source could not be reached
}

// Oldest combines what is known about two answers that are used together.
func (i Info) Oldest(o Info) Info {
	if i.At.IsZero() || (!o.At.IsZero() && o.At.Before(i.At)) {
		i.At = o.At
	}
	i.Stale = i.Stale || o.Stale
	return i
}

// Cache is a folder of downloaded data.
type Cache struct {
	dir   string
	group singleflight.Group
}

// New opens the cache inside a folder and removes its data that is over 30 days
// old. Nothing else in the folder is touched.
func New(dir string) *Cache {
	c := &Cache{dir: filepath.Join(dir, ours)}
	c.clean()
	return c
}

var (
	groupName = regexp.MustCompile(`^[0-9a-f]{2}$`)
	entryName = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// clean removes old files that write made. It goes by their exact names and
// follows no links, so a file that somebody else put here stays.
func (c *Cache) clean() {
	if i, err := os.Lstat(c.dir); err != nil || !i.IsDir() {
		return
	}
	groups, _ := os.ReadDir(c.dir)
	for _, g := range groups {
		if !g.IsDir() || !groupName.MatchString(g.Name()) {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(c.dir, g.Name()))
		for _, f := range files {
			saved := entryName.MatchString(f.Name()) && strings.HasPrefix(f.Name(), g.Name())
			if !f.Type().IsRegular() || !saved && !strings.HasPrefix(f.Name(), tempPrefix) {
				continue
			}
			if i, err := f.Info(); err == nil && time.Since(i.ModTime()) > keep {
				_ = os.Remove(filepath.Join(c.dir, g.Name(), f.Name()))
			}
		}
	}
}

// tempPrefix starts the name of a file that is still being written.
const tempPrefix = ".tmp-"

type offlineKey struct{}

// Offline makes every Get in ctx use saved data of any age.
func Offline(ctx context.Context) context.Context { return context.WithValue(ctx, offlineKey{}, true) }

// Get returns saved data younger than ttl, or fetches it. When the fetch fails
// it returns the older data, marked as stale. A fetch that has
// started carries on after ctx ends, so that a slow one is ready for the next
// request.
func (c *Cache) Get(ctx context.Context, key string, ttl time.Duration, fetch func(context.Context) ([]byte, error)) ([]byte, Info, error) {
	h := sha256.Sum256([]byte("v2/" + key))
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
	if err := ctx.Err(); err != nil {
		// Nobody waits for the answer any more, so nothing new is started.
		if found {
			return old, Info{At: at, Stale: true}, nil
		}
		return nil, Info{}, err
	}
	done := c.group.DoChan(key, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		defer cancel()
		b, err := fetch(ctx)
		if err == nil {
			_ = write(path, time.Now(), b) // the answer is good even if it cannot be saved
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

// read returns saved data and when it was fetched, which is the first line of the
// file. Copying a file can make it look new, so the file's own time only counts
// when it is older. A time in the future says nothing, so that data is not used.
func read(path string) ([]byte, time.Time, bool) {
	i, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, false
	}
	line, data, _ := bytes.Cut(b, []byte("\n"))
	at, err := time.Parse(time.RFC3339Nano, string(line))
	if err != nil || time.Until(at) > clockSlack {
		return nil, time.Time{}, false
	}
	if i.ModTime().Before(at) {
		at = i.ModTime()
	}
	return data, at, true
}

// write replaces a file in one step, so readers never see half of it.
func write(path string, at time.Time, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	t, err := os.CreateTemp(filepath.Dir(path), tempPrefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(append([]byte(at.UTC().Format(time.RFC3339Nano)+"\n"), b...))
	if err := errors.Join(err, t.Close()); err != nil {
		return err
	}
	return os.Rename(t.Name(), path)
}
