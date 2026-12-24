// Package store finds the scan data for one image family at a time.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/snapshot"
)

const (
	indexFile = "index.json"
	indexTTL  = time.Hour
	maxFile   = 64 << 20
)

// Index lists the families and the checksum of each data file.
type Index struct {
	Schema   int              `json:"schema"`
	Families map[string]Entry `json:"families"`
}

// Entry describes one family's data file.
type Entry struct {
	SHA256     string `json:"sha256"`
	Generated  string `json:"generated_at"`
	Images     int    `json:"images"`
	CannotScan int    `json:"cannot_scan,omitempty"`
	Deprecated bool   `json:"deprecated,omitempty"`
}

// Store gives out scan data.
type Store interface {
	Names() []string
	Family(ctx context.Context, name string) (model.Snapshot, error)
}

// ErrUnknown means the family is not in the data.
var ErrUnknown = errors.New("not a supported image family")

var familyName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

func file(name string) string { return "images/" + name + ".json.gz" }

// Single serves one snapshot that is already loaded.
type Single struct{ Data model.Snapshot }

func (s Single) Names() []string { return names(s.Data.Families) }

func (s Single) Family(_ context.Context, name string) (model.Snapshot, error) {
	if _, ok := s.Data.Families[name]; !ok {
		return model.Snapshot{}, ErrUnknown
	}
	return s.Data, nil
}

func names[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Files serves a data folder, on disk or built into the program.
type Files struct {
	index Index
	read  func(ctx context.Context, name string, e Entry) ([]byte, error)
}

// Folder opens a data folder.
func Folder(f fs.FS) (*Files, error) {
	b, err := fs.ReadFile(f, indexFile)
	if err != nil {
		return nil, err
	}
	i, err := parseIndex(b)
	return &Files{index: i, read: func(_ context.Context, name string, _ Entry) ([]byte, error) { return fs.ReadFile(f, file(name)) }}, err
}

func parseIndex(b []byte) (Index, error) {
	var i Index
	if err := json.Unmarshal(b, &i); err != nil {
		return i, fmt.Errorf("read data index: %w", err)
	}
	if i.Schema != model.SchemaVersion {
		return i, fmt.Errorf("the data has format %d; this version reads format %d", i.Schema, model.SchemaVersion)
	}
	for n := range i.Families {
		if !familyName.MatchString(n) {
			return i, fmt.Errorf("read data index: bad family name %q", n)
		}
	}
	return i, nil
}

func (f *Files) Names() []string { return names(f.index.Families) }

func (f *Files) Family(ctx context.Context, name string) (model.Snapshot, error) {
	e, ok := f.index.Families[name]
	if !ok {
		return model.Snapshot{}, ErrUnknown
	}
	b, err := f.read(ctx, name, e)
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("read data for %s: %w", name, err)
	}
	if sum(b) != e.SHA256 {
		return model.Snapshot{}, fmt.Errorf("the data for %s does not match its checksum", name)
	}
	return snapshot.Decode(b)
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Remote downloads data files when they are needed and keeps them in a cache.
type Remote struct {
	base, cache string
	http        *http.Client
	mu          sync.Mutex
	files       *Files
	at          time.Time
}

// Open connects to a data address, which must use HTTPS unless it is local.
func Open(ctx context.Context, address, cache string, h *http.Client) (*Remote, error) {
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil, errors.New("the data address must use https")
	}
	r := &Remote{base: strings.TrimRight(address, "/"), cache: filepath.Join(cache, sum([]byte(address))[:12]), http: h}
	return r, r.refresh(ctx)
}

func (r *Remote) refresh(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.files != nil && time.Since(r.at) < indexTTL {
		return nil
	}
	local := filepath.Join(r.cache, indexFile)
	b, err := r.get(ctx, indexFile)
	if err != nil {
		if r.files != nil {
			return nil
		}
		// Old data still says how old it is, so it is better than no answer.
		old, readErr := os.ReadFile(local)
		if readErr != nil {
			return fmt.Errorf("download data: %w", err)
		}
		b = old
	}
	i, err := parseIndex(b)
	if err != nil {
		return err
	}
	_ = write(local, b) // the cache is optional
	r.files, r.at = &Files{index: i, read: r.read}, time.Now()
	return nil
}

func (r *Remote) read(ctx context.Context, name string, e Entry) ([]byte, error) {
	local := filepath.Join(r.cache, name+".json.gz")
	if b, err := os.ReadFile(local); err == nil && sum(b) == e.SHA256 {
		return b, nil
	}
	b, err := r.get(ctx, file(name))
	if err == nil && sum(b) == e.SHA256 {
		_ = write(local, b)
	}
	return b, err
}

func (r *Remote) current() *Files { r.mu.Lock(); defer r.mu.Unlock(); return r.files }

func (r *Remote) Names() []string { return r.current().Names() }

func (r *Remote) Family(ctx context.Context, name string) (model.Snapshot, error) {
	if err := r.refresh(ctx); err != nil {
		return model.Snapshot{}, err
	}
	return r.current().Family(ctx, name)
}

func (r *Remote) get(ctx context.Context, name string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.base+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", name, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxFile))
}

// Save writes one family into a data folder and updates the index.
func Save(dir, name string, s model.Snapshot) error {
	b, err := snapshot.Encode(s)
	if err != nil {
		return err
	}
	i := Index{Schema: model.SchemaVersion, Families: map[string]Entry{}}
	if old, err := os.ReadFile(filepath.Join(dir, indexFile)); err == nil {
		if o, err := parseIndex(old); err == nil {
			i = o
		}
	}
	if err := write(filepath.Join(dir, filepath.FromSlash(file(name))), b); err != nil {
		return err
	}
	i.Families[name] = Entry{SHA256: sum(b), Generated: s.GeneratedAt, Images: len(s.Images), CannotScan: len(s.Unsupported), Deprecated: s.Families[name].Deprecated}
	j, err := json.MarshalIndent(i, "", " ")
	if err != nil {
		return err
	}
	return write(filepath.Join(dir, indexFile), append(j, '\n'))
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
	if err := errors.Join(err, t.Chmod(0o644), t.Close()); err != nil {
		return err
	}
	return os.Rename(t.Name(), path)
}
