package store

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func snap(name, at string) model.Snapshot {
	return model.Snapshot{Schema: model.SchemaVersion, GeneratedAt: at, Families: map[string]model.Family{name: {Repo: name}}, Images: []model.Image{{Family: name, Tag: "1"}}}
}

func folder(t *testing.T) string {
	dir := t.TempDir()
	for _, n := range []string{"redis", "nginx"} {
		if err := Save(dir, n, snap(n, "2026-12-24T00:00:00Z")); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestFolder(t *testing.T) {
	dir := folder(t)
	f, err := Folder(os.DirFS(dir))
	if err != nil || !slices.Equal(f.Names(), []string{"nginx", "redis"}) {
		t.Fatalf("%v %v", err, f.Names())
	}
	if s, err := f.Family(context.Background(), "redis"); err != nil || s.Images[0].Family != "redis" {
		t.Fatalf("%v %+v", err, s)
	}
	if _, err := f.Family(context.Background(), "../index"); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "images", "redis.json.gz"), []byte("changed"), 0o644)
	if _, err := f.Family(context.Background(), "redis"); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("a changed file was accepted: %v", err)
	}
}

func TestRemoteDownloadsOnceAndSurvivesOutage(t *testing.T) {
	dir, cache, ctx := folder(t), t.TempDir(), context.Background()
	var got []string
	down := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path)
		if down {
			http.Error(w, "down", 503)
			return
		}
		http.FileServer(http.Dir(dir)).ServeHTTP(w, r)
	}))
	defer srv.Close()
	open := func() *Remote {
		t.Helper()
		r, err := Open(ctx, srv.URL, cache, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := open()
	for range 2 {
		if _, err := r.Family(ctx, "redis"); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, []string{"/index.json", "/images/redis.json.gz"}) {
		t.Fatalf("requests %v", got)
	}
	down = true
	if _, err := open().Family(ctx, "redis"); err != nil {
		t.Fatalf("cached data was not used: %v", err)
	}
	if _, err := open().Family(ctx, "nginx"); err == nil {
		t.Fatal("no error for data that was never downloaded")
	}
}

func TestRemoteNeedsHTTPS(t *testing.T) {
	if _, err := Open(context.Background(), "http://example.com", t.TempDir(), http.DefaultClient); err == nil {
		t.Fatal("accepted plain http")
	}
}
