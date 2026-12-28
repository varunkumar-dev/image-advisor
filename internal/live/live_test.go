package live_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestSources(t *testing.T) {
	ctx, w := context.Background(), livetest.New(t)
	c := w.Client(t.TempDir())
	lib, _, err := c.Library(ctx)
	if err != nil || len(lib) != 2 || !strings.Contains(lib["python"], "3.13-slim") {
		t.Fatalf("%v %v", err, lib)
	}
	if n, _, err := c.Notice(ctx, "python"); err != nil || n != "" {
		t.Fatalf("a missing notice: %q %v", n, err)
	}
	if n, _, err := c.Notice(ctx, "openjdk"); err != nil || !strings.Contains(n, "deprecated") {
		t.Fatalf("%q %v", n, err)
	}
	if s, _, err := c.Support(ctx); err != nil || len(s["python"]) != 2 {
		t.Fatalf("%v %v", s, err)
	}
	if k, _, err := c.KEV(ctx); err != nil || len(k) != 1 {
		t.Fatalf("%v %v", k, err)
	}
	w.Down("notes", true)
	if _, _, err := c.Notice(ctx, "redis"); err == nil {
		t.Fatal("a failed lookup looked like no notice")
	}
}

func TestEmptyListsAreErrors(t *testing.T) {
	for _, body := range []string{`{}`, `<html>`} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		defer s.Close()
		c := livetest.New(t).Client(t.TempDir())
		c.KEVURLs, c.SupportURL, c.LibraryURL = []string{s.URL, s.URL}, s.URL, s.URL
		_, _, e1 := c.KEV(context.Background())
		_, _, e2 := c.Support(context.Background())
		_, _, e3 := c.Library(context.Background())
		if e1 == nil || e2 == nil || e3 == nil {
			t.Errorf("%q was accepted: %v %v %v", body, e1, e2, e3)
		}
	}
}

// A list that does not add up may lack the entry that matters.
func TestDamagedKnownExploitedListIsNotUsed(t *testing.T) {
	for _, bad := range []string{`{"vulnerabilities":[]}`, `{"vulnerabilities":[{}]}`, `{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-1"}]}`,
		`{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-1"},{"cveID":"unknown"}]}`} {
		first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, bad) }))
		c := livetest.New(t).Client(t.TempDir())
		c.KEVURLs = []string{first.URL, c.KEVURLs[1]}
		if got, _, err := c.KEV(context.Background()); err != nil || !slices.Equal(got, []string{"CVE-2020-1"}) {
			t.Errorf("%s: %v %v", bad, err, got)
		}
		c = livetest.New(t).Client(t.TempDir())
		c.KEVURLs = []string{first.URL}
		if got, _, err := c.KEV(context.Background()); err == nil {
			t.Errorf("%s: %v", bad, got)
		}
		first.Close()
	}
}

// Versions before this one saved the list without checking it.
func TestUncheckedKnownExploitedListIsReadAgain(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	if _, _, err := c.Cache.Get(context.Background(), "kev", time.Hour, func(context.Context) ([]byte, error) { return []byte(`[""]`), nil }); err != nil {
		t.Fatal(err)
	}
	if got, _, err := c.KEV(context.Background()); err != nil || !slices.Equal(got, []string{"CVE-2020-1"}) {
		t.Fatalf("%v %q", err, got)
	}
}

func TestContents(t *testing.T) {
	ctx, w := context.Background(), livetest.New(t)
	c := w.Client(t.TempDir())
	generated := ""
	inner := c.Generate
	c.Generate = func(ctx context.Context, ref string) ([]byte, error) { generated += ref; return inner(ctx, ref) }

	d, _, err := c.Digest(ctx, "python", "3.13-slim")
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Contents(ctx, "python", d, "arm64")
	if err != nil || p.OS != "debian" || p.OSVersion != "13" || !p.HasShell || p.PackageCount != 2 || len(p.Packages) != 2 || p.Problem != "" {
		t.Fatalf("%v %+v", err, p)
	}
	if p.Platform.Arch != "arm64" || p.Platform.SizeMB < 0.2 || p.Platform.SizeMB == math.Trunc(p.Platform.SizeMB*10)/10 || p.Platform.Created != "2026-12-20" || p.Platform.Digest == d {
		t.Fatalf("%+v", p.Platform)
	}
	if generated != "" {
		t.Fatal("made a list although one is published")
	}
	if _, err := c.Contents(ctx, "python", d, "s390x"); err == nil {
		t.Fatal("invented a platform")
	}

	d, _, _ = c.Digest(ctx, "python", "3.13-alpine")
	p, err = c.Contents(ctx, "python", d, "amd64")
	if err != nil || p.Libc != "musl" || generated != w.Host+"/library/python@"+p.Platform.Digest {
		t.Fatalf("%v %+v generated for %q", err, p, generated)
	}

	// The same digest is never read twice.
	n := w.Calls("registry")
	w.Down("registry", true)
	if _, err := c.Contents(ctx, "python", d, "amd64"); err != nil || w.Calls("registry") != n {
		t.Fatalf("%v, %d extra calls", err, w.Calls("registry")-n)
	}
	if _, err := c.Contents(ctx, "python", d, "arm64"); err == nil {
		t.Fatal("a failed lookup gave an answer")
	}
}

func TestGenerateFailureIsAnError(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	c.Generate = func(context.Context, string) ([]byte, error) { return nil, errors.New("broken layer") }
	d, _, _ := c.Digest(context.Background(), "python", "3.13-alpine")
	if _, err := c.Contents(context.Background(), "python", d, "amd64"); err == nil || !strings.Contains(err.Error(), "broken layer") {
		t.Fatal(err)
	}
}

func TestGoModulesKeepTheirSpelling(t *testing.T) {
	ctx, w := context.Background(), livetest.New(t)
	pkgs := []model.Package{{Ecosystem: "Go", Name: "github.com/masterminds/goutils", Version: "1.1.0"}, {Ecosystem: "Go", Name: "golang.org/x/net", Version: "1"}}
	got, complete, _, err := w.Client(t.TempDir()).Vulns(ctx, pkgs)
	if err != nil || !complete || len(got) != 1 || got[0].ID != "CVE-2021-4238" {
		t.Fatalf("%v %v %+v", err, complete, got)
	}
	w.Down("go", true)
	if _, complete, _, err := w.Client(t.TempDir()).Vulns(ctx, pkgs); err != nil || complete {
		t.Fatalf("a possible gap was not reported: %v %v", err, complete)
	}
}
