// Package livetest imitates the public sources, so the tests need no network.
package livetest

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
)

// World is a set of fake sources with three Python 3.13 images:
//
//   - 3.13-slim has a published contents list with one fixable HIGH
//   - 3.13-alpine has no published list and is clean
//   - 3.13 is built on Debian testing, which nobody can check
type World struct {
	URL  string
	Host string // the registry

	mu    sync.Mutex
	down  map[string]bool
	calls map[string]int
}

const library = `Tags: 3.13.9-trixie, 3.13-trixie
SharedTags: 3.13.9, 3.13, latest
Architectures: amd64, arm64v8

Tags: 3.13.9-slim-trixie, 3.13-slim-trixie, 3.13.9-slim, 3.13-slim
Architectures: amd64, arm64v8

Tags: 3.13.9-alpine3.25, 3.13-alpine3.25, 3.13.9-alpine, 3.13-alpine
Architectures: amd64

Tags: 3.8.20-slim, 3.8-slim
Architectures: amd64
`

const support = `{"result":[
{"name":"python","identifiers":[{"id":"pkg:docker/library/python"}],"releases":[{"name":"3.13","eolFrom":"2099-10-31"},{"name":"3.8","eolFrom":"2024-10-07","isEol":true}]},
{"name":"debian","releases":[{"name":"13","eolFrom":"2099-06-30"}]},
{"name":"alpine-linux","aliases":["alpine"],"releases":[{"name":"3.25","eolFrom":"2099-11-01"}]}]}`

// SBOM makes a contents list from package URLs.
func SBOM(purls ...string) []byte {
	var pkgs []any
	for i, p := range purls {
		pkgs = append(pkgs, map[string]any{"SPDXID": strconv.Itoa(i), "externalRefs": []any{map[string]string{"referenceType": "purl", "referenceLocator": p}}})
	}
	b, _ := json.Marshal(map[string]any{"packages": pkgs})
	return b
}

// New starts the fake sources.
func New(t testing.TB) *World {
	t.Helper()
	w := &World{down: map[string]bool{}, calls: map[string]int{}}
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	mux := http.NewServeMux()
	handle := func(source, pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(rw http.ResponseWriter, r *http.Request) {
			w.mu.Lock()
			w.calls[source]++
			down := w.down[source]
			w.mu.Unlock()
			if down {
				http.Error(rw, "down", http.StatusServiceUnavailable)
				return
			}
			h(rw, r)
		})
	}
	handle("registry", "/v2/", reg.ServeHTTP)
	handle("library", "/library", func(rw http.ResponseWriter, _ *http.Request) {
		z := gzip.NewWriter(rw)
		a := tar.NewWriter(z)
		for n, text := range map[string]string{"x/library/python": library, "x/library/openjdk": library, "x/README.md": "no", "x/library/sub/no": "no"} {
			_ = a.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(text)), Typeflag: tar.TypeReg})
			_, _ = io.WriteString(a, text)
		}
		_ = a.Close()
		_ = z.Close()
	})
	handle("notes", "/notes/", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/notes/openjdk/deprecated.md" {
			http.NotFound(rw, r)
			return
		}
		fmt.Fprint(rw, "This image is officially deprecated. Use [`python`](https://hub.docker.com/_/python/).")
	})
	handle("support", "/support", func(rw http.ResponseWriter, _ *http.Request) { fmt.Fprint(rw, support) })
	kev := func(rw http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(rw, `{"count":1,"vulnerabilities":[{"cveID":"CVE-2020-1"}]}`)
	}
	handle("kev", "/kev", kev)
	handle("kev copy", "/kev-copy", kev)
	handle("go", "/go", func(rw http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(rw, `[{"path":"github.com/Masterminds/goutils"},{"path":"golang.org/x/net"}]`)
	})
	handle("osv", "/v1/querybatch", func(rw http.ResponseWriter, r *http.Request) {
		var in struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string }
				Version string
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		var out []string
		for _, q := range in.Queries {
			// Every distribution but one has records for a very old OpenSSL.
			if q.Package.Name == "openssl" && q.Version == "0" && q.Package.Ecosystem != "Alpine:v3.9" {
				d := strings.ToUpper(strings.Split(q.Package.Ecosystem, ":")[0])
				out = append(out, `{"vulns":[{"id":"`+d+`-CVE-2010-1","modified":"1"}]}`)
				continue
			}
			if q.Package.Name == "openssl" && q.Package.Ecosystem == "Debian:13" {
				out = append(out, `{"vulns":[{"id":"DEBIAN-CVE-2026-1000","modified":"1"}]}`)
				continue
			}
			if q.Package.Name == "github.com/Masterminds/goutils" {
				out = append(out, `{"vulns":[{"id":"CVE-2021-4238","modified":"1"}]}`)
				continue
			}
			out = append(out, `{}`)
		}
		fmt.Fprintf(rw, `{"results":[%s]}`, strings.Join(out, ","))
	})
	handle("osv details", "/v1/vulns/", func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(rw, `{"id":%q,`, strings.TrimPrefix(r.URL.Path, "/v1/vulns/"))
		fmt.Fprint(rw, `"upstream":["CVE-2026-1000"],"severity":[{"score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],"affected":[{"package":{"name":"openssl","ecosystem":"Debian:13"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"9"}]}]},{"package":{"name":"github.com/Masterminds/goutils","ecosystem":"Go"}}]}`)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	w.URL, w.Host = s.URL, strings.TrimPrefix(s.URL, "http://")

	w.push(t, "3.13", SBOM("pkg:deb/debian/dash@1?os_name=debian&os_version=forky"))
	w.push(t, "3.13-slim", SBOM("pkg:deb/debian/dash@1?os_name=debian&os_version=13", "pkg:deb/debian/libssl3t64@3.5.4-1?os_name=debian&os_version=13&upstream=openssl"))
	w.push(t, "3.13-alpine", nil)
	return w
}

func (w *World) push(t testing.TB, tag string, list []byte) {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	var idx v1.ImageIndex = mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	for _, arch := range []string{"amd64", "arm64"} {
		im, err := random.Image(200_000, 1)
		must(err)
		cfg, err := im.ConfigFile()
		must(err)
		cfg = cfg.DeepCopy()
		cfg.Architecture, cfg.OS, cfg.Created = arch, "linux", v1.Time{Time: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)}
		im, err = mutate.ConfigFile(im, cfg)
		must(err)
		d, err := im.Digest()
		must(err)
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: im, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: arch}}})

		record := empty.Image
		layers := map[string]string{"https://slsa.dev/provenance/v1": `{"predicate":{}}`}
		if list != nil {
			layers["https://spdx.dev/Document"] = `{"predicate":` + string(list) + `}`
		}
		for kind, body := range layers {
			record, err = mutate.Append(record, mutate.Addendum{Layer: static.NewLayer([]byte(body), "application/vnd.in-toto+json"), Annotations: map[string]string{"in-toto.io/predicate-type": kind}})
			must(err)
		}
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: record, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": d.String()}}})
	}
	ref, err := name.NewTag(w.Host + "/library/python:" + tag)
	must(err)
	must(remote.WriteIndex(ref, idx))
}

// Client reads the fake sources and saves what it reads in dir.
func (w *World) Client(dir string) *live.Client {
	h, c := &http.Client{Timeout: 10 * time.Second}, cache.New(dir)
	return &live.Client{HTTP: h, Cache: c, OSV: &osv.Client{HTTP: h, Base: w.URL, Cache: c},
		LibraryURL: w.URL + "/library", NotesURL: w.URL + "/notes/", SupportURL: w.URL + "/support", KEVURLs: []string{w.URL + "/kev", w.URL + "/kev-copy"}, GoURL: w.URL + "/go",
		Hub: w.Host + "/library", Mirrors: []string{w.Host + "/empty", w.Host + "/library"},
		Generate: func(context.Context, string) ([]byte, error) {
			return SBOM("pkg:apk/alpine/busybox@1.38.0-r9?distro=alpine-3.25.1"), nil
		}}
}

// Down makes one source fail, or work again.
func (w *World) Down(source string, down bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.down[source] = down
}

// Calls counts the requests to one source.
func (w *World) Calls(source string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.calls[source]
}
