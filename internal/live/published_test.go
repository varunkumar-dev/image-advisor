package live

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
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
)

// A contents list that names other images is not used, so that one is made.
func TestListIsForThisImage(t *testing.T) {
	image, other := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}, strings.Repeat("b", 64)
	for subject, want := range map[string]bool{
		``: true, `"subject":[],`: true, `"subject":[{"digest":{"sha256":"` + image.Hex + `"}}],`: true,
		`"subject":[{"digest":{"sha256":"` + other + `"}},{"digest":{"sha256":"` + image.Hex + `"}}],`: true,
		`"subject":[{"digest":{"sha256":"` + other + `"}}],`:                                           false, `"subject":[{"name":"x"}],`: false,
	} {
		record, err := mutate.Append(empty.Image, mutate.Addendum{
			Layer:       static.NewLayer([]byte(`{`+subject+`"predicate":{"packages":[]}}`), "application/vnd.in-toto+json"),
			Annotations: map[string]string{"in-toto.io/predicate-type": "https://spdx.dev/Document"}})
		if err != nil {
			t.Fatal(err)
		}
		d, err := record.Digest()
		if err != nil {
			t.Fatal(err)
		}
		idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: record})
		if _, err := idx.IndexManifest(); err != nil { // the index finds its images only after this
			t.Fatal(err)
		}
		doc, err := published(idx, d, image)
		if err != nil || (doc != nil) != want {
			t.Errorf("%s: %v %s", subject, err, doc)
		}
	}
}

type failingLayer struct{ v1.Layer }

func (f failingLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(errReader{}), nil
}

func (f failingLayer) MediaType() (types.MediaType, error) {
	return "application/vnd.in-toto+json", nil
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestPublishedReturnsReadError(t *testing.T) {
	image := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	base := static.NewLayer([]byte(`{}`), "application/vnd.in-toto+json")
	record, err := mutate.Append(empty.Image, mutate.Addendum{
		Layer:       failingLayer{base},
		Annotations: map[string]string{"in-toto.io/predicate-type": "https://spdx.dev/Document"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := record.Digest()
	if err != nil {
		t.Fatal(err)
	}
	idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: record})
	if _, err := idx.IndexManifest(); err != nil {
		t.Fatal(err)
	}
	if _, err := published(idx, d, image); err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("expected connection reset error, got %v", err)
	}
}

// attached is a record with one document of the given kind.
func attached(t *testing.T, kind string, layer v1.Layer) v1.Image {
	t.Helper()
	record, err := mutate.Append(empty.Image, mutate.Addendum{Layer: layer, Annotations: map[string]string{"in-toto.io/predicate-type": kind}})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// record is a manifest that an index lists as being about an image. marked says
// whether the index also calls it an attestation.
type record struct {
	im     v1.Image
	marked bool
}

// pushed puts an image for amd64 and the records about it in a registry. It
// returns the registry's handler, the digest of the index and that of the image.
func pushed(t *testing.T, records ...record) (http.Handler, string, v1.Hash) {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	im, err := random.Image(1000, 1)
	must(err)
	image, err := im.Digest()
	must(err)
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
		mutate.IndexAddendum{Add: im, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}})
	for _, r := range records {
		about := map[string]string{"vnd.docker.reference.digest": image.String()}
		if r.marked {
			about["vnd.docker.reference.type"] = "attestation-manifest"
		}
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: r.im, Descriptor: v1.Descriptor{Annotations: about}})
	}
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	s := httptest.NewServer(reg)
	defer s.Close()
	ref, err := name.NewTag(strings.TrimPrefix(s.URL, "http://") + "/library/python:x")
	must(err)
	must(remote.WriteIndex(ref, idx))
	d, err := idx.Digest()
	must(err)
	return reg, d.String(), image
}

// An image can have several records, and its contents list can be in any of them.
func TestEveryRecordIsSearchedForTheList(t *testing.T) {
	const spdx, provenance = "https://spdx.dev/Document", "https://slsa.dev/provenance/v1"
	list := func(pkg, subject string) v1.Image {
		return attached(t, spdx, static.NewLayer([]byte(`{`+subject+`"predicate":{"packages":[{"SPDXID":"1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/`+pkg+`@1?os_name=debian&os_version=13"}]}]}}`), "application/vnd.in-toto+json"))
	}
	other := `"subject":[{"digest":{"sha256":"` + strings.Repeat("b", 64) + `"}}],`
	origin := attached(t, provenance, static.NewLayer([]byte(`{"predicate":{}}`), "application/vnd.in-toto+json"))
	for _, c := range []struct {
		name    string
		records []record
		want    string // the only package, or "" when a list has to be made
	}{
		{"in the first of two", []record{{list("dash", ""), true}, {origin, true}}, "dash"},
		{"in the last of two", []record{{origin, true}, {list("dash", ""), true}}, "dash"},
		{"in the middle", []record{{origin, true}, {list("dash", ""), true}, {origin, false}}, "dash"},
		{"the first list counts", []record{{list("dash", ""), true}, {list("bash", ""), true}}, "dash"},
		{"a marked record goes first", []record{{list("bash", ""), false}, {list("dash", ""), true}}, "dash"},
		{"without any mark", []record{{list("dash", ""), false}, {origin, false}}, "dash"},
		{"only in one without a mark", []record{{list("dash", ""), false}, {origin, true}}, "dash"},
		{"one about another image is passed over", []record{{list("bash", other), true}, {list("dash", ""), true}}, "dash"},
		{"in none", []record{{origin, true}, {origin, false}}, ""},
		{"no records", nil, ""},
	} {
		reg, digest, _ := pushed(t, c.records...)
		s := httptest.NewServer(reg)
		made := false
		client := &Client{Generate: func(context.Context, string) ([]byte, error) { made = true; return []byte(`{}`), nil }}
		p, err := client.contents(context.Background(), strings.TrimPrefix(s.URL, "http://")+"/library/python", digest, "amd64")
		s.Close()
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := ""
		if len(p.Packages) == 1 {
			got = p.Packages[0].Name
		}
		if got != c.want || made != (c.want == "") {
			t.Errorf("%s: read %q, want %q; made a list: %v", c.name, got, c.want, made)
		}
	}
}

// A record that cannot be read may hold the list, so the next one is no
// replacement for it.
func TestUnreadableRecordIsAnError(t *testing.T) {
	const spdx = "https://spdx.dev/Document"
	image := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	broken := attached(t, spdx, failingLayer{static.NewLayer([]byte(`{}`), "application/vnd.in-toto+json")})
	fine := attached(t, spdx, static.NewLayer([]byte(`{"predicate":{}}`), "application/vnd.in-toto+json"))
	idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: broken}, mutate.IndexAddendum{Add: fine})
	list, err := idx.IndexManifest()
	if err != nil {
		t.Fatal(err)
	}
	first, second := list.Manifests[0].Digest, list.Manifests[1].Digest
	if doc, err := firstPublished(idx, []v1.Hash{first, second}, image); err == nil || !strings.Contains(err.Error(), "connection reset") || doc != nil {
		t.Errorf("got %s, %v", doc, err)
	}
	if doc, err := firstPublished(idx, []v1.Hash{second, first}, image); err != nil || doc == nil {
		t.Errorf("got %s, %v", doc, err)
	}
}

// When the image itself cannot be read, reading its list ends too. Otherwise it
// would go on while the next mirror is tried.
func TestNothingIsReadAfterAnError(t *testing.T) {
	list := attached(t, "https://spdx.dev/Document", static.NewLayer([]byte(`{"predicate":{}}`), "application/vnd.in-toto+json"))
	d, err := list.Digest()
	if err != nil {
		t.Fatal(err)
	}
	reg, digest, image := pushed(t, record{list, true})
	started, ended := make(chan struct{}), make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/"+d.String()): // never answers
			close(started)
			<-r.Context().Done()
			close(ended)
		case strings.HasSuffix(r.URL.Path, "/manifests/"+image.String()):
			<-started
			http.NotFound(w, r)
		default:
			reg.ServeHTTP(w, r)
		}
	}))
	defer s.Close()
	defer s.CloseClientConnections()
	if _, err := (&Client{}).contents(context.Background(), strings.TrimPrefix(s.URL, "http://")+"/library/python", digest, "amd64"); err == nil {
		t.Fatal("no error")
	}
	stacks := make([]byte, 1<<20)
	if stacks = stacks[:runtime.Stack(stacks, true)]; strings.Contains(string(stacks), "internal/live.published(") {
		t.Errorf("still reading:\n%s", stacks)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the request goes on")
	}
}
