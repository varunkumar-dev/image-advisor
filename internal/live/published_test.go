package live

import (
	"errors"
	"io"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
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
