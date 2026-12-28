package live

import (
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/varunkumar-dev/image-advisor/internal/vex"
)

func TestReviewInvalidAttestationsDoNotSuppress(t *testing.T) {
	image := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	for _, tc := range []struct{ subject, kind, context, why string }{
		{``, "https://example.org/not-vex", vex.PredicateType, "component_not_present"},
		{`"subject":[{"digest":{"sha256":"` + image.Hex + `"}}],`, vex.PredicateType, "https://openvex.dev/ns/v0.2.0", "not_a_real_justification"},
	} {
		body := `{"_type":"https://in-toto.io/Statement/v1",` + tc.subject + `"predicateType":"` + tc.kind + `","predicate":{"@context":"` + tc.context + `","@id":"https://example.org/vex/1","author":"test","timestamp":"2026-12-25T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-1000"},"products":[{"@id":"pkg:oci/python@` + image.String() + `"}],"status":"not_affected","justification":"` + tc.why + `"}]}}`
		record, err := mutate.Append(empty.Image, mutate.Addendum{Layer: static.NewLayer([]byte(body), "application/vnd.in-toto+json"), Annotations: map[string]string{"in-toto.io/predicate-type": vex.PredicateType}})
		if err != nil {
			t.Fatal(err)
		}
		d, err := record.Digest()
		if err != nil {
			t.Fatal(err)
		}
		idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: record})
		_, err = idx.IndexManifest()
		if err != nil {
			t.Fatal(err)
		}
		_, docs, err := published(idx, d, image)
		if err != nil {
			t.Fatal(err)
		}
		ids := vex.NotAffected(docs, vex.Target{Repo: "python", Tag: "3.13", PlatformDigest: image.String()})
		if len(ids) != 0 {
			t.Errorf("invalid attestation: predicate=%s, why=%q, excluded=%v", tc.kind, tc.why, ids)
		}
	}
}
