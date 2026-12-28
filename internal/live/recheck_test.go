package live

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/varunkumar-dev/image-advisor/internal/vex"
)

func TestRecheckMultipleAttestations(t *testing.T) {
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://") + "/library/python"
	ref, err := name.NewTag(host + ":test")
	must(t, err)
	im, err := random.Image(512, 1)
	must(t, err)
	d, err := im.Digest()
	must(t, err)
	c := &Client{Generate: func(context.Context, string) ([]byte, error) { return []byte(`{"packages":[]}`), nil }}
	for _, order := range [][]string{{"not_affected"}, {"not_affected", "affected"}, {"affected", "not_affected"}} {
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			var idx v1.ImageIndex = mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
			idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: im, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}})
			for _, status := range order {
				day, details := 21, `"justification":"vulnerable_code_not_present"`
				if status == "affected" {
					day, details = 22, `"action_statement":"Update the image."`
				}
				body := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"python","digest":{"sha256":"%s"}}],"predicateType":"%s","predicate":{"@context":"%s","@id":"https://example.org/vex/%d","author":"test","timestamp":"2026-12-%dT00:00:00Z","version":1,"statements":[{"products":[{"@id":"pkg:oci/python@%s"}],"vulnerability":{"name":"CVE-2026-1000"},"status":"%s",%s}]}}`, d.Hex, vex.PredicateType, vex.PredicateType, day, day, d.String(), status, details)
				record, err := mutate.Append(empty.Image, mutate.Addendum{Layer: static.NewLayer([]byte(body), "application/vnd.in-toto+json"), Annotations: map[string]string{"in-toto.io/predicate-type": vex.PredicateType}})
				must(t, err)
				idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: record, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"}, Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": d.String()}}})
			}
			must(t, remote.WriteIndex(ref, idx))
			h, err := idx.Digest()
			must(t, err)
			result, err := c.contents(context.Background(), host, h.String(), "amd64")
			must(t, err)
			ids := vex.NotAffected(result.VEX, vex.Target{Repo: "python", Arch: "amd64", IndexDigest: h.String(), PlatformDigest: d.String()})
			if len(order) == 1 && len(ids) != 1 {
				t.Fatalf("control: single valid statement ignored: %v", ids)
			}
			if len(order) == 2 && len(result.VEX) != 2 {
				t.Errorf("read %d of %d matching VEX documents", len(result.VEX), len(order))
			}
			if len(order) == 2 && len(ids) > 0 {
				t.Errorf("older statement wins despite newer affected statement: read %d of %d manifests, excluded=%v", len(result.VEX), len(order), ids)
			}
		})
	}
}
