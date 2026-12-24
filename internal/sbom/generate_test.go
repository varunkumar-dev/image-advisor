package sbom_test

import (
	"context"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/sbom"
)

// Runs the real Syft on an image from the fake registry.
func TestGenerate(t *testing.T) {
	w := livetest.New(t)
	b, err := sbom.Generate(context.Background(), w.Host+"/library/python:3.13-alpine")
	if err != nil {
		t.Fatal(err)
	}
	// The image holds random bytes, so nothing in it can be recognised.
	if c, err := sbom.Parse(b); err != nil || c.Problem == "" {
		t.Fatalf("%v %+v", err, c)
	}
}
