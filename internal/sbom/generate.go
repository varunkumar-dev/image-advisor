package sbom

import (
	"bytes"
	"context"
	"fmt"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format/spdxjson"
	_ "modernc.org/sqlite" // Syft reads RPM databases with it
)

// Generating downloads and unpacks a whole image, so only a few run at once.
var slots = make(chan struct{}, 3)

// Generate lists the contents of an image that has no published list. The
// reference must name one platform by digest. The image is read, never run.
func Generate(ctx context.Context, ref string) ([]byte, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	src, err := syft.GetSource(ctx, ref, syft.DefaultGetSourceConfig().WithSources("registry"))
	if err != nil {
		return nil, fmt.Errorf("download image: %w", err)
	}
	defer src.Close()
	s, err := syft.CreateSBOM(ctx, src, syft.DefaultCreateSBOMConfig())
	if err != nil {
		return nil, fmt.Errorf("list image contents: %w", err)
	}
	enc, err := spdxjson.NewFormatEncoderWithConfig(spdxjson.DefaultEncoderConfig())
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = enc.Encode(&b, *s)
	return b.Bytes(), err
}
