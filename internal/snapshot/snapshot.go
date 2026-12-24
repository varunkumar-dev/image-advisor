// Package snapshot reads, writes and builds saved scans.
package snapshot

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

const maxSize = 256 << 20

// Decode reads a snapshot from JSON or gzipped JSON.
func Decode(b []byte) (model.Snapshot, error) {
	var s model.Snapshot
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return s, err
		}
		if b, err = io.ReadAll(io.LimitReader(z, maxSize)); err != nil {
			return s, err
		}
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("read scan data: %w", err)
	}
	if s.Schema != model.SchemaVersion {
		return s, fmt.Errorf("scan data has format %d; this version reads format %d", s.Schema, model.SchemaVersion)
	}
	return s, nil
}

// Encode writes gzipped JSON. The same snapshot always gives the same bytes.
func Encode(s model.Snapshot) ([]byte, error) {
	var buf bytes.Buffer
	z, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err := json.NewEncoder(z).Encode(s); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
