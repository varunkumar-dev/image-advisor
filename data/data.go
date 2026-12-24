// Package data embeds the trusted image list and the latest saved scan.
package data

import _ "embed"

// Catalog is the trusted image list.
//
//go:embed catalog.json
var Catalog []byte

// Snapshot is the saved scan, gzipped JSON.
//
//go:embed snapshot.json.gz
var Snapshot []byte
