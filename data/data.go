// Package data holds the saved scan that is built into the program: one file
// for each image family and an index.
package data

import "embed"

// Files is the data folder.
//
//go:embed index.json images/*
var Files embed.FS
