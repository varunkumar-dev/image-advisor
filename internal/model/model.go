// Package model holds the types shared by the engine, the CLI and the MCP server.
package model

// SchemaVersion is the snapshot format this build reads and writes.
const SchemaVersion = 1

// Snapshot is a saved scan of the trusted image list.
type Snapshot struct {
	Schema      int               `json:"schema"`
	GeneratedAt string            `json:"generated_at"` // RFC 3339, UTC
	Scanner     string            `json:"scanner"`
	Families    map[string]Family `json:"families"`
	KEV         []string          `json:"kev"` // known-exploited CVEs present in Images
	Images      []Image           `json:"images"`
}

// Family describes one image family, such as python.
type Family struct {
	Repo   string  `json:"repo"`
	Cycles []Cycle `json:"cycles"` // newest first
}

// Cycle is a release line, such as 3.13.
type Cycle struct {
	Name string `json:"name"`
	EOL  string `json:"eol"`           // YYYY-MM-DD
	LTS  string `json:"lts,omitempty"` // YYYY-MM-DD the line became long-term support
}

// Image is one scanned tag.
type Image struct {
	Family    string     `json:"family"`
	Repo      string     `json:"repo"`
	Tag       string     `json:"tag"`
	Version   string     `json:"version"`
	Digest    string     `json:"digest"` // index digest, covers every platform
	OS        string     `json:"os"`
	OSVersion string     `json:"os_version"`
	Libc      string     `json:"libc"` // glibc or musl
	HasShell  bool       `json:"has_shell"`
	Publisher string     `json:"publisher"` // official, verified or community
	Platforms []Platform `json:"platforms"`
}

// Ref is the image name with its tag.
func (i Image) Ref() string { return i.Repo + ":" + i.Tag }

// Pinned is the image name with its tag and digest.
func (i Image) Pinned() string { return i.Ref() + "@" + i.Digest }

// Platform is the scan result for one processor type.
type Platform struct {
	Arch     string    `json:"arch"`
	Digest   string    `json:"digest"`
	SizeMB   float64   `json:"size_mb"` // compressed download
	Created  string    `json:"created"` // YYYY-MM-DD
	Packages []Package `json:"packages"`
	Vulns    []Vuln    `json:"vulns"`
	OSVIDs   []string  `json:"osv_ids"` // OSV records already known at scan time
}

// Package is an installed package, named as OSV names it.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// Vuln is one vulnerability, merged across the packages it affects.
type Vuln struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN
	Fixable  bool   `json:"fixable,omitempty"`
	// KernelOnly marks findings that exist only in kernel header packages.
	KernelOnly bool `json:"kernel_only,omitempty"`
}

// Request is what a caller asks for. Empty fields take the documented defaults.
type Request struct {
	UseCase       string   `json:"use_case"`
	Family        string   `json:"family,omitempty"`
	Version       string   `json:"version,omitempty"`
	Arch          []string `json:"arch,omitempty"`
	Libc          string   `json:"libc,omitempty"`
	OS            string   `json:"os,omitempty"`
	NeedsShell    string   `json:"needs_shell,omitempty"`
	Sources       []string `json:"sources,omitempty"`
	MaxCandidates int      `json:"max_candidates,omitempty"`
	MaxSizeMB     float64  `json:"max_size_mb,omitempty"`
	Priority      string   `json:"priority,omitempty"`
	Offline       bool     `json:"offline,omitempty"`
}

// Result is the answer to a Request.
type Result struct {
	UseCase       string     `json:"use_case"`
	Pick          *Scored    `json:"pick,omitempty"`
	RunnersUp     []Scored   `json:"runners_up"`
	OtherCompared []Scored   `json:"other_compared"`
	Rejected      []Rejected `json:"rejected"`
	Message       string     `json:"message,omitempty"`
	Freshness     Freshness  `json:"freshness"`
	Warnings      []string   `json:"warnings"`
	NextSteps     []string   `json:"next_steps"`
}

// Scored is an image that passed every filter.
type Scored struct {
	Image     string      `json:"image"`
	Pinned    string      `json:"pinned"`
	OS        string      `json:"os"`
	Libc      string      `json:"libc"`
	HasShell  bool        `json:"has_shell"`
	SizeMB    float64     `json:"size_mb"`
	Rebuilt   string      `json:"rebuilt"`
	Supported string      `json:"supported_until"`
	Score     float64     `json:"score"`
	Breakdown Breakdown   `json:"breakdown"`
	Vulns     VulnSummary `json:"vulnerabilities"`
}

// Breakdown shows the points for each category.
type Breakdown struct {
	Security float64 `json:"security"`
	Rebuild  float64 `json:"rebuild_age"`
	Support  float64 `json:"support_left"`
	Trust    float64 `json:"publisher_trust"`
	Size     float64 `json:"size"`
}

// VulnSummary counts the vulnerabilities behind a score.
type VulnSummary struct {
	Total             int      `json:"total"`
	Fixable           int      `json:"fixable"`
	FixableCritHigh   int      `json:"fixable_critical_high"`
	KernelHeadersOnly int      `json:"ignored_kernel_headers"`
	KnownExploited    []string `json:"known_exploited"`
	NewSinceScan      []string `json:"new_since_scan"`
}

// Rejected is an image removed by a filter.
type Rejected struct {
	Image  string `json:"image"`
	Filter string `json:"filter"`
	Reason string `json:"reason"`
}

// Freshness says how current the evidence is.
type Freshness struct {
	AsOf        string   `json:"as_of"`
	ScannedAt   string   `json:"scanned_at"`
	Scanner     string   `json:"scanner"`
	LiveChecked []string `json:"live_checked"`
}
