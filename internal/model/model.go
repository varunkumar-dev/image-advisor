// Package model holds the types shared by the engine, the CLI and the MCP server.
package model

// Snapshot is what was looked up to answer one request.
type Snapshot struct {
	CheckedAt   string            `json:"checked_at"` // RFC 3339, UTC
	Families    map[string]Family `json:"families"`
	KEV         []string          `json:"kev"` // known-exploited CVEs
	Images      []Image           `json:"images"`
	Unsupported []Unsupported     `json:"unsupported,omitempty"`
}

// Unsupported is an image that could not be checked reliably. It is kept so
// that nobody mistakes it for a clean one.
type Unsupported struct {
	Family string `json:"family"`
	Image  string `json:"image"`
	Reason string `json:"reason"`
}

// Family describes one image family, such as python.
type Family struct {
	Repo   string  `json:"repo"`
	Cycles []Cycle `json:"cycles"` // newest first
	// DefaultVariant is used when a request names none.
	DefaultVariant string   `json:"default_variant,omitempty"`
	Deprecated     bool     `json:"deprecated,omitempty"`
	Alternatives   []string `json:"alternatives,omitempty"`
}

// Cycle is a release line, such as 3.13.
type Cycle struct {
	Name string `json:"name"`
	EOL  string `json:"eol,omitempty"` // YYYY-MM-DD, empty when none is published
	LTS  string `json:"lts,omitempty"` // YYYY-MM-DD the line became long-term support
	// Ended marks a line that is out of support with no published date.
	Ended bool `json:"ended,omitempty"`
}

// Over reports whether support has ended by the given YYYY-MM-DD date.
func (c Cycle) Over(today string) bool { return c.Ended || (c.EOL != "" && c.EOL <= today) }

// Image is one tag.
type Image struct {
	Family  string `json:"family"`
	Repo    string `json:"repo"`
	Tag     string `json:"tag"`
	Version string `json:"version"`
	// Patch is the exact version that the tag holds now, such as 3.13.9, or
	// empty when the names of the image do not say.
	Patch   string `json:"patch,omitempty"`
	Variant string `json:"variant,omitempty"` // such as jre or fpm; empty for the plain image
	// VariantNames are all the names Docker gives this variant.
	VariantNames []string `json:"variant_names,omitempty"`
	Digest       string   `json:"digest"` // index digest, covers every platform
	OS           string   `json:"os"`
	OSVersion    string   `json:"os_version"`
	// OSEnded marks a distribution release that is out of support, so its
	// vulnerability data is no longer complete.
	OSEnded   bool       `json:"os_ended,omitempty"`
	Libc      string     `json:"libc"` // glibc or musl
	HasShell  bool       `json:"has_shell"`
	Publisher string     `json:"publisher"` // official, verified or community
	Platforms []Platform `json:"platforms"`
	// Alternatives are the same thing built on other distribution releases.
	Alternatives []Image `json:"-"`
}

// Ref is the image name with its tag.
func (i Image) Ref() string { return i.Repo + ":" + i.Tag }

// Pinned is the image name with its tag and digest.
func (i Image) Pinned() string { return i.Ref() + "@" + i.Digest }

// Platform is an image for one processor type. Its digest is empty until its
// contents have been looked up.
type Platform struct {
	Arch     string    `json:"arch"`
	Digest   string    `json:"digest"`
	SizeMB   float64   `json:"size_mb"` // compressed download
	Created  string    `json:"created"` // YYYY-MM-DD
	Packages []Package `json:"packages"`
	Vulns    []Vuln    `json:"vulns"`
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
}

// Request is what a caller asks for. Empty fields take the documented defaults.
type Request struct {
	UseCase       string   `json:"use_case"`
	Family        string   `json:"family,omitempty"`
	Version       string   `json:"version,omitempty"`
	Variant       string   `json:"variant,omitempty"`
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
	Summary       string     `json:"summary,omitempty"`    // the pick's vulnerabilities in words
	Tiebreaker    string     `json:"tiebreaker,omitempty"` // set when scores were too close to decide
	Why           string     `json:"-"`                    // why the pick won, for the command line only
	Pick          *Scored    `json:"pick,omitempty"`
	RunnersUp     []Scored   `json:"runners_up"`
	OtherCompared []Scored   `json:"other_compared"`
	Rejected      []Rejected `json:"rejected"`
	OtherVariants []string   `json:"other_variants"`
	Message       string     `json:"message,omitempty"`
	Freshness     Freshness  `json:"freshness"`
	Warnings      []string   `json:"warnings"`
	NextSteps     []string   `json:"next_steps"`
}

// Scored is an image that passed every filter.
type Scored struct {
	Image     string      `json:"image"`
	Pinned    string      `json:"pinned"`
	Version   string      `json:"version,omitempty"`
	Variant   string      `json:"variant"`
	OS        string      `json:"os"`
	Libc      string      `json:"libc"`
	HasShell  bool        `json:"has_shell"`
	SizeMB    float64     `json:"size_mb"`
	Rebuilt   string      `json:"rebuilt"`
	Supported string      `json:"supported_until,omitempty"`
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

// VulnSummary counts the vulnerabilities behind a score. With several processor
// types, the counts are those of the worst one, and KnownExploited covers all.
type VulnSummary struct {
	Total           int      `json:"total"`
	Fixable         int      `json:"fixable"`
	FixableCritHigh int      `json:"fixable_critical_high"`
	KnownExploited  []string `json:"known_exploited"`
}

// Rejected is an image removed by a filter.
type Rejected struct {
	Image  string `json:"image"`
	Filter string `json:"filter"`
	Reason string `json:"reason"`
}

// Freshness says how current the evidence is.
type Freshness struct {
	CheckedAt  string   `json:"checked_at"`
	OldestData string   `json:"oldest_data"`
	Sources    []string `json:"sources"`
}
