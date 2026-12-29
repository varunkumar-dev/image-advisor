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
	OSEnded bool `json:"os_ended,omitempty"`
	// OSEOL is when support for that release ends, or empty when that is unknown
	// for any of the processor types asked for.
	OSEOL     string     `json:"os_eol,omitempty"`
	Libc      string     `json:"libc"` // glibc or musl
	HasShell  bool       `json:"has_shell"`
	Publisher string     `json:"publisher"` // official, verified or community
	Platforms []Platform `json:"platforms"`
	// Alternatives are the same thing built on other distribution releases.
	Alternatives []Image `json:"-"`
	// ExactTag is a tag for the same build that names its Patch.
	ExactTag string `json:"-"`
}

// Ref is the image name with its tag.
func (i Image) Ref() string { return i.Repo + ":" + i.Tag }

// Pinned is the image name with its tag and digest.
func (i Image) Pinned() string { return i.Ref() + "@" + i.Digest }

// Platform is an image for one processor type. Its digest is empty until its
// contents have been looked up.
type Platform struct {
	Arch         string    `json:"arch"`
	Digest       string    `json:"digest"`
	SizeMB       float64   `json:"size_mb"` // compressed download, to the byte
	Created      string    `json:"created"` // YYYY-MM-DD
	OS           string    `json:"os,omitempty"`
	OSEOL        string    `json:"os_eol,omitempty"`
	PackageCount int       `json:"package_count,omitempty"`
	Packages     []Package `json:"packages"`
	Vulns        []Vuln    `json:"vulns"`
}

// Package is an installed package, named as OSV names it.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// Vuln is one vulnerability in an image. One that has a fix for only some of the
// packages it affects is listed twice, once with Fixable and once without, each
// with the worst severity among those packages.
type Vuln struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN
	Fixable  bool   `json:"fixable,omitempty"`
}

// Severe reports whether it is critical or high.
func (v Vuln) Severe() bool { return v.Severity == "CRITICAL" || v.Severity == "HIGH" }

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
	ShadowEPSS    bool     `json:"shadow_epss,omitempty"`
}

// Result is the answer to a Request.
type Result struct {
	UseCase string   `json:"use_case"`
	Arch    []string `json:"arch"` // processor types that were checked
	// HowToChoose is set when there are two recommendations.
	HowToChoose string `json:"how_to_choose,omitempty"`
	// Recommendations has the best image with glibc and the best one with musl,
	// in that order, when both are on offer. Otherwise, or when an image without a
	// C library is ahead of both, it has the best image. It is empty when none fits.
	Recommendations []Recommendation `json:"recommendations"`
	RunnersUp       []Scored         `json:"runners_up"`
	OtherCompared   []Scored         `json:"other_compared"`
	Rejected        []Rejected       `json:"rejected"`
	OtherVariants   []string         `json:"other_variants"`
	Message         string           `json:"message,omitempty"`
	Freshness       Freshness        `json:"freshness"`
	Warnings        []string         `json:"warnings"`
	NextSteps       []string         `json:"next_steps"`
	UpdateNotice    string           `json:"update_notice,omitempty"` // set when a newer release of this program is available
}

// Recommendation is an image to use, with the reasons in words.
type Recommendation struct {
	Scored
	Summary string `json:"summary"` // its vulnerabilities
	Why     string `json:"why"`     // why it is ahead of the images it was ranked with
}

// Scored is an image that passed every filter.
type Scored struct {
	Image  string `json:"image"`
	Pinned string `json:"pinned"`
	// DigestByArch names the builds that were checked. Pinned covers every
	// processor type. Only recommendations have it, to keep the answer short.
	DigestByArch map[string]string `json:"digest_by_arch,omitempty"`
	Version      string            `json:"version,omitempty"`
	Variant      string            `json:"variant"`
	OS           string            `json:"os"`
	Libc         string            `json:"libc"`
	HasShell     bool              `json:"has_shell"`
	SizeMB       float64           `json:"size_mb"` // rounded up to 0.1
	Rebuilt      string            `json:"rebuilt"`
	Supported    string            `json:"supported_until,omitempty"`
	// OSSupported is the same for the Linux distribution underneath.
	OSSupported string  `json:"os_supported_until,omitempty"`
	Score       float64 `json:"score"`
	// ScoreByArch and ScoredArch are left out when there is only one processor
	// type. The score is the lowest one, and ScoredArch names its processor type
	// unless several share it.
	ScoreByArch map[string]float64 `json:"score_by_arch,omitempty"`
	ScoredArch  string             `json:"scored_arch,omitempty"`
	Breakdown   Breakdown          `json:"breakdown"`
	Vulns       VulnSummary        `json:"vulnerabilities"`
}

// Breakdown shows the points for each category.
type Breakdown struct {
	Security float64 `json:"security"`
	Packages float64 `json:"package_count"`
	Rebuild  float64 `json:"rebuild_age"`
	Support  float64 `json:"support_left"`
	Trust    float64 `json:"publisher_trust"`
	Size     float64 `json:"size"`
}

// VulnCount counts vulnerabilities.
type VulnCount struct {
	Total           int `json:"total"`
	Fixable         int `json:"fixable"`
	Unfixed         int `json:"unfixed"`
	FixableCritHigh int `json:"fixable_critical_high"`
	UnfixedCritHigh int `json:"unfixed_critical_high"`
}

// EPSSSummary is shadow-mode exploit-prediction telemetry from FIRST EPSS.
// It is recorded for evaluation and never alters scores or rankings.
type EPSSSummary struct {
	Scored          int     `json:"scored"`
	Missing         int     `json:"missing,omitempty"`
	MaxScore        float64 `json:"max_score"`
	MaxFixable      float64 `json:"max_fixable,omitempty"`
	MaxUnfixed      float64 `json:"max_unfixed,omitempty"`
	HighRisk        int     `json:"high_risk"`
	HighRiskFixable int     `json:"high_risk_fixable,omitempty"`
	HighRiskUnfixed int     `json:"high_risk_unfixed,omitempty"`
	Date            string  `json:"date,omitempty"`
}

// VulnSummary covers every requested processor type. One that is in several of
// them counts once, as fixable if any of them has a fix. A critical or high one
// counts as unfixed if it is that bad, without a fix, on any of them.
type VulnSummary struct {
	VulnCount
	// PartlyFixable is how many of the fixable ones have no fix for some of the
	// packages or processor types they affect.
	PartlyFixable  int          `json:"partly_fixable,omitempty"`
	KnownExploited []string     `json:"known_exploited"`
	EPSS           *EPSSSummary `json:"epss,omitempty"`
	// ByArch is left out when there is only one processor type.
	ByArch map[string]VulnCount `json:"by_arch,omitempty"`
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
