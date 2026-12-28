// Package engine applies the filters and the score. It does no I/O and never
// reads the clock, so the same request, data and date give the same answer.
package engine

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/official"
)

const (
	defaultCandidates = 5
	maxCandidates     = 10
	tieMargin         = 3.0 // glibc beats non-glibc when scores are this close (except priority=size)
	exploitedPenalty  = 20.0
	penaltyScale      = 50.0
	packageBaseCount  = 75.0 // full package-count marks at or below this; 0 at 10x (750)
	dateLayout        = "2006-01-02"
	cannotCheck       = "cannot-check"
)

type weights struct{ security, packages, rebuild, support, trust, size float64 }

var presets = map[string]weights{
	"security": {60, 5, 10, 10, 5, 10},
	"balanced": {45, 5, 10, 10, 5, 25},
	"size":     {35, 5, 10, 10, 5, 35},
}

var severityPoints = map[string]float64{"CRITICAL": 8, "HIGH": 3, "MEDIUM": 1, "UNKNOWN": 1, "LOW": 0.2}

var (
	familyAliases = map[string]string{"python3": "python", "py": "python", "nodejs": "node", "node.js": "node",
		"go": "golang", "java": "eclipse-temurin", "jdk": "eclipse-temurin", "jre": "eclipse-temurin", "temurin": "eclipse-temurin",
		"postgresql": "postgres", "mongodb": "mongo", "mosquitto": "eclipse-mosquitto"}
	javaFamilies = []string{"amazoncorretto", "azul-zulu", "eclipse-temurin", "ibm-semeru-runtimes", "ibmjava", "openjdk", "sapmachine"}
	archAliases  = map[string]string{"x86_64": "amd64", "x64": "amd64", "aarch64": "arm64"}
	archRE       = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)
	versionRE    = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){0,3}$`)
	variantRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	stuckRE      = regexp.MustCompile(`^([a-z][a-z._-]*?)[ :_-]?v?([0-9]+(?:\.[0-9]+)*)$`)
	javaUpdateRE = regexp.MustCompile(`^(?:1\.8\.0[._]|8u)([0-9]{1,4})$`)
	osRE         = regexp.MustCompile(`^[a-z]{1,20}$`)
)

// Normalize checks a request and fills in the defaults.
func Normalize(r model.Request) (model.Request, error) {
	clean := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	oneOf := func(name string, v *string, def string, allowed ...string) error {
		if *v = clean(*v); *v == "" {
			*v = def
		}
		if !slices.Contains(allowed, *v) {
			return fmt.Errorf("%s must be one of: %s", name, strings.Join(allowed, ", "))
		}
		return nil
	}
	r.Family = clean(r.Family)
	if a, ok := familyAliases[r.Family]; ok {
		r.Family = a
	}
	r.Version = strings.TrimPrefix(clean(r.Version), "v")
	r.Version = releaseLine(r.Family, r.Version)
	if update, _, ok := strings.Cut(r.Version, "-b"); ok && javaUpdateRE.MatchString(update) {
		return r, fmt.Errorf("version cannot have a Java build number, because it is not checked; ask for %s", update)
	}
	if r.Version != "" && !versionRE.MatchString(r.Version) {
		return r, fmt.Errorf("version must be a number such as 3.13; leave it empty for the newest supported version")
	}
	if r.Variant = clean(r.Variant); r.Variant != "" && !variantRE.MatchString(r.Variant) {
		return r, fmt.Errorf("variant must be a name such as jre or fpm")
	}
	var archs []string
	for _, a := range r.Arch {
		if a = strings.TrimPrefix(clean(a), "linux/"); a == "" {
			continue
		}
		if v, ok := archAliases[a]; ok {
			a = v
		}
		if !archRE.MatchString(a) {
			return r, fmt.Errorf("arch must look like amd64 or arm64")
		}
		archs = append(archs, a)
	}
	if len(archs) == 0 {
		archs = []string{"amd64"}
	}
	slices.Sort(archs)
	r.Arch = slices.Compact(archs)
	if err := oneOf("libc", &r.Libc, "any", "any", "glibc", "musl"); err != nil {
		return r, err
	}
	if err := oneOf("needs_shell", &r.NeedsShell, "unknown", "yes", "no", "unknown"); err != nil {
		return r, err
	}
	if err := oneOf("priority", &r.Priority, "security", "security", "balanced", "size"); err != nil {
		return r, err
	}
	if r.OS = clean(r.OS); r.OS == "" {
		r.OS = "any"
	}
	if !osRE.MatchString(r.OS) {
		return r, fmt.Errorf("os must be a name such as debian or alpine")
	}
	if len(r.Sources) == 0 {
		r.Sources = []string{"official", "verified"}
	}
	r.Sources = slices.Clone(r.Sources)
	for i := range r.Sources {
		if err := oneOf("sources", &r.Sources[i], "", "official", "verified", "community"); err != nil {
			return r, err
		}
	}
	if r.MaxCandidates == 0 {
		r.MaxCandidates = defaultCandidates
	}
	if r.MaxCandidates < 1 || r.MaxCandidates > maxCandidates {
		return r, fmt.Errorf("max_candidates must be between 1 and %d", maxCandidates)
	}
	if r.MaxSizeMB < 0 || math.IsNaN(r.MaxSizeMB) {
		return r, fmt.Errorf("max_size_mb cannot be negative")
	}
	return r, nil
}

// releaseLine turns Java 8's older name, 1.8, into the one images use. An update,
// such as 1.8.0_392 or 8u392, stays an exact version: 8.0.392.
func releaseLine(family, version string) string {
	if !slices.Contains(javaFamilies, family) {
		return version
	}
	if version == "1.8" || version == "1.8.0" {
		return "8"
	}
	if m := javaUpdateRE.FindStringSubmatch(version); m != nil {
		return "8.0." + m[1]
	}
	return version
}

// SplitVersion separates a version stuck to a family name, so that java8 gives
// eclipse-temurin and 8. It reports false when there is none.
func SplitVersion(name string) (family, version string, ok bool) {
	m := stuckRE.FindStringSubmatch(name)
	if m == nil {
		return "", "", false
	}
	family = m[1]
	if a, ok := familyAliases[family]; ok {
		family = a
	}
	version = releaseLine(family, m[2])
	return family, version, versionRE.MatchString(version)
}

// Recommend filters and ranks the images of one family. The request must come
// from Normalize.
func Recommend(s model.Snapshot, r model.Request, asOf time.Time) (model.Result, error) {
	fam, ok := s.Families[r.Family]
	if !ok {
		names := make([]string, 0, len(s.Families))
		for n := range s.Families {
			names = append(names, n)
		}
		sort.Strings(names)
		return model.Result{}, fmt.Errorf("choose a family from the supported list: %s", strings.Join(names, ", "))
	}
	res := model.Result{UseCase: r.UseCase, Arch: r.Arch, RunnersUp: []model.Scored{}, OtherCompared: []model.Scored{}, OtherVariants: []string{}, Rejected: []model.Rejected{},
		Warnings: []string{}, NextSteps: []string{},
		Freshness: model.Freshness{CheckedAt: s.CheckedAt, Sources: []string{}}}

	if fam.Deprecated {
		res.Message = "Docker lists the " + r.Family + " image as deprecated or no longer maintained. Details: https://hub.docker.com/_/" + r.Family
		if len(fam.Alternatives) > 0 {
			res.Message += " Official alternatives: " + strings.Join(fam.Alternatives, ", ") + "."
		}
		return res, nil
	}

	want := WithVersion(s, r, asOf).Version
	var fit []model.Image
	for _, img := range s.Images {
		if img.Family != r.Family {
			continue
		}
		if filter, reason := reject(img, s, fam, r, want, asOf); filter != "" {
			res.Rejected = append(res.Rejected, model.Rejected{Image: img.Ref(), Filter: filter, Reason: reason})
			continue
		}
		fit = append(fit, img)
	}
	mixed := slices.ContainsFunc(fit, func(i model.Image) bool { return i.OS != fit[0].OS })
	var kept []model.Scored
	for _, img := range fit {
		kept = append(kept, score(img, s, r.Arch, presets[r.Priority], asOf))
	}
	for _, u := range s.Unsupported {
		if u.Family == r.Family {
			res.Rejected = append(res.Rejected, model.Rejected{Image: u.Image, Filter: cannotCheck, Reason: u.Reason})
		}
	}
	res.OtherVariants = otherVariants(s, fam, r, want)
	sort.Slice(res.Rejected, func(i, j int) bool { return res.Rejected[i].Image < res.Rejected[j].Image })
	if len(kept) == 0 {
		if res.Message = versionProblem(s, r, fam, asOf); res.Message == "" {
			res.Message = nothingLeft(res, r, want)
		}
		return res, nil
	}
	kept = rank(kept, r.Priority)
	res.Summary = summary(kept[0], r.Arch, s.KEV != nil)
	res.Tiebreaker = tiebreaker(kept, r.Priority)
	res.Why = why(kept, res, r.Priority)
	for n := range kept {
		kept[n].SizeMB = shownMB(kept[n].SizeMB) // the exact size decided ties
	}
	ranked := kept
	if len(kept) > r.MaxCandidates {
		kept = kept[:r.MaxCandidates]
	}
	res.Pick = &kept[0]
	for _, i := range fit {
		if i.Ref() != res.Pick.Image {
			continue
		}
		res.Pick.DigestByArch = map[string]string{}
		for _, a := range r.Arch {
			p, _ := platform(i, a)
			res.Pick.DigestByArch[a] = p.Digest
		}
	}
	rest := kept[1:]
	n := min(2, len(rest))
	res.RunnersUp = append(res.RunnersUp, rest[:n]...)
	res.OtherCompared = append(res.OtherCompared, rest[n:]...)
	res.Warnings = append(res.Warnings, warnings(ranked, len(kept), mixed, r)...)
	res.NextSteps = nextSteps(ranked, len(kept))
	return res, nil
}

// defaultCycle is the newest supported release line that Docker publishes. Families
// with long-term support lines use the newest of those.
func defaultCycle(s model.Snapshot, family string, asOf time.Time) string {
	offered := map[string]bool{}
	for _, i := range s.Images {
		if i.Family == family {
			offered[i.Version] = true
		}
	}
	first, hasLTS := "", false
	var cycles []model.Cycle
	for _, c := range s.Families[family].Cycles {
		if offered[c.Name] {
			cycles = append(cycles, c)
			hasLTS = hasLTS || c.LTS != ""
		}
	}
	for _, c := range cycles {
		if ended(c, asOf) {
			continue
		}
		if first == "" {
			first = c.Name
		}
		if !hasLTS || (c.LTS != "" && c.LTS <= asOf.Format(dateLayout)) {
			return c.Name
		}
	}
	return first
}

func ended(c model.Cycle, asOf time.Time) bool { return c.Over(asOf.Format(dateLayout)) }

func cycleOf(f model.Family, version string) (model.Cycle, bool) {
	for _, c := range f.Cycles {
		if c.Name == version {
			return c, true
		}
	}
	return model.Cycle{}, false
}

// hasVariant reports whether an image is the requested variant, or the default
// one when none is requested.
func hasVariant(i model.Image, want, def string) bool {
	if want == "" || want == "default" {
		return i.Variant == def
	}
	return i.Variant == want || slices.Contains(i.VariantNames, want)
}

func variantName(v string) string {
	if v == "" {
		return "default"
	}
	return v
}

// otherVariants lists what else the family offers in the wanted version.
func otherVariants(s model.Snapshot, f model.Family, r model.Request, want string) []string {
	out := []string{}
	for _, i := range s.Images {
		if i.Family == r.Family && !hasVariant(i, r.Variant, f.DefaultVariant) && (want == "" || inLine(want, i.Version)) {
			out = append(out, variantName(i.Variant))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// inLine reports whether a requested version belongs to a release line: 3.13.2
// and 3 both match 3.13, but 3.1 does not. otherPatch then compares 3.13.2 with
// what the line holds now.
func inLine(want, line string) bool {
	return want == line || strings.HasPrefix(want, line+".") || strings.HasPrefix(line, want+".")
}

// otherPatch reports whether an exact version was asked for, such as 3.13.2, and
// the image is known to hold another one of the same line.
func otherPatch(want string, i model.Image) bool {
	return strings.HasPrefix(want, i.Version+".") && i.Patch != "" && !inLine(want, i.Patch)
}

// unproven reports whether an exact version was asked for that the names of the
// image do not confirm.
func unproven(want string, i model.Image) bool {
	return strings.HasPrefix(want, i.Version+".") && want != i.Patch && !strings.HasPrefix(i.Patch, want+".")
}

func most(patch, version string) string {
	if patch != "" {
		return patch
	}
	return version
}

// ExactTags uses the tags that name the exact version when the request does.
// Docker can move 3.13-slim after its list was read, but not 3.13.9-slim.
func ExactTags(images []model.Image, r model.Request) []model.Image {
	out := slices.Clone(images)
	for n, i := range out {
		if i.ExactTag != "" && strings.HasPrefix(r.Version, i.Version+".") {
			out[n].Tag = i.ExactTag
		}
		out[n].Alternatives = ExactTags(i.Alternatives, r)
	}
	return out
}

func platform(i model.Image, arch string) (model.Platform, bool) {
	for _, p := range i.Platforms {
		if p.Arch == arch {
			return p, true
		}
	}
	return model.Platform{}, false
}

// Candidates returns the images worth looking inside: the ones that pass every
// filter that needs no contents, newest version first. An image that does not is
// replaced by one of its alternatives, if that does. The request must have a
// version, unless the images have none.
func Candidates(s model.Snapshot, r model.Request, asOf time.Time) []model.Image {
	f := s.Families[r.Family]
	want := r.Version
	var out []model.Image
	for _, i := range s.Images {
		if i.Family != r.Family {
			continue
		}
		if filter, _ := rejectByName(i, f, r, want, asOf); filter == "" {
			out = append(out, i)
		} else if others := Alternatives(s, i, r, asOf); len(others) > 0 {
			// Another distribution release can have a build for a processor type
			// that the usual one lacks.
			o := others[0]
			o.Alternatives = others[1:]
			out = append(out, o)
		}
	}
	position := func(i model.Image) int {
		return slices.IndexFunc(f.Cycles, func(c model.Cycle) bool { return c.Name == i.Version })
	}
	sort.SliceStable(out, func(i, j int) bool { return position(out[i]) < position(out[j]) })
	return out
}

// Fits reports whether an image that was looked inside passes every filter.
func Fits(i model.Image, s model.Snapshot, r model.Request, asOf time.Time) bool {
	filter, _ := reject(i, s, s.Families[r.Family], r, r.Version, asOf)
	return filter == ""
}

// Attacked reports whether an image that fits has a vulnerability that is being
// used in attacks. It is then only recommended when no other image fits.
func Attacked(i model.Image, s model.Snapshot, r model.Request) bool {
	for _, a := range r.Arch {
		p, _ := platform(i, a)
		if slices.ContainsFunc(activeVulns(p), func(v model.Vuln) bool { return slices.Contains(s.KEV, v.ID) }) {
			return true
		}
	}
	return false
}

// Alternatives returns the builds of an image on other distribution releases that
// could fit the request, going by their names. Docker lists the newest first.
func Alternatives(s model.Snapshot, i model.Image, r model.Request, asOf time.Time) []model.Image {
	var out []model.Image
	for _, o := range i.Alternatives {
		system := official.Distribution(o.Tag)
		if filter, _ := rejectByName(o, s.Families[r.Family], r, r.Version, asOf); filter != "" ||
			(r.OS != "any" && r.OS != system) || (r.Libc != "any" && (r.Libc == "musl") != (system == "alpine")) {
			continue
		}
		out = append(out, o)
	}
	return out
}

// WithVersion fills in the version to use when the request names none. It must
// be settled before the lookups, which can remove images.
func WithVersion(s model.Snapshot, r model.Request, asOf time.Time) model.Request {
	if r.Version == "" {
		r.Version = defaultCycle(s, r.Family, asOf)
	}
	return r
}

func rejectByName(i model.Image, f model.Family, r model.Request, want string, asOf time.Time) (filter, reason string) {
	c, _ := cycleOf(f, i.Version)
	switch {
	case ended(c, asOf):
		return "support", strings.TrimSpace("support ended " + c.EOL)
	case want != "" && i.Version == "":
		return "version", "has no version in its name"
	case want != "" && !inLine(want, i.Version):
		return "version", fmt.Sprintf("is version %s, not %s", i.Version, want)
	case otherPatch(want, i):
		return "version", fmt.Sprintf("is version %s, not %s", i.Patch, want)
	case !hasVariant(i, r.Variant, f.DefaultVariant):
		return "variant", "is the " + variantName(i.Variant) + " variant"
	case unproven(want, i):
		return cannotCheck, fmt.Sprintf("its names only say version %s, so it may not be %s", most(i.Patch, i.Version), want)
	case !slices.Contains(r.Sources, i.Publisher):
		return "publisher", "publisher is " + i.Publisher
	}
	for _, a := range r.Arch {
		if _, ok := platform(i, a); !ok {
			return "arch", "has no " + a + " build"
		}
	}
	return "", ""
}

func reject(i model.Image, s model.Snapshot, f model.Family, r model.Request, want string, asOf time.Time) (filter, reason string) {
	if filter, reason = rejectByName(i, f, r, want, asOf); filter != "" {
		return filter, reason
	}
	for _, a := range r.Arch {
		if p, _ := platform(i, a); p.Digest == "" {
			return cannotCheck, "was not looked up"
		}
	}
	switch {
	case i.OSEnded:
		return "support", fmt.Sprintf("is built on %s %s, which is out of support, so its vulnerability data is incomplete", i.OS, i.OSVersion)
	case r.OS != "any" && r.OS != i.OS:
		return "os", "is " + i.OS
	case r.Libc != "any" && r.Libc != i.Libc:
		return "libc", "uses " + i.Libc
	case r.NeedsShell == "yes" && !i.HasShell:
		return "shell", "has no shell"
	}
	for _, a := range r.Arch {
		p, _ := platform(i, a)
		if r.MaxSizeMB > 0 && p.SizeMB > r.MaxSizeMB {
			return "size", fmt.Sprintf("is %.1f MB on %s", shownMB(p.SizeMB), a)
		}
		for _, v := range activeVulns(p) {
			if v.Fixable && slices.Contains(s.KEV, v.ID) {
				return "known-exploited", v.ID + " is being exploited and already has a fix"
			}
		}
	}
	return "", ""
}

// score rates an image by its own facts alone, so that it does not depend on
// what the image is compared with. Each processor type gets a score of its own
// and the lowest counts, so an image that is better on every one of them is
// better overall.
func score(i model.Image, s model.Snapshot, archs []string, w weights, asOf time.Time) model.Scored {
	out := model.Scored{Image: i.Ref(), Pinned: i.Pinned(), Version: most(i.Patch, i.Version), Variant: variantName(i.Variant), OS: i.OS + " " + i.OSVersion, Libc: i.Libc, HasShell: i.HasShell, OSSupported: i.OSEOL}
	shared := model.Breakdown{}
	rtSup, hasRuntimeSupport := 0.0, false
	if c, ok := cycleOf(s.Families[i.Family], i.Version); ok {
		out.Supported = c.EOL
		if t, err := time.Parse(dateLayout, c.EOL); err == nil {
			rtSup, hasRuntimeSupport = clamp(days(asOf, t)/30.4/24), true
		}
	}
	hasPlatformOSEOL := slices.ContainsFunc(i.Platforms, func(pl model.Platform) bool { return pl.OSEOL != "" })
	if i.Publisher == "official" || i.Publisher == "verified" {
		shared.Trust = w.trust
	}
	out.ScoreByArch = map[string]float64{}
	lowest := math.Inf(1)
	for n, a := range archs {
		p, _ := platform(i, a)
		// The largest download and the oldest build are shown, whichever
		// processor type they are for. The date is left out if one is unknown.
		if n == 0 || p.Created < out.Rebuilt { // an unknown date is empty, and stays
			out.Rebuilt = p.Created
		}
		out.SizeMB = max(out.SizeMB, p.SizeMB)
		b := shared
		if hasRuntimeSupport {
			sup := rtSup
			platOS := p.OS
			if platOS == "" {
				platOS = i.OS
			}
			if platOS != "scratch" {
				osEOL := p.OSEOL
				if osEOL == "" && !hasPlatformOSEOL {
					osEOL = i.OSEOL
				}
				if osT, err := time.Parse(dateLayout, osEOL); err == nil {
					sup = min(sup, clamp(days(asOf, osT)/30.4/12))
				} else {
					sup = 0
				}
			}
			b.Support = w.support * sup
		}
		b.Security = w.security / (1 + penalty(activeVulns(p), s.KEV)/penaltyScale)
		b.Packages = w.packages * clamp(1-math.Log10(max(float64(packageCount(p)), packageBaseCount)/packageBaseCount))
		if t, err := time.Parse(dateLayout, p.Created); err == nil {
			b.Rebuild = w.rebuild * clamp((90-days(t, asOf))/(90-14))
		}
		b.Size = w.size * clamp(1-math.Log10(max(p.SizeMB, 10)/10)/2)
		total := b.Security + b.Packages + b.Rebuild + b.Support + b.Trust + b.Size
		rounded := round(total)
		out.ScoreByArch[a] = rounded
		if rounded < lowest {
			lowest, out.ScoredArch = rounded, a
			out.Breakdown = model.Breakdown{Security: round(b.Security), Packages: round(b.Packages), Rebuild: round(b.Rebuild), Support: round(b.Support), Trust: round(b.Trust), Size: round(b.Size)}
		} else if rounded == lowest {
			out.ScoredArch = "" // no single one is the lowest
		}
	}
	out.Score = lowest
	out.Vulns = countVulns(i, s.KEV, archs)
	if len(archs) == 1 {
		out.ScoreByArch, out.ScoredArch = nil, ""
	}
	return out
}

// penalty adds up what the vulnerabilities of one build cost it.
func penalty(vulns []model.Vuln, kev []string) float64 {
	sum, exploited := 0.0, map[string]bool{}
	for _, v := range vulns {
		// Vulnerabilities with no fix cost nothing. Debian and Ubuntu list them,
		// but Alpine and others mostly do not, so counting them would punish the
		// more open ones.
		if v.Fixable {
			pts := severityPoints[v.Severity]
			if pts == 0 {
				pts = severityPoints["UNKNOWN"]
			}
			sum += pts
		}
		if slices.Contains(kev, v.ID) {
			exploited[v.ID] = true
		}
	}
	return sum + exploitedPenalty*float64(len(exploited))
}

// packageCount returns the number of installed packages on a platform, falling
// back to len(p.Packages) for synthetic snapshots that omit PackageCount.
func packageCount(p model.Platform) int {
	if p.PackageCount > 0 {
		return p.PackageCount
	}
	return len(p.Packages)
}

// activeVulns returns the platform's vulnerabilities excluding any marked
// not_affected by OpenVEX.
func activeVulns(p model.Platform) []model.Vuln {
	if len(p.NotAffected) == 0 {
		return p.Vulns
	}
	out := make([]model.Vuln, 0, len(p.Vulns))
	for _, v := range p.Vulns {
		if !slices.Contains(p.NotAffected, v.ID) {
			out = append(out, v)
		}
	}
	return out
}

// countVulns counts each vulnerability once. The same one can be worse, or lack
// a fix, in only some packages or on only some processor types. How bad it is and
// whether it has a fix are only ever read from the same place, so that a fix in
// one does not hide a problem in another.
func countVulns(i model.Image, kev, archs []string) model.VulnSummary {
	out, all := model.VulnSummary{KnownExploited: []string{}}, []model.Vuln{}
	if len(archs) > 1 {
		out.ByArch = map[string]model.VulnCount{}
	}
	activeIDs := map[string]bool{}
	var excludedAll []string
	var excludedKEV []string
	var excludedByArch map[string][]string
	for _, a := range archs {
		p, _ := platform(i, a)
		active := activeVulns(p)
		all = append(all, active...)
		for _, v := range active {
			activeIDs[v.ID] = true
		}
		if len(archs) > 1 {
			out.ByArch[a], _ = count(active)
		}
		var archExcluded []string
		for _, v := range p.Vulns {
			if slices.Contains(p.NotAffected, v.ID) {
				archExcluded = append(archExcluded, v.ID)
				excludedAll = append(excludedAll, v.ID)
				if slices.Contains(kev, v.ID) {
					excludedKEV = append(excludedKEV, v.ID)
				}
			}
		}
		if len(archExcluded) > 0 && len(archs) > 1 {
			slices.Sort(archExcluded)
			archExcluded = slices.Compact(archExcluded)
			if excludedByArch == nil {
				excludedByArch = map[string][]string{}
			}
			excludedByArch[a] = archExcluded
		}
	}
	out.VulnCount, out.PartlyFixable = count(all)
	for _, v := range all {
		if slices.Contains(kev, v.ID) {
			out.KnownExploited = append(out.KnownExploited, v.ID)
		}
	}
	slices.Sort(out.KnownExploited)
	out.KnownExploited = slices.Compact(out.KnownExploited)
	// Global NotAffected only lists CVEs with no active occurrence on any
	// requested platform; per-platform exclusions go in NotAffectedByArch.
	for _, id := range excludedAll {
		if !activeIDs[id] {
			out.NotAffected = append(out.NotAffected, id)
		}
	}
	slices.Sort(out.NotAffected)
	out.NotAffected = slices.Compact(out.NotAffected)
	for _, id := range excludedKEV {
		if !activeIDs[id] {
			out.KnownExploitedNotAffected = append(out.KnownExploitedNotAffected, id)
		}
	}
	slices.Sort(out.KnownExploitedNotAffected)
	out.KnownExploitedNotAffected = slices.Compact(out.KnownExploitedNotAffected)
	out.NotAffectedByArch = excludedByArch
	return out
}

// count counts each ID once. partly is how many have a fix in only some of the
// places that they are listed for.
func count(vulns []model.Vuln) (out model.VulnCount, partly int) {
	type finding struct{ fixed, unfixed, severeFixed, severeUnfixed bool }
	all := map[string]finding{}
	for _, v := range vulns {
		f := all[v.ID]
		if v.Fixable {
			f.fixed, f.severeFixed = true, f.severeFixed || v.Severe()
		} else {
			f.unfixed, f.severeUnfixed = true, f.severeUnfixed || v.Severe()
		}
		all[v.ID] = f
	}
	for _, f := range all {
		out.Total++
		if f.fixed {
			out.Fixable++
			if f.unfixed {
				partly++
			}
		}
		if f.severeUnfixed {
			out.UnfixedCritHigh++
		} else if f.severeFixed {
			out.FixableCritHigh++
		}
	}
	return out, partly
}

func clamp(v float64) float64         { return max(0, min(1, v)) }
func days(from, to time.Time) float64 { return math.Floor(to.Sub(from).Hours() / 24) }
func round(v float64) float64         { return math.Round(v*10) / 10 }

// shownMB rounds a size up, so that an image never looks smaller than a limit
// that it is over. The small number keeps 1.1 from becoming 1.2.
func shownMB(v float64) float64 { return math.Ceil(v*10-1e-6) / 10 }

// attacked reports whether the image has a vulnerability that is being used in
// attacks. Those with a fix were rejected earlier, so this one has none.
func attacked(i model.Scored) bool { return len(i.Vulns.KnownExploited) > 0 }

// rank puts every image that is not attacked first, and orders each group by
// score.
func rank(in []model.Scored, priority string) []model.Scored {
	return append(byScore(slices.DeleteFunc(slices.Clone(in), attacked), priority),
		byScore(slices.DeleteFunc(slices.Clone(in), func(i model.Scored) bool { return !attacked(i) }), priority)...)
}

// byScore sorts by score. Unless priority is "size", a glibc image within
// tieMargin of a non-glibc leader beats it for compatibility, while higher
// score still wins among images with the same libc. Exact score ties break by
// libc and download size.
func byScore(left []model.Scored, priority string) []model.Scored {
	sort.Slice(left, func(i, j int) bool {
		if left[i].Score != left[j].Score {
			return left[i].Score > left[j].Score
		}
		return betterExact(left[i], left[j], priority)
	})
	if priority == "size" {
		return left
	}
	out := make([]model.Scored, 0, len(left))
	for len(left) > 0 {
		best := 0
		for i := 1; i < len(left) && tie(left[0].Score, left[i].Score); i++ {
			if better(left[i], left[best]) {
				best = i
			}
		}
		out = append(out, left[best])
		left = slices.Delete(left, best, best+1)
	}
	return out
}

// summary puts the pick's vulnerabilities in words, because an empty list of
// known-exploited ones is easily misread as no vulnerabilities at all.
func summary(pick model.Scored, archs []string, kevRead bool) string {
	v := pick.Vulns
	checked := fmt.Sprintf("%s (%s)", pick.Image, strings.Join(archs, ", "))
	if v.Total == 0 {
		if len(v.NotAffected) > 0 {
			noun := "vulnerabilities"
			if len(v.NotAffected) == 1 {
				noun = "vulnerability"
			}
			out := fmt.Sprintf("No active vulnerabilities remain for %s (%d %s excluded as not_affected by OpenVEX).", checked, len(v.NotAffected), noun)
			if len(v.KnownExploitedNotAffected) > 0 {
				out += " Known to be used in attacks (excluded as not_affected by OpenVEX): " + strings.Join(v.KnownExploitedNotAffected, ", ") + "."
			}
			return out
		}
		return "No known vulnerabilities were found in the software listed for " + checked + "."
	}
	noun := "vulnerabilities"
	if v.Total == 1 {
		noun = "vulnerability"
	}
	out := fmt.Sprintf("%s has %d known %s. ", checked, v.Total, noun)
	if v.Fixable == 0 {
		out += "No update fixes any of them yet."
	} else {
		out += fmt.Sprintf("%d can be fixed by an update, including %d critical or high.", v.Fixable, v.FixableCritHigh)
	}
	if v.PartlyFixable > 0 {
		out += fmt.Sprintf(" For %d of those, the fix does not cover every package or processor type that is affected.", v.PartlyFixable)
	}
	if v.UnfixedCritHigh > 0 {
		out += fmt.Sprintf(" %d critical or high have no fix yet.", v.UnfixedCritHigh)
	}
	switch {
	case !kevRead:
		return out + " Whether any are being used in attacks could not be checked."
	case len(v.KnownExploited) > 0:
		out += " Known to be used in attacks: " + strings.Join(v.KnownExploited, ", ") + "."
		if len(v.KnownExploitedNotAffected) > 0 {
			out += " Also on the known-exploited list (excluded as not_affected by OpenVEX): " + strings.Join(v.KnownExploitedNotAffected, ", ") + "."
		}
		return out
	case len(v.KnownExploitedNotAffected) > 0:
		return out + " Known to be used in attacks (excluded as not_affected by OpenVEX): " + strings.Join(v.KnownExploitedNotAffected, ", ") + "."
	}
	return out + " None are known to be used in attacks."
}

// tiebreaker explains a pick that the score alone did not decide.
func tiebreaker(ranked []model.Scored, priority string) string {
	ranked = rivals(ranked)
	pick := ranked[0]
	var higher, exact []string
	exactSameLibc := false
	alphabet := false
	for _, i := range ranked[1:] {
		switch {
		case i.Score > pick.Score:
			higher = append(higher, i.Image)
		case i.Score == pick.Score:
			exact = append(exact, i.Image)
			if (i.Libc == "glibc") == (pick.Libc == "glibc") {
				exactSameLibc = true
				if i.SizeMB == pick.SizeMB {
					alphabet = true
				}
			}
		}
	}
	if len(higher) == 0 && len(exact) == 0 {
		return ""
	}
	last := ""
	if alphabet {
		last = ", then the first name in the alphabet"
	}
	if len(higher) > 0 {
		if !exactSameLibc {
			return fmt.Sprintf("Scores within %.0f points of the best count as a tie for glibc. That put %s ahead of %s.", tieMargin, pick.Image, strings.Join(append(exact, higher...), ", "))
		}
		return fmt.Sprintf("Scores within %.0f points of the best count as a tie for glibc, with exact ties decided by glibc, then the smaller download%s. That put %s ahead of %s.", tieMargin, last, pick.Image, strings.Join(append(exact, higher...), ", "))
	}
	order := "glibc, then the smaller download"
	if priority == "size" {
		order = "the smaller download, then glibc"
	}
	return fmt.Sprintf("Images with the same score are decided by %s%s. That put %s ahead of %s.", order, last, pick.Image, strings.Join(exact, ", "))
}

// rivals are the pick and the images that only the score put behind it.
func rivals(ranked []model.Scored) []model.Scored {
	n := 1
	for n < len(ranked) && attacked(ranked[n]) == attacked(ranked[0]) {
		n++
	}
	return ranked[:n]
}

// passedOver explains a pick that went ahead of attacked images that would
// otherwise have beaten it under the active ranking rule.
func passedOver(ranked []model.Scored, priority string) string {
	pick := ranked[0]
	var out []string
	for _, i := range ranked[len(rivals(ranked)):] {
		if byScore([]model.Scored{pick, i}, priority)[0].Image == i.Image {
			out = append(out, fmt.Sprintf("%s (%.1f points)", i.Image, i.Score))
		}
	}
	if len(out) == 0 {
		return ""
	}
	return fmt.Sprintf("%s (%.1f points) goes ahead of %s, because an image with a vulnerability that is being used in attacks only comes first when no other image compared fits.", pick.Image, pick.Score, strings.Join(out, ", "))
}

// why says in a sentence what put the pick first. It needs every ranked image,
// including those that MaxCandidates leaves out of the answer.
func why(ranked []model.Scored, res model.Result, priority string) string {
	pick := ranked[0]
	if over := passedOver(ranked, priority); over != "" {
		return strings.TrimSpace(over + " " + res.Tiebreaker)
	}
	if res.Tiebreaker != "" {
		return res.Tiebreaker
	}
	if len(ranked) == 1 {
		others := 0
		for _, x := range res.Rejected {
			// Nobody asked for these, so they were never in the running.
			if x.Filter != "version" && x.Filter != "variant" {
				others++
			}
		}
		switch others {
		case 0:
			return pick.Image + " is the only image compared that fits the request."
		case 1:
			return pick.Image + " is the only image left. The other one was rejected for the reason below."
		}
		return fmt.Sprintf("%s is the only image left. The other %d were rejected for the reasons below.", pick.Image, others)
	}
	if len(rivals(ranked)) == 1 {
		return pick.Image + " is the only image compared that fits the request and has no vulnerability that is being used in attacks."
	}
	next := ranked[1]
	p, n := pick.Breakdown, next.Breakdown
	reason, lead := "", 0.0
	for _, c := range []struct {
		lead   float64
		reason string
	}{
		{p.Security - n.Security, "its vulnerabilities cost it fewer points"},
		{p.Size - n.Size, "it is a smaller download"},
		{p.Packages - n.Packages, "it has fewer installed packages"},
		{p.Support - n.Support, "it is supported for longer"},
		{p.Rebuild - n.Rebuild, "it was rebuilt more recently"},
		{p.Trust - n.Trust, "its publisher is more trusted"},
	} {
		if c.lead > lead {
			reason, lead = c.reason, c.lead
		}
	}
	if lead <= 0 {
		return fmt.Sprintf("%s scored %.1f points more than the runner-up, %s.", pick.Image, pick.Score-next.Score, next.Image)
	}
	return fmt.Sprintf("%s scored %.1f points more than the runner-up, %s, mainly because %s.", pick.Image, pick.Score-next.Score, next.Image, reason)
}

func tie(top, score float64) bool { return top-score < tieMargin+1e-9 }

func better(a, b model.Scored) bool {
	if (a.Libc == "glibc") != (b.Libc == "glibc") {
		return a.Libc == "glibc"
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	return betterExact(a, b, "")
}

func betterExact(a, b model.Scored, priority string) bool {
	if priority == "size" {
		if a.SizeMB != b.SizeMB {
			return a.SizeMB < b.SizeMB
		}
		if (a.Libc == "glibc") != (b.Libc == "glibc") {
			return a.Libc == "glibc"
		}
		return a.Image < b.Image
	}
	if (a.Libc == "glibc") != (b.Libc == "glibc") {
		return a.Libc == "glibc"
	}
	if a.SizeMB != b.SizeMB {
		return a.SizeMB < b.SizeMB
	}
	return a.Image < b.Image
}

// versionProblem explains a requested version that is unknown or out of support.
func versionProblem(s model.Snapshot, r model.Request, f model.Family, asOf time.Time) string {
	if r.Version == "" || len(s.Unsupported) > 0 {
		return "" // it exists, but could not be checked
	}
	newest, lastEOL, over := defaultCycle(s, r.Family, asOf), "", false
	for _, c := range f.Cycles {
		if !inLine(r.Version, c.Name) {
			continue
		}
		if !ended(c, asOf) {
			var have, patches []string
			fits, vague := false, false
			for _, i := range s.Images {
				if i.Family == r.Family && inLine(r.Version, i.Version) {
					switch {
					case otherPatch(r.Version, i):
						patches = append(patches, i.Patch)
					case unproven(r.Version, i):
						vague = true
					default:
						fits = true
					}
				}
				if i.Family == r.Family {
					have = append(have, i.Version)
				}
			}
			if fits {
				return ""
			}
			if len(patches) > 0 {
				slices.Sort(patches)
				return fmt.Sprintf("Docker's current %s %s images hold %s, not %s. Older exact versions are no longer rebuilt, so they are not recommended. Ask for version %s to use the current one.",
					r.Family, c.Name, strings.Join(slices.Compact(patches), " and "), r.Version, c.Name)
			}
			if vague {
				return fmt.Sprintf("Docker's names for the current %s %s images do not confirm that they hold %s. Ask for version %s to use them.", r.Family, c.Name, r.Version, c.Name)
			}
			slices.Sort(have)
			return fmt.Sprintf("%s version %s is supported, but Docker publishes no image for it. Published versions: %s.", r.Family, r.Version, strings.Join(slices.Compact(have), ", "))
		}
		over, lastEOL = true, max(lastEOL, c.EOL)
	}
	if over && lastEOL == "" {
		return fmt.Sprintf("%s version %s is out of support. The recommended version is %s.", r.Family, r.Version, newest)
	}
	if lastEOL == "" {
		return fmt.Sprintf("%s version %s is not a known release line. The recommended version is %s.", r.Family, r.Version, newest)
	}
	return fmt.Sprintf("%s version %s is out of support since %s. The recommended version is %s.", r.Family, r.Version, lastEOL, newest)
}

// variantProblem explains a variant that no image of the wanted version has.
func variantProblem(r model.Request, want string, have []string) string {
	msg := fmt.Sprintf("No %s image has the variant %q.", strings.TrimSpace(r.Family+" "+want), variantName(r.Variant))
	if name := official.WithoutDistribution(r.Variant); name != r.Variant {
		msg += " Slim, Alpine and other distribution builds are not variants. They are already compared within each one, so "
		if name == "" {
			msg += "leave variant out."
		} else {
			msg += fmt.Sprintf("ask for %q.", name)
		}
		msg += " To allow only one distribution, set os."
	}
	return msg + " Available variants: " + strings.Join(have, ", ") + "."
}

func nothingLeft(res model.Result, r model.Request, want string) string {
	rej := res.Rejected
	if len(rej) == 0 {
		return "Docker publishes no supported Linux build of this image for amd64 or arm64."
	}
	// What was not asked for does not explain why nothing is left.
	asked := slices.DeleteFunc(slices.Clone(rej), func(r model.Rejected) bool { return r.Filter == "version" || r.Filter == "variant" })
	if len(asked) > 0 {
		rej = asked
	} else if len(res.OtherVariants) > 0 {
		return variantProblem(r, want, res.OtherVariants)
	}
	count := map[string]int{}
	top := ""
	for _, r := range rej {
		count[r.Filter]++
	}
	for f, n := range count {
		if top == "" || n > count[top] || (n == count[top] && f < top) {
			top = f
		}
	}
	if count[cannotCheck] == len(rej) {
		return "This image cannot be checked reliably, so there is no recommendation. Reason: " + rej[0].Reason + "."
	}
	msg := fmt.Sprintf("No image passed the filters. The %q filter removed the most: %d of %d.", top, count[top], len(rej))
	if len(res.OtherVariants) > 0 {
		msg += " Other variants: " + strings.Join(res.OtherVariants, ", ") + "."
	}
	return msg
}

// warnings needs every ranked image, like nextSteps. Only the first few are shown.
func warnings(ranked []model.Scored, shown int, mixed bool, r model.Request) []string {
	var out []string
	pick := ranked[0]
	if mixed {
		out = append(out, "The compared images use different Linux distributions, and not all of them list vulnerabilities that have no fix, so the totals are not directly comparable. The scores are: they leave those out, unless they are being used in attacks.")
	}
	var glibcFallback *model.Scored
	if strings.Contains(pick.Libc, "musl") && r.Libc == "any" {
		instead := "ask again with libc set to glibc"
		if n := slices.IndexFunc(ranked, func(i model.Scored) bool { return i.Libc == "glibc" && !attacked(i) }); n > 0 {
			instead = "use " + ranked[n].Pinned + ", which uses glibc"
			glibcFallback = &ranked[n]
		}
		out = append(out, "The pick uses musl, not glibc. Some prebuilt packages do not support musl; if the build fails because of that, "+instead+".")
	}
	if !pick.HasShell && r.NeedsShell == "unknown" {
		out = append(out, "The pick has no shell, so shell-based start scripts and debugging will not work.")
	}
	if pick.Supported == "" {
		out = append(out, "No support end date is published for this image, so it scores 0 for support. Check the project's own support policy.")
	} else if pick.OSSupported == "" && strings.TrimSpace(pick.OS) != "scratch" {
		if pick.Breakdown.Support == 0 {
			out = append(out, "No support end date is published for the Linux distribution in this image, so it scores 0 for support. Check the distribution's support policy.")
		} else {
			out = append(out, "No support end date is published for the Linux distribution on at least one processor type in this image, so that build scores 0 for support. Check the distribution's support policy.")
		}
	}
	if attacked(pick) {
		out = append(out, "The pick contains a known-exploited vulnerability with no fix yet: "+strings.Join(pick.Vulns.KnownExploited, ", ")+".")
	}
	disclosed := map[string]bool{}
	discloseVEX := func(i model.Scored) {
		if disclosed[i.Image] {
			return
		}
		if w := vexWarning(i, r.Arch); w != "" {
			disclosed[i.Image] = true
			out = append(out, w)
		}
	}
	discloseVEX(pick)
	for _, i := range ranked[1:shown] {
		if attacked(i) {
			out = append(out, i.Image+" was compared but is not a safe fallback. It contains a known-exploited vulnerability with no fix yet: "+strings.Join(i.Vulns.KnownExploited, ", ")+".")
		}
		discloseVEX(i)
	}
	// Also disclose any VEX exclusions on every recommended fallback (both the
	// ordinary next step and any glibc compatibility fallback) even when
	// max_candidates hid it from the displayed list.
	for _, i := range ranked[1:] {
		if !attacked(i) {
			discloseVEX(i)
			break
		}
	}
	if glibcFallback != nil {
		discloseVEX(*glibcFallback)
	}
	return out
}

func vexWarning(i model.Scored, archs []string) string {
	var msg string
	if len(i.Vulns.NotAffectedByArch) > 0 {
		var parts []string
		for _, a := range archs {
			if ids := i.Vulns.NotAffectedByArch[a]; len(ids) > 0 {
				parts = append(parts, fmt.Sprintf("%s: %s", a, strings.Join(ids, ", ")))
			}
		}
		if len(parts) > 0 {
			msg = fmt.Sprintf("OpenVEX excluded vulnerabilities as not_affected on %s (%s).", i.Image, strings.Join(parts, "; "))
		}
	} else if len(i.Vulns.NotAffected) > 0 {
		noun := "vulnerabilities"
		if len(i.Vulns.NotAffected) == 1 {
			noun = "vulnerability"
		}
		msg = fmt.Sprintf("OpenVEX excluded %d %s as not_affected on %s (%s): %s.", len(i.Vulns.NotAffected), noun, i.Image, strings.Join(archs, ", "), strings.Join(i.Vulns.NotAffected, ", "))
	}
	if msg != "" && len(i.Vulns.KnownExploitedNotAffected) > 0 {
		noun := "vulnerabilities"
		if len(i.Vulns.KnownExploitedNotAffected) == 1 {
			noun = "vulnerability"
		}
		msg += fmt.Sprintf(" Includes known-exploited %s: %s.", noun, strings.Join(i.Vulns.KnownExploitedNotAffected, ", "))
	}
	return msg
}

// nextSteps needs every ranked image, because the best fallback can be one that
// MaxCandidates leaves out of the answer. Only the first few are shown.
func nextSteps(ranked []model.Scored, shown int) []string {
	out := []string{
		"Use this exact line in the Dockerfile: FROM " + ranked[0].Pinned,
		"Build the application and run its tests on this image.",
	}
	if len(ranked) == 1 {
		return out
	}
	const failed = "If the build or tests fail because of the image, "
	for n, i := range ranked[1:] {
		if attacked(i) {
			continue
		}
		step := failed + "try the next one: " + i.Pinned
		if n+1 >= shown {
			step += fmt.Sprintf(" (it scored %.1f, and max_candidates left it out of this answer)", i.Score)
		}
		return append(out, step)
	}
	return append(out, failed+"ask the user what to do. Every other image compared that fits contains a vulnerability that is being used in attacks and has no fix yet.")
}
