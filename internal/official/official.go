// Package official turns Docker's list of Official Images into the images that
// can be recommended.
package official

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

// Build is one entry of a library file.
type Build struct {
	Tags  []string
	Archs []string
}

// Parse reads a library file and returns its Linux builds for amd64 and arm64.
func Parse(text string) []Build {
	var out []Build
	defaults := []string{"amd64"}
	for i, block := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n")+"\n", "\n\n") {
		f, last := map[string]string{}, ""
		for line := range strings.Lines(block) {
			line = strings.TrimRight(line, "\n")
			if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
				continue
			}
			if line[0] == ' ' || line[0] == '\t' {
				f[last] += " " + strings.TrimSpace(line)
				continue
			}
			k, v, _ := strings.Cut(line, ":")
			last = strings.TrimSpace(k)
			f[last] = strings.TrimSpace(v)
		}
		if f["Tags"] == "" {
			if a := f["Architectures"]; a != "" && i <= 1 {
				defaults = list(a)
			}
			continue
		}
		b := Build{Tags: append(list(f["Tags"]), list(f["SharedTags"])...)}
		archs := defaults
		if a := f["Architectures"]; a != "" {
			archs = list(a)
		}
		for _, a := range archs {
			switch a {
			case "amd64":
				b.Archs = append(b.Archs, "amd64")
			case "arm64v8":
				b.Archs = append(b.Archs, "arm64")
			}
		}
		if len(b.Archs) > 0 {
			out = append(out, b)
		}
	}
	return out
}

func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

var (
	prerelease = regexp.MustCompile(`(^|[-.])(rc|alpha|beta|ea|preview|nightly|snapshot|unstable|testing|canary|dev|develop|experimental|edge|milestone)([-.]?\d|[-.]|$)|\d(a|b|rc)\d|-M\d`)
	versionTag = regexp.MustCompile(`^v?(\d+(?:\.\d+){0,3})(?:-(.+))?$`)
	// Java's tags have a build number, as in 25.0.1_8-jdk.
	number = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)(?:[-_]|$)`)
	// Java 8 has tags such as 8u392-b08-jdk for 8.0.392.
	javaUpdate = regexp.MustCompile(`^8u(\d+)(?:-|$)`)
	// Azul puts its own version before Java's, as in 8.98-8.0.392-jdk.
	afterOwn = regexp.MustCompile(`^\d+\.\d+-(\d+(?:\.\d+){2,})(?:-|$)`)
	digits   = regexp.MustCompile(`^\d+(\.\d+)*$`)
	// Words in a tag that name the distribution rather than a different product.
	distro = regexp.MustCompile(`^(alpine|debian|ubuntu|fedora|centos|rocky(linux)?|alma(linux)?|oracle(linux)?|ol|ubi|al|amazonlinux|photon|wolfi|windowsservercore|nanoserver|ltsc|sid|forky|trixie|bookworm|bullseye|buster|resolute|questing|plucky|noble|jammy|focal)[\d.]*$`)
	small  = regexp.MustCompile(`^(slim|minimal|alpine[\d.]*)$`)
)

// variant is what is left of a tag suffix without distribution words: "fpm"
// for "fpm-alpine3.25". flavour separates full, slim and alpine builds.
func variant(suffix string) (name, flavour string) {
	var keep []string
	afterDistro := false
	flavour = "full"
	for _, w := range strings.Split(suffix, "-") {
		switch {
		case w == "":
		case small.MatchString(w):
			flavour = strings.TrimRight(w, "0123456789.")
			if flavour == "minimal" {
				flavour = "slim"
			}
			afterDistro = true
		case distro.MatchString(w):
			afterDistro = true
		case afterDistro && digits.MatchString(w): // the 3.24 in alpine-3.24
		default:
			keep = append(keep, w)
			afterDistro = false
		}
	}
	return strings.Join(keep, "-"), flavour
}

// WithoutDistribution removes slim and the distribution words from a variant
// name: "fpm-alpine" becomes "fpm", and "slim" becomes "".
func WithoutDistribution(name string) string {
	v, _ := variant(name)
	return v
}

// systems are the distributions that can be checked, by the word in a tag.
var systems = map[string]*regexp.Regexp{
	"alpine":    regexp.MustCompile(`^alpine[\d.]*$`),
	"debian":    regexp.MustCompile(`^(debian[\d.]*|forky|trixie|bookworm|bullseye|buster)$`),
	"ubuntu":    regexp.MustCompile(`^(ubuntu[\d.]*|resolute|questing|plucky|noble|jammy|focal)$`),
	"rocky":     regexp.MustCompile(`^rocky(linux)?[\d.]*$`),
	"almalinux": regexp.MustCompile(`^alma(linux)?[\d.]*$`),
}

// Distribution is the distribution that a tag names, or "" when it names none
// that can be checked.
func Distribution(tag string) string {
	for _, w := range strings.Split(tag, "-") {
		for name, re := range systems {
			if re.MatchString(w) {
				return name
			}
		}
	}
	return ""
}

type candidate struct {
	img     model.Image
	flavour string
	latest  bool
}

// Select picks one build for each supported release line, variant and flavour.
// The builds on other distribution releases become its alternatives.
// It returns them with the family's release lines, adding a line without a
// support date for each one that cycles does not know.
func Select(family string, builds []Build, cycles []model.Cycle, today string) ([]model.Image, []model.Cycle, string) {
	var all []candidate
	versioned := false
	// When "latest" itself has no version, the version-like tags are something
	// else, such as the distribution release in buildpack-deps:26.04.
	unversioned := slices.ContainsFunc(builds, func(b Build) bool {
		return slices.Contains(b.Tags, "latest") && !slices.ContainsFunc(b.Tags, versionTag.MatchString)
	})
	for _, b := range builds {
		if slices.ContainsFunc(b.Tags, prerelease.MatchString) {
			continue
		}
		c := candidate{latest: slices.Contains(b.Tags, "latest")}
		c.img = model.Image{Family: family, Repo: family, Publisher: "official"}
		for _, a := range b.Archs {
			c.img.Platforms = append(c.img.Platforms, model.Platform{Arch: a})
		}
		line := ""
		if !unversioned {
			line = lineOf(b.Tags, cycles)
		}
		names := map[string]bool{}
		for _, t := range b.Tags {
			suffix := t
			if line != "" {
				m := versionTag.FindStringSubmatch(t)
				if m == nil || !within(m[1], line) {
					continue
				}
				suffix = m[2]
			} else if t == "latest" {
				suffix = ""
			}
			v, _ := variant(suffix)
			names[v] = true
			if c.img.Tag == "" || betterTag(t, c.img.Tag, line) {
				c.img.Tag, c.img.Variant = t, v
				_, c.flavour = variant(suffix)
			}
		}
		if c.img.Tag == "" {
			continue
		}
		c.img.Version, c.img.Patch = line, patchOf(b.Tags, line)
		c.img.ExactTag = exactTag(b.Tags, c.img.Patch)
		c.img.Tags = slices.Clone(b.Tags)
		for v := range names {
			c.img.VariantNames = append(c.img.VariantNames, v)
		}
		sort.Strings(c.img.VariantNames)
		versioned = versioned || line != ""
		all = append(all, c)
	}
	if versioned {
		all = slices.DeleteFunc(all, func(c candidate) bool { return c.img.Version == "" })
	}

	known := map[string]model.Cycle{}
	// A line missing from good support data is usually not released yet.
	if len(cycles) > 0 {
		listed := func(c candidate) bool {
			return slices.ContainsFunc(cycles, func(k model.Cycle) bool { return k.Name == c.img.Version })
		}
		if slices.ContainsFunc(all, listed) {
			all = slices.DeleteFunc(all, func(c candidate) bool { return !listed(c) })
		}
	}
	for _, c := range cycles {
		known[c.Name] = c
	}
	cycles = slices.Clone(cycles)
	for _, c := range all {
		if _, ok := known[c.img.Version]; !ok && c.img.Version != "" {
			known[c.img.Version] = model.Cycle{Name: c.img.Version}
			cycles = append(cycles, known[c.img.Version])
		}
	}
	sort.SliceStable(cycles, func(i, j int) bool { return newer(cycles[i].Name, cycles[j].Name) })

	// The default variant is the one Docker tags "latest".
	def := ""
	for _, c := range all {
		if c.latest {
			def = c.img.Variant
			break
		}
	}
	if !slices.ContainsFunc(all, func(c candidate) bool { return c.img.Variant == def }) && len(all) > 0 {
		def = all[0].img.Variant
	}

	best, others := map[string]candidate{}, map[string][]candidate{}
	for _, c := range all {
		if known[c.img.Version].Over(today) {
			continue
		}
		k := c.img.Version + "|" + c.img.Variant + "|" + c.flavour
		o, ok := best[k]
		if !ok || (c.img.Version != "" && len(c.img.Tag) < len(o.img.Tag)) || (c.img.Version == "" && c.latest && !o.latest) {
			best[k], c = c, o
		}
		if ok {
			others[k] = append(others[k], c)
		}
	}
	out := make([]model.Image, 0, len(best))
	for k, c := range best {
		for _, o := range others[k] {
			if Distribution(o.img.Tag) != "" {
				c.img.Alternatives = append(c.img.Alternatives, o.img)
			}
		}
		out = append(out, c.img)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out, cycles, def
}

// numberIn is the version that a tag starts with, or "" when there is none.
func numberIn(tag string) string {
	if m := javaUpdate.FindStringSubmatch(tag); m != nil {
		return "8.0." + m[1]
	}
	if m := afterOwn.FindStringSubmatch(tag); m != nil {
		return m[1]
	}
	if m := number.FindStringSubmatch(tag); m != nil {
		return m[1]
	}
	return ""
}

// patchOf is the most exact version among the tags of a release line, or "" when
// they give nothing beyond the line itself.
func patchOf(tags []string, line string) string {
	out := ""
	for _, t := range tags {
		if n := numberIn(t); line != "" && strings.HasPrefix(n, line+".") && len(n) > len(out) {
			out = n
		}
	}
	return out
}

// exactTag is the shortest tag that names the patch.
func exactTag(tags []string, patch string) string {
	out := ""
	for _, t := range tags {
		if patch != "" && numberIn(t) == patch && (out == "" || len(t) < len(out)) {
			out = t
		}
	}
	return out
}

// lineOf finds the release line of a build: the most specific known one, or
// major.minor when there is no support data for it.
func lineOf(tags []string, cycles []model.Cycle) string {
	line, derived := "", ""
	for _, t := range tags {
		m := versionTag.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		if c := Line(m[1], cycles); len(c.Name) > len(line) {
			line = c.Name
		}
		if d := strings.Count(m[1], "."); derived == "" || d == 1 || (strings.Count(derived, ".") != 1 && d < strings.Count(derived, ".")) {
			derived = m[1]
		}
	}
	if line != "" {
		return line
	}
	return derived
}

// Line returns the release line a version belongs to, or an empty one.
func Line(version string, cycles []model.Cycle) model.Cycle {
	var out model.Cycle
	for _, c := range cycles {
		if within(version, c.Name) && len(c.Name) > len(out.Name) {
			out = c
		}
	}
	return out
}

func within(version, line string) bool {
	return version == line || strings.HasPrefix(version, line+".")
}

// betterTag prefers the tag that names the release line itself, then the shorter.
func betterTag(a, b, line string) bool {
	if line == "" {
		if (a == "latest") != (b == "latest") {
			return a == "latest"
		}
		return len(a) < len(b)
	}
	exact := func(t string) bool { return strings.TrimPrefix(versionTag.FindStringSubmatch(t)[1], "v") == line }
	if exact(a) != exact(b) {
		return exact(a)
	}
	return len(a) < len(b)
}

// newer compares release lines number by number.
func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(x), len(y)) {
		var m, n int
		if i < len(x) {
			m, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			n, _ = strconv.Atoi(y[i])
		}
		if m != n {
			return m > n
		}
	}
	return false
}

var hubLink = regexp.MustCompile(`hub\.docker\.com/_/([a-z0-9._-]+)`)

// abandoned matches the ways Docker says an image is no longer looked after.
var abandoned = regexp.MustCompile(`(?i)deprecat|not actively maintained|will no longer (provide|receive|be)|stopped publishing`)

// Deprecation reads a deprecation note. Some of these files are only usage
// notes, so the text has to say that the image is abandoned.
func Deprecation(text string, families map[string]bool) (deprecated bool, alternatives []string) {
	if !abandoned.MatchString(text) {
		return false, nil
	}
	for _, m := range hubLink.FindAllStringSubmatch(text, -1) {
		if n := strings.TrimRight(m[1], "."); families[n] && !slices.Contains(alternatives, n) {
			alternatives = append(alternatives, n)
		}
	}
	return true, alternatives
}

// ParseSupport reads the release lines of every endoflife.date product, by
// Docker Official Image name. The site lists the image names itself; its own
// product names and aliases are used where it does not.
func ParseSupport(b []byte) (map[string][]model.Cycle, error) {
	var in struct {
		Result []struct {
			Name        string
			Aliases     []string
			Identifiers []struct{ ID string }
			Releases    []struct {
				Name, ReleaseDate, LTSFrom, EOLFrom string
				IsLTS, IsEOL                        bool
			}
		}
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("read support dates: %w", err)
	}
	if len(in.Result) == 0 {
		return nil, errors.New("read support dates: no products found")
	}
	exact, loose := map[string][]model.Cycle{}, map[string][]model.Cycle{}
	for _, p := range in.Result {
		var cycles []model.Cycle
		for _, r := range p.Releases {
			if r.IsLTS && r.LTSFrom == "" {
				r.LTSFrom = r.ReleaseDate
			}
			cycles = append(cycles, model.Cycle{Name: r.Name, EOL: r.EOLFrom, LTS: r.LTSFrom, Ended: r.IsEOL && r.EOLFrom == ""})
		}
		for _, n := range append(p.Aliases, p.Name) {
			loose[n] = cycles
		}
		for _, id := range p.Identifiers {
			n, ok := strings.CutPrefix(id.ID, "pkg:docker/library/")
			n, _, _ = strings.Cut(n, "?")
			n, _, _ = strings.Cut(n, "@")
			// Two products can name one image; the one called the same wins.
			if _, taken := exact[n]; ok && (!taken || p.Name == n) {
				exact[n] = cycles
			}
		}
	}
	for n, c := range exact {
		loose[n] = c
	}
	return loose, nil
}
