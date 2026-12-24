// Package official turns Docker's list of Official Images into the set of
// images to scan.
package official

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

// Limits on what is scanned for one family.
const (
	maxLines    = 3  // release lines
	maxPerLine  = 6  // builds in one release line
	maxFamily   = 12 // builds in total
	allLinesMax = 30
)

// Families that keep every supported release line, because projects often stay
// on an older one.
var allLines = map[string]bool{"python": true, "node": true}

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
	digits     = regexp.MustCompile(`^\d+(\.\d+)*$`)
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

type candidate struct {
	img     model.Image
	flavour string
	order   int
	latest  bool
}

// Select picks the images to scan. It returns them with the family's release
// lines, adding a line without a support date for each one cycles does not know.
func Select(family string, builds []Build, cycles []model.Cycle, today string) ([]model.Image, []model.Cycle, string) {
	var all []candidate
	versioned := false
	// When "latest" itself has no version, the version-like tags are something
	// else, such as the distribution release in buildpack-deps:26.04.
	unversioned := slices.ContainsFunc(builds, func(b Build) bool {
		return slices.Contains(b.Tags, "latest") && !slices.ContainsFunc(b.Tags, versionTag.MatchString)
	})
	for n, b := range builds {
		if slices.ContainsFunc(b.Tags, prerelease.MatchString) {
			continue
		}
		c := candidate{order: n, latest: slices.Contains(b.Tags, "latest")}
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
		c.img.Version = line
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

	// Release lines worth scanning: supported ones, long-term support first.
	var lines []string
	for _, wantLTS := range []bool{true, false} {
		for _, c := range cycles {
			lts := c.LTS != "" && c.LTS <= today
			used := slices.ContainsFunc(all, func(x candidate) bool { return x.img.Version == c.Name })
			if lts == wantLTS && used && !c.Over(today) {
				lines = append(lines, c.Name)
			}
		}
	}
	lineCap, familyCap := maxLines, maxFamily
	if allLines[family] {
		lineCap, familyCap = allLinesMax, allLinesMax
	}
	if len(lines) > lineCap {
		lines = lines[:lineCap]
	}
	if !versioned {
		lines = []string{""}
	}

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

	perLine := map[string][]candidate{}
	for _, l := range lines {
		perLine[l] = pick(all, l, def)
	}
	var out []model.Image
	// Take the default variant of every line before any other variant.
	for _, wantDefault := range []bool{true, false} {
		for _, l := range lines {
			for _, c := range perLine[l] {
				if (c.img.Variant == def) == wantDefault && len(out) < familyCap {
					out = append(out, c.img)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out, cycles, def
}

// pick keeps one build for each variant and flavour of a release line.
func pick(all []candidate, line, def string) []candidate {
	best := map[string]candidate{}
	for _, c := range all {
		if c.img.Version != line {
			continue
		}
		k := c.img.Variant + "|" + c.flavour
		o, ok := best[k]
		if !ok || (line != "" && len(c.img.Tag) < len(o.img.Tag)) || (line == "" && c.latest && !o.latest) {
			best[k] = c
		}
	}
	out := make([]candidate, 0, len(best))
	for _, c := range best {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.img.Variant == def) != (b.img.Variant == def) {
			return a.img.Variant == def
		}
		if len(a.img.Tag) != len(b.img.Tag) {
			return len(a.img.Tag) < len(b.img.Tag)
		}
		return a.order < b.order
	})
	limit := maxPerLine
	if line == "" {
		limit = maxFamily
	}
	if len(out) > limit {
		out = out[:limit]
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
		for _, c := range cycles {
			if within(m[1], c.Name) && len(c.Name) > len(line) {
				line = c.Name
			}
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
