// Package sbom reads the list of software inside an image.
package sbom

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

// Contents is what an image holds. Problem says why the list cannot be checked
// for vulnerabilities; such an image must never be shown as clean.
type Contents struct {
	OS, OSVersion, Libc string
	HasShell            bool
	PackageCount        int
	Packages            []model.Package
	Problem             string
}

var languages = map[string]string{"pypi": "PyPI", "npm": "npm", "golang": "Go", "cargo": "crates.io", "maven": "Maven", "gem": "RubyGems", "composer": "Packagist", "nuget": "NuGet"}

// Names that Docker's lists and Syft give the same distribution.
var osNames = map[string]string{"rockylinux": "rocky", "alma": "almalinux"}

type spdxFile struct {
	ID   string `json:"SPDXID"`
	Name string `json:"fileName"`
}

// Parse reads an SPDX document made by Docker Scout or Syft.
func Parse(b []byte) (Contents, error) {
	var doc struct {
		Packages []struct {
			ID           string `json:"SPDXID"`
			Supplier     string `json:"supplier"`
			Originator   string `json:"originator"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Files         []spdxFile     `json:"files"`
		Relationships []relationship `json:"relationships"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Contents{}, fmt.Errorf("read contents list: %w", err)
	}
	system, language := map[string]packageurl.PackageURL{}, map[string]packageurl.PackageURL{}
	systemPkgID := map[string]string{}
	systemIDs := map[string]bool{}
	out, other := Contents{Libc: "glibc"}, false
	for _, p := range doc.Packages {
		for _, r := range p.ExternalRefs {
			if r.ReferenceType != "purl" {
				continue
			}
			u, err := packageurl.FromString(r.ReferenceLocator)
			if err != nil {
				continue
			}
			switch {
			case u.Type == "deb" || u.Type == "apk" || u.Type == "rpm":
				k := p.ID + r.ReferenceLocator
				system[k] = u
				systemPkgID[k] = p.ID
				// A vendor can ship its own package, which the distribution does
				// not look after.
				systemIDs[p.ID] = byDistribution.MatchString(p.Supplier + p.Originator)
			case languages[u.Type] != "":
				language[p.ID] = u
				// These programs carry their own full package list; others do not.
				other = other || (u.Type != "golang" && u.Type != "cargo")
			case u.Type != "oci":
				other = true
			}
		}
	}

	eco, mixed := "", false
	out.OS, out.OSVersion, mixed = base(system)
	switch {
	case len(system) == 0 && len(language) > 0 && !other:
		out.OS, out.Libc = "scratch", "none"
	case len(system) == 0:
		out.Problem = "its Linux distribution is not recognised"
	case mixed:
		out.Problem = "its contents list names packages of more than one Linux distribution release"
	default:
		if eco = ecosystem(out.OS, out.OSVersion); eco == "" {
			out.Problem = strings.TrimSpace(fmt.Sprintf("there is no reliable public vulnerability data for %s %s", out.OS, out.OSVersion))
		}
	}
	if out.OS == "alpine" {
		out.Libc = "musl"
	}
	// Docker Scout emits synthetic source-package entries (without an arch
	// qualifier) alongside the installed binary packages. Newer lists carry
	// arch= on binaries (matched by upstreamName); older lists (Scout 1.18.1)
	// omit arch= but link subpackages to their origin via GENERATED_FROM while
	// duplicating only the children's files on the synthetic origin.
	syntheticSources := map[string]bool{}
	hasArchPkg := map[model.Package]bool{}
	for _, u := range system {
		if arch := strings.ToLower(strings.TrimSpace(u.Qualifiers.Map()["arch"])); arch != "" {
			if src := upstreamName(u); src != "" {
				syntheticSources[src] = true
			}
			if eco != "" && u.Version != "" {
				hasArchPkg[installedSystemPackage(eco, u)] = true
			}
		}
	}
	syntheticSourceIDs := syntheticSourcePackages(doc.Relationships)
	pkgs := map[model.Package]bool{}
	type installedKey struct {
		pkg  model.Package
		arch string
	}
	installed := map[installedKey]bool{}
	covered := false // whether the distribution's own packages will be checked
	for k, u := range system {
		out.HasShell = out.HasShell || slices.Contains([]string{"bash", "dash", "busybox"}, u.Name)
		if eco == "" {
			continue
		}
		if u.Version == "" {
			out.Problem = "its contents list gives no version for some of its Linux packages"
			continue
		}
		if sys := systemPackages(eco, u); len(sys) > 0 {
			for _, p := range sys {
				pkgs[p], covered = true, true
			}
			arch := strings.ToLower(strings.TrimSpace(u.Qualifiers.Map()["arch"]))
			inst := installedSystemPackage(eco, u)
			if arch != "" {
				installed[installedKey{pkg: inst, arch: arch}] = true
			} else if !hasArchPkg[inst] && !syntheticSources[u.Name] && !syntheticSourceIDs[systemPkgID[k]] {
				installed[installedKey{pkg: inst}] = true
			}
		}
	}
	if eco != "" && !covered && out.Problem == "" {
		out.Problem = "its contents list names no Linux packages that can be checked"
	}
	owned := ownedBySystem(doc.Relationships, systemIDs)
	pipVendored := vendoredPip(doc.Files, doc.Relationships)
	for id, u := range language {
		if owned[id] {
			continue
		}
		if p := languagePackage(u); p.Version != "" {
			pkgs[p] = true
			if !pipVendored[id] {
				installed[installedKey{pkg: p}] = true
			}
		}
	}
	out.PackageCount = len(installed)
	for p := range pkgs {
		out.Packages = append(out.Packages, p)
	}
	sort.Slice(out.Packages, func(i, j int) bool {
		a, b := out.Packages[i], out.Packages[j]
		return a.Ecosystem+"\x00"+a.Name+"\x00"+a.Version < b.Ecosystem+"\x00"+b.Name+"\x00"+b.Version
	})
	return out, nil
}

var byDistribution = regexp.MustCompile(`(?i)debian\.org|ubuntu\.com|alpinelinux\.org|rocky|almalinux`)

type relationship struct {
	From string `json:"spdxElementId"`
	Type string `json:"relationshipType"`
	To   string `json:"relatedSpdxElement"`
}

// syntheticSourcePackages finds SPDX package IDs that represent uninstalled
// origin/source packages in older Docker Scout SBOMs (which omit arch=
// qualifiers). Such entries are the target of GENERATED_FROM relationships and
// contain no files outside the files already owned by their binary children.
func syntheticSourcePackages(rels []relationship) map[string]bool {
	pkgFiles := map[string]map[string]bool{}
	genChildren := map[string][]string{}
	for _, r := range rels {
		switch r.Type {
		case "CONTAINS":
			if strings.HasPrefix(r.To, "SPDXRef-File-") {
				if pkgFiles[r.From] == nil {
					pkgFiles[r.From] = map[string]bool{}
				}
				pkgFiles[r.From][r.To] = true
			}
		case "GENERATED_FROM":
			genChildren[r.To] = append(genChildren[r.To], r.From)
		}
	}
	out := map[string]bool{}
	for parent, children := range genChildren {
		files := pkgFiles[parent]
		if len(files) == 0 {
			continue
		}
		childFiles := map[string]bool{}
		for _, ch := range children {
			for f := range pkgFiles[ch] {
				childFiles[f] = true
			}
		}
		allCovered := true
		for f := range files {
			if !childFiles[f] {
				allCovered = false
				break
			}
		}
		if allCovered {
			out[parent] = true
		}
	}
	return out
}

// vendoredPip finds SPDX package IDs whose only recorded files live inside
// pip's bundled _vendor directory (e.g. pip/_vendor/bom.cdx.json). Excluding
// them from PackageCount (while keeping them in Packages for OSV checks) makes
// package counts match Syft without losing vulnerability coverage.
func vendoredPip(files []spdxFile, rels []relationship) map[string]bool {
	names := map[string]string{}
	for _, f := range files {
		if f.ID != "" && f.Name != "" {
			names[f.ID] = f.Name
		}
	}
	if len(names) == 0 {
		return nil
	}
	pkgFiles := map[string][]string{}
	for _, r := range rels {
		if r.Type != "OTHER" && r.Type != "CONTAINS" {
			continue
		}
		if fn := names[r.To]; fn != "" {
			pkgFiles[r.From] = append(pkgFiles[r.From], fn)
		}
	}
	out := map[string]bool{}
	for id, fns := range pkgFiles {
		onlyVendor := true
		for _, fn := range fns {
			norm := strings.ReplaceAll(fn, "\\", "/")
			if !strings.Contains(norm, "/pip/_vendor/") && !strings.HasPrefix(norm, "pip/_vendor/") {
				onlyVendor = false
				break
			}
		}
		if onlyVendor {
			out[id] = true
		}
	}
	return out
}

// ownedBySystem finds the software that the distribution's own packages installed, such
// as the Go program in Ubuntu's gosu package. The distribution fixes it without
// changing its version number, so only the distribution's own data counts.
func ownedBySystem(rels []relationship, system map[string]bool) map[string]bool {
	owned, files, ownedFiles := map[string]bool{}, map[string][]string{}, map[string]bool{}
	for _, r := range rels {
		if r.Type != "OTHER" {
			continue
		}
		if system[r.From] {
			owned[r.To] = true
		} else if strings.HasPrefix(r.To, "SPDXRef-File-") {
			files[r.From] = append(files[r.From], r.To)
		}
	}
	// Docker lists software once per image layer it built on, but links only
	// one of the copies to the owner. The others are in the same files.
	for id := range owned {
		for _, f := range files[id] {
			ownedFiles[f] = true
		}
	}
	for id, in := range files {
		if !slices.ContainsFunc(in, func(f string) bool { return !ownedFiles[f] }) {
			owned[id] = true
		}
	}
	return owned
}

// base finds the distribution release that the packages are from, whatever their
// order. mixed is true when they do not agree, because each release needs its own
// vulnerability data. A package that names no release goes along with the others.
func base(system map[string]packageurl.PackageURL) (name, version string, mixed bool) {
	for _, id := range slices.Sorted(maps.Keys(system)) {
		n, v := distribution(system[id])
		switch {
		case n == "":
		case name == "" || n == name && version == "":
			name, version = n, v
		case n != name || v != "" && v != version && (ecosystem(n, v) != ecosystem(name, version) || ecosystem(n, v) == ""):
			mixed = true
		}
	}
	return name, version, mixed
}

// distribution reads os_name and os_version, as Docker writes them, or distro,
// as Syft does.
func distribution(u packageurl.PackageURL) (name, version string) {
	q := u.Qualifiers.Map()
	if name, version = q["os_name"], q["os_version"]; name == "" {
		name, version, _ = strings.Cut(q["distro"], "-")
	}
	if name == "" {
		name = u.Namespace
	}
	if n, ok := osNames[name]; ok {
		name = n
	}
	return name, version
}

// Containers use the host's kernel, so kernel packages do not matter.
func kernel(name string) bool {
	return name == "linux" || strings.HasPrefix(name, "linux-libc-dev") || name == "linux-headers" || name == "kernel-headers" || name == "kernel"
}

// Ubuntu's coreutils package has been an empty wrapper since 25.10. It pulls in
// the real tools, which are listed separately. Its name is also that of the GNU
// source package, but its version, such as 9.5-1ubuntu2+0.0.0~ubuntu25, is not,
// so it would look like an old GNU version. Lists by Syft name its real source.
var ubuntuWrapper = regexp.MustCompile(`^coreutils@.*\+0\.0\.0~ubuntu`)

// upstreamName returns the source package name from a PURL's upstream qualifier.
func upstreamName(u packageurl.PackageURL) string {
	src, _, _ := strings.Cut(u.Qualifiers.Map()["upstream"], "@")
	if u.Type == "rpm" {
		if parts := strings.Split(strings.TrimSuffix(src, ".src.rpm"), "-"); len(parts) > 2 {
			return strings.Join(parts[:len(parts)-2], "-")
		}
	}
	return src
}

// installedSystemPackage identifies one installed Linux package by its binary
// name and version, rather than the source/Pro lookup entries used for OSV.
func installedSystemPackage(eco string, u packageurl.PackageURL) model.Package {
	return model.Package{Ecosystem: eco, Name: u.Name, Version: withEpoch(u)}
}

// withEpoch is the version of a Linux package with its epoch in front. Some lists
// give the epoch separately, some in the version and some in both.
func withEpoch(u packageurl.PackageURL) string {
	if e := u.Qualifiers.Map()["epoch"]; e != "" && e != "0" && !strings.HasPrefix(u.Version, e+":") {
		return e + ":" + u.Version
	}
	return u.Version
}

// systemPackages names a package the way OSV does: by its source package, and
// for RPM distributions by its own name as well.
func systemPackages(eco string, u packageurl.PackageURL) []model.Package {
	q := u.Qualifiers.Map()
	name, version := u.Name, withEpoch(u)
	src, srcVersion, _ := strings.Cut(q["upstream"], "@")
	if src == "" && ubuntuWrapper.MatchString(name+"@"+version) {
		return nil
	}
	if kernel(name) || kernel(src) {
		return nil
	}
	if u.Type == "rpm" {
		out := []model.Package{{Ecosystem: eco, Name: name, Version: version}}
		// The upstream of an RPM is a file name: name-version-release.src.rpm.
		if parts := strings.Split(strings.TrimSuffix(src, ".src.rpm"), "-"); len(parts) > 2 {
			if src = strings.Join(parts[:len(parts)-2], "-"); !kernel(src) {
				out = append(out, model.Package{Ecosystem: eco, Name: src, Version: version})
			}
		}
		return out
	}
	if src != "" {
		name = src
	}
	if srcVersion != "" {
		version = srcVersion
	}
	out := []model.Package{{Ecosystem: eco, Name: name, Version: version}}
	// OSV lists the vulnerabilities that Ubuntu only fixes for paying users
	// separately. They are in the image all the same.
	if release, ok := strings.CutPrefix(eco, "Ubuntu:"); ok && strings.HasSuffix(release, ":LTS") {
		out = append(out, model.Package{Ecosystem: "Ubuntu:Pro:" + release, Name: name, Version: version})
	}
	return out
}

func languagePackage(u packageurl.PackageURL) model.Package {
	name, version := u.Name, u.Version
	if u.Namespace != "" {
		sep := "/"
		if u.Type == "maven" {
			sep = ":"
		}
		name = u.Namespace + sep + name
	}
	if u.Type == "golang" {
		if u.Subpath != "" { // the v2 in github.com/cespare/xxhash/v2
			name += "/" + u.Subpath
		}
		version = strings.TrimPrefix(version, "v")
	}
	if version == "(devel)" || version == "UNKNOWN" {
		version = ""
	}
	return model.Package{Ecosystem: languages[u.Type], Name: name, Version: version}
}

// ecosystem is OSV's name for a distribution release, or "" when OSV has no
// data for it or, as for Red Hat, leaves out most unfixed vulnerabilities.
func ecosystem(os, version string) string {
	major, rest, _ := strings.Cut(version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	n, err := strconv.Atoi(major)
	if err != nil {
		// Debian testing and unstable have a name instead of a number.
		return ""
	}
	switch os {
	case "debian":
		return "Debian:" + major
	case "rocky":
		return "Rocky Linux:" + major
	case "almalinux":
		return "AlmaLinux:" + major
	case "alpine":
		if minor != "" {
			return "Alpine:v" + major + "." + minor
		}
	case "ubuntu":
		if n%2 == 0 && minor == "04" {
			return "Ubuntu:" + version + ":LTS"
		}
		return "Ubuntu:" + version
	}
	return ""
}
