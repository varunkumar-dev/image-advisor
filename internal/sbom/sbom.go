// Package sbom reads the list of software inside an image.
package sbom

import (
	"encoding/json"
	"fmt"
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
	Packages            []model.Package
	Problem             string
}

var languages = map[string]string{"pypi": "PyPI", "npm": "npm", "golang": "Go", "cargo": "crates.io", "maven": "Maven", "gem": "RubyGems", "composer": "Packagist", "nuget": "NuGet"}

// Names that Docker's lists and Syft give the same distribution.
var osNames = map[string]string{"rockylinux": "rocky", "alma": "almalinux"}

// Parse reads an SPDX document made by Docker Scout or Syft.
func Parse(b []byte) (Contents, error) {
	var doc struct {
		Packages []struct {
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Contents{}, fmt.Errorf("read contents list: %w", err)
	}
	var system, language []packageurl.PackageURL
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
				system = append(system, u)
				if out.OS == "" {
					out.OS, out.OSVersion = distribution(u)
				}
			case languages[u.Type] != "":
				language = append(language, u)
				// These programs carry their own full package list; others do not.
				other = other || (u.Type != "golang" && u.Type != "cargo")
			case u.Type != "oci":
				other = true
			}
		}
	}

	eco := ""
	switch {
	case len(system) == 0 && len(language) > 0 && !other:
		out.OS, out.Libc = "scratch", "none"
	case len(system) == 0:
		out.Problem = "its Linux distribution is not recognised"
	default:
		if eco = ecosystem(out.OS, out.OSVersion); eco == "" {
			out.Problem = strings.TrimSpace(fmt.Sprintf("there is no reliable public vulnerability data for %s %s", out.OS, out.OSVersion))
		}
	}
	if out.OS == "alpine" {
		out.Libc = "musl"
	}
	pkgs := map[model.Package]bool{}
	for _, u := range system {
		out.HasShell = out.HasShell || slices.Contains([]string{"bash", "dash", "busybox"}, u.Name)
		if eco != "" && u.Version != "" {
			for _, p := range systemPackages(eco, u) {
				pkgs[p] = true
			}
		}
	}
	for _, u := range language {
		if p := languagePackage(u); p.Version != "" {
			pkgs[p] = true
		}
	}
	for p := range pkgs {
		out.Packages = append(out.Packages, p)
	}
	sort.Slice(out.Packages, func(i, j int) bool {
		a, b := out.Packages[i], out.Packages[j]
		return a.Ecosystem+"\x00"+a.Name+"\x00"+a.Version < b.Ecosystem+"\x00"+b.Name+"\x00"+b.Version
	})
	return out, nil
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

// systemPackages names a package the way OSV does: by its source package, and
// for RPM distributions by its own name as well.
func systemPackages(eco string, u packageurl.PackageURL) []model.Package {
	q := u.Qualifiers.Map()
	name, version := u.Name, u.Version
	if e := q["epoch"]; e != "" && e != "0" {
		version = e + ":" + version
	}
	src, srcVersion, _ := strings.Cut(q["upstream"], "@")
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
