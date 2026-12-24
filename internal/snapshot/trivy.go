package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

type trivyReport struct {
	Metadata struct {
		OS struct {
			Family, Name string
			EOSL         bool
		}
	}
	Results []struct {
		Class, Type string
		Packages    []trivyPackage
		// Trivy names the ID field VulnerabilityID.
		Vulnerabilities []struct {
			VulnerabilityID, PkgName, FixedVersion, Severity string
		}
	}
}

type trivyPackage struct {
	Name, Version, Release          string
	SrcName, SrcVersion, SrcRelease string
	Epoch, SrcEpoch                 int
}

type scanned struct {
	os, osVersion, libc string
	osEnded, osLive     bool
	shell               bool
	packages            []model.Package
	vulns               []model.Vuln
}

// errUnsupported marks images whose scan would be incomplete, which could make
// them look clean when they are not.
var errUnsupported = errors.New("cannot be scanned reliably")

var languages = map[string]string{"python-pkg": "PyPI", "node-pkg": "npm", "gobinary": "Go", "rustbinary": "crates.io", "jar": "Maven",
	"gemspec": "RubyGems", "composer": "Packagist", "composer-vendor": "Packagist", "nuget": "NuGet", "dotnet-core": "NuGet"}

// Containers use the host's kernel, so kernel header packages do not matter.
func kernelHeaders(name string) bool {
	return strings.HasPrefix(name, "linux-libc-dev") || name == "linux-headers" || name == "kernel-headers"
}

func parseTrivy(b []byte) (scanned, error) {
	var r trivyReport
	if err := json.Unmarshal(b, &r); err != nil {
		return scanned{}, fmt.Errorf("read Trivy report: %w", err)
	}
	out := scanned{os: r.Metadata.OS.Family, osVersion: r.Metadata.OS.Name, osEnded: r.Metadata.OS.EOSL, libc: "glibc"}
	if out.os == "none" {
		out.os = ""
	}
	if out.os == "alpine" {
		out.libc = "musl"
	}
	if out.os == "" && onlyBinaries(r) {
		out.os, out.libc = "scratch", "none"
	}
	eco, err := ecosystem(out.os, out.osVersion)
	if err != nil {
		return out, err
	}
	out.osLive = eco != "" || out.os == "scratch"
	pkgs := map[model.Package]bool{}
	vulns := map[string]model.Vuln{}
	osPackages := 0
	for _, res := range r.Results {
		for _, p := range res.Packages {
			if res.Class == "os-pkgs" {
				osPackages++
				if slices.Contains([]string{"bash", "dash", "busybox"}, p.Name) {
					out.shell = true
				}
				if eco != "" && !kernelHeaders(p.Name) {
					pkgs[osPackage(eco, p)] = true
				}
			} else if e, ok := languages[res.Type]; ok && p.Version != "" {
				v := p.Version
				if e == "Go" {
					v = strings.TrimPrefix(v, "v")
				}
				pkgs[model.Package{Ecosystem: e, Name: p.Name, Version: v}] = true
			}
		}
		for _, v := range res.Vulnerabilities {
			o, seen := vulns[v.VulnerabilityID]
			if !seen {
				o = model.Vuln{ID: v.VulnerabilityID, Severity: v.Severity, KernelOnly: true}
			}
			o.Fixable = o.Fixable || v.FixedVersion != ""
			o.KernelOnly = o.KernelOnly && kernelHeaders(v.PkgName)
			vulns[v.VulnerabilityID] = o
		}
	}
	if osPackages == 0 && out.os != "scratch" {
		// An image with no readable packages would otherwise look perfectly clean.
		return out, fmt.Errorf("%w: no system packages found", errUnsupported)
	}
	for p := range pkgs {
		out.packages = append(out.packages, p)
	}
	sort.Slice(out.packages, func(i, j int) bool {
		a, b := out.packages[i], out.packages[j]
		return a.Ecosystem+"\x00"+a.Name+"\x00"+a.Version < b.Ecosystem+"\x00"+b.Name+"\x00"+b.Version
	})
	for _, v := range vulns {
		out.vulns = append(out.vulns, v)
	}
	sort.Slice(out.vulns, func(i, j int) bool { return out.vulns[i].ID < out.vulns[j].ID })
	return out, nil
}

func osPackage(eco string, p trivyPackage) model.Package {
	name, version, release, epoch := p.SrcName, p.SrcVersion, p.SrcRelease, p.SrcEpoch
	if name == "" {
		name = p.Name
	}
	if version == "" {
		version, release, epoch = p.Version, p.Release, p.Epoch
	}
	if release != "" {
		version += "-" + release
	}
	if epoch != 0 {
		version = strconv.Itoa(epoch) + ":" + version
	}
	return model.Package{Ecosystem: eco, Name: name, Version: version}
}

// onlyBinaries reports whether the image has no known distribution and holds
// just Go or Rust programs, which carry their own package lists.
func onlyBinaries(r trivyReport) bool {
	found := false
	for _, res := range r.Results {
		if len(res.Packages) == 0 {
			continue
		}
		if res.Type != "gobinary" && res.Type != "rustbinary" {
			return false
		}
		found = true
	}
	return found
}

// ecosystem is OSV's name for a distribution release, or "" when Trivy can scan
// the distribution but OSV does not cover it.
func ecosystem(os, version string) (string, error) {
	major, rest, _ := strings.Cut(version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	switch os {
	case "scratch", "redhat", "oracle", "amazon":
		return "", nil
	case "debian":
		// Testing and unstable call themselves "forky/sid". Trivy has no data for
		// them and reports no vulnerabilities at all.
		if _, err := strconv.Atoi(major); err == nil {
			return "Debian:" + major, nil
		}
	case "rocky":
		return "Rocky Linux:" + major, nil
	case "alma":
		return "AlmaLinux:" + major, nil
	case "alpine":
		if minor != "" {
			return "Alpine:v" + major + "." + minor, nil
		}
	case "photon":
		return "Photon OS:" + version, nil
	case "ubuntu":
		if y, err := strconv.Atoi(major); err == nil && y%2 == 0 && minor == "04" {
			return "Ubuntu:" + major + ".04:LTS", nil
		}
		return "Ubuntu:" + version, nil
	}
	if os == "" {
		return "", fmt.Errorf("%w: its Linux distribution is not recognised", errUnsupported)
	}
	return "", fmt.Errorf("%w: there is no vulnerability data for %s %s", errUnsupported, os, version)
}
