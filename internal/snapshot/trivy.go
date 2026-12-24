package snapshot

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

type trivyReport struct {
	Metadata struct {
		OS struct{ Family, Name string }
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
	os, osVersion string
	shell         bool
	packages      []model.Package
	vulns         []model.Vuln
}

var languages = map[string]string{"python-pkg": "PyPI", "node-pkg": "npm", "gobinary": "Go", "jar": "Maven"}

// Containers use the host's kernel, so kernel header packages do not matter.
func kernelHeaders(name string) bool {
	return strings.HasPrefix(name, "linux-libc-dev") || name == "linux-headers"
}

func parseTrivy(b []byte) (scanned, error) {
	var r trivyReport
	if err := json.Unmarshal(b, &r); err != nil {
		return scanned{}, fmt.Errorf("read Trivy report: %w", err)
	}
	out := scanned{os: r.Metadata.OS.Family, osVersion: r.Metadata.OS.Name}
	eco, err := ecosystem(out.os, out.osVersion)
	if err != nil {
		return out, err
	}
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
				if !kernelHeaders(p.Name) {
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
	if osPackages == 0 {
		// An image with no readable packages would otherwise look perfectly clean.
		return out, fmt.Errorf("no operating system packages found")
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

// ecosystem is OSV's name for a distribution release.
func ecosystem(os, version string) (string, error) {
	parts := strings.Split(version, ".")
	switch {
	case os == "debian" && parts[0] != "":
		return "Debian:" + parts[0], nil
	case os == "alpine" && len(parts) >= 2:
		return "Alpine:v" + parts[0] + "." + parts[1], nil
	}
	return "", fmt.Errorf("unsupported operating system %q %q", os, version)
}
