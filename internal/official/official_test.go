package official

import (
	"reflect"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

const today = "2026-12-24"

func tags(in []model.Image) []string {
	out := []string{}
	for _, i := range in {
		out = append(out, i.Tag+"|"+i.Version+"|"+i.Variant)
	}
	return out
}

func check(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("\n got %v\nwant %v", got, want)
	}
}

func TestParse(t *testing.T) {
	got := Parse(`# comment
Maintainers: A <a@b> (@a),
             B <b@b> (@b)
Architectures: amd64, arm64v8

Tags: 1.2-trixie
SharedTags: 1.2, latest
GitCommit: x

Tags: 1.2-windowsservercore
Architectures: windows-amd64

Tags: 1.2-alpine
Architectures: arm32v7, arm64v8, s390x`)
	check(t, got, []Build{{Tags: []string{"1.2-trixie", "1.2", "latest"}, Archs: []string{"amd64", "arm64"}}, {Tags: []string{"1.2-alpine"}, Archs: []string{"arm64"}}})
}

func b(tags ...string) Build { return Build{Tags: tags, Archs: []string{"amd64"}} }

func TestSelectVersions(t *testing.T) {
	cycles := []model.Cycle{{Name: "3.15", EOL: "2031-01-01"}, {Name: "3.14", EOL: "2030-01-01"}, {Name: "3.8", EOL: "2024-10-07"}}
	imgs, _, def := Select("x", []Build{
		b("3.16.0a3-trixie", "3.16-rc-trixie", "3.16-rc"),
		b("3.15.3-trixie", "3.15-trixie", "3-trixie", "trixie", "3.15.3", "3.15", "3", "latest"),
		b("3.15.3-bookworm", "3.15-bookworm"),
		b("3.15.3-slim-trixie", "3.15-slim-trixie", "3.15.3-slim", "3.15-slim", "slim"),
		b("3.15.3-alpine3.25", "3.15-alpine3.25", "3.15-alpine", "alpine"),
		b("3.14.1", "3.14"), b("3.8.20", "3.8"),
	}, cycles, today)
	check(t, tags(imgs), []string{"3.14|3.14|", "3.15|3.15|", "3.15-alpine|3.15|", "3.15-slim|3.15|"})
	check(t, def, "")
}

func TestSelectVariants(t *testing.T) {
	imgs, _, _ := Select("temurin", []Build{
		b("25.0.1_8-jdk-noble", "25-jdk-noble", "25.0.1_8-jdk", "25-jdk", "25", "latest"),
		b("25.0.1_8-jdk-alpine-3.24", "25-jdk-alpine-3.24", "25-jdk-alpine", "25-alpine"),
		b("25.0.1_8-jre-noble", "25-jre-noble", "25-jre"),
		b("25-jre-alpine-3.24", "25-jre-alpine"),
	}, []model.Cycle{{Name: "25", EOL: "2031-01-01", LTS: "2025-09-01"}}, today)
	check(t, tags(imgs), []string{"25|25|", "25-alpine|25|", "25-jre|25|jre", "25-jre-alpine|25|jre"})
	check(t, imgs[0].VariantNames, []string{"", "jdk"})
}

func TestSelectWithoutSupportDates(t *testing.T) {
	imgs, cycles, _ := Select("gcc", []Build{b("9.5.0", "9.5", "9"), b("15.2.0", "15.2", "15", "latest"), b("14.3.0", "14.3", "14"), b("13.4.0", "13.4", "13")}, nil, today)
	check(t, tags(imgs), []string{"13.4|13.4|", "14.3|14.3|", "15.2|15.2|", "9.5|9.5|"})
	check(t, cycles[0], model.Cycle{Name: "15.2"})
}

func TestSelectWithoutVersions(t *testing.T) {
	imgs, _, _ := Select("arch", []Build{b("base-20261220", "base", "latest"), b("base-devel", "base-devel-20261220")}, nil, today)
	check(t, tags(imgs), []string{"base-devel||base-devel", "latest||"})
	imgs, _, _ = Select("deps", []Build{b("trixie", "latest"), b("trixie-curl", "curl"), b("27.04", "zesty")}, nil, today)
	check(t, tags(imgs), []string{"27.04||27.04", "curl||curl", "latest||"})
}

func TestSelectKeepsEverySupportedLine(t *testing.T) {
	c := []model.Cycle{{Name: "26", EOL: "2027-01-01"}, {Name: "25", EOL: "2031-01-01", LTS: "2025-01-01"}, {Name: "21", EOL: "2029-01-01", LTS: "2023-01-01"}, {Name: "17", EOL: "2027-10-01", LTS: "2021-01-01"}, {Name: "11", EOL: "2024-01-01"}}
	imgs, _, _ := Select("java", []Build{b("26", "latest"), b("25"), b("21"), b("17"), b("11")}, c, today)
	check(t, tags(imgs), []string{"17|17|", "21|21|", "25|25|", "26|26|"})
}

func TestDeprecation(t *testing.T) {
	fam := map[string]bool{"eclipse-temurin": true}
	d, alt := Deprecation("This image is officially deprecated. Use [`x`](https://hub.docker.com/_/eclipse-temurin) or [y](https://hub.docker.com/_/unknown).", fam)
	check(t, d, true)
	check(t, alt, []string{"eclipse-temurin"})
	for text, want := range map[string]bool{
		"Consequently, we stopped publishing the image.":                                          true,
		"Intel will no longer provide security patches.":                                          true,
		"This image is not actively maintained.":                                                  true,
		"This image is maintained by volunteers.":                                                 false,
		"The `1` and `2018.03` tags of this image are EOL. Please migrate to `amazonlinux:2023`.": false,
	} {
		if d, _ := Deprecation(text, fam); d != want {
			t.Errorf("%q read as deprecated=%v", text, d)
		}
	}
}

func TestSelectSkipsUnreleasedLines(t *testing.T) {
	c := []model.Cycle{{Name: "26.04", EOL: "2031-04-01"}}
	imgs, _, _ := Select("ubuntu", []Build{b("27.04", "devel"), b("26.04", "latest")}, c, today)
	check(t, tags(imgs), []string{"26.04|26.04|"})
	// Support data that matches nothing is ignored rather than emptying the family.
	imgs, _, _ = Select("ubuntu", []Build{b("27.04")}, c, today)
	check(t, tags(imgs), []string{"27.04|27.04|"})
}

func TestSelectNamesPatchAndAlternatives(t *testing.T) {
	imgs, _, _ := Select("swift", []Build{
		b("6.4.4", "6.4", "6.4.4-resolute", "6.4-resolute", "latest"),
		b("6.4.4-noble", "6.4-noble"), b("6.4.4-amazonlinux2", "6.4-amazonlinux2"), b("6.4.4-bookworm", "6.4-bookworm"),
	}, []model.Cycle{{Name: "6.4"}}, today)
	check(t, tags(imgs), []string{"6.4|6.4|"})
	check(t, imgs[0].Patch, "6.4.4")
	check(t, tags(imgs[0].Alternatives), []string{"6.4-noble|6.4|", "6.4-bookworm|6.4|"})
	check(t, []string{Distribution("6.4-noble"), Distribution("8-alpine3.25"), Distribution("6.4-bookworm-slim"), Distribution("9-ubi9"), Distribution("6.4")},
		[]string{"ubuntu", "alpine", "debian", "", ""})
	for want, tags := range map[string][]string{"25.0.1": {"25.0.1_8-jdk", "25-jdk", "25"}, "": {"25", "25-jdk"}} {
		imgs, _, _ = Select("temurin", []Build{b(tags...)}, []model.Cycle{{Name: "25"}}, today)
		check(t, imgs[0].Patch, want)
	}
}

// Ubuntu 26.10 is the newest release with builds in Docker's list.
func TestNewestUbuntuIsADistribution(t *testing.T) {
	check(t, []string{Distribution("6.4-stonking"), WithoutDistribution("jre-stonking"), WithoutDistribution("stonking")}, []string{"ubuntu", "jre", ""})
	imgs, _, _ := Select("swift", []Build{b("6.4.4", "6.4", "6.4-resolute", "latest"), b("6.4.4-stonking", "6.4-stonking")}, []model.Cycle{{Name: "6.4"}}, today)
	check(t, tags(imgs), []string{"6.4|6.4|"})
	check(t, tags(imgs[0].Alternatives), []string{"6.4-stonking|6.4|"})
}

func TestJavaUpdateIsRead(t *testing.T) {
	for tag, want := range map[string]string{
		"8u514-b01-jdk": "8.0.514", "8u514": "8.0.514", "8.98-8.0.514-jdk-almalinux10": "8.0.514", "17.70-17.0.21.1-jre": "17.0.21.1",
		"25.0.1_8-jdk": "25.0.1", "3.13.9-slim": "3.13.9", "8-jdk": "8", "8ux": "", "jdk": "",
	} {
		if got := numberIn(tag); got != want {
			t.Errorf("%s: got %q, want %q", tag, got, want)
		}
	}
	// The second number is PyPy's own version, not Python's.
	imgs, _, _ := Select("pypy", Parse("Tags: 3.12-8.1.1, 3.12, latest\nArchitectures: amd64\n"), nil, "2026-12-24")
	if len(imgs) != 1 || imgs[0].Version != "3.12" || imgs[0].Patch != "" {
		t.Errorf("%+v", imgs)
	}
}
