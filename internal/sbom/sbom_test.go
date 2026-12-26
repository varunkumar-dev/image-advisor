package sbom

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func parse(t *testing.T, purls ...string) Contents {
	t.Helper()
	type ref map[string]string
	var pkgs []map[string]any
	for i, p := range purls {
		pkgs = append(pkgs, map[string]any{"SPDXID": strconv.Itoa(i), "externalRefs": []ref{{"referenceType": "purl", "referenceLocator": p}}})
	}
	b, _ := json.Marshal(map[string]any{"packages": pkgs})
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParse(t *testing.T) {
	for _, c := range []struct {
		name  string
		purls []string
		want  Contents
	}{
		{"Docker list, Debian", []string{
			"pkg:deb/debian/attr@1%3A2.5.2-3?os_distro=trixie&os_name=debian&os_version=13",
			"pkg:deb/debian/libssl3t64@3.5.4-1?os_name=debian&os_version=13&upstream=openssl",
			"pkg:deb/debian/libgcc-s1@14.2.0-19?os_name=debian&os_version=13&upstream=gcc-14%4014.2.0-18",
			"pkg:deb/debian/linux-libc-dev@6.12.1-1?os_name=debian&os_version=13&upstream=linux",
			"pkg:deb/debian/dash@0.5.12-12?os_name=debian&os_version=13",
			"pkg:golang/stdlib@1.27.1", "pkg:golang/github.com/tianon/gosu@%28devel%29"},
			Contents{OS: "debian", OSVersion: "13", Libc: "glibc", HasShell: true, Packages: []model.Package{
				{Ecosystem: "Debian:13", Name: "attr", Version: "1:2.5.2-3"}, {Ecosystem: "Debian:13", Name: "dash", Version: "0.5.12-12"},
				{Ecosystem: "Debian:13", Name: "gcc-14", Version: "14.2.0-18"}, {Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.4-1"},
				{Ecosystem: "Go", Name: "stdlib", Version: "1.27.1"}}}},
		{"Syft list, Alpine", []string{
			"pkg:apk/alpine/busybox@1.38.0-r9?arch=x86_64&distro=alpine-3.25.1",
			"pkg:maven/org.apache.logging.log4j/log4j-core@2.25.0", "pkg:npm/%40babel/core@8.0.0", "pkg:composer/symfony/console@v6.4.50"},
			Contents{OS: "alpine", OSVersion: "3.25.1", Libc: "musl", HasShell: true, Packages: []model.Package{
				{Ecosystem: "Alpine:v3.25", Name: "busybox", Version: "1.38.0-r9"}, {Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.25.0"},
				{Ecosystem: "Packagist", Name: "symfony/console", Version: "v6.4.50"}, {Ecosystem: "npm", Name: "@babel/core", Version: "8.0.0"}}}},
		{"RPM source names and epochs", []string{"pkg:rpm/rocky/dbus-libs@1.14.10-6.el10?distro=rocky-10.3&epoch=1&upstream=dbus-1.14.10-6.el10.src.rpm"},
			Contents{OS: "rocky", OSVersion: "10.3", Libc: "glibc", Packages: []model.Package{
				{Ecosystem: "Rocky Linux:10", Name: "dbus", Version: "1:1.14.10-6.el10"}, {Ecosystem: "Rocky Linux:10", Name: "dbus-libs", Version: "1:1.14.10-6.el10"}}}},
		{"Ubuntu, with paid updates", []string{"pkg:deb/ubuntu/bash@5.2.21-2ubuntu4?os_name=ubuntu&os_version=24.04"},
			Contents{OS: "ubuntu", OSVersion: "24.04", Libc: "glibc", HasShell: true, Packages: []model.Package{
				{Ecosystem: "Ubuntu:24.04:LTS", Name: "bash", Version: "5.2.21-2ubuntu4"}, {Ecosystem: "Ubuntu:Pro:24.04:LTS", Name: "bash", Version: "5.2.21-2ubuntu4"}}}},
		{"Ubuntu's coreutils wrapper", []string{
			"pkg:deb/ubuntu/coreutils@9.5-1ubuntu2%2B0.0.0~ubuntu25?os_name=ubuntu&os_version=26.10",
			"pkg:deb/ubuntu/coreutils@9.7-3ubuntu2.1?os_name=ubuntu&os_version=26.10"},
			Contents{OS: "ubuntu", OSVersion: "26.10", Libc: "glibc", Packages: []model.Package{{Ecosystem: "Ubuntu:26.10", Name: "coreutils", Version: "9.7-3ubuntu2.1"}}}},
		{"Go program without a distribution", []string{"pkg:golang/stdlib@v1.27.1", "pkg:golang/github.com/cespare/xxhash@v2.3.0#v2", "pkg:oci/x@sha256:1"},
			Contents{OS: "scratch", Libc: "none", Packages: []model.Package{{Ecosystem: "Go", Name: "github.com/cespare/xxhash/v2", Version: "2.3.0"}, {Ecosystem: "Go", Name: "stdlib", Version: "1.27.1"}}}},
	} {
		if got := parse(t, c.purls...); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

func TestSoftwareOfASystemPackageCountsOnce(t *testing.T) {
	c, err := Parse([]byte(`{"packages":[
		{"SPDXID":"deb","supplier":"Person: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/ubuntu/gosu@1.14?os_name=ubuntu&os_version=26.10"}]},
		{"SPDXID":"vendor","supplier":"Person: support@influxdb.com","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/ubuntu/kapacitor@1.7.7-1?os_name=ubuntu&os_version=26.10"}]},
		{"SPDXID":"go4","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:golang/stdlib@1.26.0"}]},
		{"SPDXID":"go1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:golang/stdlib@1.18.1"}]},
		{"SPDXID":"go2","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:golang/stdlib@1.18.1"}]},
		{"SPDXID":"go3","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:golang/stdlib@1.27.0"}]}],
		"relationships":[
		{"spdxElementId":"vendor","relationshipType":"OTHER","relatedSpdxElement":"go4"},
		{"spdxElementId":"deb","relationshipType":"OTHER","relatedSpdxElement":"go1"},
		{"spdxElementId":"go1","relationshipType":"OTHER","relatedSpdxElement":"SPDXRef-File-gosu"},
		{"spdxElementId":"go2","relationshipType":"OTHER","relatedSpdxElement":"SPDXRef-File-gosu"},
		{"spdxElementId":"go3","relationshipType":"OTHER","relatedSpdxElement":"SPDXRef-File-other"}]}`))
	want := []model.Package{{Ecosystem: "Go", Name: "stdlib", Version: "1.26.0"}, {Ecosystem: "Go", Name: "stdlib", Version: "1.27.0"},
		{Ecosystem: "Ubuntu:26.10", Name: "gosu", Version: "1.14"}, {Ecosystem: "Ubuntu:26.10", Name: "kapacitor", Version: "1.7.7-1"}}
	if err != nil || !reflect.DeepEqual(c.Packages, want) {
		t.Fatalf("%v %+v", err, c.Packages)
	}
}

func TestUncheckableImagesHaveAProblem(t *testing.T) {
	for name, purls := range map[string][]string{
		"empty list":                nil,
		"busybox":                   {"pkg:generic/busybox@1.37.0"},
		"mixed binaries":            {"pkg:golang/stdlib@1.27.1", "pkg:generic/busybox@1.37.0"},
		"python only":               {"pkg:pypi/pip@26.0"},
		"debian testing":            {"pkg:deb/debian/acl@2.4.0-1?distro=debian-forky%2Fsid"},
		"no version":                {"pkg:deb/debian/acl@2.4.0-1"},
		"two distributions":         {"pkg:apk/alpine/busybox@1.0?distro=alpine-3.25.1", "pkg:deb/debian/openssl@3?os_name=debian&os_version=13"},
		"two distributions, turned": {"pkg:deb/debian/openssl@3?os_name=debian&os_version=13", "pkg:apk/alpine/busybox@1.0?distro=alpine-3.25.1"},
		"two releases":              {"pkg:deb/debian/openssl@3?distro=debian-13", "pkg:deb/debian/acl@2?distro=debian-12"},
		"no package version":        {"pkg:apk/alpine/busybox?distro=alpine-3.25.1", "pkg:pypi/example@1.0"},
		"one version missing":       {"pkg:apk/alpine/busybox@1.37.0-r1?distro=alpine-3.25.1", "pkg:apk/alpine/musl?distro=alpine-3.25.1"},
		"only a kernel package":     {"pkg:deb/debian/linux-libc-dev@6.12.1-1?distro=debian-13", "pkg:pypi/example@1.0"},
		"red hat":                   {"pkg:rpm/redhat/audit@3.1.5-9.el9?os_name=redhatlinux&os_version=9"},
		"oracle":                    {"pkg:rpm/oraclelinux/attr@2.6.0-2.el10?os_name=oraclelinux&os_version=10"},
		"fedora":                    {"pkg:rpm/fedora/attr@2.6.0-2.fc45?distro=fedora-45"},
	} {
		if c := parse(t, purls...); c.Problem == "" || strings.Contains(c.Problem, "  ") {
			t.Errorf("%s: problem %q", name, c.Problem)
		}
	}
	if _, err := Parse([]byte("x")); err == nil {
		t.Error("accepted a broken list")
	}
}

func TestEcosystem(t *testing.T) {
	for in, want := range map[[2]string]string{{"ubuntu", "26.04"}: "Ubuntu:26.04:LTS", {"ubuntu", "26.10"}: "Ubuntu:26.10", {"ubuntu", "27.04"}: "Ubuntu:27.04",
		{"debian", "13.8"}: "Debian:13", {"alpine", "3.25"}: "Alpine:v3.25", {"almalinux", "10"}: "AlmaLinux:10"} {
		if got := ecosystem(in[0], in[1]); got != want {
			t.Errorf("%v = %q", in, got)
		}
	}
}
