package sbom

import "testing"

func TestRecheckMultiArchPackages(t *testing.T) {
	c := parse(t,
		"pkg:deb/debian/libc6@2.41-12?arch=amd64&os_name=debian&os_version=13&upstream=glibc",
		"pkg:deb/debian/libc6@2.41-12?arch=i386&os_name=debian&os_version=13&upstream=glibc",
		"pkg:deb/debian/libc6@2.41-12?arch=amd64&os_name=debian&os_version=13&upstream=glibc")
	if c.PackageCount != 2 || len(c.Packages) != 1 {
		t.Errorf("want two installed architectures and one source lookup, got count=%d lookups=%v", c.PackageCount, c.Packages)
	}
}
