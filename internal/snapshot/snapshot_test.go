package snapshot

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestParseTrivy(t *testing.T) {
	got, err := parseTrivy([]byte(`{"Metadata":{"OS":{"Family":"debian","Name":"13.8"}},"Results":[
	 {"Class":"os-pkgs","Type":"debian","Packages":[
	  {"Name":"dash","Version":"0.5","Release":"1","SrcName":"dash","SrcVersion":"0.5","SrcRelease":"1"},
	  {"Name":"libpam0g","Version":"1.7","SrcName":"pam","SrcVersion":"1.7","SrcRelease":"2","SrcEpoch":1},
	  {"Name":"libpam-runtime","Version":"1.7","SrcName":"pam","SrcVersion":"1.7","SrcRelease":"2","SrcEpoch":1},
	  {"Name":"linux-libc-dev","Version":"6","SrcName":"linux","SrcVersion":"6"}],
	  "Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2","PkgName":"libpam0g","Severity":"HIGH"},
	  {"VulnerabilityID":"CVE-2","PkgName":"libpam-runtime","Severity":"HIGH","FixedVersion":"9"},
	  {"VulnerabilityID":"CVE-1","PkgName":"linux-libc-dev","Severity":"LOW"}]},
	 {"Class":"lang-pkgs","Type":"python-pkg","Packages":[{"Name":"pip","Version":"25.0"}]}]}`))
	want := scanned{os: "debian", osVersion: "13.8", libc: "glibc", osLive: true, shell: true,
		packages: []model.Package{{Ecosystem: "Debian:13", Name: "dash", Version: "0.5-1"}, {Ecosystem: "Debian:13", Name: "pam", Version: "1:1.7-2"}, {Ecosystem: "PyPI", Name: "pip", Version: "25.0"}},
		vulns:    []model.Vuln{{ID: "CVE-1", Severity: "LOW", KernelOnly: true}, {ID: "CVE-2", Severity: "HIGH", Fixable: true}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
	}
}

func TestParseTrivyRefusesUnreadableImages(t *testing.T) {
	for _, in := range []string{`{"Metadata":{"OS":{"Family":"debian","Name":"13"}}}`, `{"Metadata":{"OS":{"Family":"beos","Name":"5"}}}`, `{}`,
		`{"Metadata":{"OS":{"Family":"none"}}}`,
		`{"Results":[{"Class":"lang-pkgs","Type":"python-pkg","Packages":[{"Name":"pip","Version":"1"}]}]}`} {
		if _, err := parseTrivy([]byte(in)); !errors.Is(err, errUnsupported) {
			t.Errorf("accepted %s as a clean image", in)
		}
	}
}

func TestParseCycles(t *testing.T) {
	all, err := parseSupport([]byte(`{"result":[
		{"name":"nodejs","aliases":["node.js"],"identifiers":[{"id":"pkg:docker/library/node"}],"releases":[
			{"name":"26","isEol":false,"eolFrom":"2029-04-30","ltsFrom":"2026-10-28"},{"name":"25","isEol":true,"eolFrom":"2026-06-01","ltsFrom":null},
			{"name":"2","isEol":false,"eolFrom":null},{"name":"1","isEol":true,"eolFrom":null}]},
		{"name":"varnish","identifiers":[{"id":"pkg:docker/library/varnish"}],"releases":[{"name":"9","isLts":true,"releaseDate":"2026-01-02"}]},
		{"name":"other","aliases":["ghc"],"identifiers":[{"id":"pkg:docker/library/varnish"}],"releases":[{"name":"8"}]}]}`))
	got := all["node"]
	want := []model.Cycle{{Name: "26", EOL: "2029-04-30", LTS: "2026-10-28"}, {Name: "25", EOL: "2026-06-01"}, {Name: "2"}, {Name: "1", Ended: true}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %+v", err, got)
	}
	if all["varnish"][0] != (model.Cycle{Name: "9", LTS: "2026-01-02"}) || all["ghc"][0].Name != "8" {
		t.Fatalf("%+v", all)
	}
	if _, err := parseSupport([]byte(`{}`)); err == nil {
		t.Fatal("accepted an empty answer")
	}
}

func TestRoundTrip(t *testing.T) {
	s := model.Snapshot{Schema: model.SchemaVersion, GeneratedAt: "2026-12-24T00:00:00Z", Images: []model.Image{{Tag: "x"}}}
	a, _ := Encode(s)
	b, _ := Encode(s)
	if !bytes.Equal(a, b) {
		t.Fatal("encoding is not stable")
	}
	if got, err := Decode(a); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := Decode([]byte(`{"schema":99}`)); err == nil {
		t.Fatal("accepted an unknown format")
	}
}

func TestEcosystem(t *testing.T) {
	for in, want := range map[[2]string]string{{"ubuntu", "26.04"}: "Ubuntu:26.04:LTS", {"ubuntu", "26.10"}: "Ubuntu:26.10", {"ubuntu", "27.04"}: "Ubuntu:27.04",
		{"alpine", "3.25.1"}: "Alpine:v3.25", {"rocky", "9.9"}: "Rocky Linux:9", {"oracle", "9"}: ""} {
		if got, err := ecosystem(in[0], in[1]); err != nil || got != want {
			t.Errorf("%v = %q %v", in, got, err)
		}
	}
}

func TestStaticBinaryImage(t *testing.T) {
	got, err := parseTrivy([]byte(`{"Results":[{"Class":"lang-pkgs","Type":"gobinary","Packages":[{"Name":"stdlib","Version":"v1.27.1"}]}]}`))
	if err != nil || got.os != "scratch" || got.shell || !reflect.DeepEqual(got.packages, []model.Package{{Ecosystem: "Go", Name: "stdlib", Version: "1.27.1"}}) {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestDebianTestingIsNotClean(t *testing.T) {
	in := `{"Metadata":{"OS":{"Family":"debian","Name":"forky/sid"}},"Results":[{"Class":"os-pkgs","Type":"debian","Packages":[{"Name":"acl","Version":"2.4.0-1"}]}]}`
	if _, err := parseTrivy([]byte(in)); !errors.Is(err, errUnsupported) {
		t.Fatalf("Debian testing was accepted: %v", err)
	}
}
