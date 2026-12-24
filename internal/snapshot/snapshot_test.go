package snapshot

import (
	"bytes"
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
	want := scanned{os: "debian", osVersion: "13.8", shell: true,
		packages: []model.Package{{Ecosystem: "Debian:13", Name: "dash", Version: "0.5-1"}, {Ecosystem: "Debian:13", Name: "pam", Version: "1:1.7-2"}, {Ecosystem: "PyPI", Name: "pip", Version: "25.0"}},
		vulns:    []model.Vuln{{ID: "CVE-1", Severity: "LOW", KernelOnly: true}, {ID: "CVE-2", Severity: "HIGH", Fixable: true}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\n got %+v\nwant %+v", err, got, want)
	}
}

func TestParseTrivyRefusesUnreadableImages(t *testing.T) {
	for _, in := range []string{`{"Metadata":{"OS":{"Family":"debian","Name":"13"}}}`, `{"Metadata":{"OS":{"Family":"beos","Name":"5"}}}`, `{}`} {
		if _, err := parseTrivy([]byte(in)); err == nil {
			t.Errorf("accepted %s as a clean image", in)
		}
	}
}

func TestParseCycles(t *testing.T) {
	got, err := parseCycles([]byte(`[{"cycle":"26","eol":"2029-04-30","lts":"2026-10-28"},{"cycle":"25","eol":"2026-06-01","lts":false},{"cycle":"1","eol":true}]`))
	want := []model.Cycle{{Name: "26", EOL: "2029-04-30", LTS: "2026-10-28"}, {Name: "25", EOL: "2026-06-01"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestRoundTrip(t *testing.T) {
	s := model.Snapshot{Schema: 1, GeneratedAt: "2026-12-24T00:00:00Z", Images: []model.Image{{Tag: "x"}}}
	a, _ := Encode(s)
	b, _ := Encode(s)
	if !bytes.Equal(a, b) {
		t.Fatal("encoding is not stable")
	}
	if got, err := Decode(a); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := Decode([]byte(`{"schema":2}`)); err == nil {
		t.Fatal("accepted an unknown format")
	}
}
