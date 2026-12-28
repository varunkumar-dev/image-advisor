package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/official"
)

var asOf = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

func load(t *testing.T) model.Snapshot {
	t.Helper()
	b, err := os.ReadFile("../../testdata/python-2026-12-24.json")
	if err != nil {
		t.Fatal(err)
	}
	var s model.Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func run(t *testing.T, s model.Snapshot, r model.Request) model.Result {
	t.Helper()
	if r.Family == "" {
		r.Family = "python"
	}
	n, err := Normalize(r)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Recommend(s, n, asOf)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func rejected(res model.Result, image string) string {
	for _, r := range res.Rejected {
		if r.Image == image {
			return r.Filter
		}
	}
	return ""
}

// The scores for the image data saved in testdata on 24 December 2026.
func TestWorkedExample(t *testing.T) {
	s := load(t)
	order := func(res model.Result) string {
		out := ""
		for _, i := range append([]model.Scored{*res.Pick}, res.RunnersUp...) {
			out += fmt.Sprintf("%s %v ", strings.TrimPrefix(i.Image, "python:"), i.Score)
		}
		return out
	}
	res := run(t, s, model.Request{})
	if got := order(res); got != "3.13-slim 81.5 3.13-alpine 78.6 3.13 66.3 " {
		t.Fatal(got)
	}
	// What an image is compared with does not change its score.
	if got := order(run(t, s, model.Request{Libc: "glibc"})); got != "3.13-slim 81.5 3.13 66.3 " {
		t.Fatal(got)
	}
	if got := rejected(res, "python:3.8-slim"); got != "support" {
		t.Fatalf("3.8-slim rejected by %q", got)
	}
	for _, i := range s.Images {
		if i.Tag == "3.8-slim" {
			if got := score(i, s, []string{"amd64"}, presets["security"], asOf).Score; got != 24.8 {
				t.Fatalf("3.8-slim would score %v", got)
			}
		}
	}
	if full := res.RunnersUp[1].Vulns; full.Total != 1432-836 || full.Fixable != 8 {
		t.Fatalf("full image counts = %+v", full)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "not directly comparable") {
		t.Fatalf("no cross-distribution warning: %v", res.Warnings)
	}
}

func TestGlibcPicksSlim(t *testing.T) {
	res := run(t, load(t), model.Request{Libc: "glibc"})
	if res.Pick.Image != "python:3.13-slim" || rejected(res, "python:3.13-alpine") != "libc" {
		t.Fatalf("pick %v rejected %v", res.Pick.Image, res.Rejected)
	}
	if !strings.HasPrefix(res.Pick.Pinned, "python:3.13-slim@sha256:") {
		t.Fatalf("not pinned: %s", res.Pick.Pinned)
	}
}

func TestSameInputSameOutput(t *testing.T) {
	s := load(t)
	a, _ := json.Marshal(run(t, s, model.Request{}))
	for i := 0; i < 20; i++ {
		// Order in the data file must not matter either.
		s.Images = append(s.Images[1:], s.Images[0])
		if b, _ := json.Marshal(run(t, s, model.Request{})); string(a) != string(b) {
			t.Fatalf("output changed:\n%s\n%s", a, b)
		}
	}
}

// small builds a clean image so each filter can be tested alone.
func small(tag string, f func(*model.Image)) model.Image {
	i := model.Image{Family: "python", Repo: "python", Tag: tag, Version: "3.13", Digest: "sha256:" + tag, OS: "debian", OSEOL: "2030-06-30",
		Libc: "glibc", HasShell: true, Publisher: "official",
		Platforms: []model.Platform{{Arch: "amd64", Digest: "sha256:amd64", SizeMB: 40, Created: "2026-12-20"}}}
	if f != nil {
		f(&i)
	}
	return i
}

func snap(images ...model.Image) model.Snapshot {
	return model.Snapshot{CheckedAt: "2026-12-24T00:00:00Z", Images: images, Families: map[string]model.Family{
		"python": {Repo: "python", Cycles: []model.Cycle{{Name: "3.13", EOL: "2029-10-31"}, {Name: "3.8", EOL: "2024-10-07"}}}}}
}

func TestFilters(t *testing.T) {
	kev := func(fix bool) func(*model.Image) {
		return func(i *model.Image) {
			i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-2026-1", Severity: "HIGH", Fixable: fix}}
		}
	}
	cases := []struct {
		name string
		mod  func(*model.Image)
		req  model.Request
		want string
	}{
		{"wrong arch", nil, model.Request{Arch: []string{"arm64"}}, "arch"},
		{"one of two archs missing", nil, model.Request{Arch: []string{"amd64", "arm64"}}, "arch"},
		{"wrong libc", nil, model.Request{Libc: "musl"}, "libc"},
		{"wrong os", nil, model.Request{OS: "alpine"}, "os"},
		{"ended", func(i *model.Image) { i.Version = "3.8" }, model.Request{Version: "3.8"}, "support"},
		{"other version", nil, model.Request{Version: "3.12"}, "version"},
		{"3.1 is not 3.13", nil, model.Request{Version: "3.1"}, "version"},
		{"old distribution", func(i *model.Image) { i.OSEnded = true }, model.Request{}, "support"},
		{"other variant", func(i *model.Image) { i.Variant = "fpm" }, model.Request{}, "variant"},
		{"named variant", func(i *model.Image) { i.Variant = "fpm" }, model.Request{Variant: "FPM"}, ""},
		{"variant alias", func(i *model.Image) { i.VariantNames = []string{"", "jdk"} }, model.Request{Variant: "jdk"}, ""},
		{"publisher", func(i *model.Image) { i.Publisher = "community" }, model.Request{}, "publisher"},
		{"too big", nil, model.Request{MaxSizeMB: 39}, "size"},
		{"no shell", func(i *model.Image) { i.HasShell = false }, model.Request{NeedsShell: "yes"}, "shell"},
		{"exploited with fix", kev(true), model.Request{}, "known-exploited"},
		{"exploited without fix", kev(false), model.Request{}, ""},
		{"exact version", func(i *model.Image) { i.Patch = "3.13.2" }, model.Request{Version: "3.13.2"}, ""},
		{"fits", nil, model.Request{MaxSizeMB: 40}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := snap(small("x", c.mod))
			s.KEV = []string{"CVE-2026-1"}
			res := run(t, s, c.req)
			if got := rejected(res, "python:x"); got != c.want {
				t.Fatalf("filter = %q, want %q", got, c.want)
			}
			if c.want != "" && (res.Pick != nil || !strings.Contains(res.Message, c.want)) {
				t.Fatalf("no clear message: pick %v, %q", res.Pick, res.Message)
			}
		})
	}
}

func TestDefaultVersionPrefersLTS(t *testing.T) {
	s := snap(small("26", func(i *model.Image) { i.Version = "26" }), small("27", func(i *model.Image) { i.Version = "27" }))
	s.Families["python"] = model.Family{Cycles: []model.Cycle{{Name: "27", EOL: "2030-01-01", LTS: "2027-10-01"}, {Name: "26", EOL: "2029-04-30", LTS: "2026-10-28"}}}
	if res := run(t, s, model.Request{}); res.Pick.Image != "python:26" {
		t.Fatalf("picked %s", res.Pick.Image)
	}
	if res := run(t, s, model.Request{Version: "27"}); res.Pick.Image != "python:27" {
		t.Fatalf("explicit version ignored: %s", res.Pick.Image)
	}
}

func TestTiePrefersGlibcThenSize(t *testing.T) {
	size := func(mb float64, libc string) func(*model.Image) {
		return func(i *model.Image) { i.Platforms[0].SizeMB = mb; i.Libc = libc }
	}
	res := run(t, snap(small("musl", size(17, "musl")), small("b", size(30, "glibc")), small("a", size(25, "glibc"))), model.Request{})
	got := []string{res.Pick.Image, res.RunnersUp[0].Image, res.RunnersUp[1].Image}
	if !reflect.DeepEqual(got, []string{"python:a", "python:b", "python:musl"}) {
		t.Fatalf("order = %v", got)
	}
	if want := "Scores within 3 points of the best count as a tie for glibc. That put python:a ahead of python:musl."; res.Tiebreaker != want {
		t.Errorf("tiebreaker %q", res.Tiebreaker)
	}
	// Between two glibc images within 3 points, higher score still wins rather
	// than a slightly smaller download overriding better security.
	cleaner := small("cleaner", size(40, "glibc"))
	smaller := small("smaller", func(i *model.Image) {
		i.Platforms[0].SizeMB = 39
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-1", Severity: "MEDIUM", Fixable: true}}
	})
	res = run(t, snap(cleaner, smaller), model.Request{})
	if res.Pick.Image != "python:cleaner" || res.Tiebreaker != "" {
		t.Errorf("same-libc higher score: %s %q", res.Pick.Image, res.Tiebreaker)
	}
	// The sizes shown are rounded, but exact ones decide exact score ties.
	res = run(t, snap(small("a", size(40, "glibc")), small("b", size(39.91, "glibc"))), model.Request{})
	if res.Pick.Image != "python:b" || res.Pick.SizeMB != 40 || res.RunnersUp[0].SizeMB != 40 || strings.Contains(res.Why, "alphabet") {
		t.Errorf("%s %v %q", res.Pick.Image, res.Pick.SizeMB, res.Why)
	}
	res = run(t, snap(small("a", size(40, "glibc")), small("b", size(40, "glibc"))), model.Request{})
	if res.Pick.Image != "python:a" || !strings.Contains(res.Why, "then the smaller download, then the first name in the alphabet. ") {
		t.Errorf("%s %q", res.Pick.Image, res.Why)
	}
	// Under priority=size, glibc does not override a higher-scoring smaller musl image.
	res = run(t, snap(small("musl", size(50, "musl")), small("glibc", size(70, "glibc"))), model.Request{Priority: "size"})
	if res.Pick.Image != "python:musl" || res.Tiebreaker != "" {
		t.Errorf("size priority: %s %q", res.Pick.Image, res.Tiebreaker)
	}
	// Exact score ties under priority=size break by smaller download first, then glibc.
	res = run(t, snap(small("musl", size(39.91, "musl")), small("glibc", size(40, "glibc"))), model.Request{Priority: "size"})
	if res.Pick.Image != "python:musl" || !strings.Contains(res.Tiebreaker, "the smaller download, then glibc") {
		t.Errorf("size exact tie: %s %q", res.Pick.Image, res.Tiebreaker)
	}
	// A clear winner needs no explanation.
	res = run(t, snap(small("big", size(900, "glibc")), small("little", size(17, "musl"))), model.Request{})
	if res.Pick.Image != "python:little" || res.Tiebreaker != "" {
		t.Errorf("%s %q", res.Pick.Image, res.Tiebreaker)
	}
	// When glibc beats both a higher-scoring musl image and an exact-score smaller
	// musl image, the tiebreaker must credit glibc, not "the smaller download".
	muslHigh := small("musl-high", size(10, "musl"))    // 100.0
	glibcPick := small("glibc-pick", size(19, "glibc")) // 98.6
	muslExact := small("musl-exact", func(i *model.Image) {
		i.Libc = "musl"
		i.Platforms[0].SizeMB = 10
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-1", Severity: "MEDIUM", Fixable: true}, {ID: "CVE-2", Severity: "LOW", Fixable: true}} // 98.6
	})
	res = run(t, snap(muslHigh, glibcPick, muslExact), model.Request{})
	if res.Pick.Image != "python:glibc-pick" || len(res.RunnersUp) != 2 || res.RunnersUp[0].Image != "python:musl-high" || res.RunnersUp[1].Image != "python:musl-exact" || res.Pick.Score != res.RunnersUp[1].Score || res.Pick.SizeMB <= res.RunnersUp[1].SizeMB {
		t.Fatalf("fixture: pick=%+v runners=%+v", res.Pick, res.RunnersUp)
	}
	if want := "Scores within 3 points of the best count as a tie for glibc. That put python:glibc-pick ahead of python:musl-exact, python:musl-high."; res.Tiebreaker != want {
		t.Errorf("wrongly credited smaller download when glibc decided exact tie: got %q, want %q", res.Tiebreaker, want)
	}
	// When another glibc image shares the exact score, both glibc and smaller download apply.
	glibcSameScore := small("glibc-bigger", size(19.01, "glibc")) // rounds to same score 98.6, slightly larger download
	res = run(t, snap(muslHigh, glibcPick, glibcSameScore), model.Request{})
	if res.Pick.Image != "python:glibc-pick" || !strings.Contains(res.Tiebreaker, "decided by glibc, then the smaller download") {
		t.Errorf("exact glibc tie with higher musl: pick=%s tiebreaker=%q", res.Pick.Image, res.Tiebreaker)
	}
}

func TestSummary(t *testing.T) {
	vulns := []model.Vuln{{ID: "CVE-1", Severity: "HIGH", Fixable: true}, {ID: "CVE-2", Severity: "LOW"}}
	with := func(v []model.Vuln, kev []string) string {
		s := snap(small("x", func(i *model.Image) { i.Platforms[0].Vulns = v }))
		s.KEV = kev
		return run(t, s, model.Request{}).Summary
	}
	counts := "python:x (amd64) has 2 known vulnerabilities. 1 can be fixed by an update, including 1 critical or high."
	for got, want := range map[string]string{
		with(nil, []string{}):          "No known vulnerabilities were found in the software listed for python:x (amd64).",
		with(vulns, []string{}):        counts + " None are known to be used in attacks.",
		with(vulns, []string{"CVE-2"}): counts + " Known to be used in attacks: CVE-2.",
		with(vulns, nil):               counts + " Whether any are being used in attacks could not be checked.",
		with(vulns[1:], []string{}):    "python:x (amd64) has 1 known vulnerability. No update fixes any of them yet. None are known to be used in attacks.",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestWhy(t *testing.T) {
	check := func(res model.Result, want string) {
		t.Helper()
		if res.Why != want {
			t.Errorf("got  %q\nwant %q", res.Why, want)
		}
	}
	s := load(t)
	const clear = "python:3.13-slim is the only image compared that fits the request and has no vulnerability that is being used in attacks."
	check(run(t, s, model.Request{Libc: "glibc"}), clear)
	// Images left out of the answer were still compared.
	check(run(t, s, model.Request{Libc: "glibc", MaxCandidates: 1}), clear)

	// 3.13-slim outscores 3.13-alpine directly on vulnerabilities (no tiebreaker needed).
	worked := run(t, s, model.Request{})
	if worked.Tiebreaker != "" {
		t.Fatalf("unexpected tiebreaker: %q", worked.Tiebreaker)
	}
	check(worked, "python:3.13-slim scored 2.9 points more than the runner-up, python:3.13-alpine, mainly because its vulnerabilities cost it fewer points.")

	a := small("a", nil)
	big := small("big", func(i *model.Image) { i.Platforms[0].SizeMB = 500 })
	musl := small("musl", func(i *model.Image) { i.Libc = "musl" })
	muslSmall := small("musl", func(i *model.Image) { i.Libc, i.Platforms[0].SizeMB = "musl", 17 })
	tied := run(t, snap(a, muslSmall), model.Request{})
	if tied.Tiebreaker == "" {
		t.Fatal("no tie")
	}
	check(tied, tied.Tiebreaker)
	check(run(t, snap(a), model.Request{}), "python:a is the only image compared that fits the request.")
	check(run(t, snap(a, musl), model.Request{Libc: "glibc"}), "python:a is the only image left. The other one was rejected for the reason below.")
	check(run(t, snap(a, musl, big), model.Request{Libc: "glibc", MaxSizeMB: 100}), "python:a is the only image left. The other 2 were rejected for the reasons below.")

	// The runner-up is the one the ranking put second, not an attacked image with
	// a better score, nor one with a better score that lost a tie.
	old := small("old", func(i *model.Image) { i.Platforms[0].SizeMB, i.Platforms[0].Created = 1000, "2026-08-01" })
	alpine := small("alpine", func(i *model.Image) {
		i.Libc, i.Platforms[0].SizeMB, i.Platforms[0].Created = "musl", 800, "2026-08-01"
	})
	flagged := small("flagged", func(i *model.Image) {
		i.Platforms[0].SizeMB, i.Platforms[0].Vulns = 10, []model.Vuln{{ID: "CVE-1", Severity: "HIGH"}}
	})
	s = snap(a, old, alpine, flagged)
	s.KEV = []string{"CVE-1"}
	res := run(t, s, model.Request{})
	if res.RunnersUp[0].Image != "python:old" || res.RunnersUp[1].Image != "python:alpine" || res.RunnersUp[1].Score <= res.RunnersUp[0].Score || res.OtherCompared[0].Score <= res.RunnersUp[1].Score {
		t.Fatalf("%+v", res)
	}
	check(res, "python:a scored 17.0 points more than the runner-up, python:old, mainly because it was rebuilt more recently.")
}

func TestScoreUsesWorstPlatform(t *testing.T) {
	i := small("x", func(i *model.Image) {
		i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: 40, Created: "2026-12-20",
			Vulns: []model.Vuln{{ID: "CVE-1", Severity: "CRITICAL", Fixable: true}}})
	})
	one := run(t, snap(i), model.Request{}).Pick
	both := run(t, snap(i), model.Request{Arch: []string{"amd64", "arm64"}}).Pick
	if both.Breakdown.Security >= one.Breakdown.Security || both.Vulns.Total != 1 {
		t.Fatalf("one %+v both %+v", one, both)
	}
}

func TestNormalize(t *testing.T) {
	n, err := Normalize(model.Request{Family: " Python3 ", Arch: []string{"x86_64", "linux/arm64", "amd64"}})
	if err != nil || n.Family != "python" || !reflect.DeepEqual(n.Arch, []string{"amd64", "arm64"}) ||
		n.MaxCandidates != 5 || n.Priority != "security" || n.Libc != "any" {
		t.Fatalf("%v %+v", err, n)
	}
	for _, bad := range []model.Request{{Libc: "bionic"}, {Priority: "fast"}, {NeedsShell: "maybe"}, {MaxCandidates: 11},
		{MaxCandidates: -1}, {MaxSizeMB: -1}, {Sources: []string{"anyone"}}, {Arch: []string{"arm64; rm"}}, {Version: "3.13 && x"}, {Version: "latest"}, {Variant: "a b"}} {
		if _, err := Normalize(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestUnknownFamilyListsSupported(t *testing.T) {
	for _, f := range []string{"", "cobol"} {
		n, _ := Normalize(model.Request{Family: f})
		if _, err := Recommend(load(t), n, asOf); err == nil || !strings.Contains(err.Error(), "python") {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestMaxCandidatesKeepsBest(t *testing.T) {
	res := run(t, load(t), model.Request{MaxCandidates: 1})
	if res.Pick.Image != "python:3.13-slim" || len(res.RunnersUp) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestVersionMessages(t *testing.T) {
	s := snap(small("3.13", nil))
	if m := run(t, s, model.Request{Version: "3.8"}).Message; !strings.Contains(m, "out of support since 2024-10-07") || !strings.Contains(m, "3.13") {
		t.Fatal(m)
	}
	if m := run(t, s, model.Request{Version: "9.9"}).Message; !strings.Contains(m, "not a known release line") {
		t.Fatal(m)
	}
}

func TestNoSupportDate(t *testing.T) {
	s := snap(small("x", nil))
	s.Families["python"] = model.Family{Cycles: []model.Cycle{{Name: "3.13"}}}
	res := run(t, s, model.Request{})
	if res.Pick == nil || res.Pick.Breakdown.Support != 0 || !strings.Contains(strings.Join(res.Warnings, " "), "No support end date") {
		t.Fatalf("%+v", res)
	}
	s.Families["python"] = model.Family{Cycles: []model.Cycle{{Name: "3.13", Ended: true}}}
	if res := run(t, s, model.Request{}); rejected(res, "python:x") != "support" {
		t.Fatalf("%+v", res)
	}
}

func TestDeprecatedFamily(t *testing.T) {
	s := snap()
	s.Families["python"] = model.Family{Deprecated: true, Alternatives: []string{"pypy"}}
	if res := run(t, s, model.Request{}); res.Pick != nil || !strings.Contains(res.Message, "deprecated") || !strings.Contains(res.Message, "pypy") {
		t.Fatalf("%+v", res)
	}
}

func TestUnscannableIsNeverClean(t *testing.T) {
	s := snap()
	s.Unsupported = []model.Unsupported{{Family: "python", Image: "python:x", Reason: "no packages"}}
	res := run(t, s, model.Request{})
	if res.Pick != nil || rejected(res, "python:x") != "cannot-check" || !strings.Contains(res.Message, "no packages") {
		t.Fatalf("%+v", res)
	}
}

func TestOtherVariantsAndUnscannedVersions(t *testing.T) {
	s := snap(small("3.13", nil), small("3.13-fpm", func(i *model.Image) { i.Variant = "fpm" }))
	s.Families["python"] = model.Family{Cycles: append([]model.Cycle{{Name: "3.12", EOL: "2028-10-31"}}, s.Families["python"].Cycles...)}
	if res := run(t, s, model.Request{Version: "3.13"}); res.Pick.Image != "python:3.13" || !reflect.DeepEqual(res.OtherVariants, []string{"fpm"}) {
		t.Fatalf("%+v", res)
	}
	if m := run(t, s, model.Request{Version: "3.12"}).Message; !strings.Contains(m, "publishes no image") || !strings.Contains(m, "3.13") {
		t.Fatal(m)
	}
}

func TestMissingVariantIsNamed(t *testing.T) {
	old := small("3.12", func(i *model.Image) { i.Version = "3.12" })
	older := small("3.12-alpine", func(i *model.Image) { i.Version = "3.12" })
	fpm := small("3.13-fpm", func(i *model.Image) { i.Variant = "fpm" })
	s := snap(old, older, small("3.13-slim", nil), fpm)
	s.Families["python"] = model.Family{Cycles: append(s.Families["python"].Cycles, model.Cycle{Name: "3.12", EOL: "2028-10-31"})}
	for variant, want := range map[string][]string{
		"slim":       {`python 3.13 image has the variant "slim"`, "leave variant out", "Available variants: default, fpm."},
		"alpine3.25": {"leave variant out", "set os"},
		"fpm-alpine": {`ask for "fpm"`},
		"nosuch":     {`has the variant "nosuch". Available`},
	} {
		res := run(t, s, model.Request{Version: "3.13", Variant: variant})
		for _, w := range want {
			if res.Pick != nil || !strings.Contains(res.Message, w) {
				t.Errorf("%s: %q lacks %q", variant, res.Message, w)
			}
		}
	}
	// The variant exists here, so another filter is to blame.
	if m := run(t, s, model.Request{Version: "3.13", Variant: "fpm", Arch: []string{"arm64"}}).Message; !strings.Contains(m, `"arch" filter`) {
		t.Error(m)
	}
}

func TestUnversionedImages(t *testing.T) {
	s := snap(small("latest", func(i *model.Image) { i.Version = "" }))
	s.Families["python"] = model.Family{}
	if res := run(t, s, model.Request{}); res.Pick == nil {
		t.Fatalf("%+v", res)
	}
	if res := run(t, s, model.Request{Version: "3"}); res.Pick != nil {
		t.Fatalf("%+v", res)
	}
}

func TestDefaultVersionIsOneThatWasScanned(t *testing.T) {
	s := snap(small("3.13", nil))
	s.Families["python"] = model.Family{Cycles: append([]model.Cycle{{Name: "4.0", EOL: "2035-01-01"}}, s.Families["python"].Cycles...)}
	if res := run(t, s, model.Request{}); res.Pick == nil || res.Pick.Image != "python:3.13" {
		t.Fatalf("%+v", res)
	}
}

func TestImageThatWasNotLookedUpIsNeverScored(t *testing.T) {
	s := snap(small("x", func(i *model.Image) { i.Platforms[0].Digest = "" }))
	if res := run(t, s, model.Request{}); res.Pick != nil || rejected(res, "python:x") != "cannot-check" {
		t.Fatalf("%+v", res)
	}
}

func TestCandidates(t *testing.T) {
	old := small("3.12", func(i *model.Image) { i.Version = "3.12" })
	s := snap(old, small("3.13", nil), small("3.13-fpm", func(i *model.Image) { i.Variant = "fpm" }))
	s.Families["python"] = model.Family{Cycles: append(s.Families["python"].Cycles, model.Cycle{Name: "3.12", EOL: "2028-10-31"})}
	for version, want := range map[string][]string{"": {"3.13"}, "3.12": {"3.12"}, "3": {"3.13", "3.12"}, "4": nil} {
		n, _ := Normalize(model.Request{Family: "python", Version: version})
		var got []string
		for _, i := range Candidates(s, WithVersion(s, n, asOf), asOf) {
			got = append(got, i.Tag)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("version %q: %v, want %v", version, got, want)
		}
	}
}

func TestUnfixedVulnerabilitiesAcrossDistributions(t *testing.T) {
	debian := small("3.13-slim", func(i *model.Image) {
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-2026-1", Severity: "CRITICAL"}, {ID: "CVE-2026-2", Severity: "HIGH"}}
	})
	full := small("3.13", nil)
	alpine := small("3.13-alpine", func(i *model.Image) { i.OS, i.Libc = "alpine", "musl" })
	security := func(s model.Snapshot) float64 {
		res := run(t, s, model.Request{})
		for _, i := range append([]model.Scored{*res.Pick}, res.RunnersUp...) {
			if i.Image == "python:3.13-slim" {
				if i.Vulns.Total != 2 {
					t.Errorf("the vulnerabilities are not shown: %+v", i.Vulns)
				}
				return i.Breakdown.Security
			}
		}
		t.Fatal("3.13-slim is missing")
		return 0
	}
	if got := security(snap(debian, full)); got != 60 {
		t.Errorf("same distribution: %v", got)
	}
	if got := security(snap(debian, alpine)); got != 60 {
		t.Errorf("two distributions: %v", got)
	}
	exploited := snap(debian, alpine)
	exploited.KEV = []string{"CVE-2026-1"}
	if got := security(exploited); got != 42.9 { // penalty 20
		t.Errorf("used in attacks: %v", got)
	}
}

func TestJavaVersionsUseTheReleaseLine(t *testing.T) {
	for _, c := range []struct{ family, version, want string }{
		{"java", "1.8", "8"}, {"openjdk", "1.8.0", "8"}, {"java", "1.80", "1.80"}, {"java", "17", "17"}, {"golang", "1.8", "1.8"},
		// An update stays an exact version, which the names have to confirm.
		{"java", "1.8.0_392", "8.0.392"}, {"java", "1.8.0.392", "8.0.392"}, {"java", "8u392", "8.0.392"},
	} {
		if n, err := Normalize(model.Request{Family: c.family, Version: c.version}); err != nil || n.Version != c.want {
			t.Errorf("%s %s: got %q, %v", c.family, c.version, n.Version, err)
		}
	}
}

func TestJavaUpdateIsNeverWidened(t *testing.T) {
	java := small("8-jdk", func(i *model.Image) { i.Family, i.Repo, i.Version = "eclipse-temurin", "eclipse-temurin", "8" })
	s := snap(java)
	s.Families["eclipse-temurin"] = model.Family{Repo: "eclipse-temurin", Cycles: []model.Cycle{{Name: "8", EOL: "2030-11-30"}}}
	if res := run(t, s, model.Request{Family: "java", Version: "1.8"}); res.Pick == nil {
		t.Errorf("%+v", res)
	}
	res := run(t, s, model.Request{Family: "java", Version: "1.8.0_392"})
	if res.Pick != nil || !strings.Contains(res.Message, "do not confirm that they hold 8.0.392. Ask for version 8 ") {
		t.Errorf("%+v", res)
	}
	// Docker's names can confirm it, and then that exact tag is used.
	lib := "Tags: 8u514-b01-jdk-resolute, 8-jdk-resolute, 8-resolute\nSharedTags: 8u514-b01-jdk, 8-jdk, 8\nArchitectures: amd64\n"
	imgs, cycles, def := official.Select("eclipse-temurin", official.Parse(lib), []model.Cycle{{Name: "8", EOL: "2030-11-30"}}, "2026-12-24")
	s.Families["eclipse-temurin"] = model.Family{Repo: "eclipse-temurin", Cycles: cycles, DefaultVariant: def}
	for v, want := range map[string]string{"8": "8", "8u514": "8u514-b01-jdk", "1.8.0_514": "8u514-b01-jdk", "8u513": "", "8u51": ""} {
		r, err := Normalize(model.Request{Family: "java", Version: v})
		if err != nil {
			t.Fatal(err)
		}
		s.Images = ExactTags(imgs, r)
		got := ""
		for _, i := range Candidates(s, r, asOf) {
			got += i.Tag
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", v, got, want)
		}
	}
	for _, v := range []string{"1.8.bad", "1.8.0_", "8u", "1.8.0_392x", "1.8.0_392-b08", "8u392-b08"} {
		if r, err := Normalize(model.Request{Family: "java", Version: v}); err == nil {
			t.Errorf("%s was read as %s", v, r.Version)
		}
	}
}

func TestSizeLimitIsExact(t *testing.T) {
	const size = 40.049999
	try := func(limit float64) model.Result {
		return run(t, snap(small("x", func(i *model.Image) {
			i.Platforms[0].SizeMB = 1.1
			i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: size, Created: "2026-12-20"})
		})), model.Request{Arch: []string{"amd64", "arm64"}, MaxSizeMB: limit})
	}
	if res := try(size); res.Pick == nil || res.Pick.SizeMB != 40.1 {
		t.Errorf("at the limit: %+v", res)
	}
	// One byte over, on one processor type. The size shown is over the limit too.
	if res := try(size - 1e-6); res.Pick != nil || res.Rejected[0].Reason != "is 40.1 MB on arm64" {
		t.Errorf("over the limit: %+v", res)
	}
	if got := shownMB(1.1); got != 1.1 {
		t.Errorf("1.1 is shown as %v", got)
	}
}

func TestPickNamesTheBuildsThatWereChecked(t *testing.T) {
	arm := model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: 40, Created: "2026-12-20"}
	x := small("x", func(i *model.Image) { i.Platforms = append(i.Platforms, arm) })
	y := small("y", func(i *model.Image) { i.Platforms = append(i.Platforms, arm) })
	res := run(t, snap(x, y), model.Request{Arch: []string{"arm64"}})
	if !reflect.DeepEqual(res.Pick.DigestByArch, map[string]string{"arm64": "sha256:arm64"}) || res.RunnersUp[0].DigestByArch != nil {
		t.Errorf("%+v", res)
	}
}

// The advice for a build that fails on musl never names an image that is being
// attacked, and never one that is not there.
func TestMuslAdvice(t *testing.T) {
	const musl, again = "The pick uses musl, not glibc.", "ask again with libc set to glibc."
	pick := small("alpine", func(i *model.Image) { i.Libc = "musl" })
	slow := func(i *model.Image) { i.Platforms[0].SizeMB = 1000 }
	other := small("other", func(i *model.Image) { i.Libc, i.Platforms[0].SizeMB = "musl", 60 })
	flagged := small("flagged", func(i *model.Image) { slow(i); i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-1", Severity: "LOW"}} })
	for _, c := range []struct {
		name   string
		max    int
		images []model.Image
		want   string
	}{
		{"nothing else", 0, []model.Image{pick}, again},
		{"only an attacked one", 0, []model.Image{pick, flagged}, again},
		{"another musl one first", 0, []model.Image{pick, other, flagged, small("slim", slow)}, "use python:slim@sha256:slim, which uses glibc."},
		{"left out of the answer", 1, []model.Image{pick, small("slim", slow)}, "use python:slim@sha256:slim, which uses glibc."},
	} {
		s := snap(c.images...)
		s.KEV = []string{"CVE-1"}
		res := run(t, s, model.Request{MaxCandidates: c.max})
		n := slices.IndexFunc(res.Warnings, func(w string) bool { return strings.HasPrefix(w, musl) })
		if res.Pick.Image != "python:alpine" || n < 0 || !strings.HasSuffix(res.Warnings[n], c.want) {
			t.Errorf("%s: %s %q", c.name, res.Pick.Image, res.Warnings)
		}
	}
}

func TestSplitVersion(t *testing.T) {
	for name, want := range map[string]string{
		"java8": "eclipse-temurin 8", "java1.8": "eclipse-temurin 8", "openjdk:8": "openjdk 8", "python3.13": "python 3.13",
		"node-v20": "node 20", "debian 12": "debian 12", "postgresql16": "postgres 16", "eclipse-temurin21": "eclipse-temurin 21",
		"cobol": "", "8": "", "node20x": "", "java123456": "", "": "",
	} {
		got := ""
		if f, v, ok := SplitVersion(name); ok {
			got = f + " " + v
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
}

func TestExactVersion(t *testing.T) {
	patch := func(p string) model.Snapshot { return snap(small("3.13", func(i *model.Image) { i.Patch = p })) }
	res := run(t, patch("3.13.9"), model.Request{Version: "3.13.2"})
	if res.Pick != nil || !strings.Contains(res.Message, "hold 3.13.9, not 3.13.2") || !strings.Contains(res.Message, "Ask for version 3.13 ") {
		t.Fatalf("%+v", res)
	}
	for _, v := range []string{"3", "3.13", "3.13.9"} {
		if res := run(t, patch("3.13.9"), model.Request{Version: v}); res.Pick == nil || res.Pick.Version != "3.13.9" || len(res.Warnings) != 0 {
			t.Errorf("%s: %+v", v, res)
		}
	}
	// Some images do not say which patch they hold, or not exactly enough.
	for p, v := range map[string]string{"": "3.13.2", "3.13.2": "3.13.2.1"} {
		res := run(t, patch(p), model.Request{Version: v})
		if res.Pick != nil || rejected(res, "python:3.13") != "cannot-check" || !strings.Contains(res.Message, "do not confirm that they hold "+v+". Ask for version 3.13 ") {
			t.Errorf("%q: %+v", p, res)
		}
	}
}

func TestExploitedOnEitherPlatformIsShown(t *testing.T) {
	i := small("x", func(i *model.Image) {
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-1", Severity: "LOW"}}
		i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: 40, Created: "2026-12-20",
			Vulns: []model.Vuln{{ID: "CVE-2", Severity: "CRITICAL"}, {ID: "CVE-3", Severity: "CRITICAL", Fixable: true}}})
	})
	s := snap(i)
	s.KEV = []string{"CVE-1", "CVE-2"}
	res := run(t, s, model.Request{Arch: []string{"amd64", "arm64"}})
	if got := res.Pick.Vulns; !reflect.DeepEqual(got.KnownExploited, []string{"CVE-1", "CVE-2"}) || got.Total != 3 || res.Pick.ScoredArch != "arm64" {
		t.Fatalf("%+v", got)
	}
}

func TestEveryPlatformIsCounted(t *testing.T) {
	both, only := model.Vuln{ID: "CVE-1", Severity: "LOW", Fixable: true}, model.Vuln{ID: "CVE-2", Severity: "CRITICAL"}
	for _, odd := range []int{0, 1} {
		res := run(t, snap(small("x", func(i *model.Image) {
			i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: 40, Created: "2026-12-20"})
			i.Platforms[odd].Vulns = []model.Vuln{only}
			i.Platforms[0].Vulns = append(i.Platforms[0].Vulns, both)
			i.Platforms[1].Vulns = append(i.Platforms[1].Vulns, both)
		})), model.Request{Arch: []string{"arm64", "amd64"}})
		v := res.Pick.Vulns
		if v.VulnCount != (model.VulnCount{Total: 2, Fixable: 1, UnfixedCritHigh: 1}) {
			t.Errorf("%d: %+v", odd, v)
		}
		if a, b := v.ByArch["amd64"].Total, v.ByArch["arm64"].Total; a+b != 3 || (a == 2) != (odd == 0) || res.Pick.ScoredArch != "" {
			t.Errorf("%d: %+v", odd, v)
		}
		if !strings.Contains(res.Summary, "has 2 known vulnerabilities. 1 can be fixed by an update, including 0 critical or high. 1 critical or high have no fix yet.") {
			t.Errorf("%d: %s", odd, res.Summary)
		}
	}
	// With one processor type there is nothing to tell apart.
	if v := run(t, snap(small("x", nil)), model.Request{}).Pick; v.Vulns.ByArch != nil || v.ScoreByArch != nil || v.ScoredArch != "" {
		t.Errorf("%+v", v)
	}
}

// How bad a vulnerability is and whether it has a fix can differ between builds.
func TestFixInOneBuildDoesNotHideAnother(t *testing.T) {
	const id = "CVE-1"
	for _, c := range []struct {
		name       string
		amd, arm   model.Vuln
		want       model.VulnCount
		partly     int
		inSummary  string
		notSummary string
	}{
		{"worse where it has no fix", model.Vuln{ID: id, Severity: "CRITICAL"}, model.Vuln{ID: id, Severity: "LOW", Fixable: true},
			model.VulnCount{Total: 1, Fixable: 1, UnfixedCritHigh: 1}, 1, "including 0 critical or high. For 1 of those, the fix does not cover every package or processor type that is affected. 1 critical or high have no fix yet.", ""},
		{"worse where it has a fix", model.Vuln{ID: id, Severity: "CRITICAL", Fixable: true}, model.Vuln{ID: id, Severity: "LOW"},
			model.VulnCount{Total: 1, Fixable: 1, FixableCritHigh: 1}, 1, "including 1 critical or high. For 1 of those", "have no fix yet"},
		{"bad in both, fixed in one", model.Vuln{ID: id, Severity: "HIGH", Fixable: true}, model.Vuln{ID: id, Severity: "HIGH"},
			model.VulnCount{Total: 1, Fixable: 1, UnfixedCritHigh: 1}, 1, "1 critical or high have no fix yet", ""},
		{"fixed in both", model.Vuln{ID: id, Severity: "HIGH", Fixable: true}, model.Vuln{ID: id, Severity: "LOW", Fixable: true},
			model.VulnCount{Total: 1, Fixable: 1, FixableCritHigh: 1}, 0, "including 1 critical or high.", "does not cover"},
	} {
		res := run(t, snap(small("x", func(i *model.Image) {
			i.Platforms[0].Vulns = []model.Vuln{c.amd}
			i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: 40, Created: "2026-12-20", Vulns: []model.Vuln{c.arm}})
		})), model.Request{Arch: []string{"amd64", "arm64"}})
		if v := res.Pick.Vulns; v.VulnCount != c.want || v.PartlyFixable != c.partly {
			t.Errorf("%s: %+v", c.name, v)
		}
		if !strings.Contains(res.Summary, c.inSummary) || c.notSummary != "" && strings.Contains(res.Summary, c.notSummary) {
			t.Errorf("%s: %s", c.name, res.Summary)
		}
	}
}

// An image that is better on every processor type has to win when all are asked for.
func TestScoreIsThatOfTheWorstBuild(t *testing.T) {
	bad := []model.Vuln{{ID: "CVE-1", Severity: "CRITICAL", Fixable: true}}
	build := func(tag string, amdSize, armSize float64, armDate string, arm []model.Vuln) model.Image {
		return small(tag, func(i *model.Image) {
			i.Platforms[0].SizeMB, i.Platforms[0].Vulns = amdSize, bad
			i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: armSize, Created: armDate, Vulns: arm})
		})
	}
	s := snap(build("a", 10, 1000, "2026-12-20", nil), build("b", 100, 100, "2026-12-20", bad))
	res := run(t, s, model.Request{Arch: []string{"amd64", "arm64"}})
	p := res.Pick
	if p.Image != "python:a" || p.ScoredArch != "arm64" || p.Score != p.ScoreByArch["arm64"] || p.ScoreByArch["amd64"] <= p.Score {
		t.Fatalf("%+v", p)
	}
	// The points are those of that build, and the size is still the largest.
	if b := p.Breakdown; b.Security != 60 || b.Size != 0 || p.SizeMB != 1000 {
		t.Errorf("%+v", p)
	}
	for _, a := range []string{"amd64", "arm64"} {
		if alone := run(t, s, model.Request{Arch: []string{a}}).Pick; alone.Image != "python:a" || alone.Score != p.ScoreByArch[a] {
			t.Errorf("%s alone: %+v", a, alone)
		}
	}
}

// The same vulnerability can have a fix in one package and none in another.
func TestFixInOnePackageDoesNotHideAnother(t *testing.T) {
	s := snap(small("x", func(i *model.Image) {
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-1", Severity: "LOW", Fixable: true}, {ID: "CVE-1", Severity: "CRITICAL"}}
	}))
	v := run(t, s, model.Request{}).Pick.Vulns
	if v.VulnCount != (model.VulnCount{Total: 1, Fixable: 1, UnfixedCritHigh: 1}) || v.PartlyFixable != 1 {
		t.Errorf("%+v", v)
	}
	// Being used in attacks counts once, and so does the ID.
	if got := penalty(s.Images[0].Platforms[0].Vulns, []string{"CVE-1"}); got != 20.2 {
		t.Errorf("penalty %v", got)
	}
}

func TestUnknownBuildDateIsShownAsUnknown(t *testing.T) {
	for n := range 2 {
		p := run(t, snap(small("x", func(i *model.Image) {
			i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: 40, Created: "2026-12-20"})
			i.Platforms[n].Created = ""
		})), model.Request{Arch: []string{"amd64", "arm64"}}).Pick
		if p.Rebuilt != "" || p.Breakdown.Rebuild != 0 {
			t.Errorf("%d: %q %v", n, p.Rebuilt, p.Breakdown.Rebuild)
		}
	}
}

// However good its score is, an attacked image is the last choice.
func TestCleanImageGoesAheadOfAnAttackedOne(t *testing.T) {
	flagged := small("flagged", func(i *model.Image) {
		i.Platforms[0].SizeMB, i.Platforms[0].Vulns = 10, []model.Vuln{{ID: "CVE-1", Severity: "CRITICAL"}}
	})
	worse := small("worse", func(i *model.Image) { i.Platforms[0].SizeMB, i.Platforms[0].Created = 1000, "2026-08-01" })
	try := func(priority string, images ...model.Image) model.Result {
		s := snap(images...)
		s.KEV = []string{"CVE-1"}
		return run(t, s, model.Request{Priority: priority})
	}
	for _, p := range []string{"security", "balanced", "size"} {
		res := try(p, flagged, worse)
		if res.Pick.Image != "python:worse" || res.RunnersUp[0].Image != "python:flagged" || res.Pick.Score >= res.RunnersUp[0].Score {
			t.Fatalf("%s: %+v", p, res)
		}
		if !strings.Contains(res.Why, "goes ahead of python:flagged (") || res.Tiebreaker != "" {
			t.Errorf("%s: %s", p, res.Why)
		}
	}
	// A clean image that is far better won on its score.
	if res := try("security", flagged, small("better", func(i *model.Image) { i.Platforms[0].SizeMB = 10 })); res.Pick.Image != "python:better" || !strings.HasSuffix(res.Why, "has no vulnerability that is being used in attacks.") {
		t.Error(res.Why)
	}
	// A clean glibc image beating an attacked glibc image by < 3 points still won
	// on score alone and must not credit the attacked-comes-last rule.
	cleanClose := small("clean-close", func(i *model.Image) {
		i.Platforms[0].SizeMB = 50 // size=6.5, security=44.8 (penalty=17) -> 81.3
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-2", Severity: "MEDIUM", Fixable: true}, {ID: "CVE-3", Severity: "CRITICAL", Fixable: true}, {ID: "CVE-4", Severity: "CRITICAL", Fixable: true}}
	})
	attackedLower := small("attacked-lower", func(i *model.Image) {
		i.Platforms[0].SizeMB = 40 // size=7.0, security=42.9 (penalty=20) -> 79.8
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-1", Severity: "LOW"}}
	})
	if res := try("security", cleanClose, attackedLower); res.Pick.Image != "python:clean-close" || res.Pick.Score <= res.RunnersUp[0].Score || res.Pick.Score-res.RunnersUp[0].Score >= 3 || strings.Contains(res.Why, "goes ahead of") {
		t.Errorf("clean beat lower attacked on score alone: pick=%+v runner=%+v why=%q", res.Pick, res.RunnersUp[0], res.Why)
	}
	// A clean musl image ahead of an attacked glibc image by < 3 points DOES need
	// the KEV rule under security (glibc tiebreaker would otherwise flip it),
	// but NOT under size (no glibc tiebreaker).
	cleanMusl := small("clean-musl", func(i *model.Image) {
		i.Libc = "musl"
		i.Platforms[0].SizeMB = 50
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-2", Severity: "MEDIUM", Fixable: true}, {ID: "CVE-3", Severity: "CRITICAL", Fixable: true}, {ID: "CVE-4", Severity: "CRITICAL", Fixable: true}}
	})
	if res := try("security", cleanMusl, attackedLower); res.Pick.Image != "python:clean-musl" || !strings.Contains(res.Why, "goes ahead of python:attacked-lower") {
		t.Errorf("clean musl vs close attacked glibc (security): pick=%s why=%q", res.Pick.Image, res.Why)
	}
	attackedSmaller := small("attacked-smaller", func(i *model.Image) {
		i.Platforms[0].SizeMB = 50
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-1", Severity: "LOW"}}
	})
	if res := try("size", cleanMusl, attackedSmaller); res.Pick.Image != "python:clean-musl" || res.Pick.Score <= res.RunnersUp[0].Score || strings.Contains(res.Why, "goes ahead of") {
		t.Errorf("clean musl vs lower attacked glibc (size): pick=%+v runner=%+v why=%q", res.Pick, res.RunnersUp[0], res.Why)
	}
	// With nothing else to choose from, it is picked with a warning.
	if res := try("security", flagged); res.Pick.Image != "python:flagged" || !strings.Contains(strings.Join(res.Warnings, " "), "The pick contains a known-exploited vulnerability") {
		t.Errorf("%+v", res)
	}
}

func TestFallbackIsNotUsedInAttacks(t *testing.T) {
	attacked := func(tag string, size float64) model.Image {
		return small(tag, func(i *model.Image) {
			i.Platforms[0].SizeMB, i.Platforms[0].Vulns = size, []model.Vuln{{ID: "CVE-1", Severity: "CRITICAL"}}
		})
	}
	next := func(images ...model.Image) (model.Result, string) {
		s := snap(images...)
		s.KEV = []string{"CVE-1"}
		res := run(t, s, model.Request{})
		if res.Pick.Image != "python:pick" {
			t.Fatalf("%+v", res.Pick)
		}
		return res, strings.Join(res.NextSteps, " ")
	}
	pick, clean := small("pick", nil), small("clean", func(i *model.Image) { i.Platforms[0].SizeMB = 1000; i.Platforms[0].Created = "2026-01-01" })
	res, steps := next(pick, attacked("bad1", 50), attacked("bad2", 60), attacked("bad3", 70), clean)
	if !strings.Contains(steps, "try the next one: python:clean@") {
		t.Errorf("%s", steps)
	}
	if w := strings.Join(res.Warnings, " "); strings.Count(w, "is not a safe fallback") != 3 || !strings.Contains(w, "python:bad1 was compared but is not a safe fallback. It contains a known-exploited vulnerability with no fix yet: CVE-1.") {
		t.Errorf("%s", w)
	}
	if _, steps = next(pick, attacked("bad1", 50)); strings.Contains(steps, "python:bad1") || !strings.Contains(steps, "ask the user what to do") {
		t.Errorf("%s", steps)
	}
	// max_candidates limits what is shown, not what the advice is based on.
	s := snap(pick, attacked("bad1", 50), clean)
	s.KEV = []string{"CVE-1"}
	res = run(t, s, model.Request{MaxCandidates: 1})
	if steps = strings.Join(res.NextSteps, " "); len(res.RunnersUp) != 0 || !strings.Contains(steps, "python:clean@") || !strings.Contains(steps, "max_candidates left it out") {
		t.Errorf("%s", steps)
	}
	if _, steps = next(pick); strings.Contains(steps, "If the build") {
		t.Errorf("%s", steps)
	}
}

func TestAlternativeHasTheProcessorType(t *testing.T) {
	s := snap()
	f := s.Families["python"]
	s.Images, f.Cycles, f.DefaultVariant = official.Select("python", official.Parse(`Tags: 3.13.9, 3.13, latest
Architectures: amd64

Tags: 3.13.9-bookworm, 3.13-bookworm
Architectures: amd64, arm64v8

Tags: 3.13.9-bullseye, 3.13-bullseye
Architectures: amd64, arm64v8
`), f.Cycles, "2026-12-24")
	s.Families["python"] = f
	for arch, want := range map[string]string{"amd64": "3.13", "arm64": "3.13-bookworm"} {
		r, _ := Normalize(model.Request{Family: "python", Version: "3.13", Arch: []string{arch}})
		if got := Candidates(s, r, asOf); len(got) != 1 || got[0].Tag != want || len(got[0].Alternatives) == 0 {
			t.Errorf("%s: %+v", arch, got)
		}
	}
	// An exact version uses the tag that cannot move to the next one.
	r, _ := Normalize(model.Request{Family: "python", Version: "3.13.9"})
	if got := ExactTags(s.Images, r)[0]; got.Tag != "3.13.9" || got.Alternatives[0].Tag != "3.13.9-bookworm" {
		t.Errorf("%+v", got)
	}
}

func makePkgs(eco string, n int) []model.Package {
	out := make([]model.Package, n)
	for i := range n {
		out[i] = model.Package{Ecosystem: eco, Name: fmt.Sprintf("pkg-%d", i), Version: "1.0"}
	}
	return out
}

func TestPackageCountScore(t *testing.T) {
	lean := small("lean", func(i *model.Image) { i.Platforms[0].PackageCount = 75 })
	bloated := small("bloated", func(i *model.Image) { i.Platforms[0].PackageCount = 750 })
	res := run(t, snap(lean, bloated), model.Request{})
	if res.Pick.Image != "python:lean" || res.Pick.Breakdown.Packages != 5 || res.RunnersUp[0].Breakdown.Packages != 0 {
		t.Fatalf("pick %+v runner %+v", res.Pick, res.RunnersUp[0])
	}
	if !strings.Contains(res.Why, "it has fewer installed packages") {
		t.Errorf("why = %q", res.Why)
	}
	// PackageCount (installed packages) takes precedence over OSV lookup count:
	// Rocky RPMs and Ubuntu LTS Pro entries expand len(Packages), while Debian
	// binary packages sharing a source collapse len(Packages).
	rocky := small("rocky", func(i *model.Image) {
		i.OS = "rocky"
		i.Platforms[0].PackageCount = 75
		i.Platforms[0].Packages = makePkgs("Rocky Linux:9", 150)
	})
	debian := small("debian", func(i *model.Image) {
		i.Platforms[0].PackageCount = 150
		i.Platforms[0].Packages = makePkgs("Debian:13", 75)
	})
	res = run(t, snap(rocky, debian), model.Request{})
	if res.Pick.Image != "python:rocky" || res.Pick.Breakdown.Packages != 5 || res.RunnersUp[0].Breakdown.Packages >= 5 {
		t.Fatalf("installed vs OSV count: pick %+v runner %+v", res.Pick, res.RunnersUp[0])
	}
	// Synthetic snapshots omitting PackageCount fall back to len(Packages).
	fallback := small("fallback", func(i *model.Image) { i.Platforms[0].Packages = makePkgs("Debian:13", 750) })
	if got := run(t, snap(fallback), model.Request{}).Pick.Breakdown.Packages; got != 0 {
		t.Errorf("fallback packages score = %v, want 0", got)
	}
	// Lean Alpine servers (e.g. nginx:alpine-slim) beat larger Debian builds
	// cleanly, while Python/Node slim stays on glibc via the 3-point tie margin.
	srvAlpine := small("srv-alpine", func(i *model.Image) {
		i.OS, i.Libc, i.Platforms[0].SizeMB, i.Platforms[0].PackageCount = "alpine", "musl", 8, 25
	})
	srvDebian := small("srv-debian", func(i *model.Image) {
		i.Platforms[0].SizeMB, i.Platforms[0].PackageCount = 70, 140
	})
	if pick := run(t, snap(srvAlpine, srvDebian), model.Request{}).Pick; pick.Image != "python:srv-alpine" {
		t.Errorf("lean server: picked %s (score %.1f)", pick.Image, pick.Score)
	}
	pyAlpine := small("py-alpine", func(i *model.Image) {
		i.OS, i.Libc, i.Platforms[0].SizeMB, i.Platforms[0].PackageCount = "alpine", "musl", 17, 41
	})
	pySlim := small("py-slim", func(i *model.Image) {
		i.Platforms[0].SizeMB, i.Platforms[0].PackageCount = 43, 96
	})
	if pick := run(t, snap(pyAlpine, pySlim), model.Request{}).Pick; pick.Image != "python:py-slim" {
		t.Errorf("python slim vs alpine: picked %s (score %.1f)", pick.Image, pick.Score)
	}
}

func TestOSSupportScore(t *testing.T) {
	// Fresh OS (>= 12 months left) keeps full support marks.
	fresh := small("fresh", func(i *model.Image) { i.OSEOL = "2028-06-30" })
	// OS nearing EOL (~6 months left) lowers Support even when runtime EOL is far off.
	sixMonths := small("six-months", func(i *model.Image) { i.OSEOL = "2027-06-24" })
	// Unknown Linux OS EOL must score 0 with a warning and lose to a known 6-month OS.
	unknown := small("unknown", func(i *model.Image) { i.OSEOL = "" })
	// Scratch has no Linux distribution underneath, so runtime support stands alone.
	scratch := small("scratch", func(i *model.Image) { i.OS, i.OSVersion, i.OSEOL, i.Libc = "scratch", "", "", "none" })

	res := run(t, snap(fresh, sixMonths), model.Request{})
	if res.Pick.Image != "python:fresh" || res.Pick.Breakdown.Support != 10 || res.RunnersUp[0].Breakdown.Support >= 6 {
		t.Fatalf("pick %+v runner %+v", res.Pick, res.RunnersUp[0])
	}
	// Six months left must beat an image with an unknown Linux support date.
	res = run(t, snap(sixMonths, unknown), model.Request{})
	if res.Pick.Image != "python:six-months" || res.RunnersUp[0].Breakdown.Support != 0 {
		t.Fatalf("six-months vs unknown: pick %+v runner %+v", res.Pick, res.RunnersUp[0])
	}
	// Alone, an image with an unknown Linux support date gets 0 for support and warns.
	unkRes := run(t, snap(unknown), model.Request{})
	if unkRes.Pick.Breakdown.Support != 0 || !strings.Contains(strings.Join(unkRes.Warnings, "\n"), "No support end date is published for the Linux distribution") {
		t.Fatalf("unknown OSEOL: pick=%+v warnings=%v", unkRes.Pick, unkRes.Warnings)
	}
	// Scratch keeps full runtime support marks and emits no unknown-Linux warning.
	scrRes := run(t, snap(scratch), model.Request{})
	if scrRes.Pick.Breakdown.Support != 10 || strings.Contains(strings.Join(scrRes.Warnings, "\n"), "Linux distribution") {
		t.Fatalf("scratch OSEOL: pick=%+v warnings=%v", scrRes.Pick, scrRes.Warnings)
	}
}

func TestMultiArchRoundedScoreTie(t *testing.T) {
	i := small("x", func(i *model.Image) {
		i.Platforms[0].SizeMB = 40.0
		i.Platforms = append(i.Platforms, model.Platform{Arch: "arm64", Digest: "sha256:arm64", SizeMB: 40.05, Created: "2026-12-20"})
	})
	p := run(t, snap(i), model.Request{Arch: []string{"amd64", "arm64"}}).Pick
	if p.ScoreByArch["amd64"] != p.ScoreByArch["arm64"] || p.ScoredArch != "" {
		t.Errorf("rounded arch tie: ScoreByArch=%v ScoredArch=%q", p.ScoreByArch, p.ScoredArch)
	}
}

func TestVEXNotAffected(t *testing.T) {
	img := small("x", func(i *model.Image) {
		i.Platforms[0].Vulns = []model.Vuln{
			{ID: "CVE-2026-1", Severity: "CRITICAL", Fixable: true},
			{ID: "CVE-2026-2", Severity: "HIGH", Fixable: false},
		}
		// CVE-2026-1 is suppressed; CVE-2026-999 is not in the image and must not clutter NotAffected.
		i.Platforms[0].NotAffected = []string{"CVE-2026-1", "CVE-2026-999"}
	})
	s := snap(img)
	s.KEV = []string{"CVE-2026-1"} // would have rejected img without VEX
	res := run(t, s, model.Request{})
	if res.Pick == nil || res.Pick.Breakdown.Security != 60 {
		t.Fatalf("VEX did not exempt not_affected CVE: %+v", res)
	}
	if res.Pick.Vulns.Total != 1 || res.Pick.Vulns.Fixable != 0 || !slices.Equal(res.Pick.Vulns.NotAffected, []string{"CVE-2026-1"}) || !slices.Equal(res.Pick.Vulns.KnownExploitedNotAffected, []string{"CVE-2026-1"}) {
		t.Fatalf("unexpected vulns: %+v", res.Pick.Vulns)
	}
	if strings.Contains(res.Summary, "None are known to be used in attacks") || !strings.Contains(res.Summary, "Known to be used in attacks (excluded as not_affected by OpenVEX): CVE-2026-1.") {
		t.Fatalf("summary hid excluded KEV: %q", res.Summary)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "OpenVEX excluded 1 vulnerability as not_affected on python:x (amd64): CVE-2026-1. Includes known-exploited vulnerability: CVE-2026-1.") {
		t.Fatalf("missing KEV detail in VEX warning: %v", res.Warnings)
	}
	// When VEX hides every vulnerability (including a KEV), Summary must disclose both.
	only := small("only", func(i *model.Image) {
		i.Platforms[0].Vulns = []model.Vuln{{ID: "CVE-2026-1", Severity: "HIGH", Fixable: true}}
		i.Platforms[0].NotAffected = []string{"CVE-2026-1"}
	})
	onlySnap := snap(only)
	onlySnap.KEV = []string{"CVE-2026-1"}
	res = run(t, onlySnap, model.Request{})
	if strings.Contains(res.Summary, "No known vulnerabilities were found") || !strings.Contains(res.Summary, "1 vulnerability excluded as not_affected by OpenVEX") || !strings.Contains(res.Summary, "Known to be used in attacks (excluded as not_affected by OpenVEX): CVE-2026-1.") {
		t.Fatalf("unexpected summary: %q", res.Summary)
	}
}
