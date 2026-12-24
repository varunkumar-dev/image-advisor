package advisor

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/snapshot"
	"github.com/varunkumar-dev/image-advisor/internal/store"
)

type fake struct {
	kev    []string
	kevErr error
	digest map[string]string
	digErr error
	vulns  map[string][]model.Vuln // by platform digest
	osvErr error
}

func (f fake) Digest(_ context.Context, ref string) (string, error) { return f.digest[ref], f.digErr }
func (f fake) KEV(context.Context) ([]string, error)                { return f.kev, f.kevErr }
func (f fake) NewVulns(_ context.Context, p model.Platform) ([]model.Vuln, error) {
	return f.vulns[p.Digest], f.osvErr
}

func setup(t *testing.T, l Live, now string) Advisor {
	t.Helper()
	b, err := os.ReadFile("../../testdata/python-2026-12-24.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	for i := range s.Images {
		s.Images[i].Platforms[0].Digest = s.Images[i].Tag
	}
	at, _ := time.Parse(time.RFC3339, now)
	return Advisor{Data: store.Single{Data: s}, Live: l, Now: func() time.Time { return at }}
}

const sameDay = "2026-12-24T18:00:00Z"

func TestLiveFindingChangesPick(t *testing.T) {
	f := fake{kev: []string{"CVE-2027-1"}, vulns: map[string][]model.Vuln{"3.13-alpine": {{ID: "CVE-2027-1", Severity: "HIGH", Fixable: true}}}}
	res, err := setup(t, f, sameDay).Recommend(context.Background(), model.Request{Family: "python", MaxCandidates: 1})
	if err != nil || res.Pick.Image != "python:3.13-slim" {
		t.Fatalf("%v %+v", err, res.Pick)
	}
	if !slices.Equal(res.Freshness.LiveChecked, []string{"registry", "osv", "cisa-kev"}) {
		t.Fatalf("checked %v", res.Freshness.LiveChecked)
	}
}

func TestFailuresAreVisible(t *testing.T) {
	boom := errors.New("down")
	res, err := setup(t, fake{kevErr: boom, digErr: boom, osvErr: boom}, sameDay).Recommend(context.Background(), model.Request{Family: "python"})
	if err != nil || res.Pick == nil {
		t.Fatalf("%v %+v", err, res)
	}
	all := strings.Join(res.Warnings, "\n")
	for _, want := range []string{"registry", "OSV", "CISA"} {
		if !strings.Contains(all, want) {
			t.Errorf("no warning about %s in %q", want, all)
		}
	}
	if len(res.Freshness.LiveChecked) != 0 {
		t.Errorf("claims to have checked %v", res.Freshness.LiveChecked)
	}
}

func TestNewerBuildKeepsScannedDigest(t *testing.T) {
	a := setup(t, fake{digest: map[string]string{"python:3.13-alpine": "sha256:new"}}, sameDay)
	res, err := a.Recommend(context.Background(), model.Request{Family: "python"})
	if err != nil || strings.Contains(res.Pick.Pinned, "sha256:new") || !strings.Contains(strings.Join(res.Warnings, "\n"), "python:3.13-alpine has a newer build") {
		t.Fatalf("%v %s %v", err, res.Pick.Pinned, res.Warnings)
	}
}

func TestDataAge(t *testing.T) {
	ctx := context.Background()
	old := func(w []string) bool { return strings.Contains(strings.Join(w, "\n"), "days old") }
	if res, err := setup(t, fake{}, "2026-12-26T15:00:00Z").Recommend(ctx, model.Request{Family: "python"}); err != nil || old(res.Warnings) {
		t.Fatalf("under 48 hours: %v %v", err, res.Warnings)
	}
	if res, err := setup(t, fake{}, "2026-12-27T15:00:00Z").Recommend(ctx, model.Request{Family: "python"}); err != nil || !old(res.Warnings) {
		t.Fatalf("over 48 hours: %v %v", err, res.Warnings)
	}
	late := setup(t, fake{}, "2027-01-05T00:00:00Z")
	if _, err := late.Recommend(ctx, model.Request{Family: "python"}); !errors.Is(err, ErrStale) {
		t.Fatalf("over 7 days: %v", err)
	}
	if res, err := late.Recommend(ctx, model.Request{Family: "python", Offline: true}); err != nil || !old(res.Warnings) {
		t.Fatalf("offline: %v %v", err, res.Warnings)
	}
}

func TestOfflineNeverCallsOut(t *testing.T) {
	if _, err := setup(t, nil, sameDay).Recommend(context.Background(), model.Request{Family: "python", Offline: true}); err != nil {
		t.Fatal(err)
	}
}

func TestUncoveredDistributionIsNamed(t *testing.T) {
	a := setup(t, fake{osvErr: errors.New("must not be called")}, sameDay)
	d := a.Data.(store.Single).Data
	for i := range d.Images {
		d.Images[i].OSLive = false
	}
	res, err := a.Recommend(context.Background(), model.Request{Family: "python"})
	if err != nil || !strings.Contains(strings.Join(res.Warnings, " "), "OSV does not cover") {
		t.Fatalf("%v %v", err, res.Warnings)
	}
}

func TestUnknownFamily(t *testing.T) {
	for _, f := range []string{"", "cobol"} {
		if _, err := setup(t, fake{}, sameDay).Recommend(context.Background(), model.Request{Family: f}); err == nil || !strings.Contains(err.Error(), "python") {
			t.Fatalf("%q: %v", f, err)
		}
	}
}
