package advisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func TestRecheckEPSSJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","data":[{"cve":"CVE-2026-1000","epss":"NaN","percentile":"0.5","date":"2026-12-24"}]}`)
	}))
	defer srv.Close()
	c := livetest.New(t).Client(t.TempDir())
	c.EPSSClient = &epss.Client{HTTP: srv.Client(), Base: srv.URL, Cache: c.Cache}
	res, err := advise(c).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", ShadowEPSS: true})
	if err != nil || len(res.Recommendations) == 0 {
		t.Fatalf("fixture: %v %+v", err, res)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Errorf("optional EPSS data broke JSON output: %v", err)
	}
}

type recheckMixedEPSS struct{ withEPSS }

func (m recheckMixedEPSS) Vulns(context.Context, []model.Package) ([]model.Vuln, bool, cache.Info, error) {
	return []model.Vuln{{ID: "CVE-2026-1000"}, {ID: "CVE-2026-2000"}}, true, cache.Info{At: now}, nil
}
func TestRecheckEPSSMixedDates(t *testing.T) {
	c := livetest.New(t).Client(t.TempDir())
	src := recheckMixedEPSS{withEPSS{Client: c, scores: map[string]epss.Score{
		"CVE-2026-1000": {CVE: "CVE-2026-1000", EPSS: 0.9, Date: "2026-12-23"},
		"CVE-2026-2000": {CVE: "CVE-2026-2000", EPSS: 0.01, Date: "2026-12-24"},
	}}}
	res, err := advise(src).Recommend(ctx, model.Request{Family: "python", Libc: "glibc", ShadowEPSS: true})
	if err != nil || len(res.Recommendations) == 0 || res.Recommendations[0].Vulns.EPSS == nil {
		t.Fatalf("fixture: %v %+v", err, res)
	}
	s := res.Recommendations[0].Vulns.EPSS
	if s.MaxScore == 0.9 && s.Date == "2026-12-24" {
		t.Errorf("summary presents an older peak under the newer date: %+v", s)
	}
}
