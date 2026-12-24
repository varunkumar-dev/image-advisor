// Package advisor joins the saved scan, the live checks and the engine.
package advisor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/engine"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/store"
)

const (
	warnAge     = 48 * time.Hour
	refuseAge   = 7 * 24 * time.Hour
	liveTimeout = 10 * time.Second
)

// Live is what the advisor asks the network for.
type Live interface {
	Digest(ctx context.Context, ref string) (string, error)
	KEV(ctx context.Context) ([]string, error)
	NewVulns(ctx context.Context, p model.Platform) ([]model.Vuln, error)
}

// Advisor answers requests.
type Advisor struct {
	Data store.Store
	Live Live
	Now  func() time.Time
}

// ErrStale means the saved scan is too old to give advice from.
var ErrStale = errors.New("the saved scan is more than 7 days old; update image-advisor or its scan data, or set offline to use it anyway")

// Recommend answers one request.
func (a Advisor) Recommend(ctx context.Context, req model.Request) (model.Result, error) {
	r, err := engine.Normalize(req)
	if err != nil {
		return model.Result{}, err
	}
	data, err := a.Data.Family(ctx, r.Family)
	if errors.Is(err, store.ErrUnknown) {
		if r.Family == "" {
			return model.Result{}, fmt.Errorf("family is missing; choose one of: %s", strings.Join(a.Data.Names(), ", "))
		}
		return model.Result{}, fmt.Errorf("%q is not a Docker Official Image this tool knows; choose one of: %s", r.Family, strings.Join(a.Data.Names(), ", "))
	}
	if err != nil {
		return model.Result{}, err
	}
	scanned, err := time.Parse(time.RFC3339, data.GeneratedAt)
	if err != nil {
		return model.Result{}, fmt.Errorf("scan data has no valid date: %w", err)
	}
	now := a.Now().UTC()
	asOf := now.Truncate(24 * time.Hour)
	age := now.Sub(scanned)
	if age > refuseAge && !r.Offline {
		return model.Result{}, ErrStale
	}

	res, err := engine.Recommend(data, r, asOf, nil)
	if err != nil {
		return res, err
	}
	var notes, checked []string
	if res.Pick == nil {
		return res, nil
	}
	if r.Offline {
		notes = append(notes, fmt.Sprintf("Offline: only saved data was used, scanned at %s.", data.GeneratedAt))
	} else {
		if res, notes, checked, err = a.withLive(ctx, data, r, asOf, res); err != nil {
			return res, err
		}
	}
	if age > warnAge {
		notes = append([]string{fmt.Sprintf("The saved scan is %d days old, so details may be out of date.", int(age.Hours()/24))}, notes...)
	}
	res.Warnings = append(notes, res.Warnings...)
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	res.Freshness.LiveChecked = append(res.Freshness.LiveChecked, checked...)
	return res, nil
}

// withLive repeats the ranking with live data. New findings can bring in an
// image that was not checked yet, so it continues until every compared image is.
func (a Advisor) withLive(ctx context.Context, data model.Snapshot, r model.Request, asOf time.Time, res model.Result) (model.Result, []string, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, liveTimeout)
	defer cancel()
	var (
		extra   = map[string][]model.Vuln{}
		digests = map[string]string{}
		done    = map[string]bool{}
		failed  = map[string]bool{}
		mu      sync.Mutex
		kevOK   bool
		wg      sync.WaitGroup
	)
	images := map[string]model.Image{}
	for _, i := range data.Images {
		images[i.Ref()] = i
	}
	fail := func(source string) { mu.Lock(); failed[source] = true; mu.Unlock() }

	wg.Add(1)
	go func() {
		defer wg.Done()
		kev, err := a.Live.KEV(ctx)
		if err != nil {
			fail("cisa")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		kevOK = true
		data.KEV = append(slices.Clone(data.KEV), kev...)
	}()

	for {
		for _, ref := range compared(res) {
			if done[ref] {
				continue
			}
			done[ref] = true
			img := images[ref]
			wg.Add(1)
			go func() {
				defer wg.Done()
				d, err := a.Live.Digest(ctx, ref)
				if err != nil {
					fail("registry")
					return
				}
				mu.Lock()
				digests[ref] = d
				mu.Unlock()
			}()
			for _, p := range img.Platforms {
				if !slices.Contains(r.Arch, p.Arch) || (!img.OSLive && len(p.Packages) == 0) {
					continue
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					v, err := a.Live.NewVulns(ctx, p)
					if err != nil {
						fail("osv")
					}
					mu.Lock()
					extra[engine.Key(ref, p.Arch)] = v
					mu.Unlock()
				}()
			}
		}
		wg.Wait()
		var err error
		if res, err = engine.Recommend(data, r, asOf, extra); err != nil {
			return res, nil, nil, err
		}
		if !slices.ContainsFunc(compared(res), func(ref string) bool { return !done[ref] }) {
			break
		}
	}

	checked, notes := []string{}, []string{}
	since := " Saved data from " + data.GeneratedAt + " was used."
	if len(done) > 0 && !failed["registry"] {
		checked = append(checked, "registry")
	} else if failed["registry"] {
		notes = append(notes, "The image registry could not be checked for every image, so a newer build may exist."+since)
	}
	if len(done) > 0 && !failed["osv"] {
		checked = append(checked, "osv")
	} else if failed["osv"] {
		notes = append(notes, "OSV could not be fully checked, so newly published vulnerabilities may be missing or have unknown severity."+since)
	}
	if kevOK {
		checked = append(checked, "cisa-kev")
	} else {
		notes = append(notes, "CISA's known-exploited list could not be checked."+since)
	}
	for _, ref := range compared(res) {
		if i := images[ref]; !i.OSLive {
			notes = append(notes, fmt.Sprintf("OSV does not cover %s packages, so %s shows only the ones known when it was scanned.", i.OS, ref))
		}
		if d := digests[ref]; d != "" && d != images[ref].Digest {
			notes = append(notes, fmt.Sprintf("%s has a newer build that is not scanned yet. The answer uses the last scanned one.", ref))
		}
	}
	return res, notes, checked, nil
}

func compared(r model.Result) []string {
	if r.Pick == nil {
		return nil
	}
	out := []string{r.Pick.Image}
	for _, s := range slices.Concat(r.RunnersUp, r.OtherCompared) {
		out = append(out, s.Image)
	}
	return out
}
