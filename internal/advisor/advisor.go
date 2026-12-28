// Package advisor looks up the images that fit a request and ranks them.
package advisor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/engine"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/live"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/official"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
	"github.com/varunkumar-dev/image-advisor/internal/vex"
)

const (
	refuseAge  = 7 * 24 * time.Hour
	maxLookups = 12 // images looked inside for one request
	maxOthers  = 2  // builds on other distribution releases tried at a time in place of one image
)

// Source is what the advisor asks the network for.
type Source interface {
	Library(ctx context.Context) (map[string]string, cache.Info, error)
	Notice(ctx context.Context, family string) (string, cache.Info, error)
	Support(ctx context.Context) (map[string][]model.Cycle, cache.Info, error)
	KEV(ctx context.Context) ([]string, cache.Info, error)
	Digest(ctx context.Context, repo, tag string) (string, cache.Info, error)
	Contents(ctx context.Context, repo, digest, arch string) (live.Contents, error)
	Vulns(ctx context.Context, pkgs []model.Package) (found []model.Vuln, complete bool, info cache.Info, err error)
}

// EPSSSource is an optional extension of Source that provides shadow-mode FIRST
// EPSS scores. Shadow data is attached after ranking so it never alters picks.
type EPSSSource interface {
	EPSS(ctx context.Context, cves []string) (map[string]epss.Score, cache.Info, error)
}

// Advisor answers requests.
type Advisor struct {
	Source  Source
	Now     func() time.Time
	Timeout time.Duration // for one request; slow lookups carry on after it
	// UpdateNotice, if set, says when a newer release of this program is
	// available. It has to return soon after ctx ends.
	UpdateNotice func(ctx context.Context) string
}

// ErrStale means that a source is unreachable and its last answer is too old.
var ErrStale = errors.New("a source cannot be reached and the saved data is more than 7 days old; check the network, or set offline to use it anyway")

// Docker's image names for the distributions, to look up their support dates.
var distributions = map[string]string{"debian": "debian", "alpine": "alpine", "ubuntu": "ubuntu", "rocky": "rockylinux", "almalinux": "almalinux"}

type progressKey struct{}

// WithProgress has report called as images are looked up. Calls never overlap.
func WithProgress(ctx context.Context, report func(done, total int)) context.Context {
	return context.WithValue(ctx, progressKey{}, report)
}

// evidence keeps track of which sources were used and how old their data is.
type evidence struct {
	mu     sync.Mutex
	oldest time.Time
	stale  map[string]time.Time
	used   map[string]bool
}

func (e *evidence) add(source string, i cache.Info) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.used[source] = true
	if !i.At.IsZero() && (e.oldest.IsZero() || i.At.Before(e.oldest)) {
		e.oldest = i.At
	}
	if t, ok := e.stale[source]; i.Stale && (!ok || i.At.Before(t)) {
		e.stale[source] = i.At
	}
}

// Recommend answers one request.
func (a *Advisor) Recommend(ctx context.Context, req model.Request) (model.Result, error) {
	r, err := engine.Normalize(req)
	if err != nil {
		return model.Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()
	if r.Offline {
		ctx = cache.Offline(ctx)
	}
	notice := a.checkForUpdate(ctx)
	now := a.Now().UTC()
	asOf := now.Truncate(24 * time.Hour)
	ev := &evidence{stale: map[string]time.Time{}, used: map[string]bool{}}

	var localVEX []vex.Document
	if r.VEXPath != "" {
		doc, err := vex.LoadFile(r.VEXPath)
		if err != nil {
			return model.Result{}, err
		}
		localVEX = append(localVEX, doc)
	}

	s, support, err := a.describe(ctx, r.Family, asOf, ev)
	if err != nil {
		return model.Result{}, err
	}
	r = engine.WithVersion(s, r, asOf)
	s.Images = engine.ExactTags(s.Images, r)
	var notes []string
	var skipped []model.Image
	var vexMatch vexMatchState
	if !s.Families[r.Family].Deprecated {
		notes, skipped = a.lookInside(ctx, &s, r, support, localVEX, &vexMatch, asOf, ev)
		if len(localVEX) > 0 {
			switch {
			case vexMatch.finding.Load():
				ev.add("OpenVEX", cache.Info{At: now})
			case vexMatch.build.Load():
				notes = append(notes, "OpenVEX statements matched a compared image build, but none of their vulnerability IDs matched any finding in the compared images.")
			default:
				notes = append(notes, "No statement in the OpenVEX file matched any compared image build. Statements must pin an official image by digest (not by tag alone) and apply to the whole image.")
			}
		}
	}
	s.CheckedAt = a.Now().UTC().Format(time.RFC3339)
	res, err := engine.Recommend(s, r, asOf)
	if err != nil {
		return res, err
	}
	if r.ShadowEPSS && res.Pick != nil {
		if note := a.attachEPSS(ctx, s, r, &res, ev, now); note != "" {
			notes = append(notes, note)
		}
	}
	if res.Pick == nil {
		// Nothing fits so far, which is not the same as nothing fitting.
		for _, i := range skipped {
			res.Rejected = append(res.Rejected, model.Rejected{Image: i.Ref(), Filter: "cannot-check", Reason: "it was not looked at, because one request only compares so many images"})
		}
	}
	// Every other version and variant would be listed here; other_variants and
	// the message already cover them.
	res.Rejected = slices.DeleteFunc(res.Rejected, func(x model.Rejected) bool { return x.Filter == "version" || x.Filter == "variant" })

	for _, source := range sorted(ev.stale) {
		at := ev.stale[source]
		if r.Offline {
			continue
		}
		if now.Sub(at) > refuseAge {
			return model.Result{}, ErrStale
		}
		notes = append(notes, fmt.Sprintf("%s could not be reached, so its data from %s was used. Newer builds or vulnerabilities may be missing.", source, at.UTC().Format("2006-01-02 15:04 UTC")))
	}
	if r.Offline {
		notes = append(notes, "Offline: only saved data was used. The oldest is from "+ev.oldest.UTC().Format("2006-01-02 15:04 UTC")+".")
	}
	res.Warnings = append(notes, res.Warnings...)
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	res.Freshness.OldestData = ev.oldest.UTC().Format(time.RFC3339)
	res.Freshness.Sources = sorted(ev.used)
	res.UpdateNotice = notice()
	return res, nil
}

// checkForUpdate starts UpdateNotice alongside the request. The function it
// returns ends the wait and gives what is known by then, so that a slow check
// never holds up an answer.
func (a *Advisor) checkForUpdate(ctx context.Context) func() string {
	if a.UpdateNotice == nil {
		return func() string { return "" }
	}
	ctx, stop := context.WithCancel(ctx)
	found := make(chan string, 1)
	go func() { found <- a.UpdateNotice(ctx) }()
	return func() string {
		stop()
		return <-found
	}
}

func sorted[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// describe finds which images a family has now, without looking inside them.
func (a *Advisor) describe(ctx context.Context, family string, asOf time.Time, ev *evidence) (model.Snapshot, map[string][]model.Cycle, error) {
	var (
		s       = model.Snapshot{Families: map[string]model.Family{}, Images: []model.Image{}}
		library map[string]string
		support map[string][]model.Cycle
		notice  string
		wg      sync.WaitGroup
		errs    = make([]error, 4)
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		var i cache.Info
		if library, i, errs[0] = a.Source.Library(ctx); errs[0] != nil {
			return
		}
		ev.add("Docker's image list", i)
		// The name goes in an address, so it has to be a public one. A mistyped
		// or private name never leaves the computer.
		if library[family] == "" {
			return
		}
		if notice, i, errs[3] = a.Source.Notice(ctx, family); errs[3] == nil {
			ev.add("Docker's deprecation notices", i)
		}
	}()
	go func() {
		defer wg.Done()
		var i cache.Info
		if support, i, errs[1] = a.Source.Support(ctx); errs[1] == nil {
			ev.add("endoflife.date", i)
		}
	}()
	go func() {
		defer wg.Done()
		var i cache.Info
		if s.KEV, i, errs[2] = a.Source.KEV(ctx); errs[2] == nil {
			ev.add("CISA's known-exploited list", i)
		}
	}()
	wg.Wait()
	if errs[0] != nil {
		return s, nil, fmt.Errorf("Docker's image list cannot be read: %w", errs[0])
	}
	text, ok := library[family]
	switch {
	case family == "":
		return s, nil, fmt.Errorf("family is missing; choose one of: %s", strings.Join(sorted(library), ", "))
	case !ok:
		if f, v, split := engine.SplitVersion(family); split && library[f] != "" {
			return s, nil, fmt.Errorf("%q is not an image name; try family %s with version %s", family, f, v)
		}
		return s, nil, fmt.Errorf("%q is not a Docker Official Image; choose one of: %s", family, strings.Join(sorted(library), ", "))
	}
	if err := errors.Join(errs[1], errs[2], errs[3]); err != nil {
		return s, nil, fmt.Errorf("not every source could be read, so there is no recommendation: %w", err)
	}

	names := map[string]bool{}
	for n := range library {
		names[n] = true
	}
	f := model.Family{Repo: family}
	if f.Deprecated, f.Alternatives = official.Deprecation(notice, names); !f.Deprecated {
		s.Images, f.Cycles, f.DefaultVariant = official.Select(family, official.Parse(text), support[family], asOf.Format("2006-01-02"))
	}
	s.Families[family] = f
	return s, support, nil
}

// vexMatchState tracks whether user-supplied --vex statements matched a compared
// build and whether any matched vulnerability ID appeared in the image's findings.
type vexMatchState struct {
	build   atomic.Bool
	finding atomic.Bool
}

// lookInside fills in the images that could be recommended. An image that
// cannot be checked is listed as unsupported.
func (a *Advisor) lookInside(ctx context.Context, s *model.Snapshot, r model.Request, support map[string][]model.Cycle, localVEX []vex.Document, vexMatch *vexMatchState, asOf time.Time, ev *evidence) (notes []string, skipped []model.Image) {
	todo := engine.Candidates(*s, r, asOf)
	if len(todo) > maxLookups {
		notes = append(notes, fmt.Sprintf("%d images fit the request; the first %d were compared, newest version first. Set version to narrow it down.", len(todo), maxLookups))
		skipped = append(skipped, todo[maxLookups:]...)
		s.Images = slices.DeleteFunc(s.Images, func(i model.Image) bool {
			return slices.ContainsFunc(skipped, func(o model.Image) bool { return o.Tag == i.Tag })
		})
		todo = todo[:maxLookups]
	}
	for _, i := range todo {
		if !slices.ContainsFunc(s.Images, func(o model.Image) bool { return o.Tag == i.Tag }) {
			s.Images = append(s.Images, i)
		}
	}

	report, _ := ctx.Value(progressKey{}).(func(done, total int))
	if report == nil {
		report = func(int, int) {}
	}
	failed := 0
	settle := func(tried []model.Image, results []outcome) {
		for n, img := range tried {
			at := slices.IndexFunc(s.Images, func(i model.Image) bool { return i.Tag == img.Tag })
			o := results[n]
			switch {
			case errors.Is(o.err, errIncomplete):
				o.problem = o.err.Error()
				failed++
			case o.err != nil && ctx.Err() != nil:
				o.problem = "it is large and still being read; ask again in a minute"
				failed++
			case o.err != nil:
				o.problem = "it could not be looked up: " + firstLine(o.err)
				failed++
			case o.problem == "":
				s.Images[at] = img
				continue
			}
			s.Unsupported = append(s.Unsupported, model.Unsupported{Family: r.Family, Image: img.Ref(), Reason: o.problem})
			s.Images = slices.Delete(s.Images, at, at+1)
		}
	}
	results := a.look(ctx, todo, r.Arch, support, localVEX, vexMatch, asOf, ev, 0, report)
	settle(todo, results)

	// Another distribution release can fit where the usual one does not, or be
	// free of a vulnerability that is being used in attacks. An image with one of
	// those is only a last resort, so the search goes on until there is a better
	// one, or until too many have been looked at.
	fits := func(i model.Image) bool { return engine.Fits(i, *s, r, asOf) }
	good := func(i model.Image) bool { return fits(i) && !engine.Attacked(i, *s, r) }
	found := slices.ContainsFunc(s.Images, good)
	untried := make([][]model.Image, len(todo))
	for n, img := range todo {
		ok := results[n].err == nil && results[n].problem == "" && fits(img)
		if found && (ok || ctx.Err() != nil) {
			continue
		}
		untried[n] = engine.Alternatives(*s, img, r, asOf)
	}
	if !found {
		// These were left out above, so their other builds were not tried either.
		for _, img := range skipped {
			untried = append(untried, engine.Alternatives(*s, img, r, asOf))
		}
	}
	looked := len(todo)
	for first := true; ctx.Err() == nil && (first || !found); first = false {
		var others []model.Image
		for n, u := range untried {
			take := min(len(u), maxOthers, maxLookups-looked-len(others))
			others, untried[n] = append(others, u[:take]...), u[take:]
		}
		if len(others) == 0 {
			break
		}
		s.Images = append(s.Images, others...)
		settle(others, a.look(ctx, others, r.Arch, support, localVEX, vexMatch, asOf, ev, looked, report))
		looked += len(others)
		found = slices.ContainsFunc(s.Images, good)
	}
	if left := slices.Concat(untried...); len(left) > 0 {
		skipped = append(skipped, left...)
		might := "might fit"
		if !found && slices.ContainsFunc(s.Images, fits) {
			might = "might fit without a vulnerability that is being used in attacks"
		}
		were := "builds on other distribution releases " + might + ", but were"
		if len(left) == 1 {
			were = "build on another distribution release " + might + ", but was"
		}
		notes = append(notes, fmt.Sprintf("%d more %s not compared.", len(left), were))
	}
	if failed > 0 {
		notes = append(notes, fmt.Sprintf("%d of %d images could not be looked up and were left out; see rejected.", failed, looked))
	}
	return notes, skipped
}

// outcome says why an image cannot be recommended: it has a problem of its own,
// or the lookup failed.
type outcome struct {
	problem string
	err     error
}

// look fills in several images at the same time. before is the number of images
// that an earlier call has done.
func (a *Advisor) look(ctx context.Context, images []model.Image, archs []string, support map[string][]model.Cycle, localVEX []vex.Document, vexMatch *vexMatchState, asOf time.Time, ev *evidence, before int, report func(done, total int)) []outcome {
	results := make([]outcome, len(images))
	report(before, before+len(images))
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		done = before
	)
	for n := range images {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o := &results[n]
			o.problem, o.err = a.fill(ctx, &images[n], archs, support, localVEX, vexMatch, asOf, ev)
			mu.Lock()
			defer mu.Unlock()
			done++
			report(done, before+len(images))
		}()
	}
	wg.Wait()
	return results
}

func firstLine(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

// errIncomplete means that some vulnerabilities, or whether they have a fix, are
// not known. Such an image would look better than it is.
var errIncomplete = errors.New("not every vulnerability detail could be read; ask again in a minute")

// fill looks up the digest, the contents and the vulnerabilities of an image.
func (a *Advisor) fill(ctx context.Context, img *model.Image, archs []string, support map[string][]model.Cycle, localVEX []vex.Document, vexMatch *vexMatchState, asOf time.Time, ev *evidence) (problem string, err error) {
	digest, info, err := a.Source.Digest(ctx, img.Repo, img.Tag)
	if err != nil {
		return "", err
	}
	ev.add("The image registry", info)
	img.Digest = digest
	img.Platforms = slices.Clone(img.Platforms)

	// The processor types are read at the same time, then checked in order, so
	// that the answer does not depend on which one came first.
	type reading struct {
		contents live.Contents
		complete bool
		info     cache.Info
		err      error
	}
	reads := make([]reading, len(img.Platforms))
	var wg sync.WaitGroup
	for n, p := range img.Platforms {
		if !slices.Contains(archs, p.Arch) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			o := &reads[n]
			if o.contents, o.err = a.Source.Contents(ctx, img.Repo, digest, p.Arch); o.err != nil || o.contents.Problem != "" {
				return
			}
			o.contents.Platform.Vulns, o.complete, o.info, o.err = a.Source.Vulns(ctx, o.contents.Packages)
			if o.err != nil && !errors.Is(o.err, osv.ErrNoData) {
				o.err = fmt.Errorf("vulnerabilities: %w", o.err)
			}
		}()
	}
	wg.Wait()

	var systems, versions, libcs, eols []string
	img.HasShell, img.OSEnded = true, false
	for n, p := range img.Platforms {
		if !slices.Contains(archs, p.Arch) {
			continue
		}
		o := reads[n]
		switch {
		case errors.Is(o.err, osv.ErrNoData):
			return o.err.Error(), nil
		case o.err != nil:
			return "", o.err
		case o.contents.Problem != "":
			return o.contents.Problem, nil
		case len(o.contents.Packages) == 0:
			return "its contents list names no software that can be checked", nil
		case !o.complete:
			return "", errIncomplete
		}
		ev.add("OSV", o.info)
		c := o.contents
		img.Platforms[n] = c.Platform
		img.Platforms[n].PackageCount = c.PackageCount
		img.Platforms[n].Packages = c.Packages
		systems, versions, libcs = append(systems, c.OS), append(versions, c.OSVersion), append(libcs, c.Libc)
		img.HasShell = img.HasShell && c.HasShell
		line := official.Line(c.OSVersion, support[distributions[c.OS]])
		img.Platforms[n].OS = c.OS
		img.Platforms[n].OSEOL = line.EOL
		if c.OS != "scratch" {
			eols = append(eols, line.EOL)
		}
		img.OSEnded = img.OSEnded || line.Over(asOf.Format("2006-01-02"))
		if len(c.VEX) > 0 || len(localVEX) > 0 {
			target := vex.Target{
				Repo:           img.Repo,
				Tag:            img.Tag,
				Tags:           img.Tags,
				Arch:           p.Arch,
				IndexDigest:    digest,
				PlatformDigest: c.Platform.Digest,
			}
			docs := append(slices.Clone(c.VEX), localVEX...)
			if len(c.VEX) > 0 {
				// OCI VEX comes from the immutable content-addressed attestation
				// under the digest, so registry staleness belongs to the registry
				// source alone and must not emit a false "OpenVEX could not be
				// reached" warning.
				ev.add("OpenVEX", cache.Info{At: info.At})
			}
			combined := vex.NotAffected(docs, target)
			img.Platforms[n].NotAffected = combined
			if len(localVEX) > 0 && vexMatch != nil {
				findingIDs := make([]string, 0, len(c.Platform.Vulns))
				for _, v := range c.Platform.Vulns {
					findingIDs = append(findingIDs, v.ID)
				}
				matchedBuild, matchedFinding := vex.MatchSummary(localVEX, target, findingIDs)
				if matchedBuild {
					vexMatch.build.Store(true)
				}
				if matchedFinding {
					vexMatch.finding.Store(true)
				} else if len(c.VEX) > 0 {
					// If a local loose retraction changed an OCI VEX exclusion on a
					// finding actually present in this build, count it as matched.
					ociOnly := vex.NotAffected(c.VEX, target)
					for _, id := range ociOnly {
						if !slices.Contains(combined, id) && slices.Contains(findingIDs, id) {
							vexMatch.build.Store(true)
							vexMatch.finding.Store(true)
							break
						}
					}
				}
			}
		}
	}
	img.OS, img.OSVersion, img.Libc = each(systems), each(versions), each(libcs)
	if len(eols) > 0 {
		img.OSEOL = slices.Min(eols) // an unknown date is empty, and stays
	}
	return "", nil
}

// each describes something that can differ between the builds for each processor
// type. A mix, such as "glibc and musl", fits no request for just one of them.
func each(values []string) string {
	slices.Sort(values)
	return strings.Join(slices.Compact(values), " and ")
}

// attachEPSS enriches ranked images with shadow-mode FIRST EPSS summaries after
// ranking has finished. Optional shadow telemetry is isolated from mandatory
// freshness checks so EPSS failures or stale caches never block an answer.
func (a *Advisor) attachEPSS(ctx context.Context, s model.Snapshot, r model.Request, res *model.Result, ev *evidence, now time.Time) string {
	src, ok := a.Source.(EPSSSource)
	if !ok {
		return ""
	}
	byImage := map[string][]model.Vuln{}
	for _, img := range s.Images {
		var vs []model.Vuln
		for _, p := range img.Platforms {
			if slices.Contains(r.Arch, p.Arch) {
				for _, v := range p.Vulns {
					if !slices.Contains(p.NotAffected, v.ID) {
						vs = append(vs, v)
					}
				}
			}
		}
		byImage[img.Ref()] = vs
	}
	var allIDs []string
	collect := func(sc *model.Scored) {
		for _, v := range byImage[sc.Image] {
			allIDs = append(allIDs, v.ID)
		}
	}
	collect(res.Pick)
	for i := range res.RunnersUp {
		collect(&res.RunnersUp[i])
	}
	for i := range res.OtherCompared {
		collect(&res.OtherCompared[i])
	}
	if len(allIDs) == 0 {
		return ""
	}
	ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scores, info, err := src.EPSS(ectx, allIDs)
	var partial *epss.PartialError
	if err != nil && !errors.As(err, &partial) {
		return "FIRST EPSS could not be reached; shadow EPSS data was omitted."
	}
	if !r.Offline && info.Stale && !info.At.IsZero() && now.Sub(info.At) > refuseAge {
		return fmt.Sprintf("FIRST EPSS could not be reached and its saved data from %s is more than 7 days old; shadow EPSS data was omitted.", info.At.UTC().Format("2006-01-02 15:04 UTC"))
	}
	var notes []string
	if !r.Offline && info.Stale && !info.At.IsZero() {
		notes = append(notes, fmt.Sprintf("FIRST EPSS could not be reached, so saved shadow EPSS data from %s was used.", info.At.UTC().Format("2006-01-02 15:04 UTC")))
	}
	missingSet := map[string]bool{}
	if partial != nil && partial.Missing > 0 {
		for _, id := range partial.MissingIDs {
			missingSet[strings.ToUpper(id)] = true
		}
		noun := "CVEs"
		if partial.Missing == 1 {
			noun = "CVE"
		}
		if r.Offline {
			notes = append(notes, fmt.Sprintf("FIRST EPSS shadow data is incomplete offline: %d %s had no saved EPSS score.", partial.Missing, noun))
		} else {
			notes = append(notes, fmt.Sprintf("FIRST EPSS could not be reached for %d %s; shadow EPSS summaries use saved data for the rest.", partial.Missing, noun))
		}
	}
	// Record FIRST EPSS as a used source and include its age in OldestData
	// without putting optional shadow data into the mandatory staleness refusal set.
	if !info.At.IsZero() {
		ev.add("FIRST EPSS", cache.Info{At: info.At})
	}
	summarize := func(sc *model.Scored) {
		sc.Vulns.EPSS = summarizeEPSS(byImage[sc.Image], scores, missingSet)
	}
	summarize(res.Pick)
	for i := range res.RunnersUp {
		summarize(&res.RunnersUp[i])
	}
	for i := range res.OtherCompared {
		summarize(&res.OtherCompared[i])
	}
	return strings.Join(notes, " ")
}

func summarizeEPSS(vulns []model.Vuln, scores map[string]epss.Score, missing map[string]bool) *model.EPSSSummary {
	type state struct{ fixable, unfixed bool }
	seen := map[string]state{}
	for _, v := range vulns {
		st := seen[v.ID]
		if v.Fixable {
			st.fixable = true
		} else {
			st.unfixed = true
		}
		seen[v.ID] = st
	}
	out := &model.EPSSSummary{}
	var minDate, maxDate string
	for id, st := range seen {
		if missing[strings.ToUpper(id)] {
			out.Missing++
			continue
		}
		s, ok := scores[id]
		if !ok {
			continue
		}
		out.Scored++
		if s.Date != "" {
			if minDate == "" || s.Date < minDate {
				minDate = s.Date
			}
			if s.Date > maxDate {
				maxDate = s.Date
			}
		}
		out.MaxScore = max(out.MaxScore, s.EPSS)
		if s.EPSS >= epss.HighRiskThreshold {
			out.HighRisk++
		}
		if st.fixable {
			out.MaxFixable = max(out.MaxFixable, s.EPSS)
			if s.EPSS >= epss.HighRiskThreshold {
				out.HighRiskFixable++
			}
		}
		if st.unfixed {
			out.MaxUnfixed = max(out.MaxUnfixed, s.EPSS)
			if s.EPSS >= epss.HighRiskThreshold {
				out.HighRiskUnfixed++
			}
		}
	}
	if minDate != "" {
		if minDate == maxDate {
			out.Date = minDate
		} else {
			out.Date = minDate + ".." + maxDate
		}
	}
	return out
}
