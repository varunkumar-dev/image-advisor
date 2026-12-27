// Package osv talks to the OSV vulnerability API.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/google/osv-scalibr/semantic"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

const (
	batchSize = 1000
	maxPages  = 20
	maxBody   = 64 << 20
	parallel  = 20

	matchTTL    = time.Hour
	upstreamTTL = 24 * time.Hour
)

var cveRE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// Client queries OSV. The zero value is not usable; call New.
type Client struct {
	HTTP  *http.Client
	Base  string
	Cache *cache.Cache
}

// New returns a client for the public API.
func New(h *http.Client, c *cache.Cache) *Client {
	return &Client{HTTP: h, Base: "https://api.osv.dev", Cache: c}
}

// ErrNoData means that OSV has no records for a distribution release. Without
// this check its images would look free of vulnerabilities.
var ErrNoData = errors.New("OSV has no vulnerability data")

// Every distribution ships OpenSSL and has fixed many vulnerabilities in it, so
// asking about its oldest version must find some.
const control = "openssl"

// records are the distributions OSV has per-vulnerability data for, and how the
// IDs of those records start. Some releases only have a few old advisories.
var records = map[string]string{"Debian": "DEBIAN-CVE-", "Alpine": "ALPINE-CVE-", "Ubuntu": "UBUNTU-CVE-", "Rocky Linux": "RLSA-", "AlmaLinux": "ALSA-"}

func distribution(ecosystem string) string {
	name, _, _ := strings.Cut(ecosystem, ":")
	return name
}

// distributions lists the distribution releases among the packages. Ubuntu's
// paid updates are an addition to a release, not one of their own.
func distributions(pkgs []model.Package) []string {
	var out []string
	for _, p := range pkgs {
		if records[distribution(p.Ecosystem)] != "" && !strings.HasPrefix(p.Ecosystem, paid) && !slices.Contains(out, p.Ecosystem) {
			out = append(out, p.Ecosystem)
		}
	}
	return out
}

// Updates that need a paid Ubuntu subscription.
const paid = "Ubuntu:Pro:"

// match is an OSV record and the packages it affects, as positions in the list
// that was asked about.
type match struct {
	Modified string `json:"m"`
	Packages []int  `json:"p"`
}

type query struct {
	Package   pkg    `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type pkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

// Vulns returns the known vulnerabilities of the packages, sorted by ID.
// complete is false when the details of some could not be read. Those are still
// returned, but their severity and whether they have a fix are not known.
func (c *Client) Vulns(ctx context.Context, pkgs []model.Package) (found []model.Vuln, complete bool, info cache.Info, err error) {
	if len(pkgs) == 0 {
		return []model.Vuln{}, true, cache.Info{At: time.Now()}, nil
	}
	key, err := json.Marshal(pkgs)
	if err != nil {
		return nil, false, info, err
	}
	asked := slices.Clone(pkgs)
	for _, e := range distributions(pkgs) {
		asked = append(asked, model.Package{Ecosystem: e, Name: control, Version: "0"})
	}
	b, info, err := c.Cache.Get(ctx, "osv/match/3/"+string(key), matchTTL, func(ctx context.Context) ([]byte, error) {
		m, err := c.matches(ctx, asked)
		if err != nil {
			return nil, err
		}
		return json.Marshal(m)
	})
	if err != nil {
		return nil, false, info, err
	}
	var ids map[string]match
	if err := json.Unmarshal(b, &ids); err != nil {
		return nil, false, info, err
	}
	covered := map[string]bool{}
	for id, m := range ids {
		if strings.HasPrefix(id, "MAL-") {
			// Malicious packages that took a free name. An official image has a
			// private module of that name, never the package.
			delete(ids, id)
			continue
		}
		m.Packages = slices.DeleteFunc(m.Packages, func(n int) bool {
			if n >= len(pkgs) && strings.HasPrefix(id, records[distribution(asked[n].Ecosystem)]) {
				covered[asked[n].Ecosystem] = true
			}
			return n >= len(pkgs)
		})
		if ids[id] = m; len(m.Packages) == 0 {
			delete(ids, id)
		}
	}
	for _, p := range asked[len(pkgs):] {
		if !covered[p.Ecosystem] {
			return nil, false, info, fmt.Errorf("%w for %s", ErrNoData, p.Ecosystem)
		}
	}
	found, used, err := c.details(ctx, ids, pkgs)
	return found, err == nil, info.Oldest(used), nil
}

func (c *Client) matches(ctx context.Context, pkgs []model.Package) (map[string]match, error) {
	out := map[string]match{}
	for start := 0; start < len(pkgs); start += batchSize {
		type item struct {
			q query
			n int
		}
		var todo []item
		for n, p := range pkgs[start:min(start+batchSize, len(pkgs))] {
			todo = append(todo, item{query{Package: pkg{p.Name, p.Ecosystem}, Version: p.Version}, start + n})
		}
		for page := 0; len(todo) > 0; page++ {
			if page == maxPages {
				return nil, errors.New("osv: too many result pages")
			}
			body := struct {
				Queries []query `json:"queries"`
			}{}
			for _, t := range todo {
				body.Queries = append(body.Queries, t.q)
			}
			var resp struct {
				Results []*struct {
					Vulns []struct {
						ID       string `json:"id"`
						Modified string `json:"modified"`
					} `json:"vulns"`
					Next string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := c.do(ctx, http.MethodPost, "/v1/querybatch", body, &resp); err != nil {
				return nil, err
			}
			if len(resp.Results) != len(todo) {
				return nil, fmt.Errorf("osv: %d results for %d queries", len(resp.Results), len(todo))
			}
			var next []item
			for i, r := range resp.Results {
				// No vulnerabilities is {}. A null says nothing about the package.
				if r == nil {
					return nil, fmt.Errorf("osv: no result for %s", todo[i].q.Package.Name)
				}
				for _, v := range r.Vulns {
					// Records are saved for each time they were modified, so
					// without that an old one could be used.
					if v.ID == "" || v.Modified == "" {
						return nil, fmt.Errorf("osv: a vulnerability without an ID or a date for %s", todo[i].q.Package.Name)
					}
					m := out[v.ID]
					out[v.ID] = match{Modified: v.Modified, Packages: append(m.Packages, todo[i].n)}
				}
				if r.Next != "" {
					t := todo[i]
					t.q.PageToken = r.Next
					next = append(next, t)
				}
			}
			todo = next
		}
	}
	return out, nil
}

type score struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type record struct {
	ID        string   `json:"id"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Severity  []score  `json:"severity"`
	DB        struct {
		Severity any `json:"severity"`
	} `json:"database_specific"`
	Affected []affected `json:"affected"`
}

type affected struct {
	Package pkg `json:"package"`
	More    struct {
		Urgency any `json:"urgency"` // Debian's own rating
	} `json:"ecosystem_specific"`
	DB struct {
		CVEs struct {
			CVEs []struct {
				ID       string  `json:"id"`
				Severity []score `json:"severity"`
			} `json:"cves"`
		} `json:"cves_map"`
	} `json:"database_specific"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
}

// details reads the matched records, several at a time, and merges the ones
// about the same CVE. Withdrawn records are left out. info covers the records that
// can change; the matched ones are saved for each time they were modified.
func (c *Client) details(ctx context.Context, ids map[string]match, pkgs []model.Package) (found []model.Vuln, info cache.Info, err error) {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []error
		all  []finding
		slot = make(chan struct{}, parallel)
	)
	for id, m := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			var fs []finding
			var used cache.Info
			err := ctx.Err() // nobody waits for the answer any more
			if err == nil {
				fs, used, err = c.findings(ctx, id, m, pkgs)
			}
			mu.Lock()
			defer mu.Unlock()
			info = info.Oldest(used)
			if err != nil {
				errs = append(errs, err)
			}
			all = append(all, fs...)
		}()
	}
	wg.Wait()
	return merge(all), info, errors.Join(errs...)
}

// finding is a vulnerability in one package.
type finding struct {
	model.Vuln
	pkg model.Package
}

// merge combines the findings about the same CVE. Several records can describe it
// in one package, and then the worst severity and any fix count. Different
// packages stay apart, because a fix for one does not help another: the CVE is
// listed once for those with a fix and once for those without.
func merge(all []finding) []model.Vuln {
	type place struct {
		id  string
		pkg model.Package
	}
	type state struct {
		id      string
		fixable bool
	}
	worse := func(a, b string) string {
		if severityRank[a] > severityRank[b] {
			return a
		}
		return b
	}
	places := map[place]model.Vuln{}
	for _, f := range all {
		// The paid updates of Ubuntu are for the same package.
		if release, ok := strings.CutPrefix(f.pkg.Ecosystem, paid); ok {
			f.pkg.Ecosystem = "Ubuntu:" + release
		}
		at := place{f.ID, f.pkg}
		if old, seen := places[at]; seen {
			f.Fixable = f.Fixable || old.Fixable
			f.Severity = worse(old.Severity, f.Severity)
		}
		places[at] = f.Vuln
	}
	states := map[state]string{}
	for _, v := range places {
		at := state{v.ID, v.Fixable}
		if old, seen := states[at]; seen {
			v.Severity = worse(old, v.Severity)
		}
		states[at] = v.Severity
	}
	out := make([]model.Vuln, 0, len(states))
	for s, severity := range states {
		out = append(out, model.Vuln{ID: s.id, Severity: severity, Fixable: s.fixable})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Fixable && !out[j].Fixable
	})
	return out
}

var severityRank = map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// findings turns one record into the vulnerabilities it is about, for each of the
// matched packages. An advisory of Rocky Linux, AlmaLinux or Ubuntu can cover many.
func (c *Client) findings(ctx context.Context, id string, m match, pkgs []model.Package) (out []finding, info cache.Info, err error) {
	unknown := func() (out []finding) {
		for _, n := range m.Packages {
			out = append(out, finding{model.Vuln{ID: CVE(id), Severity: "UNKNOWN"}, pkgs[n]})
		}
		return out
	}
	r, err := c.matched(ctx, id, m, pkgs)
	if err != nil {
		return unknown(), info, err
	}
	if r.Withdrawn != "" {
		return nil, info, nil
	}
	ids := []string{CVE(id)}
	if !strings.HasPrefix(ids[0], "CVE-") {
		var cves []string
		for _, a := range slices.Concat(r.Upstream, r.Aliases) {
			if strings.HasPrefix(a, "CVE-") && !slices.Contains(cves, a) {
				cves = append(cves, a)
			}
		}
		switch {
		case len(cves) > 0:
			ids = cves
		case bugfix.MatchString(id):
			return nil, info, nil
		}
	}
	general := map[string]string{} // severity by CVE, from its own record
	var failed []error
	for _, n := range m.Packages {
		p := pkgs[n]
		fixable := hasFix(r, p)
		if vs, ok := noticeVulns(r, p, fixable); ok {
			for _, v := range vs {
				out = append(out, finding{v, p})
			}
			continue
		}
		own := rating(r, p)
		// Debian's tracker has no "critical" urgency (high is its ceiling), so
		// let a CVSS >= 9.0 score promote Debian's "high" to CRITICAL without
		// overriding Debian's lower ratings or Ubuntu's own ratings.
		debianCeiling := own == "HIGH" && strings.HasPrefix(p.Ecosystem, "Debian:")
		local := severity(r)
		if own == "" {
			own = local
		} else if debianCeiling && local == "CRITICAL" {
			own = "CRITICAL"
		}
		for _, cve := range ids {
			v := model.Vuln{ID: cve, Severity: own, Fixable: fixable}
			needUpstream := own == "UNKNOWN" || len(ids) > 1 || (debianCeiling && own == "HIGH" && local == "UNKNOWN")
			if cve != id && strings.HasPrefix(cve, "CVE-") && needUpstream {
				// The record leaves severity to the CVE, or gives one for all. A
				// missing CVE record just means the severity stays as it is, but one
				// that cannot be read could be worse than it looks.
				s, asked := general[cve]
				if !asked {
					var up record
					used, err := c.get(ctx, cve, "", upstreamTTL, &up)
					if err != nil {
						failed = append(failed, err)
						continue
					}
					info = info.Oldest(used)
					s = severity(up)
					general[cve] = s
				}
				if debianCeiling && own == "HIGH" {
					if s == "CRITICAL" {
						v.Severity = "CRITICAL"
					}
				} else if s != "UNKNOWN" {
					v.Severity = s
				}
			}
			out = append(out, finding{v, p})
		}
	}
	return out, info, errors.Join(failed...)
}

// matched reads a record that OSV gave for the packages. One that does not name
// them all says nothing about whether they have a fix. It is read once more,
// because the list of matches and the record can be from different moments.
func (c *Client) matched(ctx context.Context, id string, m match, pkgs []model.Package) (r record, err error) {
	if _, err := c.get(ctx, id, m.Modified, cache.Forever, &r); err != nil {
		return r, err
	}
	if r.names(m, pkgs) {
		return r, nil
	}
	r = record{}
	if _, err := c.get(ctx, id, m.Modified+"/again", matchTTL, &r); err != nil {
		return r, err
	}
	if !r.names(m, pkgs) {
		return r, fmt.Errorf("osv: the record of %s does not name every package it was given for", id)
	}
	return r, nil
}

// names reports whether the record lists every matched package, or is withdrawn.
func (r record) names(m match, pkgs []model.Package) bool {
	if r.Withdrawn != "" {
		return true
	}
	for _, n := range m.Packages {
		if !slices.ContainsFunc(r.Affected, func(a affected) bool { return a.Package.is(pkgs[n]) }) {
			return false
		}
	}
	return true
}

// is reports whether it is the package. PyPI treats several spellings as one.
func (a pkg) is(p model.Package) bool {
	if a.Ecosystem != p.Ecosystem {
		return false
	}
	return a.Name == p.Name || a.Ecosystem == "PyPI" && pypiName(a.Name) == pypiName(p.Name)
}

var separators = regexp.MustCompile(`[-_.]+`)

func pypiName(s string) string { return strings.ToLower(separators.ReplaceAllString(s, "-")) }

// noticeVulns reads the CVEs that an Ubuntu security notice gives for a package,
// with Ubuntu's own rating. One notice covers several releases, and the record as
// a whole also lists CVEs that only affect the others. ok is false for records of
// other kinds and for notices without such lists.
func noticeVulns(r record, p model.Package, fixable bool) (out []model.Vuln, ok bool) {
	if !strings.HasPrefix(r.ID, "USN-") {
		return nil, false
	}
	for _, a := range r.Affected {
		ok = ok || len(a.DB.CVEs.CVEs) > 0
		if !a.Package.is(p) {
			continue
		}
		for _, c := range a.DB.CVEs.CVEs {
			one := record{Severity: c.Severity}
			v := model.Vuln{ID: c.ID, Severity: rating(one, p), Fixable: fixable}
			if v.Severity == "" {
				v.Severity = severity(one)
			}
			out = append(out, v)
		}
	}
	return out, ok
}

// Advisories that fix bugs or add features when they name no CVE. Ubuntu also
// sends notices for new certificates and for updates that broke something.
var bugfix = regexp.MustCompile(`^((AL|RL)(BA|EA)|USN)-`)

// rating is the distribution's own severity, which takes into account how it
// builds the package, or "" when it gives none.
func rating(r record, p model.Package) string {
	word := ""
	for _, s := range r.Severity {
		if s.Type == "Ubuntu" {
			word = s.Score
		}
	}
	for _, a := range r.Affected {
		if u, ok := a.More.Urgency.(string); ok && a.Package.is(p) {
			word = u
		}
	}
	switch strings.ToLower(word) {
	case "critical":
		return "CRITICAL"
	case "high":
		return "HIGH"
	case "medium":
		return "MEDIUM"
	case "low", "negligible", "unimportant":
		return "LOW"
	}
	return ""
}

// get reads one record. Records are saved per modification date, so a changed
// one is read again. The number in the key goes up when the fields that are kept,
// or the checks before saving, change.
func (c *Client) get(ctx context.Context, id, modified string, ttl time.Duration, r *record) (cache.Info, error) {
	b, info, err := c.Cache.Get(ctx, "osv/record/4/"+id+"@"+modified, ttl, func(ctx context.Context) ([]byte, error) {
		var full record
		err := c.do(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, &full)
		switch {
		case ttl == upstreamTTL && errors.Is(err, errNotFound): // many CVEs have no record of their own
		case err != nil:
			return nil, err
		case full.ID != id:
			return nil, fmt.Errorf("osv: asked for %s but got %q", id, full.ID)
		case ttl != upstreamTTL && full.Withdrawn == "" && len(full.Affected) == 0:
			return nil, fmt.Errorf("osv: the record of %s does not say what it affects", id)
		}
		return json.Marshal(full) // only the fields used here
	})
	if err != nil {
		return info, err
	}
	return info, json.Unmarshal(b, r)
}

// span is a run of affected versions. It ends before the version with the fix, or
// with the last affected one, or not at all when end is empty.
type span struct {
	start, end string
	fixed      bool
}

// hasFix reports whether a later version than the installed one has the fix. A
// vulnerability can come back after it was fixed, and OSV can list a version as
// affected that is newer than every fix it knows, so an old fix does not count.
func hasFix(r record, p model.Package) bool {
	if strings.HasPrefix(p.Ecosystem, paid) {
		return false
	}
	var spans []span
	for _, a := range r.Affected {
		if !a.Package.is(p) {
			continue
		}
		for _, rg := range a.Ranges {
			if rg.Type != "GIT" { // commits, not versions
				spans = append(spans, spansOf(rg.Events, p.Ecosystem)...)
			}
		}
	}
	if !slices.ContainsFunc(spans, func(s span) bool { return s.fixed }) {
		return false
	}
	later := false
	for _, s := range spans {
		from, ok1 := compare(s.start, p.Version, p.Ecosystem)
		to, ok2 := 1, true
		if s.end != "" {
			to, ok2 = compare(s.end, p.Version, p.Ecosystem)
		}
		if !ok1 || !ok2 {
			// Not knowing must not make the image look better.
			return true
		}
		if s.fixed {
			later = later || to > 0
		} else if from <= 0 && to >= 0 {
			return false
		}
	}
	return later
}

// spansOf turns the events of a range into spans. OSV does not promise an order.
func spansOf(events []map[string]string, ecosystem string) []span {
	type event struct{ kind, version string }
	var in []event
	for _, e := range events {
		for _, kind := range []string{"introduced", "fixed", "last_affected"} {
			if v := e[kind]; v != "" {
				in = append(in, event{kind, v})
			}
		}
	}
	slices.SortStableFunc(in, func(a, b event) int {
		n, _ := compare(a.version, b.version, ecosystem)
		return n
	})
	var out []span
	start, open := "0", len(in) > 0 && in[0].kind != "introduced"
	for _, e := range in {
		switch {
		case e.kind == "introduced" && !open:
			start, open = e.version, true
		case e.kind == "fixed" && open:
			out, open = append(out, span{start, e.version, true}), false
		case e.kind == "last_affected" && open:
			out, open = append(out, span{start, e.version, false}), false
		}
	}
	if open {
		out = append(out, span{start, "", false})
	}
	return out
}

// compare orders two versions the way their ecosystem does. ok is false when it
// cannot tell. OSV writes "0" for the time before every version.
func compare(a, b, ecosystem string) (n int, ok bool) {
	switch {
	case a == b:
		return 0, true
	case a == "0":
		return -1, true
	case b == "0":
		return 1, true
	}
	v, err := semantic.Parse(a, ecosystem)
	if err != nil {
		return 0, false
	}
	n, err = v.CompareStr(b)
	return n, err == nil
}

// CVE returns the CVE number inside a distribution record ID, or the ID itself.
func CVE(id string) string {
	if m := cveRE.FindString(id); m != "" {
		return m
	}
	return id
}

func severity(r record) string {
	best := -1.0
	for _, s := range r.Severity {
		if v, ok := cvss(s.Score); ok {
			best = max(best, v)
		}
	}
	switch {
	case best >= 9:
		return "CRITICAL"
	case best >= 7:
		return "HIGH"
	case best >= 4:
		return "MEDIUM"
	case best >= 0:
		return "LOW"
	}
	if s, ok := r.DB.Severity.(string); ok {
		switch s = strings.ToUpper(s); s {
		case "MODERATE":
			return "MEDIUM"
		case "CRITICAL", "HIGH", "MEDIUM", "LOW":
			return s
		}
	}
	return "UNKNOWN"
}

func cvss(vector string) (float64, bool) {
	switch {
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		if v, err := gocvss31.ParseVector(vector); err == nil {
			return v.BaseScore(), true
		}
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		if v, err := gocvss30.ParseVector(vector); err == nil {
			return v.BaseScore(), true
		}
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		if v, err := gocvss40.ParseVector(vector); err == nil {
			return v.Score(), true
		}
	case strings.HasPrefix(vector, "AV:"):
		if v, err := gocvss20.ParseVector(vector); err == nil {
			return v.BaseScore(), true
		}
	}
	return 0, false
}

var errNotFound = errors.New("osv: not found")

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", errNotFound, path)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv: %s returned %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out)
}
