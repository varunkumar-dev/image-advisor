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
	"strings"
	"sync"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

const (
	batchSize = 1000
	maxPages  = 20
	maxBody   = 64 << 20
)

var cveRE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// Client queries OSV. The zero value is not usable; call New.
type Client struct {
	HTTP *http.Client
	Base string
}

// New returns a client for the public API.
func New(h *http.Client) *Client { return &Client{HTTP: h, Base: "https://api.osv.dev"} }

type query struct {
	Package   pkg    `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type pkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

// IDs returns the OSV record IDs affecting any of the packages, sorted, with
// the packages each one affects.
func (c *Client) IDs(ctx context.Context, pkgs []model.Package) (map[string][]model.Package, error) {
	out := map[string][]model.Package{}
	for part := range slices.Chunk(pkgs, batchSize) {
		type item struct {
			q query
			p model.Package
		}
		var todo []item
		for _, p := range part {
			todo = append(todo, item{query{Package: pkg{p.Name, p.Ecosystem}, Version: p.Version}, p})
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
				Results []struct {
					Vulns []struct {
						ID string `json:"id"`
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
				for _, v := range r.Vulns {
					out[v.ID] = append(out[v.ID], todo[i].p)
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

type record struct {
	ID        string   `json:"id"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Severity  []struct {
		Score string `json:"score"`
	} `json:"severity"`
	DB struct {
		Severity any `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package pkg `json:"package"`
		Ranges  []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Vulns fetches the details of the given records, ten at a time. A record that
// cannot be fetched is still returned, with unknown severity, and err is set.
// Withdrawn records are left out.
func (c *Client) Vulns(ctx context.Context, ids map[string][]model.Package) (map[string]model.Vuln, error) {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []error
		out  = map[string]model.Vuln{}
		slot = make(chan struct{}, 10)
	)
	for id, pkgs := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			v, ok, err := c.vuln(ctx, id, pkgs)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
			}
			if ok {
				out[id] = v
			}
		}()
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

func (c *Client) vuln(ctx context.Context, id string, pkgs []model.Package) (model.Vuln, bool, error) {
	v := model.Vuln{ID: CVE(id), Severity: "UNKNOWN"}
	var r record
	if err := c.get(ctx, id, &r); err != nil {
		return v, true, err
	}
	if r.Withdrawn != "" {
		return v, false, nil
	}
	for _, a := range slices.Concat(r.Upstream, r.Aliases) {
		if strings.HasPrefix(a, "CVE-") {
			v.ID = a
			break
		}
	}
	v.Severity = severity(r)
	if v.Severity == "UNKNOWN" && strings.HasPrefix(v.ID, "CVE-") && v.ID != id {
		// Distribution records often leave severity to the CVE record. A
		// missing CVE record just means the severity stays unknown.
		var up record
		if c.get(ctx, v.ID, &up) == nil {
			v.Severity = severity(up)
		}
	}
	v.Fixable = len(pkgs) > 0
	for _, p := range pkgs {
		v.Fixable = v.Fixable && hasFix(r, p)
	}
	return v, true, nil
}

func (c *Client) get(ctx context.Context, id string, r *record) error {
	return c.do(ctx, http.MethodGet, "/v1/vulns/"+url.PathEscape(id), nil, r)
}

func hasFix(r record, p model.Package) bool {
	for _, a := range r.Affected {
		if a.Package.Name != p.Name || a.Package.Ecosystem != p.Ecosystem {
			continue
		}
		for _, rg := range a.Ranges {
			for _, e := range rg.Events {
				if e["fixed"] != "" {
					return true
				}
			}
		}
	}
	return false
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
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv: %s returned %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out)
}
