// Package epss queries FIRST's public EPSS (Exploit Prediction Scoring System)
// API. In image-advisor it runs in shadow mode for evaluation and never affects
// recommendations.
package epss

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
)

const (
	batchSize = 100
	maxBody   = 8 << 20
	ttl       = 24 * time.Hour

	// HighRiskThreshold is the EPSS probability (10%) above which a CVE is
	// counted as high exploitation likelihood in shadow summaries.
	HighRiskThreshold = 0.10
)

var cveRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// CVE returns an ID the way Scores keys it. It reports false for an ID that EPSS
// does not cover, such as GHSA-* or Debian's TEMP-*.
func CVE(id string) (string, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	return id, cveRE.MatchString(id)
}

// Score is one CVE's FIRST EPSS prediction.
type Score struct {
	CVE        string  `json:"cve"`
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date"`
}

// Client queries the FIRST EPSS API.
type Client struct {
	HTTP  *http.Client
	Base  string
	Cache *cache.Cache
}

// New returns a client for FIRST's public EPSS API.
func New(h *http.Client, c *cache.Cache) *Client {
	return &Client{HTTP: h, Base: "https://api.first.org", Cache: c}
}

// PartialError is returned alongside any available scores when some requested
// CVEs could not be read from cache (offline) or fetched from FIRST.
type PartialError struct {
	Missing    int
	MissingIDs []string
	Err        error
}

func (e *PartialError) Error() string {
	return fmt.Sprintf("epss: %d CVE(s) unavailable: %v", e.Missing, e.Err)
}

func (e *PartialError) Unwrap() error { return e.Err }

func validScore(s *Score) bool {
	if s == nil {
		return false
	}
	return !math.IsNaN(s.EPSS) && !math.IsInf(s.EPSS, 0) && s.EPSS >= 0 && s.EPSS <= 1 &&
		!math.IsNaN(s.Percentile) && !math.IsInf(s.Percentile, 0) && s.Percentile >= 0 && s.Percentile <= 1
}

type cachedEntry struct {
	Unscored bool   `json:"unscored,omitempty"`
	Score    *Score `json:"score,omitempty"`
}

// Scores returns EPSS scores keyed by CVE ID. Non-CVE IDs are ignored.
// Scores are cached per CVE so subsets or overlapping image families reuse
// saved data both online and offline, while uncached CVEs are fetched in
// batches of up to 100. When some CVEs are unavailable (offline or FIRST down)
// while others are saved, Scores returns the available scores alongside a
// *PartialError naming the missing CVEs.
func (c *Client) Scores(ctx context.Context, ids []string) (map[string]Score, cache.Info, error) {
	var valid []string
	for _, id := range ids {
		if cve, ok := CVE(id); ok {
			valid = append(valid, cve)
		}
	}
	slices.Sort(valid)
	valid = slices.Compact(valid)
	out := map[string]Score{}
	if len(valid) == 0 {
		return out, cache.Info{}, nil
	}
	type saved struct {
		entry cachedEntry
		info  cache.Info
	}
	offline := cache.IsOffline(ctx)
	stale := map[string]saved{}
	var missing []string
	var unavailable []string
	var firstErr error
	var info cache.Info
	resolved := 0
	for _, id := range valid {
		b, used, fresh, found := c.Cache.Peek("epss/2/"+id, ttl)
		if found {
			var e cachedEntry
			if err := json.Unmarshal(b, &e); err == nil && (e.Unscored || validScore(e.Score)) {
				if fresh || offline {
					info = info.Oldest(used)
					resolved++
					if !e.Unscored && e.Score != nil {
						out[e.Score.CVE] = *e.Score
					}
					continue
				}
				stale[id] = saved{entry: e, info: used}
			}
		}
		if offline {
			unavailable = append(unavailable, id)
			if firstErr == nil {
				firstErr = cache.ErrOffline
			}
			continue
		}
		missing = append(missing, id)
	}
	for start := 0; start < len(missing); start += batchSize {
		chunk := missing[start:min(start+batchSize, len(missing))]
		fetched, err := c.fetch(ctx, chunk)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			for _, id := range chunk {
				if s, ok := stale[id]; ok {
					info = info.Oldest(s.info)
					resolved++
					if !s.entry.Unscored && s.entry.Score != nil {
						out[s.entry.Score.CVE] = *s.entry.Score
					}
				} else {
					unavailable = append(unavailable, id)
				}
			}
			continue
		}
		now := time.Now()
		info = info.Oldest(cache.Info{At: now})
		byCVE := map[string]Score{}
		for _, s := range fetched {
			byCVE[s.CVE] = s
		}
		for _, id := range chunk {
			var e cachedEntry
			resolved++
			if s, ok := byCVE[id]; ok {
				sc := s
				e.Score = &sc
				out[sc.CVE] = sc
			} else {
				e.Unscored = true
			}
			if b, merr := json.Marshal(e); merr == nil {
				_ = c.Cache.Put("epss/2/"+id, now, b)
			}
		}
	}
	if len(unavailable) > 0 {
		if resolved == 0 {
			return nil, info, firstErr
		}
		return out, info, &PartialError{Missing: len(unavailable), MissingIDs: unavailable, Err: firstErr}
	}
	return out, info, nil
}

func (c *Client) fetch(ctx context.Context, chunk []string) ([]Score, error) {
	u := c.Base + "/data/v1/epss?cve=" + url.QueryEscape(strings.Join(chunk, ","))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("epss: %s", resp.Status)
	}
	var raw struct {
		Status string `json:"status"`
		Data   []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
			Date       string `json:"date"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("epss: %w", err)
	}
	if raw.Status != "OK" {
		return nil, fmt.Errorf("epss: unexpected status %q", raw.Status)
	}
	out := make([]Score, 0, len(raw.Data))
	for _, row := range raw.Data {
		score, err := strconv.ParseFloat(row.EPSS, 64)
		if err != nil || math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 1 {
			return nil, fmt.Errorf("epss: invalid score %q for %s", row.EPSS, row.CVE)
		}
		pct, err := strconv.ParseFloat(row.Percentile, 64)
		if err != nil || math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 || pct > 1 {
			return nil, fmt.Errorf("epss: invalid percentile %q for %s", row.Percentile, row.CVE)
		}
		out = append(out, Score{
			CVE:        strings.ToUpper(strings.TrimSpace(row.CVE)),
			EPSS:       score,
			Percentile: pct,
			Date:       strings.TrimSpace(row.Date),
		})
	}
	return out, nil
}
