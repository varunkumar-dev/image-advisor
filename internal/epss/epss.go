// Package epss queries FIRST's public EPSS (Exploit Prediction Scoring System)
// API. In image-advisor it runs in shadow mode for evaluation and never affects
// recommendations.
package epss

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

// Scores returns EPSS scores keyed by CVE ID. Non-CVE IDs are ignored.
// CVEs that FIRST has not scored yet are simply absent from the returned map.
func (c *Client) Scores(ctx context.Context, ids []string) (map[string]Score, cache.Info, error) {
	var valid []string
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if cveRE.MatchString(id) {
			valid = append(valid, id)
		}
	}
	slices.Sort(valid)
	valid = slices.Compact(valid)
	out := map[string]Score{}
	if len(valid) == 0 {
		return out, cache.Info{}, nil
	}
	var info cache.Info
	for start := 0; start < len(valid); start += batchSize {
		chunk := valid[start:min(start+batchSize, len(valid))]
		key := "epss/1/" + strings.Join(chunk, ",")
		b, used, err := c.Cache.Get(ctx, key, ttl, func(ctx context.Context) ([]byte, error) {
			scores, err := c.fetch(ctx, chunk)
			if err != nil {
				return nil, err
			}
			return json.Marshal(scores)
		})
		if err != nil {
			return nil, info, err
		}
		info = info.Oldest(used)
		var batch []Score
		if err := json.Unmarshal(b, &batch); err != nil {
			return nil, info, fmt.Errorf("epss: read saved scores: %w", err)
		}
		for _, s := range batch {
			out[s.CVE] = s
		}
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
		if err != nil || score < 0 || score > 1 {
			return nil, fmt.Errorf("epss: invalid score %q for %s", row.EPSS, row.CVE)
		}
		pct, err := strconv.ParseFloat(row.Percentile, 64)
		if err != nil || pct < 0 || pct > 1 {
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
