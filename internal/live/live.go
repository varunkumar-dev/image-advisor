// Package live checks what changed since the saved scan.
package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
)

// Client reads the live sources.
type Client struct {
	HTTP   *http.Client
	OSV    *osv.Client
	KEVURL string
}

// New returns a client for the public sources.
func New(h *http.Client) *Client {
	return &Client{HTTP: h, OSV: osv.New(h), KEVURL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"}
}

// Digest returns the digest a tag points to now. It uses a HEAD request, which
// does not count towards Docker Hub's pull limit.
func (c *Client) Digest(ctx context.Context, ref string) (string, error) {
	tag, err := name.NewTag(ref)
	if err != nil {
		return "", err
	}
	d, err := remote.Head(tag, remote.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return d.Digest.String(), nil
}

// KEV returns CISA's known-exploited CVEs.
func (c *Client) KEV(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.KEVURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cisa: %s", resp.Status)
	}
	var in struct {
		Vulnerabilities []struct {
			ID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&in); err != nil {
		return nil, fmt.Errorf("cisa: %w", err)
	}
	if len(in.Vulnerabilities) == 0 {
		return nil, errors.New("cisa: the list is empty")
	}
	out := make([]string, 0, len(in.Vulnerabilities))
	for _, v := range in.Vulnerabilities {
		out = append(out, v.ID)
	}
	return out, nil
}

// NewVulns returns vulnerabilities published since the platform was scanned.
// When some details cannot be read it returns what it has together with an error.
func (c *Client) NewVulns(ctx context.Context, p model.Platform) ([]model.Vuln, error) {
	if len(p.Packages) == 0 {
		return nil, errors.New("the saved scan has no package list")
	}
	ids, err := c.OSV.IDs(ctx, p.Packages)
	if err != nil {
		return nil, err
	}
	for id := range ids {
		if slices.Contains(p.OSVIDs, id) || slices.ContainsFunc(p.Vulns, func(v model.Vuln) bool { return v.ID == osv.CVE(id) }) {
			delete(ids, id)
		}
	}
	found, err := c.OSV.Vulns(ctx, ids)
	byID := map[string]model.Vuln{}
	for _, v := range found {
		if old, ok := byID[v.ID]; ok {
			v.Fixable = v.Fixable || old.Fixable
			if v.Severity == "UNKNOWN" {
				v.Severity = old.Severity
			}
		}
		byID[v.ID] = v
	}
	out := make([]model.Vuln, 0, len(byID))
	for _, v := range byID {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, err
}
