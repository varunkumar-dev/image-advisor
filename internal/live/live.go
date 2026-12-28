// Package live looks everything up at the public sources: which images exist,
// what is inside them, how long they are supported and what is wrong with them.
package live

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/official"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
	"github.com/varunkumar-dev/image-advisor/internal/sbom"
	"github.com/varunkumar-dev/image-advisor/internal/vex"
)

const (
	maxBody = 64 << 20
	maxSBOM = 256 << 20

	kevTimeout = 10 * time.Second
)

// Client reads the live sources.
type Client struct {
	HTTP       *http.Client
	Cache      *cache.Cache
	OSV        *osv.Client
	EPSSClient *epss.Client

	LibraryURL, NotesURL, SupportURL, GoURL string
	KEVURLs                                 []string // the same list, in the order to try
	// Hub resolves tags. Mirrors hold the same images and are asked for their
	// contents first, because Docker Hub limits downloads without an account.
	Hub      string
	Mirrors  []string
	Generate func(ctx context.Context, ref string) ([]byte, error)
}

// New returns a client for the public sources.
func New(h *http.Client, c *cache.Cache) *Client {
	return &Client{HTTP: h, Cache: c, OSV: osv.New(h, c), EPSSClient: epss.New(h, c), Generate: sbom.Generate,
		LibraryURL: "https://codeload.github.com/docker-library/official-images/tar.gz/refs/heads/master",
		NotesURL:   "https://raw.githubusercontent.com/docker-library/docs/master/",
		SupportURL: "https://endoflife.date/api/v1/products/full",
		KEVURLs: []string{"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			"https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"},
		GoURL:   "https://storage.googleapis.com/go-vulndb/index/modules.json",
		Hub:     "index.docker.io/library",
		Mirrors: []string{"mirror.gcr.io/library", "public.ecr.aws/docker/library", "index.docker.io/library"}}
}

// saved keeps the result of fetch as JSON.
func saved[T any](ctx context.Context, c *cache.Cache, key string, ttl time.Duration, fetch func(context.Context) (T, error)) (T, cache.Info, error) {
	var out T
	b, info, err := c.Get(ctx, key, ttl, func(ctx context.Context) ([]byte, error) {
		v, err := fetch(ctx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(v)
	})
	if err != nil {
		return out, info, err
	}
	return out, info, json.Unmarshal(b, &out)
}

var errNotFound = errors.New("not found")

func (c *Client) get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, errNotFound
		}
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

// Library returns Docker's own description of every Official Image, by name.
func (c *Client) Library(ctx context.Context) (map[string]string, cache.Info, error) {
	return saved(ctx, c.Cache, "library", time.Hour, func(ctx context.Context) (map[string]string, error) {
		body, err := c.get(ctx, c.LibraryURL)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		z, err := gzip.NewReader(io.LimitReader(body, maxBody))
		if err != nil {
			return nil, err
		}
		out := map[string]string{}
		for r := tar.NewReader(z); ; {
			h, err := r.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			if p := strings.Split(path.Clean(h.Name), "/"); len(p) == 3 && p[1] == "library" && h.Typeflag == tar.TypeReg {
				b, err := io.ReadAll(io.LimitReader(r, 4<<20))
				if err != nil {
					return nil, err
				}
				out[p[2]] = string(b)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("docker's image list is empty")
		}
		return out, nil
	})
}

// Notice returns Docker's deprecation notice for an image, or "".
func (c *Client) Notice(ctx context.Context, family string) (string, cache.Info, error) {
	return saved(ctx, c.Cache, "notice/"+family, 24*time.Hour, func(ctx context.Context) (string, error) {
		body, err := c.get(ctx, c.NotesURL+family+"/deprecated.md")
		if errors.Is(err, errNotFound) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		defer body.Close()
		b, err := io.ReadAll(io.LimitReader(body, 1<<20))
		return string(b), err
	})
}

// Support returns the release lines and support dates of every product.
func (c *Client) Support(ctx context.Context) (map[string][]model.Cycle, cache.Info, error) {
	return saved(ctx, c.Cache, "support", 6*time.Hour, func(ctx context.Context) (map[string][]model.Cycle, error) {
		body, err := c.get(ctx, c.SupportURL)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		b, err := io.ReadAll(io.LimitReader(body, maxBody))
		if err != nil {
			return nil, err
		}
		return official.ParseSupport(b)
	})
}

// KEV returns CISA's known-exploited CVEs, from its website or its copy on GitHub.
// The number in the key goes up when the checks before saving change.
func (c *Client) KEV(ctx context.Context) ([]string, cache.Info, error) {
	return saved(ctx, c.Cache, "kev/2", time.Hour, func(ctx context.Context) ([]string, error) {
		var errs []error
		for _, url := range c.KEVURLs {
			out, err := c.kev(ctx, url)
			if err == nil {
				return out, nil
			}
			errs = append(errs, err)
		}
		return nil, errors.Join(errs...)
	})
}

func (c *Client) kev(ctx context.Context, url string) ([]string, error) {
	// A site that never answers must leave time for the next one.
	ctx, cancel := context.WithTimeout(ctx, kevTimeout)
	defer cancel()
	body, err := c.get(ctx, url)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var in struct {
		Count           *int `json:"count"`
		Vulnerabilities []struct {
			ID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxBody)).Decode(&in); err != nil {
		return nil, fmt.Errorf("cisa: %w", err)
	}
	if len(in.Vulnerabilities) == 0 {
		return nil, errors.New("cisa: the list is empty")
	}
	if in.Count != nil && *in.Count != len(in.Vulnerabilities) {
		return nil, fmt.Errorf("cisa: the list has %d entries but says it has %d", len(in.Vulnerabilities), *in.Count)
	}
	out := make([]string, 0, len(in.Vulnerabilities))
	for _, v := range in.Vulnerabilities {
		id := strings.TrimSpace(v.ID)
		if !cveID.MatchString(id) {
			// An entry that cannot be matched could be about any image.
			return nil, fmt.Errorf("cisa: %q is not a CVE number", v.ID)
		}
		out = append(out, id)
	}
	return out, nil
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d+$`)

// Digest returns the digest a tag points to now. It uses a HEAD request, which
// does not count towards Docker Hub's download limit.
func (c *Client) Digest(ctx context.Context, repo, tag string) (string, cache.Info, error) {
	return saved(ctx, c.Cache, "digest/"+repo+":"+tag, 5*time.Minute, func(ctx context.Context) (string, error) {
		ref, err := name.NewTag(c.Hub + "/" + repo + ":" + tag)
		if err != nil {
			return "", err
		}
		d, err := remote.Head(ref, remote.WithContext(ctx))
		if err != nil {
			return "", err
		}
		return d.Digest.String(), nil
	})
}

// Contents is one platform of an image and what is inside it.
type Contents struct {
	Platform model.Platform
	sbom.Contents
	VEX []vex.Document `json:"vex,omitempty"`
}

// Contents describes one platform of an image. It never changes for a digest,
// so it is looked up once. The number in the key goes up when sbom.Parse or what
// is kept changes, so that data saved the old way is not used.
func (c *Client) Contents(ctx context.Context, repo, digest, arch string) (Contents, error) {
	p, _, err := saved(ctx, c.Cache, "contents/10/"+repo+"@"+digest+"/"+arch, cache.Forever, func(ctx context.Context) (Contents, error) {
		var p Contents
		var err error
		for _, m := range c.Mirrors {
			if p, err = c.contents(ctx, m+"/"+repo, digest, arch); err == nil {
				break
			}
		}
		return p, err
	})
	return p, err
}

func (c *Client) contents(ctx context.Context, repo, digest, arch string) (Contents, error) {
	p := Contents{Platform: model.Platform{Arch: arch}}
	ref, err := name.NewDigest(repo + "@" + digest)
	if err != nil {
		return p, err
	}
	idx, err := remote.Index(ref, remote.WithContext(ctx))
	if err != nil {
		return p, err
	}
	list, err := idx.IndexManifest()
	if err != nil {
		return p, err
	}
	var image v1.Hash
	var records []v1.Hash
	for _, m := range list.Manifests {
		if m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == arch {
			image = m.Digest
			break
		}
	}
	if image.Hex == "" {
		return p, fmt.Errorf("no %s build", arch)
	}
	for _, m := range list.Manifests {
		if m.Annotations["vnd.docker.reference.digest"] == image.String() {
			if !slices.Contains(records, m.Digest) {
				records = append(records, m.Digest)
			}
		}
	}
	// Sort matching attestation manifests by digest so SPDX selection and VEX
	// collection are deterministic regardless of registry manifest order.
	slices.SortFunc(records, func(a, b v1.Hash) int { return strings.Compare(a.String(), b.String()) })

	// The list is read alongside the image's own details, to save time.
	var doc []byte
	var vexDocs []vex.Document
	var docErr error
	docRead := make(chan struct{})
	go func() {
		defer close(docRead)
		for _, rec := range records {
			spdx, vdocs, err := published(idx, rec, image)
			if err != nil {
				docErr = err
				return
			}
			if doc == nil && spdx != nil {
				doc = spdx
			}
			vexDocs = append(vexDocs, vdocs...)
		}
	}()

	im, err := idx.Image(image)
	if err != nil {
		return p, err
	}
	mf, err := im.Manifest()
	if err != nil {
		return p, err
	}
	cfg, err := im.ConfigFile()
	if err != nil {
		return p, err
	}
	var size int64
	for _, l := range mf.Layers {
		size += l.Size
	}
	p.Platform.Digest, p.Platform.SizeMB, p.Platform.Created = image.String(), float64(size)/1e6, created(cfg)

	if <-docRead; docErr != nil {
		return p, docErr
	}
	if doc == nil {
		if doc, err = c.Generate(ctx, repo+"@"+p.Platform.Digest); err != nil {
			return p, err
		}
	}
	p.Contents, err = sbom.Parse(doc)
	p.VEX = vexDocs
	return p, err
}

// published returns the SPDX contents list and any valid OpenVEX attestations
// Docker attached to an image, or nil when there are none or they are about
// other images. I/O read errors are always returned so incomplete results are
// never cached.
func published(idx v1.ImageIndex, record, image v1.Hash) ([]byte, []vex.Document, error) {
	im, err := idx.Image(record)
	if err != nil {
		return nil, nil, err
	}
	mf, err := im.Manifest()
	if err != nil {
		return nil, nil, err
	}
	var spdxDoc []byte
	var vexDocs []vex.Document
	for _, l := range mf.Layers {
		pt := l.Annotations["in-toto.io/predicate-type"]
		if pt != "https://spdx.dev/Document" && pt != vex.PredicateType {
			continue
		}
		layer, err := im.LayerByDigest(l.Digest)
		if err != nil {
			return nil, nil, err
		}
		r, err := layer.Compressed()
		if err != nil {
			return nil, nil, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(r, maxSBOM))
		closeErr := r.Close()
		if readErr != nil {
			return nil, nil, fmt.Errorf("read attestation: %w", readErr)
		}
		if closeErr != nil {
			return nil, nil, fmt.Errorf("read attestation: %w", closeErr)
		}
		var doc struct {
			Type          string `json:"_type"`
			PredicateType string `json:"predicateType"`
			Subject       []struct {
				Digest map[string]string `json:"digest"`
			} `json:"subject"`
			Predicate json.RawMessage `json:"predicate"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			if pt == vex.PredicateType {
				continue // ignore malformed optional VEX JSON (I/O errors returned above)
			}
			return nil, nil, fmt.Errorf("read contents list: %w", err)
		}
		about := func(s struct {
			Digest map[string]string `json:"digest"`
		}) bool {
			return s.Digest[image.Algorithm] == image.Hex
		}
		if pt == "https://spdx.dev/Document" {
			// Some SPDX lists name no image. The index still says which one they are for.
			if len(doc.Subject) > 0 && !slices.ContainsFunc(doc.Subject, about) {
				continue
			}
			if spdxDoc == nil {
				spdxDoc = doc.Predicate
			}
			continue
		}
		// OpenVEX attestations require a valid in-toto statement envelope, a
		// matching inner predicateType, and an explicit subject matching image.
		if doc.Type != "https://in-toto.io/Statement/v1" && doc.Type != "https://in-toto.io/Statement/v0.1" {
			continue
		}
		if doc.PredicateType != vex.PredicateType {
			continue
		}
		if len(doc.Subject) == 0 || !slices.ContainsFunc(doc.Subject, about) {
			continue
		}
		if vd, err := vex.Parse(doc.Predicate); err == nil {
			vexDocs = append(vexDocs, vd)
		}
	}
	return spdxDoc, vexDocs, nil
}

// created is the build date, or "" when the image hides it behind a fixed one.
func created(cfg *v1.ConfigFile) string {
	t := cfg.Created.Time
	for _, h := range cfg.History {
		if h.Created.After(t) {
			t = h.Created.Time
		}
	}
	if t.Year() < 2013 {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

// goNames returns the exact spelling of the vulnerable Go modules that have
// capitals in their name, by lowercase name.
func (c *Client) goNames(ctx context.Context) (map[string][]string, cache.Info, error) {
	return saved(ctx, c.Cache, "go-names", 24*time.Hour, func(ctx context.Context) (map[string][]string, error) {
		body, err := c.get(ctx, c.GoURL)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		var in []struct{ Path string }
		if err := json.NewDecoder(io.LimitReader(body, maxBody)).Decode(&in); err != nil {
			return nil, fmt.Errorf("go index: %w", err)
		}
		out := map[string][]string{}
		for _, m := range in {
			if l := strings.ToLower(m.Path); l != m.Path {
				out[l] = append(out[l], m.Path)
			}
		}
		return out, nil
	})
}

// Vulns returns the known vulnerabilities of a contents list. complete is false
// when not every detail could be read, so that some may be missing or have an
// unknown severity.
func (c *Client) Vulns(ctx context.Context, pkgs []model.Package) (found []model.Vuln, complete bool, info cache.Info, err error) {
	// Contents lists write Go modules in lowercase, but OSV needs their exact
	// spelling.
	var goErr error
	var goInfo cache.Info
	if slices.ContainsFunc(pkgs, func(p model.Package) bool { return p.Ecosystem == "Go" }) {
		var names map[string][]string
		names, goInfo, goErr = c.goNames(ctx)
		for _, p := range slices.Clone(pkgs) {
			if p.Ecosystem != "Go" {
				continue
			}
			for _, n := range names[strings.ToLower(p.Name)] {
				if n != p.Name {
					pkgs = append(slices.Clip(pkgs), model.Package{Ecosystem: "Go", Name: n, Version: p.Version})
				}
			}
		}
	}
	found, complete, info, err = c.OSV.Vulns(ctx, pkgs)
	if goErr == nil {
		info = info.Oldest(goInfo)
	}
	return found, complete && goErr == nil, info, err
}

// EPSS returns shadow-mode FIRST EPSS scores for the given CVE IDs.
func (c *Client) EPSS(ctx context.Context, cves []string) (map[string]epss.Score, cache.Info, error) {
	if c.EPSSClient == nil {
		return nil, cache.Info{}, nil
	}
	return c.EPSSClient.Scores(ctx, cves)
}
