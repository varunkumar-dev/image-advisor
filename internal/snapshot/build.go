package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
)

// Catalog is the trusted image list.
type Catalog struct {
	Families map[string]struct {
		Repo       string `json:"repo"`
		EOLProduct string `json:"eol_product"`
		Publisher  string `json:"publisher"`
		Variants   []struct {
			Suffix string `json:"suffix"`
			Libc   string `json:"libc"`
		} `json:"variants"`
	} `json:"families"`
	Arch []string `json:"arch"`
}

// Builder scans the trusted image list with Trivy.
type Builder struct {
	Catalog  Catalog
	Trivy    string // path to the Trivy program
	CacheDir string // Trivy's cache
	DBRepo   string // optional mirror for Trivy's database
	Mirror   string // optional registry to pull Docker Hub images from
	Parallel int
	HTTP     *http.Client
	OSV      *osv.Client
	KEV      func(context.Context) ([]string, error)
	Now      time.Time
	Log      func(string, ...any)
}

// Build scans every supported version of every listed image. Any failure stops
// the build, so a partial scan is never saved as if it were complete.
func (b Builder) Build(ctx context.Context) (model.Snapshot, error) {
	s := model.Snapshot{Schema: model.SchemaVersion, GeneratedAt: b.Now.UTC().Format(time.RFC3339), Families: map[string]model.Family{}}
	version, err := b.run(ctx, "version", "--format", "json", "--cache-dir", b.CacheDir)
	if err != nil {
		return s, err
	}
	var v struct{ Version string }
	if err := json.Unmarshal(version, &v); err != nil {
		return s, fmt.Errorf("read Trivy version: %w", err)
	}
	s.Scanner = "trivy " + v.Version

	args := []string{"image", "--download-db-only", "--quiet", "--cache-dir", b.CacheDir}
	if b.DBRepo != "" {
		args = append(args, "--db-repository", b.DBRepo)
	}
	if _, err := b.run(ctx, args...); err != nil {
		return s, err
	}

	today := b.Now.UTC().Format("2006-01-02")
	for fam, c := range b.Catalog.Families {
		cycles, err := b.cycles(ctx, c.EOLProduct)
		if err != nil {
			return s, err
		}
		s.Families[fam] = model.Family{Repo: c.Repo, Cycles: cycles}
		for _, cy := range cycles {
			if cy.EOL <= today {
				continue
			}
			for _, va := range c.Variants {
				s.Images = append(s.Images, model.Image{Family: fam, Repo: c.Repo, Tag: cy.Name + va.Suffix,
					Version: cy.Name, Libc: va.Libc, Publisher: c.Publisher})
			}
		}
	}
	sort.Slice(s.Images, func(i, j int) bool { return s.Images[i].Ref() < s.Images[j].Ref() })

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
		slot = make(chan struct{}, max(1, b.Parallel))
	)
	for i := range s.Images {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			if ctx.Err() != nil {
				return
			}
			if err := b.image(ctx, &s.Images[i]); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", s.Images[i].Ref(), err))
				mu.Unlock()
				cancel()
				return
			}
			b.Log("scanned %s", s.Images[i].Ref())
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return s, errors.Join(errs...)
	}

	kev, err := b.KEV(ctx)
	if err != nil {
		return s, err
	}
	s.KEV = present(kev, s.Images)
	return s, nil
}

// present keeps the listed CVEs that appear in the images.
func present(kev []string, images []model.Image) []string {
	set := map[string]bool{}
	for _, id := range kev {
		set[id] = true
	}
	out := []string{}
	for _, i := range images {
		for _, p := range i.Platforms {
			for _, v := range p.Vulns {
				if set[v.ID] {
					out = append(out, v.ID)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (b Builder) image(ctx context.Context, img *model.Image) error {
	tag, err := name.NewTag(img.Ref())
	if err != nil {
		return err
	}
	head, err := remote.Head(tag, remote.WithContext(ctx))
	if err != nil {
		return err
	}
	img.Digest = head.Digest.String()
	pull := tag.Context().Name()
	if b.Mirror != "" {
		pull = b.Mirror + "/" + tag.Context().RepositoryStr()
	}
	ref, err := name.NewDigest(pull + "@" + img.Digest)
	if err != nil {
		return err
	}
	for _, arch := range b.Catalog.Arch {
		p, sc, err := b.platform(ctx, ref, arch)
		if err != nil {
			return fmt.Errorf("%s: %w", arch, err)
		}
		img.OS, img.OSVersion, img.HasShell = sc.os, sc.osVersion, sc.shell
		img.Platforms = append(img.Platforms, p)
	}
	return nil
}

func (b Builder) platform(ctx context.Context, ref name.Digest, arch string) (model.Platform, scanned, error) {
	p := model.Platform{Arch: arch}
	im, err := remote.Image(ref, remote.WithContext(ctx), remote.WithPlatform(v1.Platform{OS: "linux", Architecture: arch}))
	if err != nil {
		return p, scanned{}, err
	}
	cfg, err := im.ConfigFile()
	if err != nil {
		return p, scanned{}, err
	}
	if cfg.Architecture != arch {
		return p, scanned{}, fmt.Errorf("registry returned a %s image", cfg.Architecture)
	}
	mf, err := im.Manifest()
	if err != nil {
		return p, scanned{}, err
	}
	d, err := im.Digest()
	if err != nil {
		return p, scanned{}, err
	}
	var size int64
	for _, l := range mf.Layers {
		size += l.Size
	}
	p.Digest, p.SizeMB, p.Created = d.String(), float64(size/1e5)/10, cfg.Created.UTC().Format("2006-01-02")

	out, err := b.run(ctx, "image", "--quiet", "--format", "json", "--scanners", "vuln", "--list-all-pkgs",
		"--image-src", "remote", "--platform", "linux/"+arch, "--skip-db-update", "--skip-java-db-update",
		"--cache-backend", "memory", "--cache-dir", b.CacheDir, ref.Context().Name()+"@"+p.Digest)
	if err != nil {
		return p, scanned{}, err
	}
	sc, err := parseTrivy(out)
	if err != nil {
		return p, sc, err
	}
	p.Packages, p.Vulns = sc.packages, sc.vulns
	ids, err := b.OSV.IDs(ctx, p.Packages)
	if err != nil {
		return p, sc, err
	}
	p.OSVIDs = []string{}
	for id := range ids {
		p.OSVIDs = append(p.OSVIDs, id)
	}
	slices.Sort(p.OSVIDs)
	return p, sc, nil
}

func (b Builder) run(ctx context.Context, args ...string) ([]byte, error) {
	if args[0] == "image" {
		args = append(args, "--disable-telemetry", "--skip-version-check")
	}
	out, err := exec.CommandContext(ctx, b.Trivy, args...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return nil, fmt.Errorf("trivy: %w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return out, err
}

func (b Builder) cycles(ctx context.Context, product string) ([]model.Cycle, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://endoflife.date/api/"+product+".json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("endoflife.date: %s for %s", resp.Status, product)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return parseCycles(body)
}

// parseCycles reads release lines. Dates may also be true or false; lines
// without a real end date are left out, because support cannot be scored.
func parseCycles(b []byte) ([]model.Cycle, error) {
	var in []struct {
		Cycle    string
		EOL, LTS any
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("read support dates: %w", err)
	}
	var out []model.Cycle
	for _, c := range in {
		eol, ok := c.EOL.(string)
		if !ok {
			continue
		}
		lts, _ := c.LTS.(string)
		out = append(out, model.Cycle{Name: c.Cycle, EOL: eol, LTS: lts})
	}
	if len(out) == 0 {
		return nil, errors.New("read support dates: no release lines found")
	}
	return out, nil
}
