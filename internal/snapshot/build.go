package snapshot

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/official"
	"github.com/varunkumar-dev/image-advisor/internal/osv"
)

const (
	dateLayout = "2006-01-02"
	attempts   = 3
)

// Builder scans Docker Official Images with Trivy.
type Builder struct {
	Trivy    string   // path to the Trivy program
	CacheDir string   // Trivy's cache
	DBRepo   string   // optional mirror for Trivy's database
	JavaRepo string   // optional mirror for Trivy's Java database
	Mirrors  []string // registries to pull Docker Hub images from, tried in order
	Parallel int
	HTTP     *http.Client
	OSV      *osv.Client
	KEV      func(context.Context) ([]string, error)
	Now      time.Time
	Log      func(string, ...any)
	Only     []string // families to scan; empty means all
}

// Build scans the families and passes each finished one to save. A family is
// saved only when all of its images were scanned or are known to be
// unscannable, so a partial scan never looks complete.
func (b Builder) Build(ctx context.Context, save func(string, model.Snapshot) error) error {
	version, err := b.run(ctx, "version", "--format", "json", "--cache-dir", b.CacheDir)
	if err != nil {
		return err
	}
	var v struct{ Version string }
	if err := json.Unmarshal(version, &v); err != nil {
		return fmt.Errorf("read Trivy version: %w", err)
	}
	for _, db := range [][]string{{"--download-db-only", "--db-repository", b.DBRepo}, {"--download-java-db-only", "--java-db-repository", b.JavaRepo}} {
		args := []string{"image", db[0], "--quiet", "--cache-dir", b.CacheDir}
		if db[2] != "" {
			args = append(args, db[1:]...)
		}
		if _, err := b.run(ctx, args...); err != nil {
			return err
		}
	}
	kev, err := b.KEV(ctx)
	if err != nil {
		return err
	}
	library, err := b.files(ctx, "https://codeload.github.com/docker-library/official-images/tar.gz/refs/heads/master", func(p []string) string {
		if len(p) == 3 && p[1] == "library" {
			return p[2]
		}
		return ""
	})
	if err != nil {
		return err
	}
	notes, err := b.files(ctx, "https://codeload.github.com/docker-library/docs/tar.gz/refs/heads/master", func(p []string) string {
		if len(p) == 3 && p[2] == "deprecated.md" {
			return p[1]
		}
		return ""
	})
	if err != nil {
		return err
	}
	var dates json.RawMessage
	if err := b.json(ctx, "https://endoflife.date/api/v1/products/full", &dates); err != nil {
		return err
	}
	support, err := parseSupport(dates)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for n := range library {
		names[n] = true
	}
	for _, n := range b.Only {
		if !names[n] {
			return fmt.Errorf("%s is not a Docker Official Image", n)
		}
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
		slot = make(chan struct{}, max(1, b.Parallel))
	)
	order := make([]string, 0, len(names))
	for n := range names {
		if len(b.Only) == 0 || slices.Contains(b.Only, n) {
			order = append(order, n)
		}
	}
	sort.Strings(order)
	for _, fam := range order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := model.Snapshot{Schema: model.SchemaVersion, Scanner: "trivy " + v.Version, Families: map[string]model.Family{}, Images: []model.Image{}, KEV: []string{}}
			deprecated, alternatives := official.Deprecation(notes[fam], names)
			err := b.family(ctx, fam, library[fam], support[fam], deprecated, alternatives, slot, &s)
			if err == nil {
				s.KEV = present(kev, s.Images)
				s.GeneratedAt = b.Now.UTC().Format(time.RFC3339)
				mu.Lock()
				err = save(fam, s)
				mu.Unlock()
			}
			if err != nil {
				b.Log("FAILED %s: %v", fam, err)
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", fam, err))
				mu.Unlock()
				return
			}
			b.Log("done %s: %d scanned, %d cannot be scanned", fam, len(s.Images), len(s.Unsupported))
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (b Builder) family(ctx context.Context, fam, text string, cycles []model.Cycle, deprecated bool, alternatives []string, slot chan struct{}, s *model.Snapshot) error {
	if deprecated {
		s.Families[fam] = model.Family{Repo: fam, Deprecated: true, Alternatives: alternatives}
		return nil
	}
	images, cycles, def := official.Select(fam, official.Parse(text), cycles, b.Now.UTC().Format(dateLayout))
	s.Families[fam] = model.Family{Repo: fam, Cycles: cycles, DefaultVariant: def}

	var wg sync.WaitGroup
	errs := make([]error, len(images))
	for i := range images {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slot <- struct{}{}
			defer func() { <-slot }()
			for try := range attempts {
				img := images[i]
				img.Platforms = slices.Clone(img.Platforms)
				if errs[i] = b.image(ctx, &img); errs[i] == nil {
					images[i] = img
					return
				}
				if errors.Is(errs[i], errUnsupported) || ctx.Err() != nil {
					return
				}
				time.Sleep(time.Duration(try+1) * 3 * time.Second)
			}
		}()
	}
	wg.Wait()
	for i, img := range images {
		switch err := errs[i]; {
		case err == nil:
			s.Images = append(s.Images, img)
		case errors.Is(err, errUnsupported):
			reason := strings.TrimPrefix(err.Error(), errUnsupported.Error()+": ")
			s.Unsupported = append(s.Unsupported, model.Unsupported{Family: fam, Image: img.Ref(), Reason: reason})
		default:
			return fmt.Errorf("%s: %w", img.Ref(), err)
		}
	}
	return nil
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
	var te *transport.Error
	if errors.As(err, &te) && te.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: Docker Hub does not have this tag yet", errUnsupported)
	}
	if err != nil {
		return err
	}
	img.Digest = head.Digest.String()
	for i, p := range img.Platforms {
		var sc scanned
		var errs []error
		for _, m := range append(slices.Clone(b.Mirrors), "index.docker.io/library") {
			ref, err := name.NewDigest(m + "/" + img.Repo + "@" + img.Digest)
			if err != nil {
				return err
			}
			var got model.Platform
			if got, sc, err = b.platform(ctx, ref, p.Arch); err == nil {
				img.Platforms[i], errs = got, nil
				break
			}
			if errors.Is(err, errUnsupported) {
				return err
			}
			errs = append(errs, err)
		}
		if len(errs) > 0 {
			return fmt.Errorf("%s: %w", p.Arch, errors.Join(errs...))
		}
		img.OS, img.OSVersion, img.Libc, img.HasShell, img.OSLive = sc.os, sc.osVersion, sc.libc, sc.shell, sc.osLive
		img.OSEnded = img.OSEnded || sc.osEnded
	}
	return nil
}

func (b Builder) platform(ctx context.Context, ref name.Digest, arch string) (model.Platform, scanned, error) {
	p := model.Platform{Arch: arch, OSVIDs: []string{}}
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
	p.Digest, p.SizeMB, p.Created = d.String(), float64(size/1e5)/10, created(cfg)

	out, err := b.run(ctx, "image", "--quiet", "--format", "json", "--scanners", "vuln", "--list-all-pkgs",
		"--image-src", "remote", "--platform", "linux/"+arch, "--skip-db-update", "--skip-java-db-update", "--timeout", "10m",
		"--cache-backend", "memory", "--cache-dir", b.CacheDir, ref.Context().Name()+"@"+p.Digest)
	if err != nil {
		return p, scanned{}, err
	}
	sc, err := parseTrivy(out)
	if err != nil {
		return p, sc, err
	}
	p.Packages, p.Vulns = sc.packages, sc.vulns
	if len(p.Packages) > 0 {
		ids, err := b.OSV.IDs(ctx, p.Packages)
		if err != nil {
			return p, sc, err
		}
		for id := range ids {
			p.OSVIDs = append(p.OSVIDs, id)
		}
		slices.Sort(p.OSVIDs)
	}
	return p, sc, nil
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
	return t.UTC().Format(dateLayout)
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

func (b Builder) get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

func (b Builder) json(ctx context.Context, url string, out any) error {
	body, err := b.get(ctx, url)
	if err != nil {
		return err
	}
	defer body.Close()
	if err := json.NewDecoder(io.LimitReader(body, 8<<20)).Decode(out); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	return nil
}

// files reads the text files of a GitHub source archive that pick names.
func (b Builder) files(ctx context.Context, url string, pick func([]string) string) (map[string]string, error) {
	body, err := b.get(ctx, url)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	z, err := gzip.NewReader(io.LimitReader(body, maxSize))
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
		if n := pick(strings.Split(path.Clean(h.Name), "/")); n != "" && h.Typeflag == tar.TypeReg {
			t, err := io.ReadAll(io.LimitReader(r, 1<<20))
			if err != nil {
				return nil, err
			}
			out[n] = string(t)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no files found", url)
	}
	return out, nil
}

// parseSupport reads the release lines of every endoflife.date product, by
// Docker Official Image name. The site lists the image names itself; its own
// product names and aliases are used where it does not.
func parseSupport(b []byte) (map[string][]model.Cycle, error) {
	var in struct {
		Result []struct {
			Name        string
			Aliases     []string
			Identifiers []struct{ ID string }
			Releases    []struct {
				Name, ReleaseDate, LTSFrom, EOLFrom string
				IsLTS, IsEOL                        bool
			}
		}
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("read support dates: %w", err)
	}
	if len(in.Result) == 0 {
		return nil, errors.New("read support dates: no products found")
	}
	exact, loose := map[string][]model.Cycle{}, map[string][]model.Cycle{}
	for _, p := range in.Result {
		var cycles []model.Cycle
		for _, r := range p.Releases {
			if r.IsLTS && r.LTSFrom == "" {
				r.LTSFrom = r.ReleaseDate
			}
			cycles = append(cycles, model.Cycle{Name: r.Name, EOL: r.EOLFrom, LTS: r.LTSFrom, Ended: r.IsEOL && r.EOLFrom == ""})
		}
		for _, n := range append(p.Aliases, p.Name) {
			loose[n] = cycles
		}
		for _, id := range p.Identifiers {
			n, ok := strings.CutPrefix(id.ID, "pkg:docker/library/")
			n, _, _ = strings.Cut(n, "?")
			n, _, _ = strings.Cut(n, "@")
			// Two products can name one image; the one called the same wins.
			if _, taken := exact[n]; ok && (!taken || p.Name == n) {
				exact[n] = cycles
			}
		}
	}
	for n, c := range exact {
		loose[n] = c
	}
	return loose, nil
}
