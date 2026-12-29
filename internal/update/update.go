// Package update finds out whether a newer release of this program is available, and
// installs it when asked to.
package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
)

const (
	// LatestURL describes the newest published release. It leaves out drafts and
	// pre-releases.
	LatestURL = "https://api.github.com/repos/varunkumar-dev/image-advisor/releases/latest"

	page    = "https://github.com/varunkumar-dev/image-advisor/releases/latest"
	ttl     = 24 * time.Hour
	maxBody = 1 << 20
)

// release is the only form of version that is compared. Go gives a build from
// other source code a longer one, such as 0.1.1-0.20261227021500-51a23b4c0d9e.
var release = regexp.MustCompile(`^v\d{1,9}\.\d{1,9}\.\d{1,9}$`)

// Checker compares the running version with the newest release.
type Checker struct {
	HTTP    *http.Client
	Cache   *cache.Cache
	URL     string
	Version string // the running one, without a v
	Program string // its file, if known
}

// Notice says that a newer release is available. It is empty when there is none,
// when that could not be found out, and for a build that is not a release.
func (c *Checker) Notice(ctx context.Context) string {
	current := "v" + c.Version
	if !release.MatchString(current) {
		return ""
	}
	b, _, err := c.Cache.Get(ctx, "update", ttl, c.latest)
	// Nothing but a plain version from outside gets into the answer.
	if err != nil || !release.Match(b) || semver.Compare(string(b), current) <= 0 {
		return ""
	}
	how := "To update, run this and then restart your AI coding agent: " + command(c.Program, runtime.GOOS)
	if c.Program != "" && bundled(c.Program) {
		how = "To update, install the new image-advisor.mcpb from " + page
	}
	return fmt.Sprintf("image-advisor %s is available. This is %s. %s", strings.TrimPrefix(string(b), "v"), c.Version, how)
}

// plain is a path that no shell reads in a special way.
var plain = regexp.MustCompile(`^[\w./~+-]+$`)

// command is what to type to update. Agents often start the program by its full
// path, so its name alone may not be enough. The home folder is written as ~, which
// also leaves the user's name out of the answer.
func command(program, system string) string {
	if program == "" {
		return "image-advisor update"
	}
	if system == "windows" {
		return `"` + program + `" update`
	}
	if home, err := os.UserHomeDir(); err == nil && home != "/" {
		if rest, ok := strings.CutPrefix(program, home+"/"); ok && plain.MatchString(rest) {
			return "~/" + rest + " update"
		}
	}
	if plain.MatchString(program) {
		return program + " update"
	}
	return "'" + strings.ReplaceAll(program, "'", `'\''`) + "' update"
}

func (c *Checker) latest(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", c.URL, resp.Status)
	}
	var out struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&out); err != nil {
		return nil, err
	}
	if !release.MatchString(out.Tag) {
		return nil, fmt.Errorf("%s: unexpected version %q", c.URL, out.Tag)
	}
	return []byte(out.Tag), nil
}
