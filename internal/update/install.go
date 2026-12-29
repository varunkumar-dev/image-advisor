package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const (
	// FilesURL is the folder that has a folder with the files of each release.
	FilesURL = "https://github.com/varunkumar-dev/image-advisor/releases/download"

	// Both are several times what a release needs today.
	maxDownload = 200 << 20
	maxProgram  = 500 << 20

	tryTimeout = time.Minute // the first start can be slow while the system scans the file
	oldPrefix  = ".image-advisor-old-"
	newPrefix  = ".image-advisor-new-"
)

// Installer replaces a program file with the one from the newest release. It only
// runs when somebody asks for it, never as part of a recommendation.
type Installer struct {
	HTTP     *http.Client
	URL      string // describes the newest release, as LatestURL does
	Files    string // as FilesURL
	Version  string // the running one, without a v
	Program  string // the file to replace
	OS, Arch string // what Program was built for, in Go's words
}

// Run installs the newest release if it is newer than the running one, and says
// what it did. After an error the old program is still in place.
func (i *Installer) Run(ctx context.Context, out io.Writer) error {
	current := "v" + i.Version
	if !release.MatchString(current) {
		return fmt.Errorf("only a release can update itself, and this is version %s. If it was built from source, get the newest source code and run go install again, or download a release from %s", i.Version, page)
	}
	// A link stays as it is. The file it leads to is replaced.
	program, err := filepath.EvalSymlinks(i.Program)
	if err != nil {
		return fmt.Errorf("can't find the program to replace: %w", err)
	}
	if bundled(program) {
		return fmt.Errorf("the app that installed this copy looks after it. To update it, install the new image-advisor.mcpb from %s in that app", page)
	}
	b, err := (&Checker{HTTP: i.HTTP, URL: i.URL}).latest(ctx)
	if err != nil {
		return fmt.Errorf("can't find out what the newest version is: %w", err)
	}
	latest := string(b)
	if semver.Compare(latest, current) <= 0 {
		fmt.Fprintf(out, "Nothing to do. This is image-advisor %s, and the newest release is %s.\n", i.Version, latest[1:])
		return nil
	}
	if err := i.install(ctx, out, program, latest); err != nil {
		return fmt.Errorf("the update to %s failed, so this is still %s: %w", latest[1:], i.Version, err)
	}
	fmt.Fprintf(out, "Updated image-advisor from %s to %s. Restart your AI coding agent to use it.\n", i.Version, latest[1:])
	return nil
}

func (i *Installer) install(ctx context.Context, out io.Writer, program, latest string) error {
	old, err := os.Stat(program)
	if err != nil {
		return err
	}
	dir := filepath.Dir(program)
	i.removeOld(dir)
	// It goes next to the old one, because a file can only take the place of another
	// in one step on the same disk. Making it first shows whether that is allowed,
	// before anything is downloaded.
	f, err := os.CreateTemp(dir, newPrefix+"*"+i.exe())
	if err != nil {
		return fmt.Errorf("can't write to the program's folder: %w", err)
	}
	defer os.Remove(f.Name())
	defer f.Close()

	fmt.Fprintf(out, "Downloading image-advisor %s (%s)\n", latest[1:], i.file())
	if err := i.fetch(ctx, f, latest); err != nil {
		return err
	}
	if err := errors.Join(f.Chmod(old.Mode().Perm()), f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := try(ctx, f.Name(), latest[1:]); err != nil {
		return err
	}
	return replace(program, f.Name(), i.OS == "windows")
}

// fetch downloads a release for this kind of computer, checks it, and copies the
// program out of it.
func (i *Installer) fetch(ctx context.Context, to io.Writer, latest string) error {
	name := i.file()
	sums, err := i.download(ctx, latest, "checksums.txt", maxBody)
	if err != nil {
		return err
	}
	want, err := checksum(sums, name)
	if err != nil {
		return err
	}
	archive, err := i.download(ctx, latest, name, maxDownload)
	if err != nil {
		return err
	}
	if got := sha256.Sum256(archive); hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("%s doesn't match its checksum", name)
	}
	if err := unpack(to, archive, name, "image-advisor"+i.exe()); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// file is the name of the download, as .goreleaser.yaml sets it.
func (i *Installer) file() string {
	name := "image-advisor_" + i.OS + "_" + i.Arch
	if i.OS == "windows" {
		return name + ".zip"
	}
	return name + ".tar.gz"
}

func (i *Installer) exe() string {
	if i.OS == "windows" {
		return ".exe"
	}
	return ""
}

func (i *Installer) download(ctx context.Context, latest, name string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, i.Files+"/"+latest+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := i.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", name, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than expected", name)
	}
	return b, nil
}

// checksum finds the SHA-256 of a file in a list made by sha256sum.
func checksum(list []byte, name string) (string, error) {
	found := ""
	for line := range strings.Lines(string(list)) {
		sum, file, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !ok || file != name {
			continue
		}
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size || found != "" {
			return "", fmt.Errorf("checksums.txt has no usable line for %s", name)
		}
		found = strings.ToLower(sum)
	}
	if found == "" {
		return "", fmt.Errorf("checksums.txt has no usable line for %s", name)
	}
	return found, nil
}

// unpack copies one file out of a download. Nothing else in it is written, and its
// name only serves to find it.
func unpack(to io.Writer, archive []byte, archiveName, name string) error {
	if strings.HasSuffix(archiveName, ".zip") {
		z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return err
		}
		for _, f := range z.File {
			if f.Name != name || !f.Mode().IsRegular() {
				continue
			}
			r, err := f.Open()
			if err != nil {
				return err
			}
			defer r.Close()
			return copyProgram(to, r)
		}
		return fmt.Errorf("it has no %s", name)
	}
	g, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	t := tar.NewReader(g)
	for {
		h, err := t.Next()
		if err == io.EOF {
			return fmt.Errorf("it has no %s", name)
		}
		if err != nil {
			return err
		}
		if h.Name == name && h.Typeflag == tar.TypeReg {
			return copyProgram(to, t)
		}
	}
}

func copyProgram(to io.Writer, from io.Reader) error {
	n, err := io.Copy(to, io.LimitReader(from, maxProgram+1))
	if err == nil && n > maxProgram {
		return errors.New("the program is larger than expected")
	}
	return err
}

// try starts the new program, so that one this computer can't run never takes the
// place of one that works.
func try(ctx context.Context, program, want string) error {
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	got, err := exec.CommandContext(ctx, program, "version").Output()
	if err != nil {
		return fmt.Errorf("the new program doesn't run here: %w", err)
	}
	if got := strings.TrimSpace(string(got)); got != want {
		return fmt.Errorf("the new program says it is version %q", got)
	}
	return nil
}

// replace puts the new program in place of the old one, which can still be running.
// Windows doesn't let anything take the place of a running program, but it can be
// renamed, which moveAside asks for.
func replace(program, with string, moveAside bool) error {
	if !moveAside {
		return os.Rename(with, program)
	}
	f, err := os.CreateTemp(filepath.Dir(program), oldPrefix+"*.exe")
	if err != nil {
		return err
	}
	aside := f.Name()
	if err := errors.Join(f.Close(), os.Remove(aside)); err != nil {
		return err
	}
	if err := os.Rename(program, aside); err != nil {
		return err
	}
	if err := os.Rename(with, program); err != nil {
		if back := os.Rename(aside, program); back != nil {
			return fmt.Errorf("%w. The old program is now %s: %w", err, aside, back)
		}
		return err
	}
	_ = os.Remove(aside) // works only if it isn't running; if it is, the next update does it
	return nil
}

// removeOld deletes what earlier updates on Windows had to leave behind.
func (i *Installer) removeOld(dir string) {
	if i.OS != "windows" {
		return
	}
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		if strings.HasPrefix(f.Name(), oldPrefix) && f.Type().IsRegular() {
			_ = os.Remove(filepath.Join(dir, f.Name()))
		}
	}
}

// bundled reports whether the program came in an MCP bundle, which .github/make-bundle.sh
// lays out. The app that unpacked it keeps track of its version.
func bundled(program string) bool {
	dir := filepath.Dir(program)
	if filepath.Base(dir) != "server" {
		return false
	}
	_, err := os.Stat(filepath.Join(filepath.Dir(dir), "manifest.json"))
	return err == nil
}
