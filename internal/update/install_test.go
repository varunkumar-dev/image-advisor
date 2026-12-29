package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/varunkumar-dev/image-advisor/internal/cache"
)

const oldProgram = "#!/bin/sh\necho 0.9.0\n"

// says is a program that gives a version.
func says(version string) string { return "#!/bin/sh\necho " + version + "\n" }

// pack makes a download with the usual files in it.
func pack(t *testing.T, name, program, content string) []byte {
	t.Helper()
	files := [][2]string{{"LICENSE", "text"}, {"docs/" + program, "not this one"}, {program, content}, {"README.md", "text"}}
	var b bytes.Buffer
	if strings.HasSuffix(name, ".zip") {
		z := zip.NewWriter(&b)
		for _, f := range files {
			w, err := z.Create(f[0])
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(w, f[1])
		}
		z.Close()
		return b.Bytes()
	}
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	for _, f := range files {
		if err := w.WriteHeader(&tar.Header{Name: f[0], Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(f[1]))}); err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, f[1])
	}
	w.Close()
	g.Close()
	return b.Bytes()
}

func line(b []byte, name string) string { return fmt.Sprintf("%x  %s\n", sha256.Sum256(b), name) }

// github serves one release. A file that is not in the map is not found.
func github(t *testing.T, tag string, files map[string][]byte) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" && tag != "" {
			fmt.Fprintf(w, `{"tag_name":%q}`, tag)
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, "/files/"+tag+"/")
		if b, found := files[name]; ok && found {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func installer(s *httptest.Server, program, system string) *Installer {
	return &Installer{HTTP: s.Client(), URL: s.URL + "/latest", Files: s.URL + "/files", Version: "0.9.0", Program: program, OS: system, Arch: "arm64"}
}

func put(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o750); err != nil {
		t.Fatal(err)
	}
	return path
}

// holds checks that a folder has just these files, and the program this content.
func holds(t *testing.T, program, content string, files ...string) {
	t.Helper()
	if b, err := os.ReadFile(program); err != nil || string(b) != content {
		t.Errorf("the program is now %q, want %q (%v)", b, content, err)
	}
	var got []string
	entries, _ := os.ReadDir(filepath.Dir(program))
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if want := append(files, filepath.Base(program)); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		t.Errorf("the folder has %v, want %v", got, want)
	}
}

func needsScripts(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in programs are shell scripts")
	}
}

func TestInstall(t *testing.T) {
	needsScripts(t)
	for system, file := range map[string]string{"linux": "image-advisor_linux_arm64.tar.gz", "darwin": "image-advisor_darwin_arm64.tar.gz", "windows": "image-advisor_windows_arm64.zip"} {
		t.Run(system, func(t *testing.T) {
			name := "image-advisor"
			if system == "windows" {
				name += ".exe"
			}
			b := pack(t, file, name, says("0.10.0"))
			s := github(t, "v0.10.0", map[string][]byte{file: b, "checksums.txt": []byte(line(nil, "image-advisor.mcpb") + line(b, file))})
			program := put(t, filepath.Join(t.TempDir(), name), oldProgram)
			var out bytes.Buffer
			if err := installer(s, program, system).Run(context.Background(), &out); err != nil {
				t.Fatal(err)
			}
			holds(t, program, says("0.10.0"))
			if i, err := os.Stat(program); err != nil || i.Mode().Perm() != 0o750 {
				t.Errorf("mode %v, %v", i.Mode(), err)
			}
			if !strings.Contains(out.String(), "Updated image-advisor from 0.9.0 to 0.10.0. Restart your AI coding agent") {
				t.Errorf("%q", out.String())
			}
		})
	}
}

func TestInstallKeepsALink(t *testing.T) {
	needsScripts(t)
	const file = "image-advisor_linux_arm64.tar.gz"
	b := pack(t, file, "image-advisor", says("0.10.0"))
	s := github(t, "v0.10.0", map[string][]byte{file: b, "checksums.txt": []byte(line(b, file))})
	program := put(t, filepath.Join(t.TempDir(), "image-advisor"), oldProgram)
	link := filepath.Join(t.TempDir(), "image-advisor")
	if err := os.Symlink(program, link); err != nil {
		t.Fatal(err)
	}
	if err := installer(s, link, "linux").Run(context.Background(), io.Discard); err != nil {
		t.Fatal(err)
	}
	holds(t, program, says("0.10.0"))
	if to, err := os.Readlink(link); err != nil || to != program {
		t.Errorf("the link leads to %q, %v", to, err)
	}
}

// Whatever goes wrong, the program that worked stays, and nothing else is left.
func TestFailedInstallChangesNothing(t *testing.T) {
	needsScripts(t)
	const file = "image-advisor_linux_arm64.tar.gz"
	good := pack(t, file, "image-advisor", says("0.10.0"))
	with := func(b []byte) map[string][]byte {
		return map[string][]byte{file: b, "checksums.txt": []byte(line(b, file))}
	}
	for name, c := range map[string]struct {
		files map[string][]byte
		want  string
	}{
		"no checksums":              {map[string][]byte{file: good}, "checksums.txt: 404"},
		"no checksum for this file": {map[string][]byte{file: good, "checksums.txt": []byte(line(good, "other.tar.gz"))}, "no usable line"},
		"two checksums":             {map[string][]byte{file: good, "checksums.txt": []byte(line(good, file) + line(nil, file))}, "no usable line"},
		"damaged checksum":          {map[string][]byte{file: good, "checksums.txt": []byte("abc  " + file + "\n")}, "no usable line"},
		"no download":               {map[string][]byte{"checksums.txt": []byte(line(good, file))}, file + ": 404"},
		"changed download":          {map[string][]byte{file: append(slices.Clone(good), 0), "checksums.txt": []byte(line(good, file))}, "doesn't match its checksum"},
		"cut off":                   {with(good[:len(good)/2]), "unexpected EOF"},
		"not an archive":            {with([]byte("<html>")), file},
		"no program in it":          {with(pack(t, file, "something-else", "x")), "it has no image-advisor"},
		"another version":           {with(pack(t, file, "image-advisor", says("0.9.9"))), `says it is version "0.9.9"`},
		"does not run here":         {with(pack(t, file, "image-advisor", "\x7fELF nonsense")), "doesn't run here"},
		"fails":                     {with(pack(t, file, "image-advisor", "#!/bin/sh\necho 0.10.0\nexit 1\n")), "doesn't run here"},
	} {
		t.Run(name, func(t *testing.T) {
			program := put(t, filepath.Join(t.TempDir(), "image-advisor"), oldProgram)
			err := installer(github(t, "v0.10.0", c.files), program, "linux").Run(context.Background(), io.Discard)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "so this is still 0.9.0") {
				t.Errorf("got %v, want %q", err, c.want)
			}
			holds(t, program, oldProgram)
		})
	}
	t.Run("folder is read-only", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can write anywhere")
		}
		program := put(t, filepath.Join(t.TempDir(), "image-advisor"), oldProgram)
		os.Chmod(filepath.Dir(program), 0o555)
		defer os.Chmod(filepath.Dir(program), 0o755)
		var out bytes.Buffer
		err := installer(github(t, "v0.10.0", with(good)), program, "linux").Run(context.Background(), &out)
		if err == nil || !strings.Contains(err.Error(), "can't write to the program's folder") || out.Len() > 0 {
			t.Errorf("%v %q", err, out.String())
		}
		holds(t, program, oldProgram)
	})
}

func TestNothingToInstall(t *testing.T) {
	for name, c := range map[string]struct{ tag, running, out, err string }{
		"same":                {"v0.10.0", "0.10.0", "Nothing to do", ""},
		"older release":       {"v0.10.0", "0.11.0", "Nothing to do", ""},
		"no release":          {"", "0.9.0", "", "can't find out what the newest version is"},
		"text in the version": {"v0.10.0/../../evil", "0.9.0", "", "unexpected version"},
		"development build":   {"v0.10.0", "dev", "", "built from source"},
		"build from a commit": {"v0.10.0", "0.1.1-0.20261227021500-51a23b4c0d9e", "", "built from source"},
	} {
		t.Run(name, func(t *testing.T) {
			program := put(t, filepath.Join(t.TempDir(), "image-advisor"), oldProgram)
			i := installer(github(t, c.tag, nil), program, "linux")
			i.Version = c.running
			var out bytes.Buffer
			err := i.Run(context.Background(), &out)
			if !strings.Contains(out.String(), c.out) || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q, %v", out.String(), err)
			}
			holds(t, program, oldProgram)
		})
	}
}

// The app that unpacked a bundle would go on showing the old version.
func TestBundleIsLeftToItsApp(t *testing.T) {
	s := github(t, "v0.10.0", nil)
	dir := t.TempDir()
	program := put(t, filepath.Join(dir, "server", "image-advisor_linux_arm64"), oldProgram)
	put(t, filepath.Join(dir, "manifest.json"), "{}")
	if err := installer(s, program, "linux").Run(context.Background(), io.Discard); err == nil || !strings.Contains(err.Error(), "image-advisor.mcpb") {
		t.Errorf("%v", err)
	}
	holds(t, program, oldProgram)
	u := &Checker{HTTP: s.Client(), Cache: cache.New(t.TempDir()), URL: s.URL + "/latest", Version: "0.9.0", Program: program}
	if got := u.Notice(context.Background()); !strings.Contains(got, "image-advisor.mcpb") || strings.Contains(got, "image-advisor update") {
		t.Errorf("%q", got)
	}
}

func TestReplaceMovingAside(t *testing.T) {
	dir := t.TempDir()
	program := put(t, filepath.Join(dir, "image-advisor.exe"), "old")
	// The new file is missing, so the old one has to come back.
	if err := replace(program, filepath.Join(dir, "missing"), true); err == nil {
		t.Error("no error")
	}
	holds(t, program, "old")
	if err := replace(program, put(t, filepath.Join(dir, "new"), "new"), true); err != nil {
		t.Error(err)
	}
	holds(t, program, "new")

	// What a running program kept in place goes at the next update, and only that.
	put(t, filepath.Join(dir, oldPrefix+"1.exe"), "older")
	put(t, filepath.Join(dir, "other.exe"), "not ours")
	(&Installer{OS: "windows"}).removeOld(dir)
	holds(t, program, "new", "other.exe")
}

func TestCommand(t *testing.T) {
	t.Setenv("HOME", "/home/sam")
	for _, c := range [][3]string{
		{"", "linux", "image-advisor update"},
		{"/home/sam/.local/bin/image-advisor", "linux", "~/.local/bin/image-advisor update"},
		{"/usr/local/bin/image-advisor", "darwin", "/usr/local/bin/image-advisor update"},
		{"/home/samantha/image-advisor", "linux", "/home/samantha/image-advisor update"},
		{"/home/sam/my tools/image-advisor", "linux", "'/home/sam/my tools/image-advisor' update"},
		{"/opt/it's; ls/image-advisor", "linux", `'/opt/it'\''s; ls/image-advisor' update`},
		{`C:\Program Files\image-advisor.exe`, "windows", `"C:\Program Files\image-advisor.exe" update`},
	} {
		if got := command(c[0], c[1]); got != c[2] {
			t.Errorf("%s: got %s, want %s", c[0], got, c[2])
		}
	}
}

// .github/check-downloads.sh runs this on the files of a release, because an update
// depends on their names and on what is in them.
func TestRealDownloads(t *testing.T) {
	dist := os.Getenv("IMAGE_ADVISOR_DIST")
	if dist == "" {
		t.Skip("IMAGE_ADVISOR_DIST is not set")
	}
	s := httptest.NewServer(http.StripPrefix("/v0.10.0/", http.FileServer(http.Dir(dist))))
	defer s.Close()
	for _, system := range []string{"darwin", "linux", "windows"} {
		for _, arch := range []string{"amd64", "arm64"} {
			i := &Installer{HTTP: s.Client(), Files: s.URL, OS: system, Arch: arch}
			var program bytes.Buffer
			if err := i.fetch(context.Background(), &program, "v0.10.0"); err != nil {
				t.Errorf("%s %s: %v", system, arch, err)
			} else if program.Len() < 10<<20 {
				t.Errorf("%s %s: the program has only %d bytes", system, arch, program.Len())
			}
		}
	}
}
