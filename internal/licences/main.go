// Command licences writes the licences of all the code that a release contains
// to a file, which goes in every download. Run it from the top folder:
//
//	go run ./internal/licences THIRD_PARTY_LICENSES.txt
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// The systems and processor types in .goreleaser.yaml. Each can need other code.
var (
	systems = []string{"darwin", "linux", "windows"}
	archs   = []string{"amd64", "arm64"}
)

// Every module needs one of the first kind. The others go in as well.
var (
	licenceFile = regexp.MustCompile(`(?i)^(un)?(licen[cs]e|copying)([-_.].*)?$`)
	otherFile   = regexp.MustCompile(`(?i)^(copyright|notice|patents)([-_.].*)?$`)
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: licences FILE")
		os.Exit(2)
	}
	folders, err := used()
	if err == nil {
		var text []byte
		if text, err = collect(folders); err == nil {
			err = os.WriteFile(os.Args[1], text, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "licences:", err)
		os.Exit(1)
	}
}

// module is something that a release contains code from.
type module struct {
	name, root string
	packages   []string // the folders that are used
}

// used lists the modules in the program, over all systems and processor types.
func used() ([]module, error) {
	byName := map[string]*module{}
	for _, system := range systems {
		for _, arch := range archs {
			cmd := exec.Command("go", "list", "-deps", "-json=Dir,Module", ".")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+system, "GOARCH="+arch)
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("go list: %w", err)
			}
			for d := json.NewDecoder(bytes.NewReader(out)); ; {
				var p struct {
					Dir    string
					Module *struct {
						Path, Version, Dir string
						Main               bool
					}
				}
				if err := d.Decode(&p); errors.Is(err, io.EOF) {
					break
				} else if err != nil {
					return nil, err
				}
				if p.Module == nil || p.Module.Main {
					continue // the standard library is added below
				}
				name := p.Module.Path + " " + p.Module.Version
				if byName[name] == nil {
					byName[name] = &module{name: name, root: p.Module.Dir}
				}
				if m := byName[name]; !slices.Contains(m.packages, p.Dir) {
					m.packages = append(m.packages, p.Dir)
				}
			}
		}
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return nil, fmt.Errorf("go env: %w", err)
	}
	goRoot := strings.TrimSpace(string(root))
	out := []module{{name: "Go " + runtime.Version(), root: goRoot, packages: []string{goRoot}}}
	for _, m := range byName {
		out = append(out, *m)
	}
	slices.SortFunc(out, func(a, b module) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// collect puts the licences in one text, each one once with everything it is for.
// A module without one is an error, so that a release cannot leave it out.
func collect(modules []module) ([]byte, error) {
	names := map[string][]string{}
	var texts []string
	var missing []string
	for _, m := range modules {
		files, err := licences(m)
		if err != nil {
			return nil, err
		}
		licensed := false
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			text := strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n"))
			if text == "" {
				continue
			}
			licensed = licensed || licenceFile.MatchString(filepath.Base(f))
			if names[text] == nil {
				texts = append(texts, text)
			}
			rel, err := filepath.Rel(m.root, f)
			if err != nil {
				return nil, err
			}
			names[text] = append(names[text], m.name+" ("+filepath.ToSlash(rel)+")")
		}
		if !licensed {
			missing = append(missing, m.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("no licence file found for %s", strings.Join(missing, ", "))
	}
	var out bytes.Buffer
	out.WriteString("image-advisor contains code from the projects below. Each licence comes after the\n" +
		"projects and files it is from. The source code of each one is at\n" +
		"https://proxy.golang.org, by the name and version shown, and that of Go is at\n" +
		"https://go.dev/dl.\n")
	for _, text := range texts {
		fmt.Fprintf(&out, "\n%s\n%s\n\n%s\n", strings.Repeat("=", 80), strings.Join(names[text], "\n"), text)
	}
	return out.Bytes(), nil
}

// licences finds the licence files that cover the packages used: those in their
// folders and in every folder above, up to the top of the module.
func licences(m module) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, dir := range append([]string{m.root}, m.packages...) {
		for !seen[dir] {
			seen[dir] = true
			entries, err := os.ReadDir(dir)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				if e.Type().IsRegular() && filepath.Ext(e.Name()) != ".go" && (licenceFile.MatchString(e.Name()) || otherFile.MatchString(e.Name())) {
					out = append(out, filepath.Join(dir, e.Name()))
				}
			}
			if dir == m.root {
				break
			}
			dir = filepath.Dir(dir)
		}
	}
	slices.Sort(out)
	return out, nil
}
