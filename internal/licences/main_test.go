package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollect(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	put(t, filepath.Join(a, "LICENSE"), "shared text\n")
	put(t, filepath.Join(a, "license.go"), "not a licence")
	put(t, filepath.Join(a, "used", "deep", "COPYING.md"), "nested text")
	put(t, filepath.Join(a, "unused", "LICENSE"), "text of unused code")
	put(t, filepath.Join(b, "LICENCE.txt"), "shared text")
	put(t, filepath.Join(b, "NOTICE"), "notice text")
	out, err := collect([]module{
		{name: "a v1", root: a, packages: []string{filepath.Join(a, "used", "deep")}},
		{name: "b v2", root: b, packages: []string{b}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if strings.Count(got, "shared text") != 1 || !strings.Contains(got, "a v1 (LICENSE)\nb v2 (LICENCE.txt)\n") {
		t.Errorf("a shared licence is not listed once with both names:\n%s", got)
	}
	for text, want := range map[string]bool{"nested text": true, "notice text": true, "not a licence": false, "text of unused code": false} {
		if strings.Contains(got, text) != want {
			t.Errorf("%q in the output: %v, want %v", text, !want, want)
		}
	}
}

func TestCollectMissing(t *testing.T) {
	if _, err := collect([]module{{name: "bare v1", root: t.TempDir()}}); err == nil || !strings.Contains(err.Error(), "bare v1") {
		t.Fatalf("a module without a licence gave %v", err)
	}
	for name, text := range map[string]string{"NOTICE": "who wrote it", "LICENSE": " \n"} {
		dir := t.TempDir()
		put(t, filepath.Join(dir, name), text)
		if _, err := collect([]module{{name: "bare v1", root: dir}}); err == nil {
			t.Errorf("%s with %q counted as a licence", name, text)
		}
	}
}

func TestSameTargetsAsTheRelease(t *testing.T) {
	b, err := os.ReadFile("../../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"goos: [" + strings.Join(systems, ", ") + "]", "goarch: [" + strings.Join(archs, ", ") + "]"} {
		if !strings.Contains(string(b), want+"\n") {
			t.Errorf(".goreleaser.yaml does not have %q", want)
		}
	}
}
