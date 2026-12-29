package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/varunkumar-dev/image-advisor/internal/advisor"
	"github.com/varunkumar-dev/image-advisor/internal/cache"
	"github.com/varunkumar-dev/image-advisor/internal/epss"
	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
	"github.com/varunkumar-dev/image-advisor/internal/update"
)

func cli(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var b bytes.Buffer
	err := run(context.Background(), args, &b)
	return b.String(), err
}

// seed fills the program's cache from fake sources, so that the tests can use
// the real program with --offline.
func seed(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	a := advisor.Advisor{Source: livetest.New(t).Client(dir), Now: time.Now, Timeout: time.Minute}
	if _, err := a.Recommend(context.Background(), model.Request{Family: "python"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IMAGE_ADVISOR_CACHE", dir)
}

func TestCLI(t *testing.T) {
	seed(t)
	args := []string{"recommend", "--family", "python", "--offline"}
	out, err := cli(t, append(args, "--json")...)
	if err != nil {
		t.Fatal(err)
	}
	var r model.Result
	if err := json.Unmarshal([]byte(out), &r); err != nil || len(r.Recommendations) != 2 || !strings.HasPrefix(r.Recommendations[1].Pinned, "python:3.13-alpine@sha256:") {
		t.Fatalf("%v %+v", err, r.Recommendations)
	}
	// Finish line: the same input and data give identical output.
	timed := regexp.MustCompile(`"checked_at": "[^"]*"|Checked \S+`)
	for _, extra := range []string{"--json=true", "--json=false"} {
		first, _ := cli(t, append(args, extra)...)
		for range 10 {
			if again, _ := cli(t, append(args, extra)...); timed.ReplaceAllString(again, "") != timed.ReplaceAllString(first, "") {
				t.Fatalf("output changed:\n%s\n%s", first, again)
			}
		}
		if !strings.Contains(first, "python:3.13-slim") || !strings.Contains(first, "debian forky") {
			t.Fatalf("incomplete answer:\n%s", first)
		}
	}
}

func TestTextAnswer(t *testing.T) {
	seed(t)
	args := []string{"recommend", "--family", "python", "--libc", "glibc", "--offline"}
	out, err := cli(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	// The first line can be pasted into a Dockerfile as it is.
	if !regexp.MustCompile(`^FROM python:3\.13-slim\n\npython:3\.13-slim .+\.\npython:3\.13-slim \(amd64\) has .+\.\nThe exact build that was checked: python:3\.13-slim@sha256:[0-9a-f]{64}\nChecked for amd64\. .+\.\n\nIMAGE `).MatchString(out) {
		t.Errorf("unexpected layout:\n%s", out)
	}
	if !strings.Contains(out, "\nNext: Build the application and run its tests on this image. Tell the user that the numbers are for the build that was checked, ") {
		t.Errorf("no next steps:\n%s", out)
	}
	if js, err := cli(t, append(args, "--json")...); err != nil || !strings.Contains(js, `"why": "python:3.13-slim is`) || !strings.Contains(js, `"os_supported_until": "2099-06-30"`) || !regexp.MustCompile(`"pinned": "python:3\.13-slim@sha256:[0-9a-f]{64}"`).MatchString(js) {
		t.Errorf("%v\n%s", err, js)
	}
}

func TestTextAnswerWithTwoRecommendations(t *testing.T) {
	seed(t)
	out, err := cli(t, "recommend", "--family", "python", "--offline")
	if err != nil {
		t.Fatal(err)
	}
	const image = `FROM python:3\.13-%[1]s\n\npython:3\.13-%[1]s .+\.\n.*python:3\.13-%[1]s \(amd64\).*\.\nThe exact build that was checked: python:3\.13-%[1]s@sha256:[0-9a-f]{64}\n`
	if !regexp.MustCompile(`^` + fmt.Sprintf(image, "slim") + `\n` + fmt.Sprintf(image, "alpine") + `\nHow to choose: Use python:3\.13-alpine if .+\.\n\nChecked for amd64\. .+\.\n\nIMAGE .+ FIXABLE  NO FIX `).MatchString(out) {
		t.Errorf("unexpected layout:\n%s", out)
	}
	if !strings.Contains(out, "\nNext: Build the application and run its tests on that image. If you chose python:3.13-alpine and the build or tests fail because of the image, use python:3.13-slim instead. Tell the user which image you chose and why, ") {
		t.Errorf("no next steps:\n%s", out)
	}
}

// An image without CVEs has nothing to say about EPSS, so it gets no line.
func TestEPSSIsOnlyShownForImagesWithCVEs(t *testing.T) {
	seed(t)
	args := []string{"recommend", "--family", "python", "--offline", "--epss"}
	out, err := cli(t, args...)
	if err != nil || strings.Contains(out, "Shadow EPSS") || !strings.Contains(out, "Warning: FIRST EPSS shadow data is unavailable offline") {
		t.Errorf("nothing saved: %v\n%s", err, out)
	}
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"status":"OK","data":[{"cve":"CVE-2026-1000","epss":"0.42","percentile":"0.97","date":"2026-12-27"}]}`)
	}))
	defer first.Close()
	c := epss.Client{HTTP: first.Client(), Base: first.URL, Cache: cache.New(os.Getenv("IMAGE_ADVISOR_CACHE"))}
	if _, _, err := c.Scores(context.Background(), []string{"CVE-2026-1000"}); err != nil { // saves the score
		t.Fatal(err)
	}
	// python:3.13-slim has one CVE and python:3.13-alpine has none.
	out, err = cli(t, args...)
	if err != nil || strings.Count(out, "Shadow EPSS") != 1 || !strings.Contains(out, "Shadow EPSS (2026-12-27): 1 scored, max 42.0%") {
		t.Errorf("text: %v\n%s", err, out)
	}
	if out, err = cli(t, append(args, "--json")...); err != nil || strings.Count(out, `"epss": {`) != 1 {
		t.Errorf("JSON: %v\n%s", err, out)
	}
}

func TestCLIErrors(t *testing.T) {
	seed(t)
	for _, args := range [][]string{{"nope"}, {"recommend", "--offline"}, {"recommend", "--family", "cobol", "--offline"}, {"recommend", "--family", "python", "extra"}, {"scan"}} {
		if _, err := cli(t, args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

// Finish line: the MCP server returns a pinned image when called by a test
// client. It runs the real program over stdio, as an AI coding agent would, after checking
// the command line's exit codes.
func TestRealProgram(t *testing.T) {
	seed(t)
	// .github/check-downloads.sh sets this to the program from a download.
	bin := os.Getenv("IMAGE_ADVISOR_PROGRAM")
	if bin == "" {
		bin = filepath.Join(t.TempDir(), "image-advisor")
		if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	for args, want := range map[string]int{"": 0, "--version=3.8": 2, "--os=fedora": 3, "--nope": 1} {
		c := exec.Command(bin, append([]string{"recommend", "--family=python", "--offline", "--json"}, strings.Fields(args)...)...)
		out, _ := c.Output()
		var r model.Result
		if got := c.ProcessState.ExitCode(); got != want || want != 1 && (json.Unmarshal(out, &r) != nil || (len(r.Recommendations) > 0) != (want == 0)) {
			t.Errorf("%q: exit code %d, want %d\n%s", args, got, want, out)
		}
	}
	ctx := context.Background()
	cmd := exec.Command(bin, "mcp")
	cmd.Stderr = os.Stderr
	progress := make(chan string, 20)
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) { progress <- r.Params.Message },
	}).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.InitializeResult().Instructions; !strings.Contains(got, "recommend_image") || !strings.Contains(got, "vulnerability numbers of both") {
		t.Error("the server gives no instructions")
	}
	tools, err := s.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "recommend_image" {
		t.Fatalf("%v %+v", err, tools)
	}
	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		p := &mcp.CallToolParams{Name: "recommend_image", Arguments: args}
		p.SetProgressToken("p")
		r, err := s.CallTool(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	res := call(map[string]any{"use_case": "FastAPI service", "family": "python", "libc": "glibc", "offline": true})
	if res.IsError {
		t.Fatalf("%+v", res.Content[0])
	}
	select {
	case m := <-progress:
		if m != "Checked 0 of 3 images" {
			t.Errorf("progress %q", m)
		}
	case <-time.After(10 * time.Second):
		t.Error("no progress was reported")
	}
	var r model.Result
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &r); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.Recommendations[0].Pinned, "python:3.13-slim@sha256:") || r.UseCase != "FastAPI service" {
		t.Fatalf("pick %+v", r.Recommendations[0])
	}
	bad := call(map[string]any{"use_case": "x", "offline": true})
	if !bad.IsError || !strings.Contains(bad.Content[0].(*mcp.TextContent).Text, "python") {
		t.Fatalf("a missing family should list the supported ones: %+v", bad)
	}
}

func TestExitCodes(t *testing.T) {
	seed(t)
	for want, extra := range map[error][]string{
		nil:         {},
		nothingFits: {"--version", "3.8"},
		notChecked:  {"--os", "fedora"}, // 3.13 cannot be checked, so it might be
	} {
		for _, format := range []string{"--json=true", "--json=false"} {
			out, err := cli(t, append([]string{"recommend", "--family", "python", "--offline", format}, extra...)...)
			if err != want || out == "" {
				t.Errorf("%v: got %v, %q", extra, err, out)
			}
		}
	}
}

// The version of a test program is not that of a release, so this asks nobody.
func TestUpdateNeedsARelease(t *testing.T) {
	if out, err := cli(t, "update"); err == nil || !strings.Contains(err.Error(), "only a release can update itself") || out != "" {
		t.Errorf("%q, %v", out, err)
	}
	if _, err := cli(t, "update", "now"); err == nil || !strings.Contains(err.Error(), `unexpected argument "now"`) {
		t.Error(err)
	}
}

func TestUpdateNotice(t *testing.T) {
	seed(t)
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"tag_name":"v0.2.0"}`)
	}))
	defer github.Close()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	u := update.Checker{HTTP: github.Client(), Cache: cache.New(os.Getenv("IMAGE_ADVISOR_CACHE")), URL: github.URL, Version: "0.1.0", Program: program}
	want := u.Notice(context.Background()) // saves the answer for the offline requests below
	if want == "" {
		t.Fatal("no notice")
	}
	defer func(v string) { version = v }(version)
	for v, shown := range map[string]bool{"0.1.0": true, "0.2.0": false, "dev": false} {
		version = v
		for _, format := range []string{"--json=true", "--json=false"} {
			out, err := cli(t, "recommend", "--family", "python", "--offline", format)
			if err != nil || strings.Contains(out, want) != shown {
				t.Errorf("%s %s: %v\n%s", v, format, err, out)
			}
		}
	}
}
