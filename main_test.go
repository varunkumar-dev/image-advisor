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
	timed := regexp.MustCompile(`"checked_at": "[^"]*"|Checked [^.]+\.`)
	for _, extra := range []string{"--json=true", "--json=false"} {
		first, _ := cli(t, append(args, extra)...)
		for range 10 {
			if again, _ := cli(t, append(args, extra)...); timed.ReplaceAllString(again, "") != timed.ReplaceAllString(first, "") {
				t.Fatalf("output changed:\n%s\n%s", first, again)
			}
		}
		if !strings.Contains(first, "python:3.13-slim") || !regexp.MustCompile(`debian\s+forky`).MatchString(first) {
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
	if !regexp.MustCompile(`(?s)^FROM python:3\.13-slim\n  python:3\.13-slim .+\.\n  - 1 vulnerability .+\n  - None are known to be used in attacks\n\nIMAGE `).MatchString(out) {
		t.Errorf("unexpected layout:\n%s", out)
	}
	if !regexp.MustCompile(`\n\nTo pin the exact build that was checked:\n  python:3\.13-slim@sha256:[0-9a-f]{64}\n\nChecked for amd64 only, on \d{4}-\d\d-\d\d \d\d:\d\d UTC\.`).MatchString(out) {
		t.Errorf("unexpected end:\n%s", out)
	}
	// Those are for an AI agent, which reads the JSON answer.
	if strings.Contains(out, "Tell the user") {
		t.Errorf("next steps in the text:\n%s", out)
	}
	if js, err := cli(t, append(args, "--json")...); err != nil || !strings.Contains(js, `"why": "python:3.13-slim is`) || !strings.Contains(js, "Tell the user") || !strings.Contains(js, `"os_supported_until": "2099-06-30"`) || !regexp.MustCompile(`"pinned": "python:3\.13-slim@sha256:[0-9a-f]{64}"`).MatchString(js) {
		t.Errorf("%v\n%s", err, js)
	}
}

func TestTextAnswerWithTwoRecommendations(t *testing.T) {
	seed(t)
	out, err := cli(t, "recommend", "--family", "python", "--offline")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)^FROM python:3\.13-slim\n.+\n\nFROM python:3\.13-alpine\n.+\n\nHow to choose: Use python:3\.13-alpine if .+\.\n\nIMAGE .+ FIXABLE  NO FIX .+\n  python:3\.13-slim@sha256:[0-9a-f]{64}\n  python:3\.13-alpine@sha256:[0-9a-f]{64}\n\nChecked `).MatchString(out) {
		t.Errorf("unexpected layout:\n%s", out)
	}
	// No vulnerabilities are listed for the Alpine image, which is not the same
	// as there being none.
	if !strings.Contains(out, "  - Alpine mostly does not list the ones with no fix, so there can be more\n") || !regexp.MustCompile(`\npython:3\.13-alpine +[0-9.]+ +0 +\? `).MatchString(out) {
		t.Errorf("the Alpine image looks too good:\n%s", out)
	}
}

func TestTextAnswerHidesNoProblem(t *testing.T) {
	image := func(name, os string, v model.VulnSummary) model.Scored {
		return model.Scored{Image: name, Pinned: name + "@sha256:0", OS: os, SizeMB: 1, Vulns: v}
	}
	attacked := model.VulnSummary{VulnCount: model.VulnCount{Total: 1, Unfixed: 1, UnfixedCritHigh: 1}, KnownExploited: []string{"CVE-1"}}
	// The only critical one is partly fixed, so it counts as fixable.
	partly := model.VulnSummary{VulnCount: model.VulnCount{Total: 1, Fixable: 1, UnfixedCritHigh: 1}, PartlyFixable: 1}
	r := model.Result{
		Arch: []string{"amd64"},
		Recommendations: []model.Recommendation{
			{Why: "why", Scored: image("a:1", "debian trixie", partly)},
			{Why: "why", Scored: image("a:1-alpine", "alpine 3.25", model.VulnSummary{VulnCount: model.VulnCount{Total: 2, Unfixed: 2}})},
		},
		RunnersUp:    []model.Scored{image("a:1-with-a-very-long-name-that-goes-on-and-on", "debian trixie", attacked)},
		Rejected:     []model.Rejected{{Image: "a:0", Reason: strings.Repeat("long reason ", 20)}},
		Warnings:     []string{strings.Repeat("long warning ", 20)},
		Freshness:    model.Freshness{CheckedAt: "2026-12-29T22:19:33Z", OldestData: "2026-12-29T00:38:50Z"},
		UpdateNotice: "newer",
	}
	var b bytes.Buffer
	printText(&b, r)
	for _, want := range []string{
		"FROM a:1\n",
		"  - 1 vulnerability can be fixed by an update (0 critical or high). For 1, the\n    fix does not cover every package or processor type that is affected\n",
		"  - Critical or high with no fix yet, or one that does not cover everything: 1\n",
		"  - 2 vulnerabilities have no fix yet (0 critical or high)\n  - Alpine mostly",
		"      2+  unknown",
		"unknown      ! used in attacks\n",
		"\nRejected a:0: long reason",
		"\nWarning: long warning",
		"\nChecked for amd64 only, on 2026-12-29 22:19 UTC. The oldest data used is from\n2026-12-29 00:38 UTC. ",
		"\n\nnewer\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
	before, table, _ := strings.Cut(b.String(), "IMAGE ")
	_, after, _ := strings.Cut(table, "\n\n")
	for _, line := range strings.Split(before+after, "\n") {
		if len(line) > textWidth || strings.TrimRight(line, " ") != line {
			t.Errorf("too long, or ends in a space: %q", line)
		}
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
