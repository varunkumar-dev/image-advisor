package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func cli(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var b bytes.Buffer
	err := run(context.Background(), args, &b)
	return b.String(), err
}

var saved = []string{"recommend", "--family", "python", "--data", "testdata/python-2026-12-24.json", "--offline", "--as-of", "2026-12-24"}

// Finish line: the CLI reproduces the Python example from saved scan data.
func TestCLIReproducesPythonExample(t *testing.T) {
	out, err := cli(t, append(saved, "--json")...)
	if err != nil {
		t.Fatal(err)
	}
	var r model.Result
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{r.Pick.Image: r.Pick.Score, r.RunnersUp[0].Image: r.RunnersUp[0].Score, r.RunnersUp[1].Image: r.RunnersUp[1].Score}
	if r.Pick.Image != "python:3.13-alpine" || got["python:3.13-alpine"] != 78.6 || got["python:3.13-slim"] != 67.9 || got["python:3.13"] != 45.6 {
		t.Fatalf("scores = %v", got)
	}
	if len(r.Rejected) != 1 || r.Rejected[0].Reason != "support ended 2024-10-07" {
		t.Fatalf("rejected = %+v", r.Rejected)
	}
}

// Finish line: the same input and data give identical output.
func TestCLIOutputIsIdentical(t *testing.T) {
	for _, extra := range []string{"--json=true", "--json=false"} {
		first, err := cli(t, append(saved, extra)...)
		if err != nil {
			t.Fatal(err)
		}
		for range 10 {
			if again, _ := cli(t, append(saved, extra)...); again != first {
				t.Fatalf("output changed:\n%s\n%s", first, again)
			}
		}
	}
}

func TestCLIErrors(t *testing.T) {
	for _, args := range [][]string{{"nope"}, {"recommend"}, {"recommend", "--family", "cobol", "--offline"}, {"recommend", "--family", "python", "extra"},
		{"recommend", "--family", "python", "--as-of", "2026-12-24"}, {"recommend", "--family", "python", "--data", "missing"}, {"scan"}} {
		if _, err := cli(t, args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

// Finish line: the MCP server returns a pinned image when called by a test
// client. It runs the real program over stdio, as an AI app would.
func TestMCPServerOverStdio(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "image-advisor")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	ctx := context.Background()
	cmd := exec.Command(bin, "mcp", "--data", "testdata/python-2026-12-24.json")
	cmd.Stderr = os.Stderr
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !strings.Contains(s.InitializeResult().Instructions, "recommend_image") {
		t.Error("the server gives no instructions")
	}
	tools, err := s.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "recommend_image" {
		t.Fatalf("%v %+v", err, tools)
	}
	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "recommend_image", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	res := call(map[string]any{"use_case": "FastAPI service", "family": "python", "libc": "glibc", "offline": true})
	if res.IsError {
		t.Fatalf("%+v", res.Content[0])
	}
	b, _ := json.Marshal(res.StructuredContent)
	var r model.Result
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(r.Pick.Pinned, "python:3.13-slim@sha256:8ecf205d1da0") || r.UseCase != "FastAPI service" {
		t.Fatalf("pick %+v", r.Pick)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, r.Pick.Pinned) {
		t.Fatal("text answer has no pinned image")
	}
	bad := call(map[string]any{"use_case": "x", "offline": true})
	if !bad.IsError || !strings.Contains(bad.Content[0].(*mcp.TextContent).Text, "python") {
		t.Fatalf("a missing family should list the supported ones: %+v", bad)
	}
}

func TestCoverage(t *testing.T) {
	img := model.Image{Family: "x", Version: "1"}
	bad := []model.Unsupported{{Family: "x", Image: "x:2", Reason: "no data"}}
	fam := func(f model.Family) map[string]model.Family { return map[string]model.Family{"x": f} }
	for _, c := range []struct {
		s            model.Snapshot
		status, note string
	}{
		{model.Snapshot{Families: fam(model.Family{Cycles: []model.Cycle{{Name: "1", EOL: "2030-01-01"}}}), Images: []model.Image{img}}, "supported", "versions 1"},
		{model.Snapshot{Families: fam(model.Family{}), Images: []model.Image{img}, Unsupported: bad}, "partly supported", "versions 1; no support dates published; `2`: no data"},
		{model.Snapshot{Families: fam(model.Family{}), Unsupported: bad}, "not supported yet", "no data"},
		{model.Snapshot{Families: fam(model.Family{Deprecated: true, Alternatives: []string{"y"}})}, "deprecated", "y"},
		{model.Snapshot{Families: fam(model.Family{})}, "no Linux build", ""},
	} {
		if status, note := coverage(c.s, "x"); status != c.status || note != c.note {
			t.Errorf("got %q %q, want %q %q", status, note, c.status, c.note)
		}
	}
}
