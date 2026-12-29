package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/varunkumar-dev/image-advisor/internal/advisor"
	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func connect(t *testing.T) *mcp.ClientSession { return connectWith(t, "") }

func connectWith(t *testing.T, notice string) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	a := &advisor.Advisor{Source: livetest.New(t).Client(t.TempDir()), Now: time.Now, Timeout: time.Minute,
		UpdateNotice: func(context.Context) string { return notice }}
	here, there := mcp.NewInMemoryTransports()
	server, err := New(a, "test").Connect(ctx, there, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, here, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func tool(t *testing.T, s *mcp.ClientSession) *mcp.Tool {
	t.Helper()
	tools, err := s.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != 1 {
		t.Fatalf("%v %+v", err, tools)
	}
	return tools.Tools[0]
}

// An agent can give its model everything that is sent, so a second copy of the
// answer, a description of its format or data nobody asked for would only cost
// context.
func TestAnswerIsSentOnce(t *testing.T) {
	s := connect(t)
	if got := tool(t, s).OutputSchema; got != nil {
		t.Errorf("the tool describes its answer's format: %v", got)
	}
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "recommend_image", Arguments: map[string]any{"use_case": "x", "family": "python", "arch": []string{"amd64", "arm64"}}})
	if err != nil || res.IsError || len(res.Content) != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	if res.StructuredContent != nil {
		t.Error("the answer is also sent as structured content")
	}
	text := res.Content[0].(*mcp.TextContent).Text
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	var r model.Result
	if err := d.Decode(&r); err != nil || len(r.Recommendations) == 0 || r.Recommendations[0].Pinned == "" || len(r.NextSteps) == 0 {
		t.Errorf("%v %s", err, text)
	}
	if strings.Contains(text, `"epss"`) {
		t.Error("the answer has EPSS data, which agents cannot ask for")
	}
}

// Most projects do not use digests, so an agent only adds one that is wanted.
func TestAgentUsesThePlainName(t *testing.T) {
	s := connect(t)
	if got := s.InitializeResult().Instructions; !strings.Contains(got, "Use pinned, which adds a digest, only if the project already pins its images that way or the user asks for it.") {
		t.Errorf("instructions %q", got)
	}
}

// The user decides about an update, so the agent has to ask.
func TestAgentAsksBeforeAnUpdate(t *testing.T) {
	for _, notice := range []string{"", "image-advisor 9.0.0 is available."} {
		s := connectWith(t, notice)
		if got := s.InitializeResult().Instructions; !strings.Contains(got, "update only if the user agrees") {
			t.Errorf("instructions %q", got)
		}
		// A version that is out of support gets no recommendation, but the notice still counts.
		for _, version := range []string{"", "3.8"} {
			res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: "recommend_image", Arguments: map[string]any{"use_case": "x", "family": "python", "version": version}})
			if err != nil || res.IsError {
				t.Fatalf("%v %+v", err, res)
			}
			var r model.Result
			if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &r); err != nil {
				t.Fatal(err)
			}
			asks := len(r.NextSteps) > 0 && strings.Contains(r.NextSteps[len(r.NextSteps)-1], "ask whether to update it")
			if r.UpdateNotice != notice || asks != (notice != "") {
				t.Errorf("version %q, notice %q: %q", version, notice, r.NextSteps)
			}
		}
	}
}

// Apps show the bundle's description before the program runs.
func TestBundleDescribesTheTool(t *testing.T) {
	b, err := os.ReadFile("../../mcpb/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Tools []struct{ Name, Description string }
	}
	if err := json.Unmarshal(b, &manifest); err != nil || len(manifest.Tools) != 1 {
		t.Fatalf("%v %+v", err, manifest)
	}
	got, want := manifest.Tools[0], tool(t, connect(t))
	if got.Name != want.Name || !strings.HasPrefix(want.Description, strings.TrimSuffix(got.Description, ".")) {
		t.Errorf("the bundle says %q, the program %q", got.Description, want.Description)
	}
}
