package mcpserver

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/varunkumar-dev/image-advisor/internal/advisor"
	"github.com/varunkumar-dev/image-advisor/internal/livetest"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	a := &advisor.Advisor{Source: livetest.New(t).Client(t.TempDir()), Now: time.Now, Timeout: time.Minute}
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

// properties lists the paths of everything a schema names.
func properties(schema any, path string) []string {
	var out []string
	switch v := schema.(type) {
	case map[string]any:
		for k, inner := range v {
			if named, ok := inner.(map[string]any); ok && k == "properties" {
				for name, p := range named {
					out = append(out, path+"."+name)
					out = append(out, properties(p, path+"."+name)...)
				}
				continue
			}
			out = append(out, properties(inner, path)...)
		}
	case []any:
		for _, inner := range v {
			out = append(out, properties(inner, path)...)
		}
	}
	slices.Sort(out)
	return out
}

// Agents cannot ask for EPSS data, so reading about it would only cost them
// context. Everything else in the answer is described.
func TestOutputSchemaLeavesOutEPSS(t *testing.T) {
	got := properties(tool(t, connect(t)).OutputSchema, "")
	full, err := jsonschema.For[model.Result](nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	var all any
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	epss := func(path string) bool { return strings.Contains(path+".", ".epss.") }
	want := properties(all, "")
	if !slices.ContainsFunc(want, epss) {
		t.Fatal("the answer has no epss any more, so nothing needs to be left out")
	}
	if want = slices.DeleteFunc(want, epss); !slices.Equal(got, want) {
		t.Errorf("\n got %v\nwant %v", got, want)
	}
}

// The answer still has to match its description, or the call fails.
func TestAnswerMatchesTheSchema(t *testing.T) {
	res, err := connect(t).CallTool(context.Background(), &mcp.CallToolParams{Name: "recommend_image", Arguments: map[string]any{"use_case": "x", "family": "python", "arch": []string{"amd64", "arm64"}}})
	if err != nil || res.IsError || res.StructuredContent == nil {
		t.Fatalf("%v %+v", err, res)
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
