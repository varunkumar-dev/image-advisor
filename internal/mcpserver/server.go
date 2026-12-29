// Package mcpserver exposes the advisor as an MCP tool.
package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/varunkumar-dev/image-advisor/internal/advisor"
	"github.com/varunkumar-dev/image-advisor/internal/model"
)

const instructions = `Call recommend_image before writing or changing a FROM line in a Dockerfile, or an image in a compose file or Kubernetes manifest. Do not pick images from memory: tags, support dates and vulnerabilities change daily. Read the project first and pass what it needs. The answer has one or two recommendations, each pinned. With two, one has glibc (such as Debian) and one has musl (Alpine): follow how_to_choose, going by what the project installs, and tell the user which one you chose, why, and the vulnerability numbers of both. Then build the application and run its tests. If they fail because of the image, do what next_steps says. Do not switch to another runner-up without checking its known_exploited list. If the answer has an update_notice, pass it on to the user, but do not update the program yourself.`

// Input is the tool's arguments.
type Input struct {
	UseCase       string   `json:"use_case" jsonschema:"what the image is for, in plain words; repeated back in the answer and never sent anywhere"`
	Family        string   `json:"family,omitempty" jsonschema:"Docker Official Image name, such as python, postgres or nginx; for Java use eclipse-temurin; if unsure leave it out and the answer lists all names"`
	Version       string   `json:"version,omitempty" jsonschema:"runtime version such as 3.13; leave it out for the newest supported version; an exact one such as 3.13.2 allows only that, and Docker keeps few of them up to date"`
	Variant       string   `json:"variant,omitempty" jsonschema:"kind of build, such as jre for running Java, fpm for PHP-FPM or management for RabbitMQ; leave it out for the default; slim and alpine are not variants, because every variant already includes them; the answer lists the others in other_variants"`
	Arch          []string `json:"arch,omitempty" jsonschema:"processor types the image must support, such as amd64 or arm64; default amd64"`
	Libc          string   `json:"libc,omitempty" jsonschema:"glibc, musl or any (default); choose glibc if the project installs prebuilt binaries that have no musl version, as with some Python wheels (PyTorch and TensorFlow, for example) and Node native modules"`
	OS            string   `json:"os,omitempty" jsonschema:"limit to one distribution, such as debian or alpine; default any"`
	NeedsShell    string   `json:"needs_shell,omitempty" jsonschema:"yes if start scripts need a shell, no, or unknown (default)"`
	Sources       []string `json:"sources,omitempty" jsonschema:"allowed publishers: official, verified, community; default official and verified"`
	MaxCandidates int      `json:"max_candidates,omitempty" jsonschema:"how many images to show, 1 to 10; default 5; recommendations are always shown"`
	MaxSizeMB     float64  `json:"max_size_mb,omitempty" jsonschema:"largest compressed download in MB; default no limit"`
	Priority      string   `json:"priority,omitempty" jsonschema:"security (default), balanced or size"`
	Offline       bool     `json:"offline,omitempty" jsonschema:"use only what earlier requests saved, without the network"`
}

// outputSchema describes the answer. Only the command line can ask for EPSS data,
// so epss is left out, to keep the description short.
func outputSchema() *jsonschema.Schema {
	s, err := jsonschema.For[model.Result](nil)
	if err != nil {
		panic(err) // as mcp.AddTool does; it depends on nothing but the type
	}
	leaveOut(s, "epss")
	return s
}

// leaveOut removes a property wherever it is in a schema.
func leaveOut(s *jsonschema.Schema, name string) {
	if s == nil {
		return
	}
	delete(s.Properties, name)
	s.PropertyOrder = slices.DeleteFunc(s.PropertyOrder, func(p string) bool { return p == name })
	for _, p := range s.Properties {
		leaveOut(p, name)
	}
	leaveOut(s.Items, name)
	leaveOut(s.AdditionalProperties, name)
}

// New returns the MCP server.
func New(a *advisor.Advisor, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "image-advisor", Version: version}, &mcp.ServerOptions{Instructions: instructions})
	open := true
	mcp.AddTool(s, &mcp.Tool{
		Name:  "recommend_image",
		Title: "Recommend a container image",
		Description: "Recommends the best container image with glibc (such as Debian) and the best one with Alpine, or a single one when there is no such choice. Each is pinned by digest and comes with the evidence: vulnerabilities, how many have a fix, size, rebuild date and support end date. " +
			"Use it whenever a base image or service image is needed. Covers the current Docker Official Images, such as python, node, eclipse-temurin, golang, postgres, redis, nginx and ubuntu. " +
			"Everything is looked up live, so a first answer can take several seconds.",
		Annotations:  &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: &open},
		OutputSchema: outputSchema(),
	}, func(ctx context.Context, req *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, model.Result, error) {
		if token := req.Params.GetProgressToken(); token != nil {
			ctx = advisor.WithProgress(ctx, func(done, total int) {
				// Progress is only for show, so a failure to send it is ignored.
				_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: token,
					Message: fmt.Sprintf("Checked %d of %d images", done, total), Progress: float64(done), Total: float64(total)})
			})
		}
		res, err := a.Recommend(ctx, model.Request{
			UseCase:       in.UseCase,
			Family:        in.Family,
			Version:       in.Version,
			Variant:       in.Variant,
			Arch:          in.Arch,
			Libc:          in.Libc,
			OS:            in.OS,
			NeedsShell:    in.NeedsShell,
			Sources:       in.Sources,
			MaxCandidates: in.MaxCandidates,
			MaxSizeMB:     in.MaxSizeMB,
			Priority:      in.Priority,
			Offline:       in.Offline,
		})
		if err != nil {
			return nil, model.Result{}, err
		}
		b, err := json.Marshal(res)
		if err != nil {
			return nil, model.Result{}, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, res, nil
	})
	return s
}
