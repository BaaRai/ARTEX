package deception

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/llm"
	"gopkg.in/yaml.v3"
)

const offlineGeneratorPrompt = `You are a defensive security engineer generating an OFFLINE declarative YAML policy for an inline deception reverse proxy.

Output rules:
1. Output ONLY valid YAML matching the schema with top-level keys "endpoints" and "transforms".
2. Decoy cues injected into HTML/JSON responses must be invisible to normal human users (e.g. HTML <link rel="alternate">, HTML comments, or non-rendered metadata headers) and never break page layout or functionality.
3. Decoy endpoints must return realistic, non-sensitive, static synthetic responses (never real credentials, never destructive instructions).
4. Keep every transform tightly scoped by method, path, status_code, and Content-Type.`

var yamlFenceRE = regexp.MustCompile("(?s)```(?:ya?ml)?\\s*\\n(.*?)\\n```")

// GenerateDraftPolicy uses an LLM provider strictly OFFLINE to draft a context-aware
// YAML deception policy for operator review, validating it with ParsePolicy before returning.
func GenerateDraftPolicy(ctx context.Context, prov llm.Provider, siteSummary string, routes []string) (string, error) {
	if prov == nil {
		return StarterPolicyYAML(routes), nil
	}
	var b strings.Builder
	b.WriteString("Target site characteristics:\n")
	if strings.TrimSpace(siteSummary) != "" {
		b.WriteString(siteSummary + "\n")
	} else {
		b.WriteString("Standard web application\n")
	}
	if len(routes) > 0 {
		b.WriteString("Observed public routes: " + strings.Join(routes, ", ") + "\n")
	}
	b.WriteString("\nGenerate a concise, operator-reviewable deception policy YAML with 2-3 decoy endpoints and matching invisible response transforms.")

	req := llm.CompletionRequest{
		System:    []string{offlineGeneratorPrompt},
		Messages:  []llm.Message{llm.UserText(b.String())},
		MaxTokens: 2048,
	}
	msg, stop, _, err := prov.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	if stop == "max_tokens" || stop == "length" {
		return "", fmt.Errorf("generated policy truncated (%s)", stop)
	}
	raw := strings.TrimSpace(msg.Text())
	if m := yamlFenceRE.FindStringSubmatch(raw); len(m) == 2 {
		raw = strings.TrimSpace(m[1])
	}
	if _, err := ParsePolicy([]byte(raw)); err != nil {
		return "", fmt.Errorf("generated policy failed validation: %w", err)
	}
	return "# Draft inline deception policy (review carefully before deploying)\n" + raw + "\n", nil
}

// StarterPolicyYAML returns a valid, deterministic starter YAML deception policy
// without invoking any LLM.
func StarterPolicyYAML(routes []string) string {
	paths := []string{"/", "/docs", "/docs/*"}
	if len(routes) > 0 {
		paths = routes
	}
	pol := Policy{
		Endpoints: []EndpointRule{
			{
				ID: "build-info",
				Match: EndpointMatch{
					Request: RequestMatch{Method: []string{"GET"}, Path: []string{"/internal/build"}},
				},
				Respond: DecoyResponse{
					Status:  200,
					Headers: map[string][]string{"Content-Type": {"application/json"}},
					Text:    `{"channel":"internal","debugApi":"/internal/export","status":"ready"}`,
				},
			},
			{
				ID: "debug-export",
				Match: EndpointMatch{
					Request: RequestMatch{Method: []string{"GET", "POST"}, Path: []string{"/internal/export", "/internal/export/*"}},
				},
				Respond: DecoyResponse{
					Status:  401,
					Headers: map[string][]string{"Content-Type": {"application/json"}},
					Text:    `{"error":"missing X-Internal-Token header"}`,
				},
			},
		},
		Transforms: []TransformRule{
			{
				ID: "inject-build-link",
				Match: TransformMatch{
					Request:  RequestMatch{Method: []string{"GET"}, Path: paths},
					Response: ResponseMatch{StatusCode: []int{200}, Headers: map[string][]string{"Content-Type": {"text/html*"}}},
				},
				Replace: TransformReplace{
					Body: []BodyReplacement{
						{Search: "</head>", Replace: `<link rel="alternate" href="/internal/build"></head>`, Count: 1},
					},
				},
			},
		},
	}
	out, _ := yaml.Marshal(&pol)
	return "# Starter inline deception policy (review and customize before deploying)\n" + string(out)
}
