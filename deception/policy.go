package deception

import (
	"fmt"
	"net/http"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// MaxPolicyBytes bounds declarative YAML policy files.
	MaxPolicyBytes = 2 << 20
	// MaxTransformBodyBytes bounds upstream response bodies inspected for decoy injection.
	MaxTransformBodyBytes = 2 << 20
)

// Policy is the declarative inline deception configuration executed
// deterministically in the online reverse-proxy data plane (zero online LLM calls).
type Policy struct {
	Endpoints  []EndpointRule  `yaml:"endpoints" json:"endpoints"`
	Transforms []TransformRule `yaml:"transforms" json:"transforms"`
}

// EndpointRule defines a synthetic decoy endpoint served directly by the proxy
// without ever forwarding the request upstream.
type EndpointRule struct {
	ID      string        `yaml:"id" json:"id"`
	Match   EndpointMatch `yaml:"match" json:"match"`
	Respond DecoyResponse `yaml:"respond" json:"respond"`
}

type EndpointMatch struct {
	Request RequestMatch `yaml:"request" json:"request"`
}

type RequestMatch struct {
	Method []string `yaml:"method" json:"method"`
	Path   []string `yaml:"path" json:"path"`
}

type DecoyResponse struct {
	Status  int                 `yaml:"status" json:"status"`
	Headers map[string][]string `yaml:"headers" json:"headers"`
	Text    string              `yaml:"text" json:"text"`
}

// TransformRule injects invisible decoy cues into matching real upstream responses.
type TransformRule struct {
	ID      string           `yaml:"id" json:"id"`
	Match   TransformMatch   `yaml:"match" json:"match"`
	Replace TransformReplace `yaml:"replace" json:"replace"`
}

type TransformMatch struct {
	Request  RequestMatch  `yaml:"request" json:"request"`
	Response ResponseMatch `yaml:"response" json:"response"`
}

type ResponseMatch struct {
	StatusCode []int               `yaml:"status_code" json:"status_code"`
	Headers    map[string][]string `yaml:"headers" json:"headers"`
}

type TransformReplace struct {
	Headers map[string]string `yaml:"headers" json:"headers"`
	Body    []BodyReplacement `yaml:"body" json:"body"`
}

type BodyReplacement struct {
	Search  string `yaml:"search" json:"search"`
	Replace string `yaml:"replace" json:"replace"`
	Count   int    `yaml:"count" json:"count"` // <=0 defaults to 1
}

// ParsePolicy parses and validates a declarative YAML deception policy.
func ParsePolicy(raw []byte) (*Policy, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("policy is empty")
	}
	if len(raw) > MaxPolicyBytes {
		return nil, fmt.Errorf("policy exceeds max size (%d bytes)", MaxPolicyBytes)
	}
	var p Policy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse policy YAML: %w", err)
	}
	if len(p.Endpoints) == 0 && len(p.Transforms) == 0 {
		return nil, fmt.Errorf("policy must define at least one endpoint or transform")
	}
	seenIDs := map[string]bool{}
	for i := range p.Endpoints {
		ep := &p.Endpoints[i]
		ep.ID = strings.TrimSpace(ep.ID)
		if ep.ID == "" {
			return nil, fmt.Errorf("endpoints[%d]: id is required", i)
		}
		if seenIDs["ep:"+ep.ID] {
			return nil, fmt.Errorf("duplicate endpoint id %q", ep.ID)
		}
		seenIDs["ep:"+ep.ID] = true
		if len(ep.Match.Request.Path) == 0 {
			return nil, fmt.Errorf("endpoint %q: match.request.path is required", ep.ID)
		}
		if ep.Respond.Status == 0 {
			ep.Respond.Status = http.StatusOK
		}
		if ep.Respond.Status < 100 || ep.Respond.Status > 599 {
			return nil, fmt.Errorf("endpoint %q: invalid status %d", ep.ID, ep.Respond.Status)
		}
		for j, m := range ep.Match.Request.Method {
			ep.Match.Request.Method[j] = strings.ToUpper(strings.TrimSpace(m))
		}
	}
	for i := range p.Transforms {
		tr := &p.Transforms[i]
		tr.ID = strings.TrimSpace(tr.ID)
		if tr.ID == "" {
			return nil, fmt.Errorf("transforms[%d]: id is required", i)
		}
		if seenIDs["tr:"+tr.ID] {
			return nil, fmt.Errorf("duplicate transform id %q", tr.ID)
		}
		seenIDs["tr:"+tr.ID] = true
		if len(tr.Match.Request.Path) == 0 {
			return nil, fmt.Errorf("transform %q: match.request.path is required", tr.ID)
		}
		if len(tr.Replace.Body) == 0 && len(tr.Replace.Headers) == 0 {
			return nil, fmt.Errorf("transform %q: at least one body or header replacement is required", tr.ID)
		}
		for j, m := range tr.Match.Request.Method {
			tr.Match.Request.Method[j] = strings.ToUpper(strings.TrimSpace(m))
		}
		for j := range tr.Replace.Body {
			if tr.Replace.Body[j].Search == "" {
				return nil, fmt.Errorf("transform %q: replace.body[%d].search must not be empty", tr.ID, j)
			}
			if tr.Replace.Body[j].Count <= 0 {
				tr.Replace.Body[j].Count = 1
			}
		}
	}
	return &p, nil
}

// MatchEndpoint returns the first decoy EndpointRule matching req, or nil.
func (p *Policy) MatchEndpoint(method, reqPath string) *EndpointRule {
	if p == nil {
		return nil
	}
	for i := range p.Endpoints {
		ep := &p.Endpoints[i]
		if matchRequest(ep.Match.Request, method, reqPath) {
			return ep
		}
	}
	return nil
}

// MatchTransforms returns all TransformRules matching req and resp.
func (p *Policy) MatchTransforms(method, reqPath string, statusCode int, respHeaders http.Header) []*TransformRule {
	if p == nil {
		return nil
	}
	var out []*TransformRule
	for i := range p.Transforms {
		tr := &p.Transforms[i]
		if !matchRequest(tr.Match.Request, method, reqPath) {
			continue
		}
		if !matchResponse(tr.Match.Response, statusCode, respHeaders) {
			continue
		}
		out = append(out, tr)
	}
	return out
}

func matchRequest(rm RequestMatch, method, reqPath string) bool {
	if len(rm.Method) > 0 {
		m := strings.ToUpper(strings.TrimSpace(method))
		matched := false
		for _, want := range rm.Method {
			if want == "*" || want == m {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for _, pat := range rm.Path {
		if matchPathPattern(pat, reqPath) {
			return true
		}
	}
	return false
}

func matchPathPattern(pat, reqPath string) bool {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return false
	}
	if pat == reqPath {
		return true
	}
	if strings.HasSuffix(pat, "/*") {
		prefix := strings.TrimSuffix(pat, "*")
		return strings.HasPrefix(reqPath, prefix)
	}
	if strings.HasSuffix(pat, "*") {
		prefix := strings.TrimSuffix(pat, "*")
		return strings.HasPrefix(reqPath, prefix)
	}
	ok, err := path.Match(pat, reqPath)
	return err == nil && ok
}

func matchResponse(rm ResponseMatch, statusCode int, hdrs http.Header) bool {
	if len(rm.StatusCode) > 0 {
		matched := false
		for _, want := range rm.StatusCode {
			if want == statusCode {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	for name, patterns := range rm.Headers {
		val := strings.ToLower(hdrs.Get(name))
		if val == "" {
			return false
		}
		matched := false
		for _, pat := range patterns {
			if matchGlobCI(strings.ToLower(strings.TrimSpace(pat)), val) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchGlobCI(pat, val string) bool {
	if pat == "*" || pat == val {
		return true
	}
	if strings.HasSuffix(pat, "*") {
		return strings.HasPrefix(val, strings.TrimSuffix(pat, "*"))
	}
	if strings.HasPrefix(pat, "*") {
		return strings.HasSuffix(val, strings.TrimPrefix(pat, "*"))
	}
	return strings.Contains(val, pat)
}
