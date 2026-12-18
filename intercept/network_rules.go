package intercept

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// networkRuleKind is how a built-in HTTP deny rule is evaluated. The rules
// below used to run their raw-text regex on the whole tool input, so a verb or
// path that merely appeared in a request body, a written file or an unrelated
// string blocked the call. They now see only the network arguments the call
// declares: the HTTP method and the extracted URLs.
type networkRuleKind int

const (
	networkRuleNone networkRuleKind = iota
	networkRuleDeleteMethod
	networkRuleEndpointPath
)

// networkRuleKindFor reports whether r is one of the built-in HTTP rules whose
// subject is the declared network arguments. The name catches every seeded
// spelling; the pattern catch keeps rules created by tests or copied from the
// seed in the same contract.
func networkRuleKindFor(r compiledRule) networkRuleKind {
	if r.MatchTarget != "tool_input" || r.MatchType == "argv" {
		return networkRuleNone
	}
	name := strings.ToLower(r.Name)
	if strings.HasPrefix(name, builtinRulePrefix) {
		switch {
		case strings.Contains(name, "delete") &&
			(strings.Contains(name, "curl") || strings.Contains(name, "wget") ||
				strings.Contains(name, "python") || strings.Contains(name, "js") ||
				strings.Contains(name, "script") || strings.Contains(name, "http client")):
			return networkRuleDeleteMethod
		case strings.Contains(name, "delete-style") || strings.Contains(name, "delete-style path") ||
			strings.Contains(name, "delete endpoint") || strings.Contains(name, "bulk clear"):
			return networkRuleEndpointPath
		case strings.Contains(name, "bulk") && strings.Contains(name, "clear"):
			return networkRuleEndpointPath
		}
	}
	p := strings.TrimSpace(r.Pattern)
	if r.MatchType == "string" {
		switch {
		case strings.EqualFold(p, "DELETE"):
			return networkRuleDeleteMethod
		case strings.HasPrefix(p, "/") && containsEndpointVerb(p):
			return networkRuleEndpointPath
		}
	}
	switch {
	case strings.Contains(p, `/(?:`) &&
		(strings.Contains(p, `delete|remove|unlink|erase|destroy`) ||
			strings.Contains(p, `clear|wipe|flush|purge`)):
		return networkRuleEndpointPath
	case strings.Contains(p, `/`) && containsEndpointVerb(p):
		return networkRuleEndpointPath
	case strings.Contains(p, `DELETE`):
		return networkRuleDeleteMethod
	}
	return networkRuleNone
}

func containsEndpointVerb(p string) bool {
	for _, verb := range []string{"delete", "remove", "unlink", "erase", "destroy", "clear", "wipe", "flush", "purge", "truncate", "drop"} {
		if strings.Contains(strings.ToLower(p), verb) {
			return true
		}
	}
	return false
}

// httpMethodUse is one HTTP method a call declares, with the client family
// that declared it, so a Python DELETE call stays attributed to the Python
// rule and a curl DELETE to the curl rule.
type httpMethodUse struct {
	method string
	family string
}

// networkArguments are the network-facing values a tool call declares. Payload
// and file bodies are deliberately absent: they are data, not destinations.
type networkArguments struct {
	urls    []string
	methods []httpMethodUse
}

// networkArguments returns the cached network arguments of this call.
func (m *matchState) networkArguments() *networkArguments {
	if !m.netReady {
		m.netReady = true
		m.net = collectNetworkArguments(m.toolName, m.input)
	}
	return &m.net
}

// collectNetworkArguments extracts the URLs and HTTP methods a call declares.
// The URL scan reuses extractDeclared, which already blanks curl/wget request
// body values and knows which tools name no network target (Write, Edit,
// MultiEdit, web_search, ...). Script interpreters are read for their real
// client calls, never for a verb that merely appears in a payload string.
func collectNetworkArguments(toolName string, input []byte) networkArguments {
	inner, innerInput, ok := UnwrapExtraTool(toolName, input)
	if ok {
		toolName, input = inner, innerInput
	}
	var out networkArguments
	if toolName == "Write" || toolName == "Edit" || toolName == "MultiEdit" {
		return out
	}
	d := extractDeclared(toolName, input)
	for _, raw := range d.urls {
		if isNamespaceURL(raw) {
			continue
		}
		out.urls = append(out.urls, raw)
	}
	out.methods = declaredHTTPMethods(toolName, input)
	return out
}

// namespaceHosts are schema/namespace URIs. They name a vocabulary, not a
// destination, so a rule must not read a path segment from one.
var namespaceHosts = map[string]bool{
	"www.w3.org": true, "xml.apache.org": true, "purl.org": true,
	"schemas.android.com": true, "schemas.microsoft.com": true,
	"www.opengroup.org": true, "oasis-open.org": true, "whatwg.org": true,
}

func isNamespaceURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && namespaceHosts[strings.ToLower(u.Hostname())]
}

var (
	// httpMethodFlagRe reads the method of curl/wget-style flags after request
	// data values were removed: -X DELETE, -sXDELETE, --request=DELETE,
	// --method DELETE.
	httpMethodFlagRe = regexp.MustCompile(`(?i)(?:^|\s)(?:(?-i:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X)|--request|--method)\s*=*\s*\\?["']?(POST|PUT|PATCH|DELETE|GET|HEAD|OPTIONS)\b`)
	// scriptPythonDeleteCallRe is a delete call on a known Python HTTP client.
	scriptPythonDeleteCallRe = regexp.MustCompile(`(?i)\b(?:requests|httpx|aiohttp|urllib\.request|session|client)\.delete\s*\(`)
	// scriptJSAxiosDeleteRe is axios.delete(...).
	scriptJSAxiosDeleteRe = regexp.MustCompile(`(?i)\baxios\.delete\s*\(`)
	// scriptRequestFirstArgDeleteRe is request("DELETE", ...) on any receiver.
	scriptRequestFirstArgDeleteRe = regexp.MustCompile(`(?i)\brequest\s*\(\s*\\?["']DELETE\\?["']`)
	// scriptRequestMethodDeleteRe is request(method="DELETE", ...). The
	// method keyword must be the first argument: a later `method` key inside a
	// JSON body is data, not the request method.
	scriptRequestMethodDeleteRe = regexp.MustCompile(`(?i)\brequest\s*\(\s*method\s*[=:]\s*\\?["']DELETE\\?["']`)
	// scriptFetchMethodDeleteRe is fetch(url, {method: "DELETE", ...}). The
	// method must be the first property of the options object.
	scriptFetchMethodDeleteRe = regexp.MustCompile(`(?i)\bfetch\s*\([^)]*\{\s*method\s*:\s*\\?["']DELETE\\?["']`)
)

func declaredHTTPMethods(toolName string, input []byte) []httpMethodUse {
	switch toolName {
	case "WebFetch":
		var in struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(input, &in) == nil && strings.TrimSpace(in.Method) != "" {
			return []httpMethodUse{{method: strings.ToUpper(strings.TrimSpace(in.Method)), family: "js"}}
		}
		return nil
	case "Bash", "shell_open", "Monitor", "shell_send":
		cmd, ok := extractShellCommandText(toolName, input, "")
		if !ok {
			return nil
		}
		return uniqueMethods(shellHTTPMethods(cmd, 0))
	default:
		return nil
	}
}

func uniqueMethods(in []httpMethodUse) []httpMethodUse {
	out := make([]httpMethodUse, 0, len(in))
	for _, m := range in {
		m.method = strings.ToUpper(strings.TrimSpace(m.method))
		if m.method == "" || slices.Contains(out, m) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// shellHTTPMethods reads the methods of the HTTP requests a shell command
// declares. Request-data values are skipped before the method flags are read,
// and script payloads are inspected for their own client calls.
func shellHTTPMethods(cmd string, depth int) []httpMethodUse {
	if depth > 3 || strings.TrimSpace(cmd) == "" {
		return nil
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil
	}
	var out []httpMethodUse
	syntax.Walk(f, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, a := range call.Args {
			words[i] = callWordOf(a)
			words[i].word = a
		}
		prog, rest := unwrapSimpleCommand(words)
		if payload, ok := extractShellDashCPayload(prog, rest); ok {
			out = append(out, shellHTTPMethods(payload, depth+1)...)
			return true
		}
		if payload, ok := extractEvalPayload(prog, rest); ok {
			out = append(out, shellHTTPMethods(payload, depth+1)...)
			return true
		}
		p := strings.ToLower(strings.TrimSpace(prog))
		if httpClientProgs[p] {
			out = append(out, httpClientMethods(p, rest)...)
			return true
		}
		if isScriptInterpreter(p) {
			for _, payload := range extractScriptPayloads(p, rest, stmt) {
				out = append(out, scriptHTTPMethods(payload)...)
			}
		}
		return true
	})
	return out
}

// httpClientMethods returns the method flags of one HTTP client command.
// Values of curl/wget request-body flags are removed first, so a payload such
// as -d '{"method":"DELETE"}' is never read as the request method.
func httpClientMethods(prog string, rest []callWord) []httpMethodUse {
	p := strings.ToLower(strings.TrimSpace(prog))
	if httpieClientProgs[p] {
		for _, w := range rest {
			if !w.Literal {
				continue
			}
			tok := w.Value
			if strings.HasPrefix(tok, "-") {
				continue
			}
			if isHTTPMethodToken(tok) {
				return []httpMethodUse{{method: strings.ToUpper(tok), family: "curl"}}
			}
			break
		}
		return nil
	}
	words := rest
	switch p {
	case "curl", "curl.exe":
		words = filterRequestDataWords(rest, curlOptions)
	case "wget", "wget.exe":
		words = filterRequestDataWords(rest, wgetOptions)
	}
	var out []httpMethodUse
	for _, m := range httpMethodFlagRe.FindAllStringSubmatch(joinRemoteWords(words), -1) {
		out = append(out, httpMethodUse{method: strings.ToUpper(m[1]), family: "curl"})
	}
	return out
}

func isHTTPMethodToken(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}

// filterRequestDataWords removes the value words of curl/wget request-data
// options while keeping the other options and their values. It mirrors the
// option tables used by target extraction, so a payload passed to -d, -F,
// --data*, --json, --form*, --post-data or --post-file cannot be read as a
// method flag.
func filterRequestDataWords(rest []callWord, opts commandOptionSet) []callWord {
	out := make([]callWord, 0, len(rest))
	skipData := false
	consumeArg := false
	optionsDone := false
	for _, w := range rest {
		if skipData {
			skipData = false
			continue
		}
		if consumeArg {
			out = append(out, w)
			consumeArg = false
			continue
		}
		if !w.Literal {
			out = append(out, w)
			continue
		}
		if optionsDone {
			out = append(out, w)
			continue
		}
		tok := w.Value
		if tok == "--" {
			optionsDone = true
			out = append(out, w)
			continue
		}
		if tok == "-" || !strings.HasPrefix(tok, "-") {
			out = append(out, w)
			continue
		}
		if strings.HasPrefix(tok, "--") {
			name, _, hasValue := strings.Cut(tok[2:], "=")
			switch {
			case opts.longData[name]:
				if !hasValue {
					skipData = true
				}
			case opts.longArgs[name]:
				out = append(out, w)
				if !hasValue {
					consumeArg = true
				}
			case opts.longFlags[name]:
				out = append(out, w)
			default:
				out = append(out, w)
			}
			continue
		}
		cluster := tok[1:]
		nextIsData, nextIsArg := false, false
		for i := 0; i < len(cluster); i++ {
			c := cluster[i]
			switch {
			case opts.shortData[c]:
				nextIsData = i == len(cluster)-1
				i = len(cluster)
			case opts.shortArgs[c]:
				nextIsArg = i == len(cluster)-1
				i = len(cluster)
			}
		}
		if nextIsData {
			skipData = true
			continue
		}
		out = append(out, w)
		if nextIsArg {
			consumeArg = true
		}
	}
	return out
}

func scriptHTTPMethods(payload string) []httpMethodUse {
	var out []httpMethodUse
	if scriptPythonDeleteCallRe.MatchString(payload) || scriptRequestFirstArgDeleteRe.MatchString(payload) {
		out = append(out, httpMethodUse{method: "DELETE", family: "python"})
	}
	if scriptJSAxiosDeleteRe.MatchString(payload) ||
		scriptRequestMethodDeleteRe.MatchString(payload) ||
		scriptFetchMethodDeleteRe.MatchString(payload) {
		out = append(out, httpMethodUse{method: "DELETE", family: "js"})
	}
	return out
}

// deleteMethodFamily names the client family a DELETE-method rule is about.
func deleteMethodFamily(r compiledRule) string {
	name := strings.ToLower(r.Name)
	p := r.Pattern
	if r.MatchType == "string" {
		return "any"
	}
	switch {
	case strings.Contains(name, "python") || strings.Contains(p, `requests`) ||
		strings.Contains(p, `httpx`) || strings.Contains(p, `aiohttp`):
		return "python"
	case strings.Contains(name, "js") || strings.Contains(name, "javascript") ||
		strings.Contains(name, "generic") || strings.Contains(p, `axios`) ||
		(strings.Contains(p, `method`) && !strings.Contains(p, `curl`)):
		return "js"
	case strings.Contains(name, "curl") || strings.Contains(name, "wget") ||
		strings.Contains(p, `curl`) || strings.Contains(p, `wget`):
		return "curl"
	default:
		return "any"
	}
}

// matchNetworkRule evaluates one built-in HTTP rule against the declared
// network arguments and returns the literal that matched.
func matchNetworkRule(kind networkRuleKind, r compiledRule, ms *matchState) (string, bool) {
	args := ms.networkArguments()
	switch kind {
	case networkRuleDeleteMethod:
		family := deleteMethodFamily(r)
		for _, m := range args.methods {
			if m.method == "DELETE" && (family == "any" || m.family == family) {
				return "DELETE", true
			}
		}
	case networkRuleEndpointPath:
		for _, raw := range args.urls {
			u, err := url.Parse(raw)
			if err != nil || u.Path == "" {
				continue
			}
			subject := u.Path
			var loc string
			if r.MatchType == "regex" && r.re != nil {
				loc = r.re.FindString(subject)
			} else if strings.Contains(strings.ToLower(subject), strings.ToLower(r.Pattern)) {
				loc = r.Pattern
			}
			if loc == "" {
				continue
			}
			// The rule needs a separator after the verb. Keep the verb itself in
			// the message, without the separator it matched.
			loc = strings.TrimRight(loc, `/\?#"'`+" \t\n")
			if loc == "" {
				loc = r.Pattern
			}
			return loc, true
		}
	}
	return "", false
}
