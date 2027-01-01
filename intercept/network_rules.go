package intercept

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/text/unicode/norm"
	"mvdan.cc/sh/v3/syntax"
)

// unwrapSimpleCommand resolves the first reading of a shell command line
// through the shared wrapper unwrapper, which knows the option tables of env,
// timeout, sudo, nice, stdbuf and the other command wrappers used to launch an
// HTTP client.
func unwrapSimpleCommand(words []callWord) (string, []callWord) {
	cmd, _, _ := unwrapWrapperWords(queuedReading{words: words})
	return cmd.prog, cmd.rest
}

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

// networkRuleKindFor reports whether r is one of the seeded HTTP deny rules
// whose subject is the declared network arguments. Identity needs both the
// built-in name and the exact seed pattern: a user rule, an allow rule or an
// operator-edited built-in row keeps its ordinary regex/string semantics.
func networkRuleKindFor(r compiledRule) networkRuleKind {
	if r.MatchTarget != "tool_input" || r.MatchType == "argv" || r.Action != "deny" {
		return networkRuleNone
	}
	switch db.BuiltinHTTPRuleKind(r.Name, r.Pattern) {
	case "delete":
		return networkRuleDeleteMethod
	case "endpoint":
		return networkRuleEndpointPath
	}
	return networkRuleNone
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
		if m.toolName == "Bash" {
			// Bash expands braces before it executes a command (c{url,} -X
			// DELETE ...). Read those expanded argv views too, so a client
			// formed by expansion still declares its own method and URL.
			cmds, _ := m.shellASTs()
			for _, sc := range cmds {
				if sc.file == nil {
					continue
				}
				methods, urls := braceExpandedShellNetworkArguments(sc.file)
				for _, method := range methods {
					if !slices.Contains(m.net.methods, method) {
						m.net.methods = append(m.net.methods, method)
					}
				}
				for _, u := range urls {
					if !slices.Contains(m.net.urls, u) {
						m.net.urls = append(m.net.urls, u)
					}
				}
			}
		}
	}
	return &m.net
}

// braceExpandedShellNetworkArguments reads the declared network arguments of
// brace-expanded commands in f. Only words with braces are rendered quote-free
// and single-quoted as separate argv words; all other words keep their original
// syntax, so a quoted header value such as -H 'X-Note: -X DELETE' stays one
// argument and never turns into a method flag.
func braceExpandedShellNetworkArguments(f *syntax.File) ([]httpMethodUse, []string) {
	printer := syntax.NewPrinter()
	var methods []httpMethodUse
	var urls []string
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		var parts []string
		anyBrace := false
		for _, w := range call.Args {
			expanded, hadBrace := expandWordQuoteFree(w, printer)
			if !hadBrace {
				var buf strings.Builder
				if printer.Print(&buf, w) == nil {
					parts = append(parts, buf.String())
				}
				continue
			}
			anyBrace = true
			for _, ew := range expanded {
				parts = append(parts, "'"+strings.ReplaceAll(ew, "'", `'\''`)+"'")
			}
		}
		if anyBrace {
			m, u := shellNetworkArguments(strings.Join(parts, " "), 0)
			methods = append(methods, m...)
			urls = append(urls, u...)
		}
		return true
	})
	return methods, urls
}

// collectNetworkArguments extracts the URLs and HTTP methods a call declares.
// Only arguments of an actual HTTP client call are read: a URL echoed by
// echo, printed in a script string or written into a file is data. Script
// interpreters are read for their real client calls, never for a verb that
// merely appears in a payload string.
func collectNetworkArguments(toolName string, input []byte) networkArguments {
	inner, innerInput, ok := UnwrapExtraTool(toolName, input)
	if ok {
		toolName, input = inner, innerInput
	}
	var out networkArguments
	if toolName == "Write" || toolName == "Edit" || toolName == "MultiEdit" {
		return out
	}
	switch toolName {
	case "py_exec":
		code := declaredFields(input).Code
		if code == "" {
			return out
		}
		// py_exec runs Python code, so its client calls and the shell commands
		// it spawns are real network arguments, not payload text. Read the
		// same line/NFKC/http.delete views the built-in rules use on main.
		code = pyExecComment.ReplaceAllString(pyExecLineEnds.Replace(code), "$0 #")
		code = strings.ReplaceAll(code, "\\\n", " ")
		for _, view := range []string{code, norm.NFKC.String(code)} {
			view = pyExecDelete.ReplaceAllString(view, "${1}session.delete")
			out.methods = append(out.methods, scriptHTTPMethods(view)...)
			for _, u := range scriptHTTPURLs(view) {
				if !slices.Contains(out.urls, u) {
					out.urls = append(out.urls, u)
				}
			}
			for _, cmd := range pythonEmbeddedShellCommands(view) {
				m, u := shellNetworkArguments(cmd, 1)
				out.methods = append(out.methods, m...)
				for _, url := range u {
					if !slices.Contains(out.urls, url) {
						out.urls = append(out.urls, url)
					}
				}
			}
		}
		out.methods = uniqueMethods(out.methods)
		return out
	case "WebFetch":
		u := strings.TrimSpace(declaredFields(input).URL)
		if u != "" {
			out.urls = append(out.urls, u)
		}
		var in struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(input, &in) == nil && strings.TrimSpace(in.Method) != "" {
			out.methods = []httpMethodUse{{method: strings.ToUpper(strings.TrimSpace(in.Method)), family: "js"}}
		}
	case "Bash", "shell_open", "Monitor", "shell_send":
		cmd, ok := extractShellCommandText(toolName, input, "")
		if !ok {
			return out
		}
		methods, urls := shellNetworkArguments(cmd, 0)
		out.methods = uniqueMethods(methods)
		out.urls = urls
	default:
		// The custom-tool test endpoint runs a rendered command, script or
		// request under the tool's own name. Read the same execution fields
		// there so a built-in HTTP rule still guards what the endpoint runs.
		f := declaredFields(input)
		switch {
		case f.Command != "":
			methods, urls := shellNetworkArguments(f.Command, 0)
			out.methods = uniqueMethods(methods)
			out.urls = urls
		case f.Code != "":
			out.methods = uniqueMethods(scriptHTTPMethods(f.Code))
			out.urls = scriptHTTPURLs(f.Code)
		case f.URL != "":
			out.urls = append(out.urls, f.URL)
			if strings.TrimSpace(f.Method) != "" {
				out.methods = []httpMethodUse{{method: strings.ToUpper(strings.TrimSpace(f.Method)), family: "js"}}
			}
		}
	}
	return out
}

// namespaceHosts are schema/namespace URIs. They name a vocabulary, not a
// destination, so an XML namespace attribute in request data must not become
// a target. A host name alone is not enough to skip: an explicit request to
// the same host is still a destination and is checked by the target gate.
var namespaceHosts = map[string]bool{
	"www.w3.org": true, "xml.apache.org": true, "purl.org": true,
	"schemas.android.com": true, "schemas.microsoft.com": true,
	"www.opengroup.org": true, "oasis-open.org": true, "whatwg.org": true,
}

// httpMethodFlagRe is only the fail-closed fallback for a payload nested past
// the parser bound. Normal method parsing reads argv positions instead.
var httpMethodFlagRe = regexp.MustCompile(`(?i)(?:^|\s)(?:(?-i:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X)|--request|--method)\s*=*\s*\\?["']?(POST|PUT|PATCH|DELETE|GET|HEAD|OPTIONS)\b`)

// maxShellHTTPNesting bounds recursive shell/eval parsing. Practical nesting
// is far below it; at the bound the raw text is read fail-closed instead.
const maxShellHTTPNesting = 32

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

// shellNetworkArguments reads the HTTP methods and URLs a shell command
// declares. Only a real HTTP client's own arguments are read; wrapper
// payloads (sh -c, eval, ssh, adb shell) and scripts a shell reads from its
// stdin (pipe, here-string, here-document, process substitution) are followed,
// and script payloads are inspected for their own client calls.
func shellNetworkArguments(cmd string, depth int) ([]httpMethodUse, []string) {
	return shellNetworkArgumentsWithStdin(cmd, depth, nil)
}

// shellStdinScript returns the script feed a shell invocation reads when it has
// no -c payload: its stdin for -s or no script operand, or a "/dev/stdin" /
// process-substitution operand. A script file operand returns readsStdin=false
// (files are not read, matching the argv matcher). An opaque operand or option
// that could name stdin reports uncertain=true.
func shellStdinScript(args []callWord, stdin *argvFeed) (feed *argvFeed, readsStdin bool, uncertain bool) {
	hasS := false
	i := 0
	for i < len(args) {
		w := args[i]
		if !w.Literal {
			// A process substitution operand is a fixed script feed even though
			// it is not a literal word. Any other opaque word may be an option or
			// a script operand, so it is uncertain.
			if feed := scriptFeed(w, stdin); feed != nil {
				return feed, true, false
			}
			return nil, false, true
		}
		tok := w.Value
		if tok == "--" || tok == "-" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if flagName, _, ok := strings.Cut(name, "="); ok {
				if flagName == "command" {
					return nil, false, false
				}
				if shellLongArg[flagName] {
					i++
					continue
				}
				return nil, false, true
			}
			switch {
			case name == "command":
				return nil, false, false
			case shellLongNoArg[name]:
				i++
				continue
			case shellLongArg[name]:
				if i+1 >= len(args) {
					return nil, false, true
				}
				i += 2
				continue
			}
			return nil, false, true
		}
		flags := tok[1:]
		if flags == "" {
			i++
			continue
		}
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			c := flags[j]
			switch {
			case c == 'c' && tok[0] == '-':
				return nil, false, false
			case c == 's' && tok[0] == '-':
				hasS = true
			case c == 'o' || c == 'O':
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return nil, false, true
					}
					consumedNext = true
				}
			case strings.IndexByte(shellShortNoArg, c) >= 0:
				continue
			default:
				return nil, false, true
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	if hasS || i >= len(args) {
		return stdin, true, false
	}
	feed = scriptFeed(args[i], stdin)
	if feed != nil {
		return feed, true, false
	}
	if !args[i].Literal {
		return nil, false, true
	}
	return nil, false, false
}

func shellNetworkArgumentsWithStdin(cmd string, depth int, outer *argvFeed) ([]httpMethodUse, []string) {
	if strings.TrimSpace(cmd) == "" {
		return nil, nil
	}
	if depth > maxShellHTTPNesting {
		return fallbackShellNetworkArguments(cmd)
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		// Bash can run complete commands before it reports a later syntax
		// error. Read the raw text fail-closed instead of returning no action.
		return fallbackShellNetworkArguments(cmd)
	}
	var methods []httpMethodUse
	var urls []string
	piped := map[*syntax.Stmt]*argvFeed{}
	inherited := map[*syntax.Stmt]*argvFeed{}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				piped[n.Y] = producerFeed(n.X)
			}
			return true
		case *syntax.Stmt:
			stdin, own := redirectFeed(n.Redirs)
			if !own {
				stdin, own = piped[n]
			}
			if !own {
				if feed, ok := inherited[n]; ok {
					stdin = feed
				} else {
					stdin = outer
				}
			}
			call, isCall := n.Cmd.(*syntax.CallExpr)
			if !isCall || len(call.Args) == 0 {
				if own && n.Cmd != nil {
					// Statements of a block, subshell or loop read its stdin.
					syntax.Walk(n.Cmd, func(m syntax.Node) bool {
						if _, isWord := m.(*syntax.Word); isWord {
							return false
						}
						if s, ok := m.(*syntax.Stmt); ok {
							inherited[s] = stdin
						}
						return true
					})
				}
				return true
			}
			words := make([]callWord, len(call.Args))
			for i, a := range call.Args {
				words[i] = callWordOf(a)
				words[i].word = a
			}
			prog, rest := unwrapSimpleCommand(words)
			if payload, ok := extractShellDashCPayload(prog, rest); ok {
				m, u := shellNetworkArgumentsWithStdin(payload, depth+1, stdin)
				methods = append(methods, m...)
				urls = append(urls, u...)
				return true
			}
			if payload, ok := extractEvalPayload(prog, rest); ok {
				m, u := shellNetworkArgumentsWithStdin(payload, depth+1, stdin)
				methods = append(methods, m...)
				urls = append(urls, u...)
				return true
			}
			p := normalizeProgram(prog)
			if remote := remoteCommandWords(p, rest); len(remote) > 0 {
				m, u := shellNetworkArguments(joinRemoteWords(remote), depth+1)
				methods = append(methods, m...)
				urls = append(urls, u...)
				return true
			}
			if httpClientProgs[p] {
				m, u := httpClientNetworkArguments(p, rest)
				methods = append(methods, m...)
				urls = append(urls, u...)
				return true
			}
			if isShellWrapper(p) {
				script, readsStdin, uncertain := shellStdinScript(rest, stdin)
				switch {
				case readsStdin && script != nil && script.literal:
					m, u := shellNetworkArgumentsWithStdin(script.text, depth+1, nil)
					methods = append(methods, m...)
					urls = append(urls, u...)
				case (readsStdin && script != nil) || (uncertain && stdin != nil):
					// An opaque script source is not known at match time: read the
					// raw text fail-closed like the parse-error path.
					m, u := fallbackShellNetworkArguments(cmd)
					methods = append(methods, m...)
					urls = append(urls, u...)
				}
				return true
			}
			if isScriptInterpreter(p) {
				for _, payload := range extractScriptPayloads(p, rest, n) {
					methods = append(methods, scriptHTTPMethods(payload)...)
					urls = append(urls, scriptHTTPURLs(payload)...)
				}
			}
			return true
		}
		return true
	})
	return methods, urls
}

// fallbackShellNetworkArguments is the fail-closed reading once nesting passes
// the parser bound: a raw DELETE flag marks an unresolved DELETE observation
// that matches every client family, and only direct HTTP client arguments
// supply URLs. Echoed text is not a confirmed destination.
func fallbackShellNetworkArguments(cmd string) ([]httpMethodUse, []string) {
	// Bash can run complete commands before a later syntax error. Read the
	// longest prefix that parses as the executable part.
	cmd = longestExecutableShellPrefix(cmd)
	// The parser bound may leave a chain of eval/shell -c wrappers. Peel them
	// iteratively with a separate budget so a destination after the wrappers
	// is still read, without recursion back into the bounded walk.
	for i := 0; i < 4096 && strings.TrimSpace(cmd) != ""; i++ {
		f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
		if err != nil || len(f.Stmts) != 1 {
			break
		}
		call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			break
		}
		words := make([]callWord, len(call.Args))
		for j, a := range call.Args {
			words[j] = callWordOf(a)
			words[j].word = a
		}
		prog, rest := unwrapSimpleCommand(words)
		if payload, ok := extractShellDashCPayload(prog, rest); ok {
			cmd = payload
			continue
		}
		if payload, ok := extractEvalPayload(prog, rest); ok {
			cmd = payload
			continue
		}
		if remote := remoteCommandWords(normalizeProgram(prog), rest); len(remote) > 0 {
			cmd = joinRemoteWords(remote)
			continue
		}
		break
	}
	var methods []httpMethodUse
	for _, m := range httpMethodFlagRe.FindAllStringSubmatch(cmd, -1) {
		if method := strings.ToUpper(strings.TrimSpace(m[1])); method != "" {
			methods = append(methods, httpMethodUse{method: method, family: "any"})
		}
	}
	methods = append(methods, scriptHTTPMethods(cmd)...)
	return methods, directShellHTTPURLs(cmd)
}

// directShellHTTPURLs reads URLs from HTTP client calls in one command level,
// without following eval/shell wrappers again. It is the fallback's way to keep
// a confirmed client argument without turning echoed text into a destination.
func directShellHTTPURLs(cmd string) []string {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil
	}
	var urls []string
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
		p := normalizeProgram(prog)
		if remote := remoteCommandWords(p, rest); len(remote) > 0 {
			urls = append(urls, directShellHTTPURLs(joinRemoteWords(remote))...)
			return true
		}
		if httpClientProgs[p] {
			_, u := httpClientNetworkArguments(p, rest)
			urls = append(urls, u...)
		} else if isScriptInterpreter(p) {
			for _, payload := range extractScriptPayloads(p, rest, stmt) {
				urls = append(urls, scriptHTTPURLs(payload)...)
			}
		}
		return true
	})
	return urls
}

// longestExecutableShellPrefix returns the longest newline-delimited prefix of
// cmd that parses. Bash executes earlier complete commands before reporting a
// later syntax error, so that prefix is what rules must still inspect.
func longestExecutableShellPrefix(cmd string) string {
	if _, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), ""); err == nil {
		return cmd
	}
	best := ""
	var b strings.Builder
	for _, part := range strings.SplitAfter(cmd, "\n") {
		b.WriteString(part)
		if strings.TrimSpace(b.String()) == "" {
			continue
		}
		if _, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(b.String()), ""); err == nil {
			best = b.String()
		}
	}
	return best
}

// normalizeProgram lowercases a program basename and drops a Windows .exe
// suffix, so curl.exe and python.exe follow the same client classification.
func normalizeProgram(prog string) string {
	p := strings.ToLower(strings.TrimSpace(prog))
	return strings.TrimSuffix(p, ".exe")
}

// remoteCommandWords returns the command a recognized remote wrapper runs:
// ssh's command tail or adb's shell/exec-out arguments.
func remoteCommandWords(prog string, rest []callWord) []callWord {
	switch prog {
	case "ssh":
		return sshRemoteCommandWords(rest)
	case "adb":
		if isShell, remote := adbShellRemoteWords(rest); isShell {
			return remote
		}
	}
	return nil
}

// sshRemoteCommandWords skips ssh's own options and destination and returns
// the remote command words. The destination is the first non-option word;
// the rest is the command ssh sends to the remote shell.
func sshRemoteCommandWords(args []callWord) []callWord {
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return nil
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		switch tok {
		case "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l",
			"-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w":
			i += 2
		default:
			i++
		}
	}
	if i >= len(args) || !args[i].Literal {
		return nil
	}
	i++ // destination (host or user@host)
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

// httpClientNetworkArguments reads one HTTP client command's method flags and
// URL operands. Method options are read at argv positions, so option values
// such as a header containing "-X DELETE" are never mistaken for a request.
func httpClientNetworkArguments(prog string, rest []callWord) ([]httpMethodUse, []string) {
	p := normalizeProgram(prog)
	if httpieClientProgs[p] {
		return httpieNetworkArguments(rest)
	}
	switch p {
	case "curl":
		return curlWgetNetworkArguments(p, rest, curlOptions)
	case "wget":
		return curlWgetNetworkArguments(p, rest, wgetOptions)
	}
	return nil, nil
}

// httpieNetworkArguments reads the method and URL positions of an HTTPie call.
// Long options that consume the following word are skipped through the shared
// httpieLongValueOptions table.
func httpieNetworkArguments(rest []callWord) ([]httpMethodUse, []string) {
	var method string
	var urls []string
	skipNext := false
	for _, w := range rest {
		if skipNext {
			skipNext = false
			continue
		}
		if !w.Literal {
			continue
		}
		tok := w.Value
		if strings.HasPrefix(tok, "--") {
			name, _, hasValue := strings.Cut(tok[2:], "=")
			if httpieLongValueOptions[strings.ToLower(name)] && !hasValue {
				skipNext = true
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			switch tok {
			case "-o", "-a", "-A", "-s", "-p":
				skipNext = true
			}
			continue
		}
		if method == "" && isHTTPMethodToken(tok) {
			method = strings.ToUpper(tok)
			continue
		}
		if looksLikeHTTPURL(tok) {
			urls = append(urls, tok)
		}
	}
	if method == "" {
		return nil, urls
	}
	// HTTPie is its own client family. The seeded curl/wget rule stays limited
	// to curl and wget, so an operator can choose HTTPie policy separately.
	return []httpMethodUse{{method: method, family: "httpie"}}, urls
}

// curlWgetNetworkArguments scans curl/wget argv positions. For curl the last
// method in each transfer wins (curl stores the last -X value), and --next (or
// -:) starts a new transfer so a method set before it still reaches its own
// URL.
func curlWgetNetworkArguments(prog string, rest []callWord, opts commandOptionSet) ([]httpMethodUse, []string) {
	var methods []httpMethodUse
	var urls []string
	currentMethod := ""
	flush := func() {
		if currentMethod != "" {
			methods = append(methods, httpMethodUse{method: currentMethod, family: "curl"})
			currentMethod = ""
		}
	}
	optionsDone := false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.Literal {
			// A fixed scheme/host/path with only a query or fragment expansion
			// is still a real URL operand. Render the literal parts so the path
			// rule can see the destination before the expansion.
			if w.word != nil {
				rendered := strings.Trim(renderWordShallow(w.word), "\"'")
				if looksLikeHTTPURL(rendered) {
					urls = append(urls, rendered)
				}
			}
			continue
		}
		tok := w.Value
		if optionsDone {
			if looksLikeHTTPURL(tok) {
				urls = append(urls, tok)
			}
			continue
		}
		if tok == "--" {
			optionsDone = true
			continue
		}
		if tok == "-" || !strings.HasPrefix(tok, "-") {
			if looksLikeHTTPURL(tok) {
				urls = append(urls, tok)
			}
			continue
		}
		if strings.HasPrefix(tok, "--") {
			name, val, hasValue := strings.Cut(tok[2:], "=")
			name = strings.ToLower(name)
			switch {
			case prog == "curl" && name == "next":
				flush()
			case prog == "curl" && name == "request",
				name == "method":
				if hasValue {
					currentMethod = strings.ToUpper(strings.TrimSpace(val))
				} else if i+1 < len(rest) && rest[i+1].Literal {
					i++
					currentMethod = strings.ToUpper(strings.TrimSpace(rest[i].Value))
				}
			case name == "url":
				if hasValue {
					if looksLikeHTTPURL(val) {
						urls = append(urls, val)
					}
				} else if i+1 < len(rest) && rest[i+1].Literal {
					i++
					if looksLikeHTTPURL(rest[i].Value) {
						urls = append(urls, rest[i].Value)
					}
				}
			case opts.longData[name]:
				if !hasValue && i+1 < len(rest) {
					i++
				}
			case opts.longArgs[name]:
				if !hasValue && i+1 < len(rest) {
					i++
				}
			}
			continue
		}
		cluster := tok[1:]
		for j := 0; j < len(cluster); j++ {
			c := cluster[j]
			attached := cluster[j+1:]
			hasAttached := j+1 < len(cluster)
			switch {
			case prog == "curl" && c == ':':
				flush()
			case prog == "curl" && c == 'X':
				val := attached
				if !hasAttached && i+1 < len(rest) && rest[i+1].Literal {
					i++
					val = rest[i].Value
				}
				currentMethod = strings.ToUpper(strings.TrimSpace(val))
				j = len(cluster)
			case opts.shortData[c]:
				if !hasAttached && i+1 < len(rest) {
					i++
				}
				j = len(cluster)
			case opts.shortArgs[c]:
				if !hasAttached && i+1 < len(rest) {
					i++
				}
				j = len(cluster)
			}
		}
	}
	flush()
	return methods, urls
}

// looksLikeHTTPURL reports whether a word names an HTTP request target. A
// bare file operand is not treated as a URL.
func looksLikeHTTPURL(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	if strings.Contains(s, "://") || strings.HasPrefix(s, "//") {
		return true
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	if strings.Contains(s, "/") {
		host := s[:strings.IndexByte(s, '/')]
		return strings.Contains(host, ".") || strings.EqualFold(host, "localhost")
	}
	return false
}

func isHTTPMethodToken(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}

func scriptHTTPMethods(payload string) []httpMethodUse {
	toks := tokenizeScript(payload)
	var out []httpMethodUse
	for _, call := range scriptCalls(toks) {
		name := strings.ToLower(call.name)
		last := lastNamePart(name)
		switch {
		case isPythonDeleteCall(name):
			out = append(out, httpMethodUse{method: "DELETE", family: "python"})
		case last == "request":
			if firstArgIsDeleteString(call.args) {
				out = append(out, httpMethodUse{method: "DELETE", family: "python"})
			}
			if argsHaveMethodDelete(call.args) {
				out = append(out, httpMethodUse{method: "DELETE", family: "js"})
			}
		case last == "delete" && (name == "axios.delete" || strings.HasSuffix(name, ".axios.delete")):
			out = append(out, httpMethodUse{method: "DELETE", family: "js"})
		case last == "fetch":
			if argsHaveMethodDelete(call.args) {
				out = append(out, httpMethodUse{method: "DELETE", family: "js"})
			}
		case name == "got" || strings.HasPrefix(name, "got.") ||
			strings.HasPrefix(name, "superagent.") ||
			strings.HasPrefix(name, "http.") || strings.HasPrefix(name, "https."):
			if argsHaveMethodDelete(call.args) {
				out = append(out, httpMethodUse{method: "DELETE", family: "js"})
			}
		case name == "axios":
			if argsHaveMethodDelete(call.args) {
				out = append(out, httpMethodUse{method: "DELETE", family: "js"})
			}
		}
	}
	return out
}

// scriptHTTPURLs returns URL arguments of script HTTP client calls. A URL in
// a print string, comment or request body stays data and is not returned. The
// destination-bearing argument depends on the client and call form: axios.post
// takes the URL first and its body second, while axios({url: ...}) takes the
// URL from the config object.
func scriptHTTPURLs(payload string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !looksLikeHTTPURL(s) || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	addPropertyURL := func(arg []scriptToken) {
		for _, key := range []string{"url", "uri", "endpoint"} {
			if v, ok := propertyValue(arg, key); ok {
				if s, ok := singleString(v); ok {
					add(s)
				}
			}
		}
	}
	addPositionalURL := func(args [][]scriptToken, start int) {
		if start < len(args) {
			if s, ok := singleString(args[start]); ok {
				add(s)
			}
		}
	}
	// addKeywordURL reads url="..." (Python keyword form), not a bare dict.
	addKeywordURL := func(arg []scriptToken) {
		if len(arg) < 3 || arg[0].kind != scriptIdent || arg[1].text != "=" {
			return
		}
		for _, key := range []string{"url", "uri", "endpoint"} {
			if strings.EqualFold(arg[0].text, key) {
				if s, ok := singleString(arg[2:]); ok {
					add(s)
				}
			}
		}
	}
	for _, call := range scriptCalls(tokenizeScript(payload)) {
		name := strings.ToLower(call.name)
		if !isScriptHTTPCall(name) {
			continue
		}
		last := lastNamePart(name)
		switch {
		case name == "axios":
			if len(call.args) > 0 {
				addPropertyURL(call.args[0])
			}
			addPositionalURL(call.args, 0)
		case strings.HasPrefix(name, "axios."):
			addPositionalURL(call.args, 0)
		case last == "fetch":
			addPositionalURL(call.args, 0)
		case last == "request":
			for _, arg := range call.args {
				addPropertyURL(arg)
			}
			start := 0
			if len(call.args) > 0 {
				if s, ok := singleString(call.args[0]); ok && isHTTPMethodToken(s) {
					start = 1
				}
			}
			addPositionalURL(call.args, start)
		default:
			// Python HTTP clients take url= as a keyword argument, which may
			// follow headers= or other keywords. Only top-level keyword values
			// are read; a nested json/data object stays payload.
			for _, arg := range call.args {
				addKeywordURL(arg)
			}
			addPositionalURL(call.args, 0)
		}
	}
	return out
}

func isPythonDeleteCall(name string) bool {
	parts := strings.Split(strings.ToLower(name), ".")
	return len(parts) >= 2 && parts[len(parts)-1] == "delete" && hasPythonClientReceiver(name)
}

// hasPythonClientReceiver matches a Python HTTP client even when it is held
// on an object (self.client.delete, requests.Session().get, ...). The receiver
// must still name a known client or client variable; arbitrary objects do not.
func hasPythonClientReceiver(name string) bool {
	parts := strings.Split(strings.ToLower(name), ".")
	if len(parts) < 2 {
		return false
	}
	switch parts[len(parts)-2] {
	case "requests", "httpx", "aiohttp", "urllib", "session", "client":
		return true
	}
	for _, part := range parts[:len(parts)-1] {
		switch part {
		case "requests", "httpx", "aiohttp":
			return true
		}
	}
	return false
}

func isScriptHTTPCall(name string) bool {
	switch name {
	case "request", "fetch", "axios", "got":
		return true
	}
	switch lastNamePart(name) {
	case "mount", "get_adapter":
		return false
	}
	if hasPythonClientReceiver(name) {
		return true
	}
	prefixes := []string{"urllib.request.", "urllib3.", "http.", "https.", "axios.", "got.", "superagent."}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func lastNamePart(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return name
}

func firstArgIsDeleteString(args [][]scriptToken) bool {
	if len(args) == 0 {
		return false
	}
	s, ok := singleString(args[0])
	return ok && strings.EqualFold(strings.TrimSpace(s), "DELETE")
}

func argsHaveMethodDelete(args [][]scriptToken) bool {
	for _, arg := range args {
		if v, ok := propertyValue(arg, "method"); ok {
			if s, ok := singleString(v); ok && strings.EqualFold(strings.TrimSpace(s), "DELETE") {
				return true
			}
		}
	}
	return false
}

func singleString(toks []scriptToken) (string, bool) {
	if len(toks) == 1 && toks[0].kind == scriptString {
		return toks[0].text, true
	}
	return "", false
}

// propertyValue returns the value of a top-level property or keyword argument:
// method="DELETE", method: "DELETE" or {"method": "DELETE"}. Nested objects
// are not read, so a body such as {"body": {"method": "DELETE"}} stays data.
func propertyValue(arg []scriptToken, key string) ([]scriptToken, bool) {
	ts := arg
	if len(ts) >= 2 && ts[0].text == "{" && ts[len(ts)-1].text == "}" {
		ts = ts[1 : len(ts)-1]
	}
	for _, part := range splitTopLevel(ts, ",") {
		if len(part) < 3 {
			continue
		}
		if part[0].kind != scriptIdent && part[0].kind != scriptString {
			continue
		}
		if !strings.EqualFold(part[0].text, key) {
			continue
		}
		if part[1].text != "=" && part[1].text != ":" {
			continue
		}
		return part[2:], true
	}
	return nil, false
}

func splitTopLevel(ts []scriptToken, sep string) [][]scriptToken {
	var out [][]scriptToken
	var cur []scriptToken
	depth := 0
	for _, t := range ts {
		if t.kind == scriptPunct {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			}
			if t.text == sep && depth == 0 {
				out = append(out, cur)
				cur = nil
				continue
			}
		}
		cur = append(cur, t)
	}
	out = append(out, cur)
	return out
}

type scriptTokenKind int

const (
	scriptIdent scriptTokenKind = iota
	scriptString
	scriptPunct
)

type scriptToken struct {
	kind scriptTokenKind
	text string
}

type scriptCall struct {
	name string
	args [][]scriptToken
}

// tokenizeScript splits a JavaScript/Python-style payload into identifiers,
// string values and punctuation, dropping comments. Detection therefore sees
// executable calls and not call spellings inside strings or comments.
func tokenizeScript(src string) []scriptToken {
	var toks []scriptToken
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < len(src) {
				i += 2
			}
		case c == '\'' || c == '"' || c == '`':
			quote := c
			i++
			triple := false
			if (c == '\'' || c == '"') && i+1 < len(src) && src[i] == quote && src[i+1] == quote {
				triple = true
				i += 2
			}
			var b strings.Builder
			closed := false
			for i < len(src) {
				if triple {
					if i+2 < len(src) && src[i] == quote && src[i+1] == quote && src[i+2] == quote {
						i += 3
						closed = true
						break
					}
				} else if src[i] == quote {
					i++
					closed = true
					break
				}
				if src[i] == '\\' && i+1 < len(src) {
					next := src[i+1]
					switch next {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					default:
						b.WriteByte(next)
					}
					i += 2
					continue
				}
				b.WriteByte(src[i])
				i++
			}
			if closed {
				toks = append(toks, scriptToken{kind: scriptString, text: b.String()})
			}
		case isScriptIdentStart(c):
			start := i
			for i < len(src) && isScriptIdentPart(src[i]) {
				i++
			}
			toks = append(toks, scriptToken{kind: scriptIdent, text: src[start:i]})
		default:
			toks = append(toks, scriptToken{kind: scriptPunct, text: string(c)})
			i++
		}
	}
	return toks
}

func isScriptIdentStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$'
}

func isScriptIdentPart(c byte) bool {
	return isScriptIdentStart(c) || c >= '0' && c <= '9'
}

// scriptCalleeName builds a dotted call name and walks back through both
// identifier receivers and call-result receivers such as
// requests.Session().get or httpx.Client().delete. Strings and comments are
// separate tokens, so only executable identifiers contribute.
func scriptCalleeName(toks []scriptToken, callIdx int) string {
	parts := []string{toks[callIdx].text}
	j := callIdx - 1
	for j >= 1 && toks[j].text == "." {
		k := j - 1
		if toks[k].kind == scriptIdent {
			parts = append([]string{toks[k].text}, parts...)
			j = k - 1
			continue
		}
		if toks[k].text == ")" {
			open := matchingOpenParen(toks, k)
			if open > 0 && toks[open-1].kind == scriptIdent {
				parts = append([]string{toks[open-1].text}, parts...)
				j = open - 2
				continue
			}
		}
		break
	}
	return strings.Join(parts, ".")
}

func matchingOpenParen(toks []scriptToken, closeIdx int) int {
	depth := 0
	for i := closeIdx; i >= 0; i-- {
		if toks[i].kind != scriptPunct {
			continue
		}
		if toks[i].text == ")" {
			depth++
		}
		if toks[i].text == "(" {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// scriptCalls returns every call expression in the token stream with its
// top-level arguments. Nested calls remain visible because the outer scan
// keeps walking after closing a call.
func scriptCalls(toks []scriptToken) []scriptCall {
	var out []scriptCall
	for i := 0; i < len(toks); i++ {
		if toks[i].kind != scriptIdent || i+1 >= len(toks) || toks[i+1].text != "(" {
			continue
		}
		name := scriptCalleeName(toks, i)
		var args [][]scriptToken
		var cur []scriptToken
		depth := 0
		k := i + 2
		closed := false
		for ; k < len(toks); k++ {
			t := toks[k]
			if t.kind == scriptPunct && t.text == ")" && depth == 0 {
				closed = true
				k++
				break
			}
			if t.kind == scriptPunct {
				switch t.text {
				case "(", "[", "{":
					depth++
				case ")", "]", "}":
					if depth > 0 {
						depth--
					}
				case ",":
					if depth == 0 {
						args = append(args, trimScriptTokens(cur))
						cur = nil
						continue
					}
				}
			}
			cur = append(cur, t)
		}
		if !closed {
			continue
		}
		args = append(args, trimScriptTokens(cur))
		if len(args) > 0 && len(args[len(args)-1]) == 0 {
			args = args[:len(args)-1]
		}
		out = append(out, scriptCall{name: name, args: args})
	}
	return out
}

func trimScriptTokens(ts []scriptToken) []scriptToken {
	for len(ts) > 0 && ts[0].kind == scriptPunct && (ts[0].text == " " || ts[0].text == "\n") {
		ts = ts[1:]
	}
	return ts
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
			if m.method == "DELETE" && (family == "any" || m.family == "any" || m.family == family) {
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

// matchNetworkRule evaluates a seeded HTTP rule on the declared network
// arguments and records the literal that matched for the denial message.
func (m *matchState) matchNetworkRule(kind networkRuleKind, r compiledRule) argvMatch {
	if lit, ok := matchNetworkRule(kind, r, m); ok {
		m.matchedLit = lit
		return argvMatched
	}
	return argvNoMatch
}

// pythonEmbeddedShellCommands returns string commands passed to os.system,
// os.popen and subprocess call variants in a py_exec script. Those commands
// really run, so their declared HTTP methods and URL paths are network
// arguments even though they sit inside Python string literals.
func pythonEmbeddedShellCommands(code string) []string {
	var out []string
	for _, call := range scriptCalls(tokenizeScript(code)) {
		name := strings.ToLower(call.name)
		switch lastNamePart(name) {
		case "system", "popen", "run", "call", "check_call", "check_output":
		default:
			continue
		}
		if !strings.HasPrefix(name, "os.") && !strings.HasPrefix(name, "subprocess.") &&
			!strings.HasSuffix(name, ".os.system") && !strings.HasSuffix(name, ".subprocess.run") {
			continue
		}
		for _, arg := range call.args {
			if s, ok := singleString(arg); ok && strings.TrimSpace(s) != "" && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}
