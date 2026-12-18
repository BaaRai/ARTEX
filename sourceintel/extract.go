package sourceintel

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"target":       true,
	".next":        true,
	".nuxt":        true,
	".idea":        true,
	".vscode":      true,
}

func languageForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx", ".mts", ".cts":
		return "typescript"
	case ".java":
		return "java"
	case ".php":
		return "php"
	default:
		return ""
	}
}

func isWithinRoot(realRoot, target string) bool {
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// ExtractDir walks root offline with strict caps and symlink escape rejection
// to produce a deterministic artex.source_surface.v1 document.
func ExtractDir(root string, opts ExtractOptions) (*Surface, error) {
	opts = opts.withDefaults()
	root = strings.TrimSpace(root)
	if root == "" {
		return nil, errors.New("root directory is required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve root symlinks: %w", err)
	}
	st, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("stat root: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("root path %q is not a directory", root)
	}

	repoName := strings.TrimSpace(opts.RepoName)
	if repoName == "" {
		repoName = filepath.Base(realRoot)
	}
	rootHint := strings.TrimSpace(opts.RootHint)
	if rootHint == "" {
		rootHint = repoName
	}

	surf := &Surface{
		Schema:   SchemaVersion,
		RepoName: repoName,
		RootHint: rootHint,
	}
	langSet := map[string]bool{}
	visitedDirs := map[string]bool{realRoot: true}

	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			surf.Stats.FilesSkipped++
			return nil
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, ent := range entries {
			if surf.Stats.FilesTruncated {
				return nil
			}
			name := ent.Name()
			fullPath := filepath.Join(dir, name)
			linfo, err := os.Lstat(fullPath)
			if err != nil {
				surf.Stats.FilesSkipped++
				continue
			}

			targetPath := fullPath
			targetInfo := linfo
			if linfo.Mode()&os.ModeSymlink != 0 {
				resolved, err := filepath.EvalSymlinks(fullPath)
				if err != nil || !isWithinRoot(realRoot, resolved) {
					surf.Stats.SymlinksRejected++
					surf.Stats.FilesSkipped++
					continue
				}
				rinfo, err := os.Stat(resolved)
				if err != nil {
					surf.Stats.SymlinksRejected++
					surf.Stats.FilesSkipped++
					continue
				}
				targetPath = resolved
				targetInfo = rinfo
			}

			if targetInfo.IsDir() {
				if skippedDirs[name] {
					continue
				}
				if visitedDirs[targetPath] {
					continue
				}
				visitedDirs[targetPath] = true
				if err := walk(fullPath); err != nil {
					return err
				}
				continue
			}

			if !targetInfo.Mode().IsRegular() {
				surf.Stats.FilesSkipped++
				continue
			}

			lang := languageForExt(filepath.Ext(name))
			if lang == "" {
				continue
			}

			if surf.Stats.FilesScanned >= opts.MaxFiles {
				surf.Stats.FilesTruncated = true
				return nil
			}
			if targetInfo.Size() > opts.MaxFileBytes {
				surf.Stats.FilesSkipped++
				continue
			}

			data, ok := readBoundedFile(targetPath, opts.MaxFileBytes)
			if !ok {
				surf.Stats.FilesSkipped++
				continue
			}
			surf.Stats.FilesScanned++
			langSet[lang] = true

			relPath, err := filepath.Rel(realRoot, fullPath)
			if err != nil {
				relPath = name
			}
			relPath = normalizeRelFile(relPath)

			fileRoutes, fileSinks := scanSourceFile(lang, relPath, string(data), opts.MaxSnippetRunes)
			surf.Routes = append(surf.Routes, fileRoutes...)
			surf.Sinks = append(surf.Sinks, fileSinks...)
		}
		return nil
	}

	if err := walk(realRoot); err != nil {
		return nil, err
	}

	for lang := range langSet {
		surf.Languages = append(surf.Languages, lang)
	}
	surf.Normalize(opts.MaxRoutes, opts.MaxSinks, opts.MaxSnippetRunes)
	return surf, nil
}

func readBoundedFile(p string, maxBytes int64) ([]byte, bool) {
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	probe := data
	if len(probe) > 512 {
		probe = probe[:512]
	}
	if bytes.IndexByte(probe, 0) >= 0 {
		return nil, false
	}
	return data, true
}

// Language route patterns.
var (
	// Go: http.HandleFunc, mux.HandleFunc, Handle, gin/echo/chi router methods.
	// Require a leading "/" (or Go 1.22 "METHOD /path") to avoid false positives on Header.Get("...") or Query().Get("...").
	reGoHandle     = regexp.MustCompile(`\b(?:HandleFunc|Handle)\s*\(\s*["'` + "`" + `]((?:(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+)?/[^"'` + "`" + `]*)["'` + "`" + `]\s*,\s*([^,)]+)`)
	reGoRouterVerb = regexp.MustCompile(`\.\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Get|Post|Put|Delete|Patch|Any)\s*\(\s*["'` + "`" + `](/[^"'` + "`" + `]*)["'` + "`" + `](?:\s*,\s*([^)]+))?`)
	reGoMethodPath = regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/\S*)$`)

	// Python: Flask/FastAPI decorators and Django path/re_path.
	rePyRouteDec  = regexp.MustCompile(`@\s*[A-Za-z_][A-Za-z0-9_.]*\.route\s*\(\s*["']([^"']+)["']([^)]*)\)`)
	rePyVerbDec   = regexp.MustCompile(`@\s*[A-Za-z_][A-Za-z0-9_.]*\.(get|post|put|delete|patch|options|head)\s*\(\s*["']([^"']+)["']`)
	rePyMethods   = regexp.MustCompile(`methods\s*=\s*[\[(]([^\]\)]+)[\])]`)
	rePyDef       = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	rePyDjangoURL = regexp.MustCompile(`\b(?:re_path|path)\s*\(\s*r?["']([^"']*)["']\s*,\s*([A-Za-z0-9_.]+)`)

	// JS/TS: Express/Fastify/Koa/Hono and Next.js App/Pages API handlers.
	// Require a leading "/" to skip app.get("port") / app.get("trust proxy") config lookups.
	reJSRoute       = regexp.MustCompile(`\b(?:app|router|server|fastify|api|v\d+|[a-zA-Z0-9_]*[Rr]outer)\.(get|post|put|delete|patch|all|options|head)\s*\(\s*["'` + "`" + `](/[^"'` + "`" + `]*)["'` + "`" + `]([^;\n]*)`)
	reNextAppExport = regexp.MustCompile(`\bexport\s+(?:async\s+)?(?:function|const|let)\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b`)
	reNextReqMethod = regexp.MustCompile(`req\.method\s*===?\s*["'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["']`)

	// Java: Spring MVC mappings.
	reJavaClassDecl   = regexp.MustCompile(`\bclass\s+[A-Za-z_][A-Za-z0-9_]*`)
	reJavaMapping     = regexp.MustCompile(`@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*(?:\(([^)]*)\))?`)
	reJavaQuotedStr   = regexp.MustCompile(`"([^"]*)"`)
	reJavaReqMethod   = regexp.MustCompile(`RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)`)
	reJavaMethodDecl  = regexp.MustCompile(`\b(?:public|protected|private)\s+[\w<>\[\], ?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	reJavaPathAttrVal = regexp.MustCompile(`(?:path|value)\s*=\s*(?:\{\s*)?"([^"]*)"`)

	// PHP: Laravel / Slim Route::verb.
	rePHPRoute = regexp.MustCompile(`\bRoute::(get|post|put|delete|patch|any|match)\s*\(\s*["']([^"']+)["']([^;\n]*)`)

	// Path parameter extractors.
	reParamBraces   = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)(?:[:?][^}]*)?\}`)
	reParamColon    = regexp.MustCompile(`/:([A-Za-z_][A-Za-z0-9_]*)`)
	reParamAngle    = regexp.MustCompile(`<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>`)
	reParamBrackets = regexp.MustCompile(`\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]|\[([A-Za-z_][A-Za-z0-9_]*)\]`)
	reParamNamedRe  = regexp.MustCompile(`\(\?P<([A-Za-z_][A-Za-z0-9_]*)>`)

	// Auth classification heuristics.
	reAuthProtected = regexp.MustCompile(`(?i)\b(require_?auth|auth_?required|login_?required|jwt_?required|permission_?required|authmiddleware|authenticate|isauthenticated|is_authenticated|isadmin|is_admin|preauthorize|@secured|@rolesallowed|verify_?token|verify_?jwt|getserversession|getsession|get_current_user|current_user|currentuser|securitycontextholder|passport\.authenticate|auth:sanctum|auth:api|middleware\(['"]auth|protect|checkrole|authorize)\b`)
	reAuthPublic    = regexp.MustCompile(`(?i)\b(allow_?anonymous|allowany|permitall|public_?route|no_?auth|skip_?auth)\b`)
	rePublicPath    = regexp.MustCompile(`(?i)^(?:/api(?:/v\d+)?)?/(?:healthz?|readyz?|ping|status|login|signin|register|signup|forgot[-_]?password|reset[-_]?password|public|docs|openapi|swagger)(?:/|$)`)
	reSensitivePath = regexp.MustCompile(`(?i)/(?:admin|auth|login|token|session|role|permission|user|account|profile|order|invoice|payment|billing|transfer|checkout|refund|coupon|credit|internal|settings|secret|key)(?:/|$)`)
	reBizLogicPath  = regexp.MustCompile(`(?i)/(?:order|orders|pay|payment|checkout|transfer|refund|coupon|credit|balance|wallet|cart|subscribe|billing|withdraw)(?:/|$)`)
	reIDORPath      = regexp.MustCompile(`(?i)/(?:user|users|order|orders|account|accounts|invoice|invoices|profile|profiles|doc|docs|document|file|files|item|items|record|records|project|projects|org|tenant|ticket|message)(?:/|$)`)
)

// Sink patterns.
var (
	reSQLKeyword = regexp.MustCompile(`(?i)\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`)
	reSQLDynGo   = regexp.MustCompile(`(?:fmt\.Sprintf\s*\(|\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^)]*(?:\+|fmt\.Sprintf))`)
	reSQLDynPy   = regexp.MustCompile(`(?:\.execute\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\.format|\+))|\.raw\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\.format|\+)))`)
	reSQLDynJS   = regexp.MustCompile(`(?:\.(?:query|execute|raw)\s*\(\s*(?:` + "`" + `[^` + "`" + `]*\$\{|["'][^"']*["']\s*\+))`)
	reSQLDynJava = regexp.MustCompile(`(?:executeQuery|executeUpdate|createStatement|createNativeQuery)\s*\([^)]*(?:\+|String\.format)`)
	reSQLDynPHP  = regexp.MustCompile(`(?:mysqli_query|->query|DB::raw|DB::select)\s*\([^)]*(?:\$[A-Za-z_]|\.)`)

	reRCEGo   = regexp.MustCompile(`\bexec\.Command(?:Context)?\s*\(\s*(?:["'](?:sh|bash|cmd|powershell)["']|[A-Za-z_][A-Za-z0-9_.]*)`)
	reRCEPy   = regexp.MustCompile(`\b(?:os\.system|os\.popen)\s*\(|\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True|\b(?:eval|exec)\s*\(`)
	reRCEJS   = regexp.MustCompile(`\b(?:child_process\.)?(?:exec|execSync)\s*\(|\bnew\s+Function\s*\(|\beval\s*\(`)
	reRCEJava = regexp.MustCompile(`Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(`)
	reRCEPHP  = regexp.MustCompile(`\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\(`)

	reDeserPy   = regexp.MustCompile(`\b(?:pickle\.loads?|marshal\.loads?)\s*\(|\byaml\.load\s*\(`)
	reDeserJava = regexp.MustCompile(`\bObjectInputStream\b|\.readObject\s*\(|\bXMLDecoder\b`)
	reDeserPHP  = regexp.MustCompile(`\bunserialize\s*\(`)
	reDeserJS   = regexp.MustCompile(`\bnode-serialize\b|\bserialize\.unserialize\s*\(`)

	reSSRFGo   = regexp.MustCompile(`\bhttp\.(?:Get|Post|Head|NewRequest(?:WithContext)?)\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_.]*|fmt\.Sprintf|[^"'\x60)]*\+)`)
	reSSRFPy   = regexp.MustCompile(`\b(?:requests|httpx)\.(?:get|post|put|delete|head|request)\s*\(\s*(?:f["']|[A-Za-z_][A-Za-z0-9_.]*|[^"')]*(?:\+|\.format|%))|\burllib\.request\.urlopen\s*\(\s*(?:f["']|[A-Za-z_])`)
	reSSRFJS   = regexp.MustCompile(`\b(?:fetch|axios\.(?:get|post|put|delete|request))\s*\(\s*(?:` + "`" + `[^` + "`" + `]*\$\{|[A-Za-z_][A-Za-z0-9_.]*|[^{"'\x60)]*\+)`)
	reSSRFJava = regexp.MustCompile(`\bnew\s+URL\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*|\bgetForObject\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*`)
	reSSRFPHP  = regexp.MustCompile(`\bfile_get_contents\s*\(\s*\$|\bcurl_setopt\s*\([^)]*CURLOPT_URL\s*,\s*\$`)

	reSSTIPy   = regexp.MustCompile(`\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\bTemplate\s*\(\s*[A-Za-z_]`)
	reSSTIJS   = regexp.MustCompile(`\b(?:ejs|pug)\.render\s*\(|\bhandlebars\.compile\s*\(|\bnunjucks\.renderString\s*\(`)
	reSSTIJava = regexp.MustCompile(`\bVelocity\.evaluate\s*\(`)
	reSSTIPHP  = regexp.MustCompile(`->createTemplate\s*\(`)

	rePathGo   = regexp.MustCompile(`\b(?:os\.(?:ReadFile|Open|WriteFile)|ioutil\.ReadFile)\s*\([^)]*filepath\.Join\s*\(|\bhttp\.ServeFile\s*\(`)
	rePathPy   = regexp.MustCompile(`\b(?:send_file|send_from_directory)\s*\(|\bopen\s*\(\s*os\.path\.join\s*\(`)
	rePathJS   = regexp.MustCompile(`\b(?:fs\.(?:readFile|readFileSync|createReadStream|writeFile)|res\.sendFile)\s*\(\s*(?:path\.join|path\.resolve|` + "`" + `[^` + "`" + `]*\$\{|[A-Za-z_][A-Za-z0-9_.]*)`)
	rePathJava = regexp.MustCompile(`\b(?:new\s+File|Paths\.get)\s*\([^)]*\+`)
	rePathPHP  = regexp.MustCompile(`\b(?:file_get_contents|readfile|include|include_once|require|require_once)\s*\(\s*\$`)

	reRedirect = regexp.MustCompile(`\b(?:http\.Redirect|res\.redirect|HttpResponseRedirect)\s*\(|\bredirect\s*\(\s*(?:request\.|req\.|[A-Za-z_][A-Za-z0-9_.]*)|\bheader\s*\(\s*["']Location:\s*["']\s*\.`)
	reXSS      = regexp.MustCompile(`\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|\bdocument\.write\s*\(|\btemplate\.HTML\s*\(|\b(?:Markup|mark_safe)\s*\(`)

	reSecretAssignDetect = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|password|passwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|db[_-]?pass(?:word)?)[a-z0-9_.-]*)\b["']?\s*(?::=|=|:)\s*["'` + "`" + `]([^"'` + "`" + `\r\n]{8,})["'` + "`" + `]`)
	rePlaceholderSecret  = regexp.MustCompile(`(?i)^(?:\$\{.*\}|<[^>]+>|\[REDACTED\]|changeme|example|placeholder|dummy|sample|test[_-]?(?:key|secret|pass|token)?|your[_-].*|xxx+|000+|12345678|password|secret|localhost)$`)
)

func scanSourceFile(lang, relPath, content string, maxSnippetRunes int) ([]SourceRoute, []SourceSink) {
	lines := strings.Split(content, "\n")
	var routes []SourceRoute
	var sinks []SourceSink

	switch lang {
	case "go":
		routes = extractGoRoutes(relPath, lines)
	case "python":
		routes = extractPythonRoutes(relPath, lines)
	case "javascript", "typescript":
		routes = extractJSRoutes(relPath, lines)
	case "java":
		routes = extractJavaRoutes(relPath, lines)
	case "php":
		routes = extractPHPRoutes(relPath, lines)
	}

	sinks = extractSinks(lang, relPath, lines, maxSnippetRunes)

	// Attach file-level sink hints and path-derived risk hints onto routes.
	fileSinkHints := make([]string, 0, len(sinks))
	for _, sk := range sinks {
		fileSinkHints = append(fileSinkHints, sk.Kind)
	}
	for i := range routes {
		routes[i].Params = dedupeSortedStrings(append(routes[i].Params, extractPathParams(routes[i].Path)...), false)
		routes[i].RiskHints = deriveRouteRiskHints(routes[i], fileSinkHints)
	}

	return routes, sinks
}

func extractPathParams(routePath string) []string {
	var params []string
	for _, m := range reParamBraces.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	for _, m := range reParamColon.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	for _, m := range reParamAngle.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	for _, m := range reParamBrackets.FindAllStringSubmatch(routePath, -1) {
		if m[1] != "" {
			params = append(params, m[1])
		} else if m[2] != "" {
			params = append(params, m[2])
		}
	}
	for _, m := range reParamNamedRe.FindAllStringSubmatch(routePath, -1) {
		params = append(params, m[1])
	}
	return dedupeSortedStrings(params, false)
}

func pythonRouteAuthContext(lines []string, idx int) string {
	start := idx
	for start > 0 {
		prev := strings.TrimSpace(lines[start-1])
		if strings.HasPrefix(prev, "@") {
			start--
			continue
		}
		break
	}
	end := idx
	for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
		tr := strings.TrimSpace(lines[j])
		if tr == "" {
			break
		}
		end = j
		if rePyDef.MatchString(lines[j]) {
			// Include multi-line def signature up to closing "):"
			for k := j; k < len(lines) && k <= j+4; k++ {
				end = k
				if strings.Contains(lines[k], "):") || strings.Contains(lines[k], ") ->") {
					break
				}
			}
			break
		}
		if !strings.HasPrefix(tr, "@") {
			break
		}
	}
	return strings.Join(lines[start:end+1], "\n")
}

func javaRouteAuthContext(lines []string, idx int) string {
	start := idx
	for start > 0 {
		prev := strings.TrimSpace(lines[start-1])
		if strings.HasPrefix(prev, "@") {
			start--
			continue
		}
		break
	}
	end := idx
	for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
		tr := strings.TrimSpace(lines[j])
		if tr == "" {
			break
		}
		end = j
		if strings.Contains(tr, "{") {
			break
		}
	}
	return strings.Join(lines[start:end+1], "\n")
}

func phpRouteAuthContext(lines []string, idx int) string {
	end := idx
	for j := idx; j < len(lines) && j <= idx+3; j++ {
		end = j
		if strings.Contains(lines[j], ";") {
			break
		}
	}
	return strings.Join(lines[idx:end+1], "\n")
}

func classifyAuthHint(routePath, ctx string) string {
	if reAuthProtected.MatchString(ctx) {
		return AuthHintProtected
	}
	if reAuthPublic.MatchString(ctx) || rePublicPath.MatchString(routePath) {
		return AuthHintPublic
	}
	return AuthHintUnknown
}

func deriveRouteRiskHints(r SourceRoute, fileSinkKinds []string) []string {
	var hints []string
	if r.AuthHint == AuthHintProtected || reSensitivePath.MatchString(r.Path) {
		hints = append(hints, "authn_authz")
	}
	if len(r.Params) > 0 || reIDORPath.MatchString(r.Path) {
		hints = append(hints, "idor_bola")
	}
	if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" || r.Method == "DELETE" || len(r.Params) > 0 {
		hints = append(hints, "injection")
	}
	if reBizLogicPath.MatchString(r.Path) {
		hints = append(hints, "business_logic")
	}
	for _, sk := range fileSinkKinds {
		switch sk {
		case SinkSSRF:
			hints = append(hints, "ssrf")
		case SinkSQLi, SinkRCE, SinkSSTI, SinkXSS, SinkDeserialization, SinkPathTraversal:
			hints = append(hints, "injection")
		case SinkOpenRedirect:
			hints = append(hints, "misconfig")
		case SinkHardcodedSecret:
			hints = append(hints, "secrets_leakage")
		}
	}
	return dedupeSortedStrings(hints, true)
}

func extractGoRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := reGoHandle.FindStringSubmatch(line); m != nil {
			method := "ANY"
			rpath := m[1]
			if mp := reGoMethodPath.FindStringSubmatch(strings.TrimSpace(rpath)); mp != nil {
				method = mp[1]
				rpath = mp[2]
			}
			rpath = normalizeRoutePath(rpath)
			handler := strings.TrimSpace(strings.TrimSuffix(m[2], ")"))
			routes = append(routes, SourceRoute{
				Method:   method,
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  handler,
				AuthHint: classifyAuthHint(rpath, line),
			})
			continue
		}
		if m := reGoRouterVerb.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[2])
			handler := extractLastHandlerArg(m[3])
			routes = append(routes, SourceRoute{
				Method:   normalizeHTTPMethod(m[1]),
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  handler,
				AuthHint: classifyAuthHint(rpath, line),
			})
		}
	}
	return routes
}

func extractLastHandlerArg(args string) string {
	args = strings.TrimSpace(args)
	if args == "" {
		return ""
	}
	parts := strings.Split(args, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	last = strings.TrimRight(last, "); ")
	if strings.HasPrefix(last, "func(") || strings.HasPrefix(last, "async ") || strings.HasPrefix(last, "(") {
		return "inline"
	}
	return last
}

func extractPythonRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	findHandler := func(idx int) string {
		for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
			if m := rePyDef.FindStringSubmatch(lines[j]); m != nil {
				return m[1]
			}
		}
		return ""
	}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := rePyRouteDec.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[1])
			methods := []string{"GET"}
			if mm := rePyMethods.FindStringSubmatch(m[2]); mm != nil {
				var parsed []string
				for _, tok := range strings.Split(mm[1], ",") {
					v := strings.Trim(strings.TrimSpace(tok), `"'`)
					if v != "" {
						parsed = append(parsed, normalizeHTTPMethod(v))
					}
				}
				if len(parsed) > 0 {
					methods = parsed
				}
			}
			handler := findHandler(i)
			ctx := pythonRouteAuthContext(lines, i)
			authHint := classifyAuthHint(rpath, ctx)
			for _, meth := range methods {
				routes = append(routes, SourceRoute{
					Method:   meth,
					Path:     rpath,
					File:     relPath,
					Line:     i + 1,
					Handler:  handler,
					AuthHint: authHint,
				})
			}
			continue
		}
		if m := rePyVerbDec.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[2])
			handler := findHandler(i)
			ctx := pythonRouteAuthContext(lines, i)
			routes = append(routes, SourceRoute{
				Method:   normalizeHTTPMethod(m[1]),
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  handler,
				AuthHint: classifyAuthHint(rpath, ctx),
			})
			continue
		}
		if m := rePyDjangoURL.FindStringSubmatch(line); m != nil {
			rpath := strings.TrimPrefix(m[1], "^")
			rpath = strings.TrimSuffix(rpath, "$")
			rpath = normalizeRoutePath(rpath)
			routes = append(routes, SourceRoute{
				Method:   "ANY",
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  strings.TrimSpace(m[2]),
				AuthHint: classifyAuthHint(rpath, line),
			})
		}
	}
	return routes
}

func nextJSRoutePath(relPath string) (routePath string, isAppRouter bool, ok bool) {
	p := normalizeRelFile(relPath)
	if strings.HasPrefix(p, "src/") {
		p = strings.TrimPrefix(p, "src/")
	}
	// Next.js App Router: app/api/**/route.{ts,js,tsx,jsx}
	if strings.HasPrefix(p, "app/api/") {
		base := filepath.Base(p)
		ext := filepath.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		if stem == "route" {
			dir := strings.TrimPrefix(filepath.ToSlash(filepath.Dir(p)), "app")
			return normalizeRoutePath(dir), true, true
		}
	}
	// Next.js Pages Router: pages/api/**/*.{ts,js,tsx,jsx}
	if strings.HasPrefix(p, "pages/api/") {
		trimmed := strings.TrimPrefix(p, "pages")
		ext := filepath.Ext(trimmed)
		trimmed = strings.TrimSuffix(trimmed, ext)
		trimmed = strings.TrimSuffix(trimmed, "/index")
		return normalizeRoutePath(trimmed), false, true
	}
	return "", false, false
}

func extractJSRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	fullContent := strings.Join(lines, "\n")

	if rpath, isAppRouter, ok := nextJSRoutePath(relPath); ok {
		authHint := classifyAuthHint(rpath, fullContent)
		if isAppRouter {
			found := false
			for i, line := range lines {
				if m := reNextAppExport.FindStringSubmatch(line); m != nil {
					found = true
					routes = append(routes, SourceRoute{
						Method:   normalizeHTTPMethod(m[1]),
						Path:     rpath,
						File:     relPath,
						Line:     i + 1,
						Handler:  m[1],
						AuthHint: authHint,
					})
				}
			}
			if !found {
				routes = append(routes, SourceRoute{
					Method:   "ANY",
					Path:     rpath,
					File:     relPath,
					Line:     1,
					Handler:  "route",
					AuthHint: authHint,
				})
			}
		} else {
			methodsSeen := map[string]bool{}
			for i, line := range lines {
				if m := reNextReqMethod.FindStringSubmatch(line); m != nil {
					meth := normalizeHTTPMethod(m[1])
					if !methodsSeen[meth] {
						methodsSeen[meth] = true
						routes = append(routes, SourceRoute{
							Method:   meth,
							Path:     rpath,
							File:     relPath,
							Line:     i + 1,
							Handler:  "handler",
							AuthHint: authHint,
						})
					}
				}
			}
			if len(methodsSeen) == 0 {
				routes = append(routes, SourceRoute{
					Method:   "ANY",
					Path:     rpath,
					File:     relPath,
					Line:     1,
					Handler:  "handler",
					AuthHint: authHint,
				})
			}
		}
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := reJSRoute.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[2])
			handler := extractLastHandlerArg(m[3])
			routes = append(routes, SourceRoute{
				Method:   normalizeHTTPMethod(m[1]),
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  handler,
				AuthHint: classifyAuthHint(rpath, line),
			})
		}
	}
	return routes
}

func extractJavaRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	classPrefix := ""
	seenClass := false

	parseSpringPath := func(args string) string {
		if m := reJavaPathAttrVal.FindStringSubmatch(args); m != nil {
			return m[1]
		}
		if m := reJavaQuotedStr.FindStringSubmatch(args); m != nil {
			return m[1]
		}
		return ""
	}

	findJavaHandler := func(idx int) string {
		for j := idx + 1; j < len(lines) && j <= idx+6; j++ {
			if m := reJavaMethodDecl.FindStringSubmatch(lines[j]); m != nil {
				return m[1]
			}
		}
		return ""
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if !seenClass && reJavaClassDecl.MatchString(line) {
			seenClass = true
			continue
		}
		m := reJavaMapping.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ann := m[1]
		args := m[2]
		subPath := parseSpringPath(args)

		if !seenClass && ann == "RequestMapping" {
			classPrefix = subPath
			continue
		}

		method := "ANY"
		switch ann {
		case "GetMapping":
			method = "GET"
		case "PostMapping":
			method = "POST"
		case "PutMapping":
			method = "PUT"
		case "DeleteMapping":
			method = "DELETE"
		case "PatchMapping":
			method = "PATCH"
		case "RequestMapping":
			if rm := reJavaReqMethod.FindStringSubmatch(args); rm != nil {
				method = rm[1]
			}
		}

		combined := classPrefix
		if subPath != "" {
			if combined != "" && !strings.HasSuffix(combined, "/") && !strings.HasPrefix(subPath, "/") {
				combined += "/"
			}
			combined += subPath
		}
		rpath := normalizeRoutePath(combined)
		ctx := javaRouteAuthContext(lines, i)
		routes = append(routes, SourceRoute{
			Method:   method,
			Path:     rpath,
			File:     relPath,
			Line:     i + 1,
			Handler:  findJavaHandler(i),
			AuthHint: classifyAuthHint(rpath, ctx),
		})
	}
	return routes
}

func extractPHPRoutes(relPath string, lines []string) []SourceRoute {
	var routes []SourceRoute
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := rePHPRoute.FindStringSubmatch(line); m != nil {
			rpath := normalizeRoutePath(m[2])
			ctx := phpRouteAuthContext(lines, i)
			routes = append(routes, SourceRoute{
				Method:   normalizeHTTPMethod(m[1]),
				Path:     rpath,
				File:     relPath,
				Line:     i + 1,
				Handler:  extractLastHandlerArg(m[3]),
				AuthHint: classifyAuthHint(rpath, ctx),
			})
		}
	}
	return routes
}

func isCommentLine(lang, trimmed string) bool {
	if trimmed == "" {
		return true
	}
	switch lang {
	case "python":
		return strings.HasPrefix(trimmed, "#")
	case "php":
		return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
	default:
		return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
	}
}

func extractSinks(lang, relPath string, lines []string, maxSnippetRunes int) []SourceSink {
	var sinks []SourceSink
	add := func(kind string, lineNum int, symbol, rawLine string) {
		sinks = append(sinks, SourceSink{
			Kind:    kind,
			File:    relPath,
			Line:    lineNum,
			Symbol:  symbol,
			Snippet: BoundSnippet(rawLine, maxSnippetRunes),
		})
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if isCommentLine(lang, trimmed) {
			continue
		}
		ln := i + 1

		// 1. SQL injection sinks.
		if reSQLKeyword.MatchString(line) {
			switch lang {
			case "go":
				if reSQLDynGo.MatchString(line) {
					add(SinkSQLi, ln, "sql_format_or_concat", line)
				}
			case "python":
				if reSQLDynPy.MatchString(line) {
					add(SinkSQLi, ln, "cursor.execute", line)
				}
			case "javascript", "typescript":
				if reSQLDynJS.MatchString(line) {
					add(SinkSQLi, ln, "sql_query", line)
				}
			case "java":
				if reSQLDynJava.MatchString(line) {
					add(SinkSQLi, ln, "jdbc_statement", line)
				}
			case "php":
				if reSQLDynPHP.MatchString(line) {
					add(SinkSQLi, ln, "sql_query", line)
				}
			}
		}

		// 2. RCE / OS command execution sinks.
		switch lang {
		case "go":
			if reRCEGo.MatchString(line) {
				add(SinkRCE, ln, "exec.Command", line)
			}
		case "python":
			if reRCEPy.MatchString(line) && !strings.Contains(line, ".exec(") {
				add(SinkRCE, ln, "os_exec", line)
			}
		case "javascript", "typescript":
			if reRCEJS.MatchString(line) && !strings.Contains(line, "RegExp") && !strings.Contains(line, "regex") && !strings.Contains(line, ".exec(") {
				add(SinkRCE, ln, "child_process_exec", line)
			} else if strings.Contains(line, "child_process.exec(") || strings.Contains(line, "child_process.execSync(") {
				add(SinkRCE, ln, "child_process.exec", line)
			}
		case "java":
			if reRCEJava.MatchString(line) {
				add(SinkRCE, ln, "Runtime.exec", line)
			}
		case "php":
			if reRCEPHP.MatchString(line) {
				add(SinkRCE, ln, "php_exec", line)
			}
		}

		// 3. Deserialization sinks.
		switch lang {
		case "python":
			if reDeserPy.MatchString(line) {
				if !strings.Contains(line, "yaml.load(") || (!strings.Contains(line, "SafeLoader") && !strings.Contains(line, "CSafeLoader") && !strings.Contains(line, "BaseLoader")) {
					add(SinkDeserialization, ln, "unsafe_deserialize", line)
				}
			}
		case "java":
			if reDeserJava.MatchString(line) {
				add(SinkDeserialization, ln, "ObjectInputStream", line)
			}
		case "php":
			if reDeserPHP.MatchString(line) {
				add(SinkDeserialization, ln, "unserialize", line)
			}
		case "javascript", "typescript":
			if reDeserJS.MatchString(line) {
				add(SinkDeserialization, ln, "node_unserialize", line)
			}
		}

		// 4. SSRF sinks.
		switch lang {
		case "go":
			if reSSRFGo.MatchString(line) {
				add(SinkSSRF, ln, "http_client", line)
			}
		case "python":
			if reSSRFPy.MatchString(line) {
				add(SinkSSRF, ln, "http_request", line)
			}
		case "javascript", "typescript":
			if reSSRFJS.MatchString(line) {
				add(SinkSSRF, ln, "fetch_or_axios", line)
			}
		case "java":
			if reSSRFJava.MatchString(line) {
				add(SinkSSRF, ln, "url_fetch", line)
			}
		case "php":
			if reSSRFPHP.MatchString(line) {
				add(SinkSSRF, ln, "php_url_fetch", line)
			}
		}

		// 5. SSTI sinks.
		switch lang {
		case "python":
			if reSSTIPy.MatchString(line) {
				add(SinkSSTI, ln, "template_render", line)
			}
		case "javascript", "typescript":
			if reSSTIJS.MatchString(line) {
				add(SinkSSTI, ln, "template_render", line)
			}
		case "java":
			if reSSTIJava.MatchString(line) {
				add(SinkSSTI, ln, "Velocity.evaluate", line)
			}
		case "php":
			if reSSTIPHP.MatchString(line) {
				add(SinkSSTI, ln, "createTemplate", line)
			}
		}

		// 6. Path traversal sinks.
		switch lang {
		case "go":
			if rePathGo.MatchString(line) {
				add(SinkPathTraversal, ln, "file_read_join", line)
			}
		case "python":
			if rePathPy.MatchString(line) {
				add(SinkPathTraversal, ln, "send_file_or_open", line)
			}
		case "javascript", "typescript":
			if rePathJS.MatchString(line) {
				add(SinkPathTraversal, ln, "fs_read_or_sendFile", line)
			}
		case "java":
			if rePathJava.MatchString(line) {
				add(SinkPathTraversal, ln, "file_path_concat", line)
			}
		case "php":
			if rePathPHP.MatchString(line) {
				add(SinkPathTraversal, ln, "php_file_access", line)
			}
		}

		// 7. Open redirect sinks.
		if reRedirect.MatchString(line) {
			add(SinkOpenRedirect, ln, "redirect", line)
		}

		// 8. XSS sinks.
		if reXSS.MatchString(line) {
			add(SinkXSS, ln, "raw_html_sink", line)
		}

		// 9. Hardcoded secrets (snippet is ALWAYS redacted by BoundSnippet -> RedactSecrets).
		if sym, ok := detectHardcodedSecret(line); ok {
			add(SinkHardcodedSecret, ln, sym, line)
		}
	}

	return sinks
}

func detectHardcodedSecret(line string) (string, bool) {
	if rePrivateKeyBlock.MatchString(line) {
		return "private_key", true
	}
	if reAWSAccessKey.MatchString(line) {
		return "aws_access_key", true
	}
	if reGitHubToken.MatchString(line) {
		return "github_token", true
	}
	if reStripeKey.MatchString(line) {
		return "stripe_key", true
	}
	if reSlackToken.MatchString(line) {
		return "slack_token", true
	}
	if reGoogleAPIKey.MatchString(line) {
		return "google_api_key", true
	}
	if m := reSecretAssignDetect.FindStringSubmatch(line); m != nil {
		// Ignore env lookups or obvious placeholder values.
		if strings.Contains(line, "os.Getenv") || strings.Contains(line, "os.environ") ||
			strings.Contains(line, "process.env") || strings.Contains(line, "System.getenv") ||
			strings.Contains(line, "getenv(") {
			return "", false
		}
		val := strings.TrimSpace(m[2])
		if val == "" || rePlaceholderSecret.MatchString(val) {
			return "", false
		}
		return strings.ToLower(m[1]), true
	}
	return "", false
}
