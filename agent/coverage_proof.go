package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ExchangeTargetReader is implemented by a FindingRecorder that can say what a
// recorded exchange of a task requested.
type ExchangeTargetReader interface {
	ExchangeTarget(ctx context.Context, taskID int64, trafficID string) (method, url string, ok bool, err error)
}

// maxCoverageCitations bounds how many ids of each kind one result is checked with.
const maxCoverageCitations = 20

var (
	coverageNodeRe   = regexp.MustCompile(`(?i)\b(?:facts?|findings?)\b[\s#:=]*(?:(?:node|id|ids)\b[\s#:=]*)*((?:#?\d{1,18}\b(?:\s*(?:,|and|&)\s*)?)+)`)
	coverageNumberRe = regexp.MustCompile(`\d+`)
	coverageMethodRe = regexp.MustCompile(`\b(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b`)
	coverageHostRe   = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+|localhost|\[[0-9a-f:.]+\])(?::\d+)?$`)
)

// coverageSurface is a surface of the ledger, read for comparison.
type coverageSurface struct {
	raw        string
	host, port string // empty when the surface names none
	path       string // template of the path, "" for the host as a whole
	web        bool   // false for what no HTTP request can be compared with
}

func parseCoverageSurface(surface, vector string) coverageSurface {
	s := coverageSurface{raw: strings.ToLower(strings.TrimSpace(surface))}
	text := strings.TrimSpace(surface)
	switch scheme, _, ok := strings.Cut(text, "://"); {
	case ok && !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https"):
		return s
	case ok, strings.HasPrefix(text, "/"):
	default:
		host, _, _ := strings.Cut(text, "/")
		if !coverageHostRe.MatchString(strings.ToLower(host)) {
			return s
		}
		text = "//" + text
	}
	u, err := url.Parse(text)
	if err != nil {
		return s
	}
	s.web, s.host, s.port, s.path = true, strings.ToLower(u.Hostname()), urlPort(u), coveragePath(u.Path)
	// A host is also the address of its root page. With a method it is the page.
	if s.path == "/" && s.host != "" && !strings.HasPrefix(vector, db.HTTPVectorPrefix) {
		s.path = ""
	}
	return s
}

func urlPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch u.Scheme {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

// coveragePath folds a path so that two requests of one route compare equal.
func coveragePath(p string) string {
	segs := strings.Split(db.TemplatePath("/"+strings.Trim(p, "/")), "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, ":") {
			segs[i] = "{}"
		}
	}
	return strings.Join(segs, "/")
}

// requestedBy reports whether a request to rawURL is about the surface. Discovery
// is about everything under it.
func (s coverageSurface) requestedBy(rawURL string, discovery bool) bool {
	u, err := url.Parse(rawURL)
	if err != nil || !s.web {
		return false
	}
	if s.host != "" && (!strings.EqualFold(u.Hostname(), s.host) || s.port != "" && urlPort(u) != s.port) {
		return false
	}
	path := coveragePath(u.Path)
	return s.path == "" || path == s.path || discovery && strings.HasPrefix(path, strings.TrimSuffix(s.path, "/")+"/")
}

// namedIn reports whether a fact or finding is about the surface: by the place it
// was observed on, else by naming it in its text.
func (s coverageSurface) namedIn(info plannerFactSurfaceInfo, text string) bool {
	low := strings.ToLower(text)
	if !s.web {
		return containsToken(low, s.raw) || containsToken(low, s.raw[strings.LastIndexAny(s.raw, "/:")+1:])
	}
	hostNamed := s.host == "" || info.host == s.host || containsToken(low, s.host)
	if s.path == "" || !hostNamed {
		return hostNamed && s.host != ""
	}
	if len(info.scopes) > 0 && info.route != "" {
		return coveragePath(info.route) == s.path
	}
	return slices.ContainsFunc(strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'`()<>,;", r) }), func(word string) bool {
		u, err := url.Parse(strings.TrimRight(word, ".:"))
		if err != nil || !strings.HasPrefix(u.Path, "/") || u.Host != "" && s.host != "" && !strings.EqualFold(u.Hostname(), s.host) {
			return false
		}
		return coveragePath(u.Path) == s.path
	})
}

// containsToken reports whether text contains token on its own and not as a part
// of a longer name.
func containsToken(text, token string) bool {
	if len(token) < 3 {
		return false
	}
	part := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
	}
	for from := 0; ; {
		i := strings.Index(text[from:], token)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(token)
		before := i == 0 || !part(text[i-1]) && text[i-1] != '.'
		after := end == len(text) || !part(text[end]) && (text[end] != '.' || end+1 == len(text) || !part(text[end+1]))
		if before && after {
			return true
		}
		from = i + 1
	}
}

// proveCoverage says whether something recorded in this task shows the result e:
// a cited exchange that requested the surface with the method of the cell, a cited
// fact that prove_goal would accept and that is about the surface, or, for a
// reported vulnerability, a finding about it. It returns e with the answer, and
// what to tell the worker when a cell stays open. In goal mode there are no cells,
// and nothing is looked up. extra is text of the call that can cite ids too.
func (t *ToolSet) proveCoverage(ctx context.Context, e db.CoverageEntry, extra string) (db.CoverageEntry, string) {
	switch e.Outcome {
	case db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeReported:
	default:
		return e, ""
	}
	mode, _, _, err := t.as.TaskCoverageConfig(t.taskID)
	if err != nil || mode != db.TaskModeCoverage {
		return e, ""
	}
	address, method := db.SplitMethodSurface(e.Surface)
	vector := db.CoverageMethodVector(cmp.Or(e.Vector, method), e.RiskArea)
	want := strings.ToUpper(strings.TrimPrefix(vector, db.HTTPVectorPrefix))
	surface := parseCoverageSurface(address, vector)
	cited := e.Evidence + " " + e.Reason + " " + extra
	var methods []string
	otherMethod := false
	// add takes a proof that shows the given methods; none means it does not say.
	add := func(shown []string, silent bool) {
		if want != "" && !slices.Contains(shown, want) && (len(shown) > 0 || !silent) {
			otherMethod = true
			return
		}
		e.Proven = true
		methods = append(methods, shown...)
	}
	if e.Outcome != db.OutcomeReported {
		for _, target := range t.citedExchanges(ctx, cited) {
			if surface.requestedBy(target.url, isRouteDiscoveryRiskArea(e.RiskArea)) {
				add([]string{strings.ToUpper(target.method)}, false)
			}
		}
	}
	for _, n := range t.citedCoverageNodes(ctx, cited, e.Outcome == db.OutcomeReported) {
		var p struct {
			Name, Summary, Evidence string
		}
		_ = json.Unmarshal(n.Payload, &p)
		text := p.Name + "\n" + p.Summary + "\n" + p.Evidence
		info := compactHeaderFactInfo(compactFact(n))
		if !surface.namedIn(info, text) {
			continue
		}
		shown := coverageMethodRe.FindAllString(text, -1)
		if len(info.scopes) > 0 && info.method != "" {
			shown = []string{strings.ToUpper(info.method)}
		}
		add(shown, n.Kind == db.KindFinding)
	}
	slices.Sort(methods)
	e.ProvenMethods = slices.Compact(methods)

	proof := "the id of a recorded exchange of this task that requested this surface"
	if want != "" {
		proof += " with " + want
	}
	proof += ", or of an observed fact about it that is tied to recorded tool output"
	if e.Outcome == db.OutcomeReported {
		proof = "the node id of the finding registered for this surface with report_finding"
	}
	switch {
	case !e.Proven && otherMethod:
		return e, "its coverage cell stays open: what it cites is about another HTTP method. Cite " + proof
	case !e.Proven:
		return e, "its coverage cell stays open: nothing recorded in this task shows the result. Cite " + proof
	case vector != "":
		return e, ""
	}
	open, err := t.as.OpenCoverageMethods(t.taskID, e.Surface, e.RiskArea)
	if err != nil {
		slog.Warn("[coverage] open methods not read", "err", err)
		return e, ""
	}
	open = slices.DeleteFunc(open, func(v string) bool {
		return slices.Contains(e.ProvenMethods, strings.ToUpper(strings.TrimPrefix(v, db.HTTPVectorPrefix)))
	})
	if len(open) == 0 {
		return e, ""
	}
	return e, "it covers only the HTTP methods its evidence shows. Still open on this surface: " + strings.Join(open, ", ") + " (pass one as vector)"
}

type exchangeTarget struct{ method, url string }

// citedExchanges returns the exchanges of this task that text cites.
func (t *ToolSet) citedExchanges(ctx context.Context, text string) []exchangeTarget {
	reader, ok := t.findingRecorder.(ExchangeTargetReader)
	if !ok {
		return nil
	}
	ids := coverageTrafficIDRe.FindAllString(text, -1)
	slices.Sort(ids)
	var out []exchangeTarget
	for i, id := range slices.Compact(ids) {
		if i == maxCoverageCitations {
			break
		}
		method, target, ok, err := reader.ExchangeTarget(ctx, t.taskID, id)
		if err != nil {
			slog.Warn("[coverage] cited exchange not read", "id", id, "err", err)
			continue
		}
		if ok {
			out = append(out, exchangeTarget{method, target})
		}
	}
	return out
}

// citedCoverageNodes returns the nodes of this task that can prove a coverage
// result: for a reported vulnerability the findings that text cites or that this
// intent registered, for any other result the facts that text cites.
func (t *ToolSet) citedCoverageNodes(ctx context.Context, text string, reported bool) []*db.Node {
	if t.ts == nil {
		return nil
	}
	var ids []int64
	for _, m := range coverageNodeRe.FindAllStringSubmatch(text, -1) {
		for _, raw := range coverageNumberRe.FindAllString(m[1], -1) {
			if id, err := strconv.ParseInt(raw, 10, 64); err == nil {
				ids = append(ids, id)
			}
		}
	}
	ids = ids[:min(len(ids), maxCoverageCitations)]
	if reported && t.ownerNode > 0 {
		if edges, err := t.ts.EdgesTouching([]int64{t.ownerNode}); err == nil {
			for _, edge := range edges {
				if edge.From == t.ownerNode && edge.Rel == db.RelYields {
					ids = append(ids, edge.To)
				}
			}
		}
	}
	slices.Sort(ids)
	var out []*db.Node
	for _, id := range slices.Compact(ids) {
		n, err := t.ts.GetNode(id)
		if err != nil || n == nil || isInactiveChainNode(n) {
			continue
		}
		switch {
		case reported && n.Kind == db.KindFinding && !findingTriageBlocksGoal(findingPayloadStatus(n)):
			out = append(out, n)
		case !reported && n.Kind == db.KindFact && t.validateGoalEvidenceNode(ctx, 0, n) == "":
			out = append(out, n)
		}
	}
	return out
}
