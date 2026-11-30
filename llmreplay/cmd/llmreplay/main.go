// Command llmreplay serves one replay fixture on one local address, for a dry
// run of an ARTEX instance against scripted answers, and compares report
// rows.
//
// It binds one specific address (default 127.0.0.1:0), never a wildcard, and
// answers only loopback peers unless --allow-peer names one range. It loads a
// fixture only after the safety linter passes. It has no option to forward a
// request anywhere. It logs lane, step and sizes only, never a body or a
// header value.
//
// It is built by hand (go build ./llmreplay/cmd/llmreplay); the release build
// and the image build do not include it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mkilijanek/artex/llmreplay"
)

// usageError is a refusal of the arguments or of the fixture: exit code 2.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error { return &usageError{fmt.Sprintf(format, args...)} }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	var err error
	if len(args) > 0 && args[0] == "compare" {
		err = runCompare(args[1:], stdout, stderr)
	} else if len(args) > 0 && args[0] == "rows-from-sql" {
		err = runRowsFromSQL(args[1:], stdout, stderr)
	} else {
		err = runServe(ctx, args, stdout, stderr, getenv)
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	}
	fmt.Fprintf(stderr, "llmreplay: %v\n", err)
	var ue *usageError
	if errors.As(err, &ue) {
		return 2
	}
	return 1
}

// ---- serve

// graphTools are the tools a fixture may script without lab mappings: they act
// on the graph of the instance and on nothing else.
var graphTools = map[string]bool{
	"graph_overview": true, "list_findings": true, "list_facts": true, "node_detail": true, "expand_digest": true,
	"get_worker_output": true, "get_worker_trace": true, "search_all_worker_traces": true, "list_goals": true,
	"add_intent": true, "prove_goal": true, "goal_met": true, "report_finding": true, "record_fact": true,
	"list_assets": true, "list_companies": true, "list_untested_assets": true, "list_task_credentials": true,
	"insert_assets": true, "set_goals": true, "set_constraints": true,
}

// labNames are the placeholders the binary can fill.
var labNames = map[string]bool{"LAB_A": true, "LAB_B": true}

type labFlags map[string]string

func (l labFlags) String() string {
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func (l labFlags) Set(spec string) error {
	name, raw, ok := strings.Cut(spec, "=")
	if !ok || !labNames[name] {
		return errors.New("a lab mapping is LAB_A=URL or LAB_B=URL")
	}
	if _, dup := l[name]; dup {
		return errors.New("a lab mapping was given twice")
	}
	base, err := labBase(raw)
	if err != nil {
		return err
	}
	l[name] = base
	return nil
}

// labBase checks a lab URL: http, a loopback address or localhost, an explicit
// port, no user info, no path, query or fragment.
func labBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || strings.ContainsAny(raw, "?#") || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", errors.New("a lab URL is http://<loopback address>:<port>")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("a lab URL needs an explicit port")
	}
	host := u.Hostname()
	if host != "localhost" {
		a, err := netip.ParseAddr(host)
		if err != nil || a.Zone() != "" || !a.Unmap().IsLoopback() {
			return "", errors.New("a lab URL must name a loopback address or localhost")
		}
	}
	return "http://" + u.Host, nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("llmreplay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fixturePath := fs.String("fixture", "", "fixture file to serve (required)")
	listen := fs.String("listen", "127.0.0.1:0", "one specific address and port to bind; never a wildcard")
	allowPeer := fs.String("allow-peer", "", "CIDR range of peers to admit instead of loopback (one range)")
	header := fs.String("session-header", "", "request header that carries the session id")
	labs := labFlags{}
	fs.Var(labs, "lab", "NAME=URL for {{LAB_A}} or {{LAB_B}}: a loopback http URL with a port (repeatable)")
	var hosts listFlag
	fs.Var(&hosts, "host", "additional Host name the server accepts (repeatable)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usagef("bad arguments")
	}
	if fs.NArg() != 0 {
		return usagef("unexpected argument")
	}
	if *fixturePath == "" {
		return usagef("--fixture is required")
	}
	reportPath, err := llmreplay.ReportPathFromEnv(getenv)
	if err != nil {
		return usagef("%v", err)
	}
	if _, err := llmreplay.ParseListenAddr(*listen); err != nil {
		return usagef("%v", err)
	}
	var peer *netip.Prefix
	allowSet := false
	fs.Visit(func(f *flag.Flag) { allowSet = allowSet || f.Name == "allow-peer" })
	if allowSet {
		p, err := llmreplay.ParseAllowPeer(*allowPeer)
		if err != nil {
			return usagef("%v", err)
		}
		peer = &p
	}

	fx, err := llmreplay.LoadFile(*fixturePath)
	if err != nil {
		return usagef("%v", err)
	}
	if vs := llmreplay.Lint(fx); len(vs) > 0 {
		return usagef("the safety linter refused the fixture: %v", &llmreplay.LintError{Violations: vs})
	}
	if err := checkStandalone(fx, labs); err != nil {
		return usagef("%v", err)
	}

	srv, err := llmreplay.New(llmreplay.Config{Fixture: fx, Placeholders: labs, SessionHeader: *header, AllowPeer: peer, Hosts: hosts})
	if err != nil {
		return usagef("%v", err)
	}
	bound, err := srv.Listen(*listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "listening %s\n", bound)

	lg := &requestLog{srv: srv, w: stderr}
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-tick.C:
			lg.flush()
		}
	}
	closeErr := srv.Close()
	lg.flush()

	sum := srv.Summary()
	for _, l := range sum.Lanes {
		fmt.Fprintf(stdout, "lane %s requests=%d wire_total=%d wire_max=%d\n", l.Lane, l.Requests, l.WireTotal, l.WireMax)
	}
	var reportErr error
	if reportPath != "" {
		reportErr = llmreplay.WriteReport(reportPath, sum)
	}
	if err := errors.Join(closeErr, reportErr); err != nil {
		return err
	}
	if c := srv.Counts(); c.Unmatched+c.Exhausted+c.Refused+c.Rejected+c.RenderErrors+c.Overloaded+c.ExchangesDropped > 0 {
		return fmt.Errorf("the run was not clean: unmatched=%d exhausted=%d refused=%d rejected=%d render_errors=%d overloaded=%d exchanges_dropped=%d", c.Unmatched, c.Exhausted, c.Refused, c.Rejected, c.RenderErrors, c.Overloaded, c.ExchangesDropped)
	}
	return nil
}

// requestLog prints one line per exchange and the tallies when they change.
// A line holds the dialect, lane, step, status and sizes: no body, no header
// value, no path, no session id.
type requestLog struct {
	srv     *llmreplay.Server
	w       io.Writer
	printed int
	counts  llmreplay.Counts
}

func (l *requestLog) flush() {
	ex := l.srv.Exchanges()
	for ; l.printed < len(ex); l.printed++ {
		e := ex[l.printed]
		lane := e.Lane
		if lane == "" {
			lane = "-"
		}
		fmt.Fprintf(l.w, "request seq=%d dialect=%s lane=%s step=%d status=%d bytes=%d messages=%d tools=%d stream=%t\n",
			e.Seq, e.Dialect, lane, e.Step, e.Status, e.BodyBytes, e.Messages, e.Tools, e.Stream)
	}
	if c := l.srv.Counts(); c != l.counts {
		l.counts = c
		fmt.Fprintf(l.w, "counts requests=%d matched=%d unmatched=%d exhausted=%d refused=%d rejected=%d render_errors=%d write_errors=%d overloaded=%d exchanges_dropped=%d\n",
			c.Requests, c.Matched, c.Unmatched, c.Exhausted, c.Refused, c.Rejected, c.RenderErrors, c.WriteErrors, c.Overloaded, c.ExchangesDropped)
	}
}

// checkStandalone applies the rules of the standalone binary: it cannot fill a
// placeholder other than the lab ones, needs a mapping for each lab
// placeholder the fixture uses, refuses a fixture that calls Bash, and runs a
// fixture that calls a tool other than a graph tool only when lab mappings are
// given.
func checkStandalone(fx *llmreplay.Fixture, labs labFlags) error {
	data, err := json.Marshal(fx)
	if err != nil {
		return errors.New("the fixture cannot be inspected")
	}
	var tree any
	if err := json.Unmarshal(data, &tree); err != nil {
		return errors.New("the fixture cannot be inspected")
	}
	used := map[string]bool{}
	var walk func(x any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			for _, n := range llmreplay.Placeholders(t) {
				used[n] = true
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(tree)
	var names []string
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !labNames[n] {
			return fmt.Errorf("the fixture uses the placeholder {{%s}}, which this binary cannot fill", n)
		}
		if _, ok := labs[n]; !ok {
			return fmt.Errorf("the fixture uses {{%s}}: give --lab %s=http://127.0.0.1:<port>", n, n)
		}
	}
	// Bash runs a shell command; the binary has no isolation of the tool process, so it never
	// serves a fixture that calls it.
	for _, l := range fx.Lanes {
		for _, st := range l.Steps {
			if st.Respond == nil {
				continue
			}
			for _, tc := range st.Respond.ToolCalls {
				if tc.Name == "Bash" {
					return fmt.Errorf("lane %s calls the tool Bash, which this binary never serves", l.Name)
				}
			}
		}
	}
	if len(labs) == 0 {
		for _, l := range fx.Lanes {
			for _, st := range l.Steps {
				if st.Respond == nil {
					continue
				}
				for _, tc := range st.Respond.ToolCalls {
					if !graphTools[tc.Name] {
						return fmt.Errorf("lane %s calls the tool %s, which is not a graph tool: give lab mappings to run it", l.Name, tc.Name)
					}
				}
			}
		}
	}
	return nil
}

// ---- compare

const maxRowFileBytes = 1 << 20

func readRow(path string) (llmreplay.Row, error) {
	data, err := readLimited(path)
	if err != nil {
		return llmreplay.Row{}, err
	}
	r, err := llmreplay.ParseRow(data)
	if err != nil {
		return llmreplay.Row{}, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRowFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRowFileBytes {
		return nil, fmt.Errorf("%s: file exceeds the size cap", path)
	}
	return data, nil
}

func printJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

func runCompare(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "thresholds":
			return runThresholds(args[1:], stdout, stderr)
		case "check":
			return runCheck(args[1:], stdout, stderr)
		}
	}
	if len(args) != 2 {
		return usagef("usage: compare ROW_A ROW_B | compare thresholds ID=ROW... | compare check --thresholds FILE --baseline ROW,... --k ROW,...")
	}
	a, err := readRow(args[0])
	if err != nil {
		return err
	}
	b, err := readRow(args[1])
	if err != nil {
		return err
	}
	return printJSON(stdout, llmreplay.Compare(a, b))
}

func runThresholds(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("compare thresholds", flag.ContinueOnError)
	fs.SetOutput(stderr)
	d := llmreplay.DefaultThresholdFactors
	facts := fs.Int("facts-floor-tenths", d.FactsFloorTenths, "facts floor, in tenths of the baseline median")
	turns := fs.Int("turns-ceiling-tenths", d.TurnsCeilingTenths, "turns per intent ceiling, in tenths of the baseline median")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usagef("bad arguments")
	}
	var base []llmreplay.BaselineRun
	for _, a := range fs.Args() {
		id, path, ok := strings.Cut(a, "=")
		if !ok || id == "" || path == "" {
			return usagef("a baseline run is ID=ROW_FILE")
		}
		r, err := readRow(path)
		if err != nil {
			return err
		}
		base = append(base, llmreplay.BaselineRun{ID: id, Row: r})
	}
	th, err := llmreplay.DeriveThresholds(base, llmreplay.ThresholdFactors{FactsFloorTenths: *facts, TurnsCeilingTenths: *turns})
	if err != nil {
		return err
	}
	return printJSON(stdout, th)
}

func readRows(list string) ([]llmreplay.Row, error) {
	var rows []llmreplay.Row
	for _, p := range strings.Split(list, ",") {
		if p == "" {
			return nil, usagef("an empty file name in a list")
		}
		r, err := readRow(p)
		if err != nil {
			return nil, err
		}
		rows = append(rows, r)
	}
	return rows, nil
}

func runCheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("compare check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	thPath := fs.String("thresholds", "", "thresholds file written by compare thresholds")
	baseList := fs.String("baseline", "", "comma-separated baseline (L) row files")
	kList := fs.String("k", "", "comma-separated compared (K) row files")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usagef("bad arguments")
	}
	if fs.NArg() != 0 || *thPath == "" || *baseList == "" || *kList == "" {
		return usagef("usage: compare check --thresholds FILE --baseline ROW,... --k ROW,...")
	}
	data, err := readLimited(*thPath)
	if err != nil {
		return err
	}
	var th llmreplay.Thresholds
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&th); err != nil {
		return fmt.Errorf("%s: not a thresholds file: %w", *thPath, err)
	}
	base, err := readRows(*baseList)
	if err != nil {
		return err
	}
	k, err := readRows(*kList)
	if err != nil {
		return err
	}
	checks, err := llmreplay.CheckThresholds(th, base, k)
	if err != nil {
		return err
	}
	return printJSON(stdout, checks)
}
