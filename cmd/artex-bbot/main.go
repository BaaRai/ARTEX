// Command artex-bbot is the optional bbot recon sidecar.
//
// It runs bbot outside the sandbox worker, where DNS and the third-party recon
// sources are reachable, and exposes a small, typed API: start one passive
// scan, poll it, fetch output.json. The module set and the seeds-only mode are
// fixed here; the caller cannot pass arbitrary bbot flags. Authorization stays
// in the panel (agent tools check the task's operator-approved scope) and the
// service is reachable only on the compose network, with no host port and no
// database access.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/bbot"
)

const sidecarVersion = "0.1.0"

// Passive (Mode P) keyless sources from the bundled bbot-recon skill. Seeds
// only: no -t targets, so no module contacts the target itself.
var passiveModules = []string{
	"crt", "crt_db", "certspotter", "dnsdumpster", "hackertarget", "anubisdb",
	"rapiddns", "subdomaincenter", "urlscan", "myssl", "wayback", "asn",
	"shodan_idb", "ipneighbor", "dnscaa", "dnstlsrpt", "emailformat", "pgp", "skymem",
}

const (
	maxSeeds        = 50
	maxBodyBytes    = 64 << 10
	maxLogTailBytes = 8 << 10
	maxOutputBytes  = 256 << 20
)

var (
	domainRe   = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$`)
	scanNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)
)

var errBusy = errors.New("a scan is already running; wait for it to finish")

type job struct {
	mu         sync.Mutex
	id         string
	scanName   string
	status     string
	seeds      []string
	started    time.Time
	finished   time.Time
	exitCode   int
	errText    string
	dir        string
	outputSize int64
}

func (j *job) snapshot(withLog bool) bbot.Scan {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := bbot.Scan{
		ID:       j.id,
		ScanName: j.scanName,
		Status:   j.status,
		Seeds:    append([]string(nil), j.seeds...),
		ExitCode: j.exitCode,
		Error:    j.errText,
		Bytes:    j.outputSize,
	}
	if !j.started.IsZero() {
		s.StartedAt = j.started.UTC().Format(time.RFC3339)
	}
	if !j.finished.IsZero() {
		s.FinishedAt = j.finished.UTC().Format(time.RFC3339)
	}
	if withLog {
		s.LogTail = readLogTail(filepath.Join(j.dir, "scan.log"))
	}
	return s
}

type manager struct {
	mu          sync.Mutex
	jobs        map[string]*job
	order       []string
	running     bool
	dataDir     string
	bbotBin     string
	defaultWait time.Duration
	bbotVersion string
}

func newManager(dataDir, bbotBin string, defaultWait time.Duration) (*manager, error) {
	if err := prepareData(dataDir); err != nil {
		return nil, err
	}
	m := &manager{
		jobs:        map[string]*job{},
		dataDir:     dataDir,
		bbotBin:     bbotBin,
		defaultWait: defaultWait,
	}
	m.bbotVersion = detectBbotVersion(bbotBin)
	return m, nil
}

// prepareData seeds bbot's writable dependency home from the image: the tools
// stay read-only under /root/.bbot, the cache bookkeeping is copied once so
// bbot does not try to run its Ansible dependency installer on first scan.
func prepareData(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("data directory is required")
	}
	home := filepath.Join(dataDir, "home")
	deps := filepath.Join(dataDir, "deps")
	for _, d := range []string{home, deps, filepath.Join(deps, "cache"), filepath.Join(deps, "temp"), filepath.Join(deps, "lib")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}
	tools := filepath.Join(deps, "tools")
	if _, err := os.Lstat(tools); errors.Is(err, os.ErrNotExist) {
		if err := os.Symlink("/root/.bbot/tools", tools); err != nil {
			return fmt.Errorf("link bbot tools: %w", err)
		}
	}
	status := filepath.Join(deps, "cache", "depsinstaller", "setup_status.json")
	if _, err := os.Stat(status); errors.Is(err, os.ErrNotExist) {
		if err := os.CopyFS(filepath.Join(deps, "cache"), os.DirFS("/opt/bbot-cache")); err != nil {
			log.Printf("[bbot] seed dependency cache: %v (continuing; first scan may check deps)", err)
		}
	}
	return nil
}

func detectBbotVersion(bin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
	if err != nil {
		log.Printf("[bbot] version check failed: %v", err)
		return ""
	}
	re := regexp.MustCompile(`\b(\d+\.\d+\.\d+)\b`)
	if m := re.FindSubmatch(out); len(m) == 2 {
		return string(m[1])
	}
	return ""
}

func (m *manager) start(req bbot.ScanRequest) (bbot.Scan, error) {
	seeds, err := validateSeeds(req.Seeds)
	if err != nil {
		return bbot.Scan{}, err
	}
	preset := strings.ToLower(strings.TrimSpace(req.Preset))
	if preset != "" && preset != "passive" {
		return bbot.Scan{}, fmt.Errorf("preset %q is not enabled: this sidecar runs passive (Mode P) scans only", preset)
	}
	name := strings.ToLower(strings.TrimSpace(req.ScanName))
	if name == "" {
		name = "recon-" + time.Now().UTC().Format("20060102-150405")
	}
	if !scanNameRe.MatchString(name) {
		return bbot.Scan{}, errors.New("scan_name must match [a-z0-9][a-z0-9_-]{0,40}")
	}
	wait := m.defaultWait
	if req.TimeoutSeconds > 0 {
		wait = time.Duration(req.TimeoutSeconds) * time.Second
		if wait < 60*time.Second {
			wait = 60 * time.Second
		}
		if wait > 4*time.Hour {
			wait = 4 * time.Hour
		}
	}

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return bbot.Scan{}, errBusy
	}
	id, err := randomID()
	if err != nil {
		m.mu.Unlock()
		return bbot.Scan{}, err
	}
	dir := filepath.Join(m.dataDir, "jobs", id)
	if err := os.MkdirAll(filepath.Join(dir, "out"), 0o755); err != nil {
		m.mu.Unlock()
		return bbot.Scan{}, fmt.Errorf("create job directory: %w", err)
	}
	j := &job{id: id, scanName: name, status: "queued", seeds: seeds, dir: dir}
	m.jobs[id] = j
	m.order = append(m.order, id)
	m.running = true
	m.mu.Unlock()

	go m.run(j, wait)
	return j.snapshot(false), nil
}

func (m *manager) run(j *job, wait time.Duration) {
	defer func() {
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()

	outDir := filepath.Join(j.dir, "out")
	args := []string{"-s"}
	args = append(args, j.seeds...)
	args = append(args,
		"-m", strings.Join(passiveModules, ","),
		"-n", j.scanName,
		"-o", outDir,
		"-om", "json",
		"--no-deps", "-y", "--no-color",
	)

	cmd := exec.CommandContext(ctx, m.bbotBin, args...)
	cmd.Dir = j.dir
	cmd.Env = append(os.Environ(),
		"HOME="+filepath.Join(m.dataDir, "home"),
		"BBOT_SHARED_DEPS_DIR="+filepath.Join(m.dataDir, "deps"),
		"PYTHONDONTWRITEBYTECODE=1",
	)
	logPath := filepath.Join(j.dir, "scan.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		j.finish("failed", -1, "create scan log: "+err.Error(), 0)
		return
	}
	defer logFile.Close()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd) }
	cmd.WaitDelay = 10 * time.Second

	j.mu.Lock()
	j.status = "running"
	j.started = time.Now()
	j.mu.Unlock()

	runErr := cmd.Run()
	exitCode := 0
	if runErr != nil {
		exitCode = -1
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		}
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		j.finish("failed", exitCode, fmt.Sprintf("scan exceeded its %s timeout", wait), 0)
		return
	case runErr != nil:
		j.finish("failed", exitCode, "bbot exited: "+runErr.Error(), 0)
		return
	}

	outputPath := filepath.Join(outDir, j.scanName, "output.json")
	fi, err := os.Stat(outputPath)
	if err != nil {
		j.finish("failed", exitCode, "bbot finished but produced no output.json", 0)
		return
	}
	if fi.Size() > maxOutputBytes {
		j.finish("failed", exitCode, fmt.Sprintf("output.json is %d bytes, over the %d-byte cap", fi.Size(), maxOutputBytes), 0)
		return
	}
	j.finish("done", exitCode, "", fi.Size())
}

func (j *job) finish(status string, exitCode int, errText string, size int64) {
	j.mu.Lock()
	j.status = status
	j.exitCode = exitCode
	j.errText = errText
	j.outputSize = size
	j.finished = time.Now()
	j.mu.Unlock()
}

func (m *manager) scan(id string) (bbot.Scan, bool) {
	m.mu.Lock()
	j := m.jobs[id]
	m.mu.Unlock()
	if j == nil {
		return bbot.Scan{}, false
	}
	return j.snapshot(true), true
}

func (m *manager) outputPath(id string) (string, bool) {
	m.mu.Lock()
	j := m.jobs[id]
	m.mu.Unlock()
	if j == nil {
		return "", false
	}
	s := j.snapshot(false)
	if s.Status != "done" {
		return "", false
	}
	return filepath.Join(j.dir, "out", j.scanName, "output.json"), true
}

func (m *manager) list(limit int) []bbot.Scan {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	out := make([]bbot.Scan, 0, limit)
	for i := len(m.order) - 1; i >= 0 && len(out) < limit; i-- {
		if j := m.jobs[m.order[i]]; j != nil {
			out = append(out, j.snapshot(false))
		}
	}
	return out
}

func (m *manager) busy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

func validateSeeds(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("seeds is required")
	}
	if len(raw) > maxSeeds {
		return nil, fmt.Errorf("at most %d seeds per scan", maxSeeds)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s := strings.ToLower(strings.TrimSpace(v))
		s = strings.TrimSuffix(s, ".")
		if s == "" {
			continue
		}
		norm, err := normalizeSeed(s)
		if err != nil {
			return nil, fmt.Errorf("invalid seed %q: %w", v, err)
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, errors.New("seeds is required")
	}
	if len(out) > maxSeeds {
		return nil, fmt.Errorf("at most %d distinct seeds per scan", maxSeeds)
	}
	return out, nil
}

func normalizeSeed(s string) (string, error) {
	if len(s) > 253 {
		return "", errors.New("too long")
	}
	if strings.ContainsAny(s, " \t\r\n\"'`@?#\\") || strings.Contains(s, "..") {
		return "", errors.New("contains a forbidden character or sequence")
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), nil
	}
	if strings.ContainsAny(s, "/:") {
		return "", errors.New("not a domain, IP address or CIDR")
	}
	if !domainRe.MatchString(s) {
		return "", errors.New("not a domain, IP address or CIDR")
	}
	return s, nil
}

func randomID() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func readLogTail(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	start := fi.Size() - maxLogTailBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, maxLogTailBytes))
	if err != nil {
		return ""
	}
	return string(b)
}

// --- HTTP API ---

func (m *manager) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, bbot.Health{
			OK:          m.bbotVersion != "",
			Version:     sidecarVersion,
			BbotVersion: m.bbotVersion,
			Busy:        m.busy(),
		})
	})
	mux.HandleFunc("POST /v1/scans", func(w http.ResponseWriter, r *http.Request) {
		var req bbot.ScanRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeErr(w, 400, "invalid request body: "+err.Error())
			return
		}
		s, err := m.start(req)
		if err != nil {
			if errors.Is(err, errBusy) {
				writeErr(w, 409, err.Error())
				return
			}
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 202, s)
	})
	mux.HandleFunc("GET /v1/scans", func(w http.ResponseWriter, r *http.Request) {
		limit := 20
		if v := r.URL.Query().Get("limit"); v != "" {
			if n, err := parseLimit(v); err == nil {
				limit = n
			}
		}
		if m.bbotVersion == "" {
			writeErr(w, 503, "bbot binary is unavailable in this container")
			return
		}
		writeJSON(w, 200, map[string]any{"scans": m.list(limit)})
	})
	mux.HandleFunc("GET /v1/scans/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id) {
			writeErr(w, 400, "invalid scan id")
			return
		}
		s, ok := m.scan(id)
		if !ok {
			writeErr(w, 404, "scan not found")
			return
		}
		writeJSON(w, 200, s)
	})
	mux.HandleFunc("GET /v1/scans/{id}/output", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validID(id) {
			writeErr(w, 400, "invalid scan id")
			return
		}
		path, ok := m.outputPath(id)
		if !ok {
			writeErr(w, 409, "scan has not finished successfully or has no output")
			return
		}
		f, err := os.Open(path)
		if err != nil {
			writeErr(w, 404, "output not found")
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			writeErr(w, 404, "output not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, "output.json", fi.ModTime(), f)
	})
	return mux
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

func parseLimit(v string) (int, error) {
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
		return 0, err
	}
	if n < 1 {
		n = 1
	}
	if n > 100 {
		n = 100
	}
	return n, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func main() {
	addr := flag.String("addr", ":8090", "listen address")
	dataDir := flag.String("data", "/data", "writable data directory")
	bbotBin := flag.String("bbot", "/opt/bbot/bin/bbot", "bbot executable")
	timeout := flag.Duration("scan-timeout", 30*time.Minute, "default scan timeout")
	flag.Parse()

	if _, err := os.Stat(*bbotBin); err != nil {
		log.Printf("[bbot] %s is not available: %v", *bbotBin, err)
	}
	m, err := newManager(*dataDir, *bbotBin, *timeout)
	if err != nil {
		log.Fatalf("[bbot] %v", err)
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           m.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	ctx, stop := signal.NotifyContext(context.Background(), terminationSignals()...)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	log.Printf("[bbot] sidecar %s listening on %s (bbot %q, passive-only)", sidecarVersion, *addr, m.bbotVersion)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[bbot] %v", err)
	}
}
