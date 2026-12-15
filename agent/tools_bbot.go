package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/Autumn-27/artex/bbot"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// bbot recon tools. The optional sidecar (ARTEX_BBOT_URL) runs passive bbot
// scans outside the sandbox worker, where DNS and the third-party recon sources
// are reachable. Authorization stays here: every seed must be covered by the
// task's operator-approved scope before a scan starts, and the returned output
// is written into the run directory for the existing ingest_bbot tool.
//
// The sidecar only accepts passive (Mode P) seeds-only scans. Active modules
// would contact the target outside the per-task egress proxy, which is exactly
// the boundary the sandbox exists to keep.

const (
	bbotPollTimeout   = 90 * time.Second
	bbotStatusTimeout = 15 * time.Second
	bbotStartTimeout  = 30 * time.Second
	bbotFetchTimeout  = 2 * time.Minute
)

func (t *ToolSet) bbotClient() *bbot.Client { return bbot.FromEnv() }

// DropUnconfiguredBbotTools removes the bbot_* tools when ARTEX_BBOT_URL is
// unset, so workers do not carry unusable schemas. WorkerTools() still includes
// them for DB catalog seeding.
func (t *ToolSet) DropUnconfiguredBbotTools(tools []actool.CoreTool) []actool.CoreTool {
	if t.bbotClient().Configured() {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if strings.HasPrefix(tool.Name(), "bbot_") {
			continue
		}
		out = append(out, tool)
	}
	return out
}

func bbotUnavailable(err error) (actool.Result, error) {
	if errors.Is(err, bbot.ErrNotConfigured) {
		return actool.Errorf("bbot recon is not configured: set ARTEX_BBOT_URL to the bbot sidecar (for example http://bbot:8090) and restart ARTEX"), nil
	}
	return actool.Errorf("bbot recon request failed: " + err.Error()), nil
}

// bbotSeedInScope reports whether one seed is covered by the task's approved
// egress scope. CIDR seeds must be fully contained; an IP must be covered by an
// approved CIDR; a name goes through the same domain allowlist the egress proxy
// uses (including the task's deny rules).
func bbotSeedInScope(seed string, info SandboxRunInfo, pol *sandbox.EgressPolicy) bool {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(seed), "."))
	cidrs := make([]netip.Prefix, 0, len(info.ScopeCIDRs))
	for _, raw := range info.ScopeCIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
			cidrs = append(cidrs, p)
		}
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		for _, c := range cidrs {
			if c.Bits() <= p.Bits() && c.Contains(p.Addr()) {
				return true
			}
		}
		return false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		for _, c := range cidrs {
			if c.Contains(a) {
				return true
			}
		}
		return false
	}
	return pol.HostInScope(s)
}

// checkBbotSeeds refuses a scan whose seeds are not in the operator-approved
// task scope. Target-gate approval alone does not widen this list.
func checkBbotSeeds(ctx context.Context, seeds []string) error {
	info, err := CurrentSandboxRunInfo(ctx)
	if err != nil {
		return fmt.Errorf("bbot_recon needs a task context: %w", err)
	}
	if strings.TrimSpace(info.TaskID) == "" {
		return errors.New("bbot_recon needs a task context; it is not available in a standalone chat")
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		return fmt.Errorf("build the task scope policy: %w", err)
	}
	if len(info.DenyRules) > 0 {
		if err := pol.SetDeny(info.DenyRules); err != nil {
			return fmt.Errorf("apply the task deny rules: %w", err)
		}
	}
	var denied []string
	for _, s := range seeds {
		if !bbotSeedInScope(s, info, pol) {
			denied = append(denied, s)
		}
	}
	if len(denied) > 0 {
		return fmt.Errorf("seed(s) not in the task's operator-approved scope: %s. Approve them in Task Scope first; target-gate approval clears the tool call only and does not widen sandbox or recon scope", strings.Join(denied, ", "))
	}
	return nil
}

func safeBbotScanName(name, id string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	ok := name != "" && len(name) <= 41
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			ok = false
		}
	}
	if !ok {
		return "scan-" + id
	}
	return name
}

// mkdirAllInRoot creates the parents of rel inside the confined work root.
func mkdirAllInRoot(w *workRoot, rel string) error {
	cur := ""
	for _, part := range strings.Split(rel, "/") {
		if part == "" || part == "." {
			continue
		}
		cur = path.Join(cur, part)
		if err := w.Mkdir(cur, 0o775); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}

func (t *ToolSet) bbotStatus() actool.CoreTool {
	return readTool(
		"bbot_status",
		"Check the optional bbot recon sidecar: health, sidecar and bbot versions, and whether a scan is running. Call it once before the first bbot_recon in a task; if it reports that the service is not configured, tell the operator instead of retrying.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			c := t.bbotClient()
			if !c.Configured() {
				return bbotUnavailable(bbot.ErrNotConfigured)
			}
			ctx, cancel := context.WithTimeout(ctx, bbotStatusTimeout)
			defer cancel()
			h, err := c.Health(ctx)
			if err != nil {
				return bbotUnavailable(err)
			}
			return jsonResult(map[string]any{"url": c.BaseURL(), "health": h})
		})
}

func (t *ToolSet) bbotRecon() actool.CoreTool {
	return writeToolTC(
		"bbot_recon",
		"Start a passive bbot recon scan (Mode P, seeds only, no target contact) on the recon sidecar. The sidecar has DNS and the third-party sources the sandboxed worker cannot reach. Every seed must already be covered by this task's operator-approved scope; target-gate approval alone is not enough. Returns a scan id; poll it with bbot_recon_status, then write the result with bbot_recon_fetch and ingest it with ingest_bbot. Use it for breadth-first discovery (subdomains, archived URLs, takeover surface); keep nuclei/httpx/katana/ffuf for work against known hosts.",
		obj(map[string]any{
			"seeds": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "in-scope seeds: domains, IPs or CIDRs (at most 50). No URLs and no wildcards.",
			},
			"scan_name":       str("optional scan name: [a-z0-9][a-z0-9_-]{0,40}; defaults to a timestamped name"),
			"timeout_seconds": intp("optional scan timeout in seconds (60-14400; default 1800)"),
		}, "seeds"),
		func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Seeds          []string `json:"seeds"`
				ScanName       string   `json:"scan_name"`
				TimeoutSeconds int      `json:"timeout_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if len(a.Seeds) == 0 {
				return actool.Errorf("seeds is required"), nil
			}
			if len(a.Seeds) > 50 {
				return actool.Errorf("at most 50 seeds per scan"), nil
			}
			c := t.bbotClient()
			if !c.Configured() {
				return bbotUnavailable(bbot.ErrNotConfigured)
			}
			if err := checkBbotSeeds(ctx, a.Seeds); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ctx, cancel := context.WithTimeout(ctx, bbotStartTimeout)
			defer cancel()
			s, err := c.Start(ctx, bbot.ScanRequest{
				Seeds:          a.Seeds,
				ScanName:       a.ScanName,
				Preset:         "passive",
				TimeoutSeconds: a.TimeoutSeconds,
			})
			if err != nil {
				return bbotUnavailable(err)
			}
			return jsonResult(map[string]any{
				"scan": s,
				"next": "poll with bbot_recon_status (scan_id=" + s.ID + "), then call bbot_recon_fetch and ingest_bbot",
			})
		})
}

func (t *ToolSet) bbotReconStatus() actool.CoreTool {
	return readTool(
		"bbot_recon_status",
		"Wait server-side for a bbot recon scan to finish (or return status immediately with wait_seconds=0). Default wait_seconds=60, max 300. Returns status (queued|running|done|failed|cancelled), seeds, timestamps, exit code, error and the last lines of scan.log. When it returns done, call bbot_recon_fetch.",
		obj(map[string]any{
			"scan_id":      str("scan id returned by bbot_recon"),
			"wait_seconds": intp("optional seconds to wait for completion (default 60, max 300, 0 = instant check)"),
		}, "scan_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ScanID      string `json:"scan_id"`
				WaitSeconds *int   `json:"wait_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := t.bbotClient()
			if !c.Configured() {
				return bbotUnavailable(bbot.ErrNotConfigured)
			}
			waitSecs := 60
			if a.WaitSeconds != nil {
				waitSecs = clampNonNegative(*a.WaitSeconds)
				if waitSecs > 300 {
					waitSecs = 300
				}
			}
			deadline := time.Now().Add(time.Duration(waitSecs) * time.Second)
			reqCtx, cancel := context.WithTimeout(ctx, max(bbotPollTimeout, time.Duration(waitSecs)*time.Second+15*time.Second))
			defer cancel()
			backoff := 2 * time.Second
			for {
				s, err := c.Scan(reqCtx, a.ScanID)
				if err != nil {
					return bbotUnavailable(err)
				}
				raw, _ := json.Marshal(s)
				if waitSecs == 0 || s.Terminal() || !time.Now().Before(deadline) {
					return actool.Text(clipToolJSON(raw)), nil
				}
				sleep := min(backoff, time.Until(deadline))
				if sleep <= 0 {
					return actool.Text(clipToolJSON(raw)), nil
				}
				timer := time.NewTimer(sleep)
				select {
				case <-reqCtx.Done():
					timer.Stop()
					return actool.Text(clipToolJSON(raw)), nil
				case <-timer.C:
				}
				backoff = min(backoff*2, 5*time.Second)
			}
		})
}

func (t *ToolSet) bbotReconFetch() actool.CoreTool {
	return writeToolTC(
		"bbot_recon_fetch",
		"Write a finished bbot recon scan's output.json into your working directory as bbot-output/<scan>/output.json and return the relative path, size and scan name. Then call ingest_bbot on that path: it routes scope_distance 0 assets through insert_assets and every other event to third_party_intel facts. The file is written with the same confinement as the file tools and is refused outside the run directory.",
		obj(map[string]any{
			"scan_id": str("scan id of a finished bbot recon scan"),
		}, "scan_id"),
		func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ScanID string `json:"scan_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			c := t.bbotClient()
			if !c.Configured() {
				return bbotUnavailable(bbot.ErrNotConfigured)
			}
			ctx, cancel := context.WithTimeout(ctx, bbotFetchTimeout)
			defer cancel()
			s, err := c.Scan(ctx, a.ScanID)
			if err != nil {
				return bbotUnavailable(err)
			}
			if s.Status != "done" {
				return actool.Errorf(fmt.Sprintf("scan %s is %s, not done; poll bbot_recon_status first", s.ID, s.Status)), nil
			}
			data, err := c.Output(ctx, s.ID)
			if err != nil {
				return bbotUnavailable(err)
			}
			if tc == nil || strings.TrimSpace(tc.WorkingDir) == "" {
				return actool.Errorf("no working directory for this run"), nil
			}
			rel := path.Join("bbot-output", safeBbotScanName(s.ScanName, s.ID), "output.json")
			var writeErr error
			idErr := RunAsFileToolIdentity(func() {
				w, err := openWorkRoot(t.workBase, tc.WorkingDir)
				if err != nil {
					writeErr = err
					return
				}
				defer w.Close()
				if err := mkdirAllInRoot(w, path.Dir(rel)); err != nil {
					writeErr = err
					return
				}
				writeErr = w.writeFile(rel, data)
			})
			if idErr != nil {
				return actool.Errorf("write bbot output: " + idErr.Error()), nil
			}
			if writeErr != nil {
				return actool.Errorf("write bbot output: " + writeErr.Error()), nil
			}
			return jsonResult(map[string]any{
				"path":      rel,
				"bytes":     len(data),
				"scan_name": s.ScanName,
				"seeds":     s.Seeds,
				"next":      "call ingest_bbot with path " + rel,
			})
		})
}
