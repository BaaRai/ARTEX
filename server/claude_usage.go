package server

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// GET /api/llm/claude-usage feeds the dashboard's Claude subscription panel
// from the rate-limit reports the claude-oauth sidecar relays with each Claude
// response (agent.ClaudeUsageSnapshot), grouped by login and labelled with the
// claude-oauth profiles whose saved token is that login.

var (
	claudeUsageSnapshot      = agent.ClaudeUsageSnapshot
	claudeUsageHold          = agent.ClaudeSubscriptionHold
	claudeUsageProfileSource = (*Server).claudeUsageProfiles
)

type claudeUsageProfile struct {
	name       string
	credential string
}

type claudeUsageWindow struct {
	Window        string   `json:"window"`
	Utilization   *float64 `json:"utilization"` // fraction of the limit, 0..1
	ResetsAt      *string  `json:"resets_at"`
	Status        string   `json:"status,omitempty"`
	Reset         bool     `json:"reset"`
	UsingOverage  bool     `json:"using_overage"`
	OverageStatus string   `json:"overage_status,omitempty"`
	ObservedAt    string   `json:"observed_at"`
}

type claudeUsageHoldState struct {
	Reason   string  `json:"reason"`
	Window   string  `json:"window,omitempty"`
	Until    string  `json:"until"`
	ResetsAt *string `json:"resets_at"`
}

type claudeUsageGroup struct {
	Credential string                `json:"credential"`
	Profiles   []string              `json:"profiles"`
	Hold       *claudeUsageHoldState `json:"hold"`
	Windows    []claudeUsageWindow   `json:"windows"`
}

type claudeUsageResponse struct {
	Stop        float64            `json:"stop"` // share of a window at which new work stops
	Credentials []claudeUsageGroup `json:"credentials"`
}

func (s *Server) getClaudeUsage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	profiles, err := claudeUsageProfileSource(s)
	if err != nil {
		slog.Warn("[claude-usage] could not read LLM profiles", "err", err)
		writeErr(w, 500, "could not read LLM profiles")
		return
	}
	writeJSON(w, 200, buildClaudeUsage(profiles, claudeUsageSnapshot(), claudeUsageHold))
}

// buildClaudeUsage lists the logins of the given profiles that have a reading
// or an active hold, in profile order.
func buildClaudeUsage(profiles []claudeUsageProfile, snap []agent.ClaudeUsageCredential, hold func(string) *agent.ClaudeQuotaError) claudeUsageResponse {
	readings := make(map[string][]agent.ClaudeUsageWindow, len(snap))
	for _, c := range snap {
		readings[c.Credential] = c.Windows
	}
	var order []string
	names := map[string][]string{}
	for _, p := range profiles {
		if _, seen := names[p.credential]; !seen {
			order = append(order, p.credential)
		}
		names[p.credential] = append(names[p.credential], p.name)
	}
	out := claudeUsageResponse{Stop: agent.ClaudeUsageStop, Credentials: []claudeUsageGroup{}}
	for _, cred := range order {
		g := claudeUsageGroup{Credential: cred, Profiles: names[cred], Windows: []claudeUsageWindow{}}
		if h := hold(cred); h != nil {
			g.Hold = &claudeUsageHoldState{Reason: h.Reason, Window: h.LimitType, Until: h.Until.UTC().Format(time.RFC3339), ResetsAt: rfc3339OrNil(h.ResetsAt)}
		}
		for _, rw := range readings[cred] {
			g.Windows = append(g.Windows, claudeUsageWindow{
				Window: rw.Window, Utilization: rw.Utilization, Status: rw.Status, Reset: rw.Reset,
				UsingOverage: rw.UsingOverage, OverageStatus: rw.OverageStatus,
				ResetsAt: timePtrRFC3339(rw.ResetsAt), ObservedAt: rw.ObservedAt.UTC().Format(time.RFC3339),
			})
		}
		if g.Hold != nil || len(g.Windows) > 0 {
			out.Credentials = append(out.Credentials, g)
		}
	}
	return out
}

func rfc3339OrNil(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

func timePtrRFC3339(t *time.Time) *string {
	if t == nil {
		return nil
	}
	return rfc3339OrNil(*t)
}

// claudeUsageProfiles returns the claude-oauth profiles that have a saved
// token, with the token's credential key.
func (s *Server) claudeUsageProfiles() ([]claudeUsageProfile, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	ps, err := s.m.pg.ListProfiles()
	if err != nil {
		return nil, err
	}
	var out []claudeUsageProfile
	for _, p := range ps {
		if p.Format != string(agent.FormatClaudeOAuth) {
			continue
		}
		full, err := s.m.pg.ProfileByID(p.ID)
		if err != nil {
			return nil, err
		}
		if full == nil {
			continue
		}
		if key := agent.ClaudeCredentialKey(full.APIKey); key != "" {
			out = append(out, claudeUsageProfile{name: p.Name, credential: key})
		}
	}
	return out, nil
}
