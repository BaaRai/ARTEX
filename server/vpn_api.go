package server

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
	"github.com/Autumn-27/artex/sandbox"
)

// --- built-in VPN ---
//
// Operator API only, never an agent tool. The file, the user name and the password
// of a profile are write-only: answers say only whether they are set. Errors have
// fixed texts, or come from vpnconf, which never quotes a value.

const (
	// maxVPNBody leaves room for a file of the largest size written as JSON escapes.
	maxVPNBody = 6*vpnconf.MaxConfigBytes + 64<<10
	maxVPNDNS  = 4
	// maxVPNLogin is what OpenVPN takes.
	maxVPNLogin = 255
)

type vpnProfileDTO struct {
	ID          int64     `json:"id"`
	Label       string    `json:"label"`
	Kind        string    `json:"kind"`
	DNS         string    `json:"dns"`
	NeedsLogin  bool      `json:"needs_login"`
	ConfigSet   bool      `json:"config_set"`
	UsernameSet bool      `json:"username_set"`
	PasswordSet bool      `json:"password_set"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type vpnOptionsDTO struct {
	KillSwitch bool `json:"kill_switch"`
	Lockdown   bool `json:"lockdown"`
	LLM        bool `json:"llm"`
	Services   bool `json:"services"`
}

type vpnLogDTO struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

// vpnNoToken is the code of the only reason that setting the VPN up removes.
const vpnNoToken = "token_missing"

type vpnStatusDTO struct {
	Available         bool           `json:"available"`
	UnavailableReason string         `json:"unavailable_reason"`
	UnavailableCode   string         `json:"unavailable_code"` // vpnNoToken, or empty
	Enforced          bool           `json:"enforced"`
	Route             string         `json:"route"` // direct, proxy or vpn
	State             string         `json:"state"` // vpnapi.State
	Blocked           bool           `json:"blocked"`
	RunnerSynced      bool           `json:"runner_synced"`
	Profile           *vpnProfileRef `json:"profile"`
	Since             *time.Time     `json:"since"`
	ExitIP            string         `json:"exit_ip"`
	TunnelIPs         []string       `json:"tunnel_ips"`
	Server            string         `json:"server"`
	RxBytes           uint64         `json:"rx_bytes"`
	TxBytes           uint64         `json:"tx_bytes"`
	Samples           []vpnSample    `json:"samples"`
	Options           vpnOptionsDTO  `json:"options"`
	Error             string         `json:"error"`
	Log               []vpnLogDTO    `json:"log"`
}

func vpnProfileView(p db.VPNProfile) vpnProfileDTO {
	return vpnProfileDTO{ID: p.ID, Label: p.Label, Kind: p.Kind, DNS: p.DNS, NeedsLogin: p.NeedsLogin,
		ConfigSet: p.Config != "", UsernameSet: p.Username != "", PasswordSet: p.Password != "",
		Active: p.Active, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
}

// vpnProfileReq creates or changes a profile. A field that is left out keeps the
// stored value, and so does an empty config. An empty username, password or dns
// clears it.
type vpnProfileReq struct {
	Label    *string `json:"label"`
	Config   *string `json:"config"`
	Username *string `json:"username"`
	Password *string `json:"password"`
	DNS      *string `json:"dns"`
}

// edit checks r.
func (r vpnProfileReq) edit() (db.VPNProfileEdit, error) {
	e := db.VPNProfileEdit{Label: r.Label, Username: r.Username, Password: r.Password}
	if r.Config != nil && *r.Config != "" {
		if len(*r.Config) > vpnconf.MaxConfigBytes {
			return e, fmt.Errorf("the VPN file is too large: at most %d KiB", vpnconf.MaxConfigBytes>>10)
		}
		cfg, err := vpnconf.Parse([]byte(*r.Config))
		if err != nil {
			return e, err
		}
		e.File = &db.VPNFile{Kind: string(cfg.Kind), Config: *r.Config, NeedsLogin: cfg.NeedsLogin}
	}
	for _, v := range []*string{r.Username, r.Password} {
		if v != nil && (len(*v) > maxVPNLogin || strings.ContainsFunc(*v, unicode.IsControl)) {
			return e, fmt.Errorf("the user name and the password have at most %d bytes and no control characters", maxVPNLogin)
		}
	}
	if r.DNS != nil {
		addrs, err := parseVPNDNS(*r.DNS)
		if err != nil {
			return e, err
		}
		texts := make([]string, len(addrs))
		for i, a := range addrs {
			texts[i] = a.String()
		}
		dns := strings.Join(texts, ", ")
		e.DNS = &dns
	}
	return e, nil
}

// parseVPNDNS reads IP addresses separated by commas. Empty means none.
func parseVPNDNS(raw string) ([]netip.Addr, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Addr, 0, len(parts))
	for _, part := range parts {
		a, err := netip.ParseAddr(strings.TrimSpace(part))
		if err != nil || a.Zone() != "" || len(parts) > maxVPNDNS {
			return nil, fmt.Errorf("dns must be at most %d IP addresses separated by commas", maxVPNDNS)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// vpnWriteErr answers a failed request. An unexpected error is only logged.
func vpnWriteErr(w http.ResponseWriter, err error) {
	var refusal vpnRefusal
	switch {
	case errors.As(err, &refusal), errors.Is(err, db.ErrVPNProfileActive):
		writeErr(w, 409, err.Error())
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "VPN profile not found")
	case errors.Is(err, db.ErrVPNProfileInvalid), errors.Is(err, db.ErrVPNProfileLimit):
		writeErr(w, 400, err.Error())
	default:
		log.Printf("[vpn] store error: %v", err)
		writeErr(w, 500, "VPN store error")
	}
}

// vpnController returns the controller, or answers 503.
func (s *Server) vpnController(w http.ResponseWriter) *vpnController {
	if s.pg(w) == nil {
		return nil
	}
	if s.m.vpn == nil {
		writeErr(w, 503, "the VPN is not set up in this process")
	}
	return s.m.vpn
}

// decodeVPN reads a JSON body. The error of the decoder can quote the body.
func decodeVPN(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxVPNBody)
	if err := decode(w, r, v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "the request is too large")
		} else {
			writeErr(w, 400, "the request is not valid JSON of the expected form")
		}
		return false
	}
	return true
}

func (s *Server) vpnListProfiles(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	profiles, err := pg.ListVPNProfiles()
	if err != nil {
		vpnWriteErr(w, err)
		return
	}
	out := make([]vpnProfileDTO, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, vpnProfileView(p))
	}
	writeJSON(w, 200, map[string]any{"profiles": out})
}

func (s *Server) vpnCreateProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req vpnProfileReq
	if !decodeVPN(w, r, &req) {
		return
	}
	e, err := req.edit()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if e.File == nil {
		writeErr(w, 400, "a VPN file is required")
		return
	}
	p := db.VPNProfile{Kind: e.File.Kind, Config: e.File.Config, NeedsLogin: e.File.NeedsLogin}
	setIfPresent(&p.Label, e.Label)
	setIfPresent(&p.Username, e.Username)
	setIfPresent(&p.Password, e.Password)
	setIfPresent(&p.DNS, e.DNS)
	if p, err = pg.CreateVPNProfile(p); err != nil {
		vpnWriteErr(w, err)
		return
	}
	writeJSON(w, 200, vpnProfileView(p))
}

// vpnUpdateProfile changes a profile. Of the active one it changes only the label.
func (s *Server) vpnUpdateProfile(w http.ResponseWriter, r *http.Request) {
	c := s.vpnController(w)
	if c == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad VPN profile id")
		return
	}
	var req vpnProfileReq
	if !decodeVPN(w, r, &req) {
		return
	}
	e, err := req.edit()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p, err := s.m.pg.UpdateVPNProfile(id, e)
	if err != nil {
		vpnWriteErr(w, err)
		return
	}
	c.renamed(p)
	writeJSON(w, 200, vpnProfileView(p))
}

func (s *Server) vpnDeleteProfile(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad VPN profile id")
		return
	}
	if err := pg.DeleteVPNProfile(id); err != nil {
		vpnWriteErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) vpnConnect(w http.ResponseWriter, r *http.Request) {
	c := s.vpnController(w)
	if c == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad VPN profile id")
		return
	}
	if err := c.connect(r.Context(), id); err != nil {
		vpnWriteErr(w, err)
		return
	}
	writeJSON(w, 200, s.vpnStatusView(c, 0))
}

func (s *Server) vpnDisconnect(w http.ResponseWriter, r *http.Request) {
	c := s.vpnController(w)
	if c == nil {
		return
	}
	if err := c.disconnect(r.Context()); err != nil {
		vpnWriteErr(w, err)
		return
	}
	writeJSON(w, 200, s.vpnStatusView(c, 0))
}

func (s *Server) vpnPutOptions(w http.ResponseWriter, r *http.Request) {
	c := s.vpnController(w)
	if c == nil {
		return
	}
	var edit vpnOptionsEdit
	if !decodeVPN(w, r, &edit) {
		return
	}
	if err := c.setOptions(r.Context(), edit); err != nil {
		vpnWriteErr(w, err)
		return
	}
	writeJSON(w, 200, s.vpnStatusView(c, 0))
}

// vpnStatus answers from memory, so the UI can ask every second. since leaves out
// the samples up to that time.
func (s *Server) vpnStatus(w http.ResponseWriter, r *http.Request) {
	c := s.vpnController(w)
	if c == nil {
		return
	}
	var since int64
	if raw := r.URL.Query().Get("since"); raw != "" {
		var err error
		if since, err = strconv.ParseInt(raw, 10, 64); err != nil {
			writeErr(w, 400, "since must be a time in milliseconds")
			return
		}
	}
	writeJSON(w, 200, s.vpnStatusView(c, since))
}

func (s *Server) vpnStatusView(c *vpnController, since int64) vpnStatusDTO {
	st := c.view()
	out := vpnStatusDTO{
		UnavailableReason: c.unavailable(&st), Enforced: c.mode == sandbox.ModeRequired,
		RunnerSynced: c.confirmed(&st),
		Route:        "direct", State: string(st.tunnel), Profile: st.active, ExitIP: st.exitIP,
		TunnelIPs: []string{}, Samples: []vpnSample{}, Log: []vpnLogDTO{},
		Options: vpnOptionsDTO{KillSwitch: st.opts.KillSwitch, Lockdown: st.opts.Lockdown, LLM: st.opts.LLM, Services: st.opts.Services},
	}
	out.Available = out.UnavailableReason == ""
	if c.token == "" {
		out.UnavailableCode = vpnNoToken
	}
	switch {
	case c.token != "" && st.through():
		out.Route = "vpn"
		// While the runner may still be direct, nothing is known to be blocked.
		out.Blocked = st.tunnel != vpnapi.StateConnected && (out.RunnerSynced || !st.open)
	case s.m.GlobalProxy() != "":
		out.Route = "proxy"
	}
	if c.token == "" {
		out.State = string(vpnapi.StateDisconnected)
	} else {
		out.Error = c.redact(c.problem(&st))
	}
	if st.active != nil && st.tunnel == vpnapi.StateConnected {
		out.Since, out.Server = st.last.Since, st.last.Server
		out.RxBytes, out.TxBytes = st.last.RxBytes, st.last.TxBytes
		for _, ip := range st.last.TunnelIPs {
			out.TunnelIPs = append(out.TunnelIPs, ip.String())
		}
	}
	for _, sample := range st.samples {
		if sample.T > since {
			out.Samples = append(out.Samples, sample)
		}
	}
	for _, line := range st.last.Log {
		out.Log = append(out.Log, vpnLogDTO{At: line.At, Text: c.redact(line.Text)})
	}
	return out
}

// problem is the most important thing that is wrong now.
func (c *vpnController) problem(s *vpnState) string {
	switch {
	case !s.loaded:
		return s.unloaded().Error()
	case !c.confirmed(s):
		return msgVPNRunner
	case s.active != nil:
		return s.err
	}
	return s.pollErr
}
