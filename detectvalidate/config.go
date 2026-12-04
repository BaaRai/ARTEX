package detectvalidate

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Environment variables. All of them are read once at startup (ConfigFromEnv) and removed from the process
// environment by server.ScrubSecretEnv, so no worker shell can read the credentials and query the detection
// workspace itself (rule 5 of the detection epic: ARTEX must not learn to evade its own rules).
const (
	EnvPrefix        = "ARTEX_DETECT_"
	EnvEnabled       = "ARTEX_DETECT_VALIDATION" // "1" switches validation on; off by default
	EnvWorkspaceID   = "ARTEX_DETECT_LA_WORKSPACE_ID"
	EnvTenantID      = "ARTEX_DETECT_TENANT_ID"
	EnvClientID      = "ARTEX_DETECT_CLIENT_ID"
	EnvClientSecret  = "ARTEX_DETECT_CLIENT_SECRET"
	EnvCredsFile     = "ARTEX_DETECT_CREDENTIALS_FILE" // optional: a 0400 JSON file with the four values (preferred)
	EnvIngestDelay   = "ARTEX_DETECT_INGEST_DELAY"     // ingestion delay, a Go duration, default 10m
	EnvSamples       = "ARTEX_DETECT_SAMPLES"          // "on" keeps up to 5 redacted sample rows; default off: counts only
	EnvProxy         = "ARTEX_DETECT_PROXY"            // optional http, https or socks5 URL; never the recording proxy
	EnvSigmaCompiler = "ARTEX_DETECT_SIGMA_COMPILER"   // path of the operator's compiler executable
	EnvLiveness      = "ARTEX_DETECT_LIVENESS"         // JSON object: data source -> KQL selecting any row of its table
	EnvSigmaArgs     = "ARTEX_DETECT_SIGMA_ARGS"       // its fixed arguments, space separated (for example the pipeline file)
)

// CredentialEnvNames are the variables that carry the service principal and the workspace. They are listed in
// the scrub list explicitly; the rest of ARTEX_DETECT_* goes with them by prefix.
func CredentialEnvNames() []string {
	return []string{EnvWorkspaceID, EnvTenantID, EnvClientID, EnvClientSecret}
}

// Config is the startup configuration. Its String hides the credentials.
type Config struct {
	Enabled       bool
	Creds         Credentials
	MinAge        time.Duration
	SampleRows    int
	EgressProxy   string
	CredsFile     string
	CredsErr      error // a credentials file that could not be used; Build reports it
	SigmaCompiler string
	SigmaArgs     []string
	Liveness      map[string]string
}

func (c Config) String() string {
	return "detectvalidate.Config{enabled=" + strconv.FormatBool(c.Enabled) + "}"
}

// ConfigFromEnv reads the configuration through getenv (os.Getenv in main). Malformed numbers fall back to the
// defaults; the feature is on only with EnvEnabled=1 AND all four credential values.
func ConfigFromEnv(getenv func(string) string) Config {
	g := func(k string) string { return strings.TrimSpace(getenv(k)) }
	c := Config{
		Creds:         Credentials{TenantID: g(EnvTenantID), ClientID: g(EnvClientID), ClientSecret: g(EnvClientSecret), WorkspaceID: g(EnvWorkspaceID)},
		EgressProxy:   g(EnvProxy),
		CredsFile:     g(EnvCredsFile),
		SigmaCompiler: g(EnvSigmaCompiler),
		SigmaArgs:     strings.Fields(g(EnvSigmaArgs)),
	}
	var lv map[string]string
	if json.Unmarshal([]byte(g(EnvLiveness)), &lv) == nil {
		c.Liveness = lv
	}
	if c.CredsFile != "" {
		if fc, err := LoadCredentialsFile(c.CredsFile); err != nil {
			c.CredsErr = err
		} else {
			c.Creds = fc
		}
	}
	c.Enabled = g(EnvEnabled) == "1" && (c.Creds.Complete() || c.CredsErr != nil) // a bad credentials file is reported by Build, not hidden
	if d, err := time.ParseDuration(g(EnvIngestDelay)); err == nil && d > 0 {
		c.MinAge = d
	}
	if strings.EqualFold(g(EnvSamples), "on") {
		c.SampleRows = MaxSampleRowsHard
	}
	return c
}

// Build returns the validator for a configuration, or nil when validation is off (the default). recordingProxyAddr
// is the traffic recording proxy's listen address (-proxy of cmd/artex); a detection proxy equal to it is refused.
func (c Config) Build(recordingProxyAddr string) (Validator, error) {
	if !c.Enabled {
		return nil, nil
	}
	if c.CredsErr != nil {
		return nil, c.CredsErr
	}
	if c.EgressProxy != "" && isRecordingProxy(c.EgressProxy, recordingProxyAddr) {
		return nil, errors.New("the detection proxy is the traffic recording proxy: it would store tokens and telemetry in the traffic store")
	}
	cl, err := NewLogAnalytics(c.Creds, c.EgressProxy)
	if err != nil {
		return nil, err
	}
	var comp SigmaCompiler = UnavailableCompiler{}
	if c.SigmaCompiler != "" {
		comp = ExecCompiler{Path: c.SigmaCompiler, Args: c.SigmaArgs}
	}
	return NewStandard(comp, cl, Options{MinAge: c.MinAge, SampleRows: c.SampleRows, Liveness: c.Liveness}), nil
}

// credentialsFileMax bounds the credentials file.
const credentialsFileMax = 4 << 10

type credentialsJSON struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	WorkspaceID  string `json:"workspace_id"`
}

// LoadCredentialsFile reads the four values from a JSON file (keys tenant_id, client_id, client_secret,
// workspace_id). The file must be a regular file readable by its owner only (no group or other bits), so a
// Compose secret or a 0400 file works and a world-readable copy is refused. Errors never carry file contents.
func LoadCredentialsFile(path string) (Credentials, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Credentials{}, errors.New("the detection credentials file cannot be read")
	}
	if !fi.Mode().IsRegular() || fi.Size() > credentialsFileMax {
		return Credentials{}, errors.New("the detection credentials file is not a small regular file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return Credentials{}, errors.New("the detection credentials file must not be readable by group or others (mode 0400)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, errors.New("the detection credentials file cannot be read")
	}
	var j credentialsJSON
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return Credentials{}, errors.New("the detection credentials file is not the expected JSON object")
	}
	c := Credentials{TenantID: strings.TrimSpace(j.TenantID), ClientID: strings.TrimSpace(j.ClientID), ClientSecret: strings.TrimSpace(j.ClientSecret), WorkspaceID: strings.TrimSpace(j.WorkspaceID)}
	if !c.Complete() {
		return Credentials{}, errors.New("the detection credentials file lacks one of the four values")
	}
	return c, nil
}

// isRecordingProxy reports whether the proxy URL points at the recording proxy's listen address. An address that
// names only a port (":8788") matches that port on any loopback or wildcard host.
func isRecordingProxy(proxyURL, recording string) bool {
	if recording == "" {
		return false
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return false
	}
	ph, pp, err := net.SplitHostPort(u.Host)
	if err != nil {
		return false
	}
	rh, rp, err := net.SplitHostPort(recording)
	if err != nil || pp != rp {
		return false
	}
	local := func(h string) bool {
		switch strings.ToLower(h) {
		case "", "localhost", "127.0.0.1", "::1", "0.0.0.0", "::":
			return true
		}
		return false
	}
	return strings.EqualFold(ph, rh) || (local(ph) && local(rh))
}
