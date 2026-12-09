package qai

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ProviderConfig is one configured Quantum AI backend. Credentials are never
// serialized: the API layer returns api_key_hint instead.
type ProviderConfig struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	Vendor      VendorID          `json:"vendor"`
	BaseURL     string            `json:"base_url,omitempty"`
	APIKey      string            `json:"-"`
	ClearAPIKey bool              `json:"-"` // explicit request to remove a stored credential
	APIKeyHint  string            `json:"api_key_hint,omitempty"`
	Region      string            `json:"region,omitempty"`
	Project     string            `json:"project,omitempty"`
	Backend     string            `json:"backend,omitempty"`
	Model       string            `json:"model,omitempty"`
	Proxy       string            `json:"proxy,omitempty"`
	Options     map[string]string `json:"options,omitempty"`
	Enabled     bool              `json:"enabled"`
	Priority    int               `json:"priority"`
	Active      bool              `json:"active"`
	Timeout     time.Duration     `json:"-"`
}

// Clone returns a deep copy so callers can mutate options without sharing state.
func (c ProviderConfig) Clone() ProviderConfig {
	opts := make(map[string]string, len(c.Options))
	for k, v := range c.Options {
		opts[k] = v
	}
	c.Options = opts
	return c
}

// Validate checks the minimum usable configuration for the chosen vendor.
func (c ProviderConfig) Validate() error {
	v, ok := VendorByID(c.Vendor)
	if !ok {
		return fmt.Errorf("unknown vendor %q", c.Vendor)
	}
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("provider name is required")
	}
	switch v.Auth {
	case AuthBearer, AuthAPIKey, AuthOAuth2, AuthAzureToken:
		if strings.TrimSpace(c.APIKey) == "" {
			return fmt.Errorf("vendor %s requires a credential (api key / bearer token)", c.Vendor)
		}
	case AuthAWS:
		if strings.TrimSpace(c.Options["access_key_id"]) == "" || strings.TrimSpace(c.Options["secret_access_key"]) == "" {
			return fmt.Errorf("vendor %s requires aws access_key_id and secret_access_key options", c.Vendor)
		}
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		return fmt.Errorf("vendor %s requires a base URL (use local://in-process for built-in simulators)", c.Vendor)
	}
	if c.BaseURL != "" {
		u, err := url.Parse(c.BaseURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("invalid base URL %q", c.BaseURL)
		}
		isLocal := u.Scheme == "local" && (c.Vendor == "qiskit-aer" || c.Vendor == "nvidia-quantum")
		if u.Scheme != "http" && u.Scheme != "https" && !isLocal {
			return fmt.Errorf("base URL must be http(s): %q", c.BaseURL)
		}
	}
	if c.Timeout < 0 {
		return fmt.Errorf("timeout cannot be negative")
	}
	return nil
}

// Credential is what the HTTP client puts on the wire. OAuth2/Azure tokens are
// supplied as the api key field for simplicity: operators paste an already
// minted token, or set qai_oauth_token_url for client-credentials exchange.
func (c ProviderConfig) Credential() string { return strings.TrimSpace(c.APIKey) }

// Endpoint joins a relative path onto the configured base URL.
func (c ProviderConfig) Endpoint(path string) string {
	return strings.TrimRight(strings.TrimSpace(c.BaseURL), "/") + "/" + strings.TrimLeft(path, "/")
}

// Option returns a normalized provider option (empty when absent).
func (c ProviderConfig) Option(key string) string {
	if c.Options == nil {
		return ""
	}
	return strings.TrimSpace(c.Options[key])
}

// Hint masks a credential for UI display.
func Hint(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + "…" + s[len(s)-4:]
}

// FromEnv resolves ARTEX_QAI_* env vars into an ordered list of providers.
//
//	ARTEX_QAI_VENDOR      = vendor id or alias (default: qai-gateway)
//	ARTEX_QAI_NAME        = display name (default: "ENV QAI")
//	ARTEX_QAI_BASE_URL    = API root
//	ARTEX_QAI_API_KEY     = credential (bearer / api key / OAuth token)
//	ARTEX_QAI_MODEL       = model or QML endpoint name
//	ARTEX_QAI_BACKEND     = hardware backend / target name
//	ARTEX_QAI_REGION      = cloud region (AWS / Azure)
//	ARTEX_QAI_PROJECT     = cloud project / resource id
//	ARTEX_QAI_PROXY       = http/https/socks5 proxy
//	ARTEX_QAI_TIMEOUT     = request timeout (default 120s)
//	ARTEX_QAI_OPTIONS     = JSON object of extra vendor options
//
// Multiple providers can be declared with ARTEX_QAI_PROVIDERS as a JSON array
// of objects with the same field names (snake_case). When set it takes
// precedence over the single-provider variables.
func FromEnv() ([]ProviderConfig, error) {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_QAI_PROVIDERS")); raw != "" {
		var rows []map[string]any
		if err := json.Unmarshal([]byte(raw), &rows); err != nil {
			return nil, fmt.Errorf("ARTEX_QAI_PROVIDERS: %w", err)
		}
		out := make([]ProviderConfig, 0, len(rows))
		for i, row := range rows {
			c, err := fromMap(row)
			if err != nil {
				return nil, fmt.Errorf("ARTEX_QAI_PROVIDERS[%d]: %w", i, err)
			}
			if c.Name == "" {
				c.Name = fmt.Sprintf("ENV QAI %d", i+1)
			}
			c.Enabled = true
			out = append(out, c)
		}
		return out, nil
	}

	vendor := strings.TrimSpace(os.Getenv("ARTEX_QAI_VENDOR"))
	if vendor == "" {
		vendor = "qai-gateway"
	}
	id, ok := ParseVendor(vendor)
	if !ok {
		return nil, fmt.Errorf("ARTEX_QAI_VENDOR: unknown vendor %q", vendor)
	}
	to := 120 * time.Second
	if raw := strings.TrimSpace(os.Getenv("ARTEX_QAI_TIMEOUT")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			to = time.Duration(n) * time.Second
		}
	}
	c := ProviderConfig{
		Name:    strings.TrimSpace(os.Getenv("ARTEX_QAI_NAME")),
		Vendor:  id,
		BaseURL: strings.TrimSpace(os.Getenv("ARTEX_QAI_BASE_URL")),
		APIKey:  strings.TrimSpace(os.Getenv("ARTEX_QAI_API_KEY")),
		Region:  strings.TrimSpace(os.Getenv("ARTEX_QAI_REGION")),
		Project: strings.TrimSpace(os.Getenv("ARTEX_QAI_PROJECT")),
		Backend: strings.TrimSpace(os.Getenv("ARTEX_QAI_BACKEND")),
		Model:   strings.TrimSpace(os.Getenv("ARTEX_QAI_MODEL")),
		Proxy:   strings.TrimSpace(os.Getenv("ARTEX_QAI_PROXY")),
		Enabled: true,
		Timeout: to,
		Options: map[string]string{},
	}
	if c.Name == "" {
		c.Name = "ENV QAI"
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_QAI_OPTIONS")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &c.Options); err != nil {
			return nil, fmt.Errorf("ARTEX_QAI_OPTIONS: %w", err)
		}
	}
	if c.BaseURL == "" {
		if v, ok := VendorByID(id); ok {
			c.BaseURL = v.BaseURL
		}
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("ARTEX_QAI: %w", err)
	}
	return []ProviderConfig{c}, nil
}

func fromMap(row map[string]any) (ProviderConfig, error) {
	var c ProviderConfig
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := row[k]; ok && v != nil {
				if s, ok := v.(string); ok {
					if s = strings.TrimSpace(s); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	c.Name = str("name")
	c.Vendor, _ = ParseVendor(str("vendor", "provider"))
	c.BaseURL = str("base_url", "endpoint")
	if c.BaseURL == "" {
		if v, ok := VendorByID(c.Vendor); ok {
			c.BaseURL = v.BaseURL
		}
	}
	c.APIKey = str("api_key", "token", "credential")
	c.Region = str("region")
	c.Project = str("project", "resource")
	c.Backend = str("backend", "target")
	c.Model = str("model")
	c.Proxy = str("proxy")
	c.Options = map[string]string{}
	if raw, ok := row["options"]; ok {
		switch v := raw.(type) {
		case map[string]any:
			for k, val := range v {
				if s, ok := val.(string); ok {
					c.Options[k] = s
				} else {
					c.Options[k] = fmt.Sprint(val)
				}
			}
		case string:
			if err := json.Unmarshal([]byte(v), &c.Options); err != nil {
				return c, fmt.Errorf("options: %w", err)
			}
		}
	}
	c.Timeout = 120 * time.Second
	if raw := str("timeout_seconds", "timeout"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return c, fmt.Errorf("invalid timeout %q", raw)
		}
		c.Timeout = time.Duration(n) * time.Second
	}
	return c, nil
}
