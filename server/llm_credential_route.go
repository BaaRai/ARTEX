package server

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func sameLLMCredentialRoute(cfg agent.Config, provider, baseURL, proxy string) bool {
	return sameLLMRoute(cfg.Provider(), cfg.BaseURL, cfg.Proxy, provider, baseURL, proxy)
}

func clearRawCyberAccessProgram(raw string) string {
	var body map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &body) != nil || body == nil {
		return raw
	}
	var programs map[string]json.RawMessage
	if json.Unmarshal(body["access_programs"], &programs) != nil || programs == nil {
		delete(body, "access_programs")
		encoded, err := marshalJSONWithoutHTMLEscaping(body)
		if err != nil {
			return raw
		}
		return string(encoded)
	}
	delete(programs, "cyber")
	if len(programs) == 0 {
		delete(body, "access_programs")
	} else if encoded, err := marshalJSONWithoutHTMLEscaping(programs); err == nil {
		body["access_programs"] = encoded
	}
	encoded, err := marshalJSONWithoutHTMLEscaping(body)
	if err != nil {
		return raw
	}
	return string(encoded)
}

func marshalJSONWithoutHTMLEscaping(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func sameLLMRoute(providerA, baseURLA, proxyA, providerB, baseURLB, proxyB string) bool {
	return sameLLMEndpoint(providerA, baseURLA, providerB, baseURLB) &&
		strings.TrimSpace(proxyA) == strings.TrimSpace(proxyB)
}

// resolveExtraBody keeps omitted arguments only on their saved route. An
// explicit empty string clears them, including when the route is unchanged.
func resolveExtraBody(input *string, stored *db.LLMProfile, sameRoute bool) string {
	if input != nil {
		if value := strings.TrimSpace(*input); value != "" {
			return value
		}
		return "{}"
	}
	if stored != nil && sameRoute && strings.TrimSpace(stored.ExtraBody) != "" {
		return stored.ExtraBody
	}
	return "{}"
}
