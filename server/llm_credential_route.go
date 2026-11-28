package server

import (
	"strings"

	"github.com/Autumn-27/artex/agent"
)

func sameLLMCredentialRoute(cfg agent.Config, provider, baseURL, proxy string) bool {
	return sameLLMEndpoint(cfg.Provider(), cfg.BaseURL, provider, baseURL) &&
		strings.TrimSpace(cfg.Proxy) == strings.TrimSpace(proxy)
}
