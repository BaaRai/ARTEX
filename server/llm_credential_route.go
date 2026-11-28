package server

import (
	"strings"

	"github.com/Autumn-27/artex/agent"
)

func sameLLMCredentialRoute(cfg agent.Config, provider, baseURL, proxy string) bool {
	return sameLLMRoute(cfg.Provider(), cfg.BaseURL, cfg.Proxy, provider, baseURL, proxy)
}

func sameLLMRoute(providerA, baseURLA, proxyA, providerB, baseURLB, proxyB string) bool {
	return sameLLMEndpoint(providerA, baseURLA, providerB, baseURLB) &&
		strings.TrimSpace(proxyA) == strings.TrimSpace(proxyB)
}
