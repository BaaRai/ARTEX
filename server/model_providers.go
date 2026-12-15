package server

import "net/http"

// ModelProviderPreset is a ready-to-use configuration template for an
// OpenAI-compatible model provider (spec P1 model management). ARTEX already
// accepts any OpenAI-compatible profile; these presets save the operator from
// looking up base URLs and default models for the providers the spec calls out.
// They carry no secrets — the operator supplies the API key (or, for the
// subscription router / local OpenCode, points at the local base URL).
type ModelProviderPreset struct {
	Key          string `json:"key"`
	Name         string `json:"name"`
	Format       string `json:"format"` // ARTEX profile format; all are "openai"
	BaseURL      string `json:"base_url"`
	DefaultModel string `json:"default_model"`
	AuthType     string `json:"auth_type"` // "api_key" | "local" (no key; local service)
	DocsURL      string `json:"docs_url"`
	Note         string `json:"note"`
}

// modelProviderPresets are the shipped provider templates. OpenCode and the
// subscription router are local (no API key); the rest are OpenAI-compatible
// hosted endpoints that take the operator's own API key.
var modelProviderPresets = []ModelProviderPreset{
	{"opencode", "OpenCode (local, Go)", "openai", "http://host.docker.internal:8799/v1", "auto", "local",
		"https://opencode.ai", "Local OpenCode / subscription router; no API key — base URL points at the local service."},
	{"deepseek", "DeepSeek", "openai", "https://api.deepseek.com/v1", "deepseek-chat", "api_key",
		"https://api-docs.deepseek.com", "OpenAI-compatible; set your DeepSeek API key."},
	{"glm", "Zhipu GLM", "openai", "https://open.bigmodel.cn/api/paas/v4", "glm-4.6", "api_key",
		"https://open.bigmodel.cn", "Zhipu BigModel OpenAI-compatible endpoint."},
	{"kimi", "Moonshot Kimi", "openai", "https://api.moonshot.cn/v1", "moonshot-v1-128k", "api_key",
		"https://platform.moonshot.cn", "Moonshot (Kimi) OpenAI-compatible endpoint."},
	{"minimax", "MiniMax", "openai", "https://api.minimax.chat/v1", "abab6.5s-chat", "api_key",
		"https://www.minimax.io", "MiniMax OpenAI-compatible endpoint."},
	{"qwen", "Alibaba Qwen (DashScope)", "openai", "https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen-max", "api_key",
		"https://help.aliyun.com/zh/dashscope", "DashScope OpenAI-compatible mode."},
}

// ModelProviderPresets returns a copy of the shipped provider presets.
func ModelProviderPresets() []ModelProviderPreset {
	out := make([]ModelProviderPreset, len(modelProviderPresets))
	copy(out, modelProviderPresets)
	return out
}

// listModelProviderPresets serves GET /api/llm/provider-presets.
func (s *Server) listModelProviderPresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"presets": ModelProviderPresets()})
}
