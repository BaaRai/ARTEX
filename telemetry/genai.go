package telemetry

import (
	"encoding/json"

	"github.com/Autumn-27/norma/llm"
)

// Attribute keys from the OTel GenAI semantic conventions
// (github.com/open-telemetry/semantic-conventions-genai), plus ARTEX's own
// identifiers under the artex.* namespace.
const (
	AttrOperationName            = "gen_ai.operation.name"
	AttrProviderName             = "gen_ai.provider.name"
	AttrRequestModel             = "gen_ai.request.model"
	AttrConversationID           = "gen_ai.conversation.id"
	AttrAgentName                = "gen_ai.agent.name"
	AttrResponseFinishReasons    = "gen_ai.response.finish_reasons"
	AttrUsageInputTokens         = "gen_ai.usage.input_tokens"
	AttrUsageOutputTokens        = "gen_ai.usage.output_tokens"
	AttrCacheReadInputTokens     = "gen_ai.usage.cache_read.input_tokens"
	AttrCacheCreationInputTokens = "gen_ai.usage.cache_creation.input_tokens"
	AttrOutputMessages           = "gen_ai.output.messages"
	AttrErrorType                = "error.type"

	AttrTaskID     = "artex.task.id"
	AttrLLMProfile = "artex.llm.profile"

	// OperationChat is gen_ai.operation.name for a chat completion.
	OperationChat = "chat"
)

// ProviderName maps an LLM profile format to gen_ai.provider.name. Formats
// without a well-known value in the conventions keep their own name.
func ProviderName(f llm.Format) string {
	switch f {
	case llm.FormatAnthropic:
		return "anthropic"
	case llm.FormatOpenAI, llm.FormatOpenAIResponses:
		return "openai"
	case "bedrock-gateway":
		return "aws.bedrock"
	default:
		return string(f)
	}
}

type messagePart struct {
	Type    string `json:"type"`
	Content string `json:"content"`
}

type outputMessage struct {
	Role         string        `json:"role"`
	Parts        []messagePart `json:"parts"`
	FinishReason string        `json:"finish_reason"`
}

// OutputMessagesJSON renders one assistant reply as gen_ai.output.messages:
// a text part and a reasoning part, each left out when empty.
func OutputMessagesJSON(text, reasoning, finishReason string) string {
	msg := outputMessage{Role: "assistant", Parts: []messagePart{}, FinishReason: finishReason}
	if text != "" {
		msg.Parts = append(msg.Parts, messagePart{Type: "text", Content: text})
	}
	if reasoning != "" {
		msg.Parts = append(msg.Parts, messagePart{Type: "reasoning", Content: reasoning})
	}
	out, _ := json.Marshal([]outputMessage{msg})
	return string(out)
}
