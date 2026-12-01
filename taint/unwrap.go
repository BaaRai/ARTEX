package taint

import (
	"strings"
)

type Unwrapper interface {
	Unwrap() any
}

type NamedTool interface {
	Name() string
}

func UnwrapExtraTool(tool any) any {
	curr := tool
	const maxDepth = 16
	depth := 0

	for depth < maxDepth {
		if unwrapper, ok := curr.(Unwrapper); ok {
			next := unwrapper.Unwrap()
			if next == nil || next == curr {
				break
			}
			curr = next
			depth++
		} else {
			break
		}
	}
	return curr
}

func ClassifySink(toolName string) (SinkType, bool) {
	name := strings.ToLower(strings.TrimSpace(toolName))
	switch name {
	case "bash", "sh", "zsh", "shell", "exec":
		return SinkShell, true
	case "curl", "fetch", "http", "http_fetch", "network_request":
		return SinkNetwork, true
	case "eval", "python_eval", "js_eval", "code_eval":
		return SinkEval, true
	default:
		return "", false
	}
}
