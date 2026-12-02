package agent

import (
	"github.com/mkilijanek/Norma/agentcore"
	"os"
	"regexp"
	"strings"
)

var volatilePrompt = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}|[/\\](tasks|sessions)[/\\]|\[The intent you claimed|(?m)^(?:Current task goal|Task goal):`)

// cachePrefix splits only at an existing paragraph boundary. Joining the parts
// recreates the exact original prompt; instructions and their order are unchanged.
// A custom template without a safe boundary stays unsplit.
func cachePrefix(system []string, boundary int) ([]string, int) {
	if os.Getenv("ARTEX_CACHE_PREFIX") != "1" || len(system) == 0 {
		return system, boundary
	}
	text := system[0]
	loc := volatilePrompt.FindStringIndex(text)
	if loc == nil {
		return system, boundary
	}
	i := strings.LastIndex(text[:loc[0]], "\n\n")
	if i <= 0 {
		return system, boundary
	}
	out := []string{text[:i], text[i+2:]}
	out = append(out, system[1:]...)
	// Preserve already cached deferred/schema guidance when the caller supplied
	// multiple segments. A single-segment system can cache just its stable prefix.
	if boundary > 1 {
		return out, boundary + 1
	}
	return out, 1
}

// Preserve the existing end-of-guidance breakpoint and add an earlier stable
// prefix breakpoint. Otherwise a volatile task/date invalidates the entire
// deferred-tools prompt, even though cachePrefix already split its first part.
func attachPrefixCache(opts *agentcore.Options) {
	if os.Getenv("ARTEX_CACHE_PREFIX") != "1" || opts.DynamicBoundary <= 1 || len(opts.SystemPrompt) < 2 {
		return
	}
	if volatilePrompt.MatchString(opts.SystemPrompt[0]) || !volatilePrompt.MatchString(opts.SystemPrompt[1]) {
		return
	}
	opts.SystemCacheBreakpoints = append(append([]int(nil), opts.SystemCacheBreakpoints...), 1)
}
