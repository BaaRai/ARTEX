package agent

// Recovery from a compaction summary the model cut off at max_tokens: raise the
// output cap up to a ceiling, then split the block. Fork-owned; compaction.go
// calls compressBlock from compress and compressOnce returns the typed error.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// compactionMaxTokensCeiling is the largest output cap a truncated summary is
// retried with when the profile states none. A profile cap above
// compactionMaxTokens is the ceiling instead (the model's limit as configured);
// a profile cap at or below compactionMaxTokens leaves no room to raise, so a
// truncated block is split.
const compactionMaxTokensCeiling = 4096

// compactionMaxSplitDepth bounds how often one block is halved after its
// summary is truncated at the ceiling: a block of n members is summarised in at
// most 2^compactionMaxSplitDepth pieces.
const compactionMaxSplitDepth = 3

// compactionTruncatedError is a summary the model cut off at its output cap.
type compactionTruncatedError struct{ stop string }

func (e *compactionTruncatedError) Error() string {
	return fmt.Sprintf("compaction summary truncated (%s)", e.stop)
}

// tokenCeiling is the highest output cap a retry may use.
func (c *Compactor) tokenCeiling() int {
	if c.maxTokensFn != nil {
		if n := c.maxTokensFn(); n > 0 {
			return n
		}
	}
	return compactionMaxTokensCeiling
}

// blockKey identifies a block by its member ids and by the exact prompt input
// built from them: a member whose content changed after every cap had failed
// is a new request, so it is retried instead of waiting for a restart.
func blockKey(b block, input string) string {
	var sb strings.Builder
	for _, m := range b.Members {
		sb.WriteString(strconv.FormatInt(m, 10))
		sb.WriteByte(',')
	}
	sum := sha256.Sum256([]byte(input))
	sb.WriteByte('#')
	sb.WriteString(hex.EncodeToString(sum[:8]))
	return sb.String()
}

// truncatedAt returns the highest output cap this block's summary (this exact
// input) was cut off at, or 0. The next attempt on the block starts above it, so a later round
// never repeats a request that already failed.
func (c *Compactor) truncatedAt(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncCap[key]
}

func (c *Compactor) noteTruncated(key string, tokens int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.truncCap == nil || len(c.truncCap) > 4096 {
		c.truncCap = map[string]int{}
	}
	if tokens > c.truncCap[key] {
		c.truncCap[key] = tokens
	}
}

func (c *Compactor) compressBlock(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node, depth int) (string, error) {
	key := blockKey(b, buildCompressionInput(g, b, nodeByID))
	tokens := c.maxTokens()
	ceiling := max(c.tokenCeiling(), tokens)
	tried := c.truncatedAt(key)
	if tried >= tokens {
		tokens = tried * 2
	}
	if tokens > ceiling {
		tokens = ceiling
	}
	var lastErr error
	for tokens > tried {
		body, err := c.compressOnce(ctx, g, b, nodeByID, tokens)
		var trunc *compactionTruncatedError
		if !errors.As(err, &trunc) {
			return body, err
		}
		lastErr = err
		tried = tokens
		c.noteTruncated(key, tokens)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		tokens = min(tokens*2, ceiling)
	}
	if len(b.Members) < 2 || depth >= compactionMaxSplitDepth {
		if lastErr == nil {
			lastErr = &compactionTruncatedError{stop: "max_tokens"}
		}
		return "", lastErr
	}
	mid := len(b.Members) / 2
	var parts []string
	for _, half := range []block{
		{Members: b.Members[:mid], Anchors: b.Anchors},
		{Members: b.Members[mid:], Anchors: b.Anchors},
	} {
		part, err := c.compressBlock(ctx, g, half, nodeByID, depth+1)
		if err != nil {
			return "", err
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "\n\n"), nil
}
