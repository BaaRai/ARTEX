package taint

import (
	"hash/fnv"
	"sync"
	"time"
)

type SinkType string

const (
	SinkShell   SinkType = "shell"
	SinkNetwork SinkType = "network"
	SinkEval    SinkType = "eval"
)

const WindowSize = 16

type TaintLabel struct {
	SourceToolCallID string
	Sink             SinkType
	MatchedSnippet   string
	Timestamp        time.Time
}

type Ledger struct {
	mu      sync.RWMutex
	windows map[uint64]string
}

func NewLedger() *Ledger {
	return &Ledger{
		windows: make(map[uint64]string),
	}
}

func hashWindow(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

func (l *Ledger) Observe(toolCallID string, output []byte) {
	if len(output) < WindowSize {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	for i := 0; i <= len(output)-WindowSize; i++ {
		h := hashWindow(output[i : i+WindowSize])
		if _, exists := l.windows[h]; !exists {
			l.windows[h] = toolCallID
		}
	}
}

func (l *Ledger) Check(sink SinkType, input []byte) []TaintLabel {
	if len(input) < WindowSize {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	seenSources := make(map[string]bool)
	var labels []TaintLabel

	for i := 0; i <= len(input)-WindowSize; i++ {
		windowBytes := input[i : i+WindowSize]
		h := hashWindow(windowBytes)
		if sourceID, found := l.windows[h]; found {
			if !seenSources[sourceID] {
				seenSources[sourceID] = true
				labels = append(labels, TaintLabel{
					SourceToolCallID: sourceID,
					Sink:             sink,
					MatchedSnippet:   string(windowBytes),
					Timestamp:        time.Now().UTC(),
				})
			}
		}
	}
	return labels
}
