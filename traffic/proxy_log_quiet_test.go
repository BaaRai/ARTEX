package traffic

import (
	"bytes"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
)

// TestProxyLogFilterDropsCanceledErrors checks that a cancellation logged the
// way go-mitmproxy logs it (error level, message plus a goroutine stack) does
// not reach the output, while ordinary proxy errors still do.
func TestProxyLogFilterDropsCanceledErrors(t *testing.T) {
	var out bytes.Buffer
	logger := log.New()
	logger.SetOutput(&proxyLogFilter{out: &out})
	logger.SetFormatter(&log.TextFormatter{DisableTimestamp: true, DisableColors: true})

	logger.WithFields(log.Fields{"in": "Proxy.attacker.attack", "method": "GET"}).
		Error(`Get "https://example.com/ds3/api/v3/cities": context canceled` + "\n" +
			`goroutine 65216 [running]:` + "\n" +
			`runtime/debug.Stack()` + "\n" + "\t" + `runtime/debug/stack.go:26 +0x5e`)
	logger.WithFields(log.Fields{"in": "Proxy.attacker.attack", "method": "POST"}).
		Error(`Post "https://example.com/otp": context deadline exceeded`)

	if got := out.String(); got != "" {
		t.Fatalf("cancellation lines reached the log output:\n%s", got)
	}

	logger.WithFields(log.Fields{"in": "Proxy.attacker.attack"}).Error("unexpected EOF while reading request body")
	if got := out.String(); !strings.Contains(got, "unexpected EOF") {
		t.Fatalf("a real proxy error was dropped:\n%s", got)
	}
}

// TestProxyLogFilterKeepsUnrelatedErrors checks that a message merely
// mentioning a context, but not a cancellation, is kept.
func TestProxyLogFilterKeepsUnrelatedErrors(t *testing.T) {
	var out bytes.Buffer
	f := &proxyLogFilter{out: &out}
	if _, err := f.Write([]byte("level=error msg=\"context header rejected\"\n")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "context header rejected") {
		t.Fatalf("unrelated line was dropped: %q", out.String())
	}
}

// TestInstallProxyLogFilterIsIdempotent checks that repeated installation does
// not wrap the output more than once.
func TestInstallProxyLogFilterIsIdempotent(t *testing.T) {
	// Save and restore the global logger so the test does not affect others.
	prev := log.StandardLogger().Out
	t.Cleanup(func() { log.SetOutput(prev) })
	log.SetOutput(&bytes.Buffer{})

	// The installer runs once per process; if another test already ran it the
	// wrapper is already in place, which is all this test can assert.
	installProxyLogFilter()
	if _, ok := log.StandardLogger().Out.(*proxyLogFilter); !ok {
		t.Fatalf("output is %T, want *proxyLogFilter", log.StandardLogger().Out)
	}
	// Repeated installation must not stack a second wrapper.
	installProxyLogFilter()
	if n := strings.Count(typeChain(log.StandardLogger().Out), "proxyLogFilter"); n != 1 {
		t.Fatalf("output wrapped %d times", n)
	}
}

// typeChain names the wrappers around w, outermost first.
func typeChain(w any) string {
	var b strings.Builder
	for i := 0; i < 4; i++ {
		switch v := w.(type) {
		case *proxyLogFilter:
			b.WriteString("proxyLogFilter;")
			w = v.out
		default:
			return b.String()
		}
	}
	return b.String()
}
