package traffic

import (
	"io"
	"os"
	"strings"
	"sync"

	log "github.com/sirupsen/logrus"
)

// installProxyLogFilterMu serialises installation and prevents a second
// wrapper when the traffic recorder is opened more than once.
var installProxyLogFilterMu sync.Mutex

// installProxyLogFilter keeps go-mitmproxy's routine cancellation errors out
// of the error stream while the wrapper is not already installed.
//
// go-mitmproxy logs every error it did not expect at error level together with
// a goroutine stack (proxy/helper.go: logErr -> log.Errorf("%v\n%s", err,
// debug.Stack())). Its allowlist only covers broken pipes, TLS handshake
// timeouts and closed connections. A request cancelled when an intent is
// stopped, or a dial cut off by a task deadline, fails with
// "context canceled" or "context deadline exceeded", which are not on that
// list. Every stop then writes one stack dump per in-flight request into the
// panel log stream (/api/logs, the UI log page, the host's docker logs) at
// error level.
//
// logrus is used only by go-mitmproxy in this project; the wrapper drops its
// cancellation lines and passes every other entry through unchanged. It is
// installed when the traffic recorder opens and is idempotent if a test or an
// embedder replaces the output between opens.
func installProxyLogFilter() {
	installProxyLogFilterMu.Lock()
	defer installProxyLogFilterMu.Unlock()
	base := log.StandardLogger().Out
	if base == nil {
		base = os.Stderr
	}
	if _, already := base.(*proxyLogFilter); already {
		return
	}
	log.SetOutput(&proxyLogFilter{out: base})
}

type proxyLogFilter struct {
	out io.Writer
}

func (f *proxyLogFilter) Write(p []byte) (int, error) {
	if isCanceledProxyError(string(p)) {
		// Consume the line: it is a cancellation during teardown, not a proxy
		// failure, and its stack dump would otherwise flood the log stream.
		return len(p), nil
	}
	return f.out.Write(p)
}

// isCanceledProxyError reports whether a logrus-formatted line is one of
// go-mitmproxy's cancellation errors.
func isCanceledProxyError(line string) bool {
	return strings.Contains(line, "context canceled") || strings.Contains(line, "context deadline exceeded")
}
