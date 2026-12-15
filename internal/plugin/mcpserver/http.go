package mcpserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HTTPOptions configures the Streamable HTTP transport.
type HTTPOptions struct {
	// Token, when non-empty, is required as "Authorization: Bearer <token>".
	Token  string
	Logger *slog.Logger
	// MaxBody caps a request body in bytes (default 64 MiB).
	MaxBody int64
}

// ServeHTTP serves MCP over Streamable HTTP on ln until ctx is cancelled.
// It binds whatever listener the caller created; callers should pass a
// loopback listener unless they deliberately expose the service.
func (s *Server) ServeHTTP(ctx context.Context, ln net.Listener, opts HTTPOptions) error {
	if opts.MaxBody <= 0 {
		opts.MaxBody = 64 << 20
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	h := &httpHandler{srv: s, opts: opts, logger: log}
	mux := http.NewServeMux()
	mux.Handle("/mcp", h)
	mux.Handle("/mcp/", h)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		close(done)
	}()
	log.Info("artex-mcp http listening", "addr", ln.Addr().String())
	err := srv.Serve(ln)
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type httpHandler struct {
	srv    *Server
	opts   HTTPOptions
	logger *slog.Logger
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// DNS-rebinding / cross-origin guard: only same-machine origins are allowed.
	if origin := r.Header.Get("Origin"); origin != "" {
		if !localOrigin(origin) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}
	if h.opts.Token != "" {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(h.opts.Token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="artex-mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	switch r.Method {
	case http.MethodGet, http.MethodDelete:
		// No server-initiated SSE stream and no sessions in this implementation.
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.maxBody()))
	if err != nil {
		http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	body = bytesTrim(body)
	if len(body) == 0 {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}

	// A JSON array is a legacy JSON-RPC batch: answer with the array of replies.
	if body[0] == '[' {
		var frames []json.RawMessage
		if err := json.Unmarshal(body, &frames); err != nil {
			http.Error(w, "parse error", http.StatusBadRequest)
			return
		}
		var replies []*rpcResponse
		for _, f := range frames {
			if resp := h.srv.handle(r.Context(), f); resp != nil {
				replies = append(replies, resp)
			}
		}
		if len(replies) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, replies)
		return
	}

	resp := h.srv.handle(r.Context(), body)
	if resp == nil {
		// Notification or client response: nothing to return.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, resp)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

// maxBody applies the configured request cap or the 64 MiB default.
func (h *httpHandler) maxBody() int64 {
	if h.opts.MaxBody > 0 {
		return h.opts.MaxBody
	}
	return 64 << 20
}

func localOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func bytesTrim(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}
