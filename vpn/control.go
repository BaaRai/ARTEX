package vpn

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

const (
	// JSON can write one byte of the file as six, such as "<".
	maxControlBody = 6*vpnconf.MaxConfigBytes + 64<<10
	// disconnectTimeout is below the time that vpnapi.Client waits. Traffic is
	// blocked at once; only the removal of the tunnel may take longer.
	disconnectTimeout = 8 * time.Second
)

// ControlHandler serves the control API of vpnapi. Every request needs the
// token. Errors are {"error": "<fixed text>"} and never quote the request.
func ControlHandler(token string, m *Manager) http.Handler {
	want := sha256.Sum256([]byte("Bearer " + token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "The token is missing or wrong.")
			return
		}
		method, handle := http.MethodPost, http.HandlerFunc(nil)
		switch r.URL.Path {
		case "/v1/status":
			method, handle = http.MethodGet, func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusOK, m.Status())
			}
		case "/v1/connect":
			handle = m.handleConnect
		case "/v1/disconnect":
			handle = m.handleDisconnect
		default:
			writeError(w, http.StatusNotFound, "There is no such endpoint.")
			return
		}
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, "The method is not allowed.")
			return
		}
		handle(w, r)
	})
}

func (m *Manager) handleConnect(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxControlBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "The request is too large.")
			return
		}
		writeError(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	var req vpnapi.ConnectRequest
	// The error of the decoder can quote the request.
	if json.Unmarshal(raw, &req) != nil {
		writeError(w, http.StatusBadRequest, "The request is not valid.")
		return
	}
	switch err := m.Connect(req); {
	case errors.Is(err, errClosing):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSON(w, http.StatusAccepted, struct{}{})
	}
}

func (m *Manager) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), disconnectTimeout)
	defer cancel()
	if m.Disconnect(ctx) != nil {
		// Blocked and disconnected all the same.
		writeJSON(w, http.StatusAccepted, struct{}{})
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

func writeError(w http.ResponseWriter, status int, text string) {
	writeJSON(w, status, map[string]string{"error": text})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
