package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Operator-chosen User-Agent for the shared browser, changeable while it runs.
//
// A dedicated browser-level CDP session auto-attaches to every tab, popup,
// iframe and worker, pauses it at start, applies the override and resumes it.
// Detaching that session restores the browser's own identity, so nothing is
// attached while no User-Agent is set. The value lasts across browser restarts,
// not across server restarts.
//
// Chromium sends no Sec-CH-UA client hints under an override, so they cannot
// contradict it. A service worker's script download keeps the default.

const maxUserAgentLen = 512

var uaAutoAttach = map[string]any{"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}

// SetUserAgent sets the User-Agent of every tab; "" restores the default.
func (b *sharedBrowser) SetUserAgent(ctx context.Context, ua string) error {
	ua = strings.TrimSpace(ua)
	if len(ua) > maxUserAgentLen || strings.IndexFunc(ua, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
		return fmt.Errorf("a User-Agent is at most %d printable ASCII characters", maxUserAgentLen)
	}
	b.launchMu.Lock()
	defer b.launchMu.Unlock()
	b.mu.Lock()
	b.userAgent = ua
	b.mu.Unlock()
	err := b.applyUserAgent(ctx)
	b.broadcastStatus()
	return err
}

// applyUserAgent brings the running browser in line with b.userAgent. The
// caller holds launchMu.
func (b *sharedBrowser) applyUserAgent(ctx context.Context) error {
	b.mu.Lock()
	conn, ua, root := b.conn, b.userAgent, b.uaRoot
	if ua == "" {
		b.uaRoot, b.uaSessions = "", nil
	}
	attached := make([]string, 0, len(b.uaSessions))
	for sid := range b.uaSessions {
		attached = append(attached, sid)
	}
	b.mu.Unlock()
	switch {
	case conn == nil:
		return nil
	case ua == "":
		if root == "" {
			return nil
		}
		_, err := conn.Call(ctx, "", "Target.detachFromTarget", map[string]any{"sessionId": root})
		return err
	case root != "":
		for _, sid := range attached {
			confirmUserAgent(ctx, conn, sid, ua)
		}
		return nil
	}
	raw, err := conn.Call(ctx, "", "Target.attachToBrowserTarget", nil)
	if err != nil {
		return fmt.Errorf("set User-Agent: %w", err)
	}
	var r struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.SessionID == "" {
		return errors.New("set User-Agent: attach to browser failed")
	}
	b.mu.Lock()
	b.uaRoot, b.uaSessions = r.SessionID, map[string]bool{}
	b.mu.Unlock()
	_, err = conn.Call(ctx, r.SessionID, "Target.setAutoAttach", uaAutoAttach)
	return err
}

// onUserAgentAttach configures a target the User-Agent session attached to.
// parent is the session that reported it. It runs on the connection's read
// loop, so the commands, which wait for replies, run in their own goroutine.
func (b *sharedBrowser) onUserAgentAttach(parent string, params json.RawMessage) {
	var p struct {
		SessionID string `json:"sessionId"`
		Waiting   bool   `json:"waitingForDebugger"`
	}
	if json.Unmarshal(params, &p) != nil || p.SessionID == "" {
		return
	}
	b.mu.Lock()
	conn, ua := b.conn, b.userAgent
	ours := conn != nil && parent != "" && (parent == b.uaRoot || b.uaSessions[parent])
	if ours {
		b.uaSessions[p.SessionID] = true
	}
	b.mu.Unlock()
	if !ours {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(b.parent, 5*time.Second)
		defer cancel()
		// Resume only after the override is confirmed: a tab that navigates
		// earlier can load its new process without it.
		confirmUserAgent(ctx, conn, p.SessionID, ua)
		conn.Send(p.SessionID, "Target.setAutoAttach", uaAutoAttach) // cross-site frames, workers
		if p.Waiting {
			conn.Send(p.SessionID, "Runtime.runIfWaitingForDebugger", nil)
		}
	}()
}

// confirmUserAgent applies ua to one session and waits for the browser's reply.
// Pages take the Emulation override; workers only know the Network one, so the
// error from the method a target lacks is ignored.
func confirmUserAgent(ctx context.Context, conn *cdpConn, sid, ua string) {
	for _, method := range []string{"Emulation.setUserAgentOverride", "Network.setUserAgentOverride"} {
		_, _ = conn.Call(ctx, sid, method, map[string]any{"userAgent": ua})
	}
}
