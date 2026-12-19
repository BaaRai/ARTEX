package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

const (
	targetHealthProbeAttempts = 2
	targetHealthProbeSpacing  = 2 * time.Second
	targetHealthProbeTimeout  = 3 * time.Second
)

type targetLivenessDial func(ctx context.Context, host string, port int) (net.Conn, error)

// probeTargetLiveness runs the pre-pause active liveness check: two TCP/HEAD
// attempts spaced two seconds apart, each with a three-second deadline, through
// the task's pinned sandbox egress dialer. It returns true as soon as one
// attempt receives an HTTP status below 500.
func (s *Server) probeTargetLiveness(ctx context.Context, taskID, hostPort string) bool {
	if s != nil && s.targetHealthProbe != nil {
		return s.targetHealthProbe(ctx, taskID, hostPort)
	}
	return s.probeTargetLivenessDefault(ctx, taskID, hostPort)
}

func (s *Server) probeTargetLivenessDefault(ctx context.Context, taskID, hostPort string) bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	_, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	info, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, taskID)
	if err != nil {
		return false
	}
	pctx := agent.WithSandboxRunInfo(context.Background(), info)
	pol := agent.SandboxEgressPolicy(pctx)
	if pol == nil {
		return false
	}
	dial := func(dctx context.Context, host string, port int) (net.Conn, error) {
		conn, _, err := pol.DialPinned(dctx, host, port, "target_health")
		return conn, err
	}
	return probeTargetLivenessWithDial(ctx, hostPort, dial, waitProbeSpacing)
}

func waitProbeSpacing(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func probeTargetLivenessWithDial(ctx context.Context, hostPort string, dial targetLivenessDial, wait func(context.Context, time.Duration) bool) bool {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	for attempt := 0; attempt < targetHealthProbeAttempts; attempt++ {
		if attempt > 0 && !wait(ctx, targetHealthProbeSpacing) {
			return false
		}
		if ctx.Err() != nil {
			return false
		}
		actx, cancel := context.WithTimeout(ctx, targetHealthProbeTimeout)
		status := probeHTTPHead(actx, host, port, dial, false)
		if status == 0 {
			// A TLS target rejects the plaintext HEAD; retry the same attempt
			// over TLS before declaring the host unreachable.
			status = probeHTTPHead(actx, host, port, dial, true)
		}
		cancel()
		if status > 0 && status < 500 {
			return true
		}
	}
	return false
}

func probeHTTPHead(ctx context.Context, host string, port int, dial targetLivenessDial, useTLS bool) int {
	conn, err := dial(ctx, host, port)
	if err != nil {
		return 0
	}
	defer conn.Close()
	deadline := time.Now().Add(targetHealthProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	c := net.Conn(conn)
	if useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		if err := tc.HandshakeContext(ctx); err != nil {
			return 0
		}
		c = tc
	}
	hostHeader := net.JoinHostPort(host, strconv.Itoa(port))
	if _, err := io.WriteString(c, "HEAD / HTTP/1.0\r\nHost: "+hostHeader+"\r\nConnection: close\r\n\r\n"); err != nil {
		return 0
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return 0
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return 0
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return code
}

// shouldPauseForTargetHealth applies the pre-pause active liveness check,
// clears the transport outage when the target answers, and refuses to pause an
// entire task while another target host:port remains healthy and active.
func (s *Server) shouldPauseForTargetHealth(ctx context.Context, ev traffic.TargetHealthEvent) bool {
	if s == nil || s.m == nil || s.m.stagnation == nil || s.m.stagnation.health == nil {
		return false
	}
	health := s.m.stagnation.health
	if !health.EventCurrent(ev) {
		return false
	}
	if s.probeTargetLiveness(ctx, ev.TaskID, ev.Host) {
		health.RecoverTransport(ev.TaskID, ev.Host, ev.Outage)
		return false
	}
	if health.OtherHealthyTarget(ev.TaskID, ev.Host) {
		return false
	}
	return true
}
