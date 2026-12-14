// Command artex-adb-broker is the task-scoped ADB protocol broker used by the
// adb shim inside a sandboxed worker or REA MCP container. It listens on a
// loopback address, connects to one exact configured ADB server endpoint
// through the task's SOCKS5 egress proxy, pins one device serial, refuses
// server-wide commands (host:kill, another device transport, host:forward)
// and unsafe device services (reboot, tcpip), and implements local loopback
// adb forward listeners so Frida reaches the device through the same single
// ADB endpoint.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

const (
	dialTimeout    = 10 * time.Second
	maxADBForwards = 64
)

type broker struct {
	endpoint  netip.AddrPort
	proxyAddr string
	serial    string

	fwdMu    sync.Mutex
	forwards map[int]*forward
}

type forward struct {
	ln     net.Listener
	remote string
}

func main() {
	listen := flag.String("listen", "127.0.0.1:5037", "loopback address to listen on")
	endpointArg := flag.String("endpoint", os.Getenv(sandbox.EnvADBEndpoint), "ADB server endpoint ip:port")
	proxyArg := flag.String("proxy", "", "SOCKS5 proxy URL (default: ARTEX_ADB_PROXY, ALL_PROXY)")
	serialArg := flag.String("serial", os.Getenv(sandbox.EnvADBSerial), "single ADB device serial exposed to this task")
	flag.Parse()

	if err := validateListen(*listen); err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-broker:", err)
		os.Exit(2)
	}
	endpoint, err := sandbox.ParseADBEndpoint(*endpointArg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-broker:", err)
		os.Exit(2)
	}
	proxyRaw := strings.TrimSpace(*proxyArg)
	if proxyRaw == "" {
		proxyRaw = firstEnv("ARTEX_ADB_PROXY", "ALL_PROXY", "all_proxy")
	}
	proxyAddr, err := sandbox.ADBSOCKS5ProxyAddr(proxyRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-broker:", err)
		os.Exit(2)
	}
	serial := strings.TrimSpace(*serialArg)
	if !sandbox.ValidADBSerial(serial) {
		fmt.Fprintln(os.Stderr, "artex-adb-broker: ARTEX_ADB_SERIAL must name one device serial")
		os.Exit(2)
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-broker: listen:", err)
		os.Exit(1)
	}
	defer ln.Close()

	b := &broker{
		endpoint:  endpoint,
		proxyAddr: proxyAddr,
		serial:    serial,
		forwards:  map[int]*forward{},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	fmt.Fprintf(os.Stderr, "artex-adb-broker: listening on %s -> %s via %s serial=%s\n", ln.Addr(), endpoint, proxyAddr, serial)
	b.serve(ln)
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func validateListen(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("listen address %q must be a loopback IP (127.0.0.1 or ::1)", addr)
	}
	return nil
}

func (b *broker) dialUpstream() (net.Conn, error) {
	return sandbox.ADBDialSOCKS5(b.proxyAddr, b.endpoint, dialTimeout)
}

func (b *broker) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go b.handle(conn)
	}
}

func (b *broker) handle(client net.Conn) {
	defer client.Close()
	req, err := sandbox.ADBReadRequest(client)
	if err != nil {
		return
	}
	s := string(req)

	if reqSerial, tport, ok := sandbox.ADBTransportSerial(s); ok {
		if reqSerial != b.serial {
			_ = sandbox.ADBWriteFail(client, "artex-adb-broker: device is not allowed for this task")
			return
		}
		up, err := b.dialUpstream()
		if err != nil {
			_ = sandbox.ADBWriteFail(client, "artex-adb-broker: ADB endpoint is unavailable")
			return
		}
		defer up.Close()
		if err := sandbox.ADBWriteRequest(up, req); err != nil {
			return
		}
		if err := sandbox.ADBRelayTransportAck(client, up, tport); err != nil {
			return
		}
		b.serveTransport(client, up)
		return
	}

	switch {
	case s == "host:version" || s == "host:features" || sandbox.ADBIsFeaturesRequest(s, b.serial):
		b.passthrough(client, req)
	case s == "host:devices" || s == "host:devices-l":
		b.filteredDevices(client, req)
	case s == "host:list-forward":
		b.listForwards(client)
	default:
		_ = sandbox.ADBWriteFail(client, "artex-adb-broker: host request is not allowed for this task")
	}
}

func (b *broker) passthrough(client net.Conn, req []byte) {
	up, err := b.dialUpstream()
	if err != nil {
		_ = sandbox.ADBWriteFail(client, "artex-adb-broker: ADB endpoint is unavailable")
		return
	}
	defer up.Close()
	if err := sandbox.ADBWriteRequest(up, req); err != nil {
		return
	}
	pipeBoth(client, up)
}

func (b *broker) filteredDevices(client net.Conn, req []byte) {
	up, err := b.dialUpstream()
	if err != nil {
		_ = sandbox.ADBWriteFail(client, "artex-adb-broker: ADB endpoint is unavailable")
		return
	}
	defer up.Close()
	if err := sandbox.ADBWriteRequest(up, req); err != nil {
		return
	}
	status, payload, err := sandbox.ADBReadSmartStatusPayload(up)
	if err != nil {
		return
	}
	if status == "OKAY" {
		_ = sandbox.ADBWriteOK(client, sandbox.ADBFilterDevicesPayload(payload, b.serial))
		return
	}
	_ = sandbox.ADBWriteFailPayload(client, payload)
}

func (b *broker) listForwards(client net.Conn) {
	b.fwdMu.Lock()
	ports := make([]int, 0, len(b.forwards))
	for p := range b.forwards {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	var sb strings.Builder
	for _, p := range ports {
		fmt.Fprintf(&sb, "%s tcp:%d %s\n", b.serial, p, b.forwards[p].remote)
	}
	b.fwdMu.Unlock()
	_ = sandbox.ADBWriteOK(client, []byte(sb.String()))
}

func (b *broker) serveTransport(client, up net.Conn) {
	req, err := sandbox.ADBReadRequest(client)
	if err != nil {
		return
	}
	s := string(req)
	switch {
	case strings.HasPrefix(s, "host:forward:"):
		port, err := b.addForward(strings.TrimPrefix(s, "host:forward:"))
		if err != nil {
			_ = sandbox.ADBWriteFail(client, "artex-adb-broker: "+err.Error())
			return
		}
		writeForwardReply(client, port)
	case strings.HasPrefix(s, "host:killforward:"):
		b.removeForwardSpec(strings.TrimPrefix(s, "host:killforward:"))
		_, _ = io.WriteString(client, "OKAYOKAY")
	case s == "host:killforward-all":
		b.removeAllForwards()
		_, _ = io.WriteString(client, "OKAYOKAY")
	case s == "host:list-forward":
		b.listForwards(client)
	case s == "host:features" || sandbox.ADBAllowedDeviceService(s):
		if err := sandbox.ADBWriteRequest(up, req); err != nil {
			return
		}
		pipeBoth(client, up)
	default:
		_ = sandbox.ADBWriteFail(client, "artex-adb-broker: device service is not allowed for this task")
	}
}

func writeForwardReply(w io.Writer, port int) {
	msg := strconv.Itoa(port)
	_, _ = fmt.Fprintf(w, "OKAYOKAY%04x%s", len(msg), msg)
}

func (b *broker) addForward(spec string) (int, error) {
	port, remote, err := sandbox.ADBParseForwardSpec(spec)
	if err != nil {
		return 0, err
	}
	b.fwdMu.Lock()
	defer b.fwdMu.Unlock()
	if len(b.forwards) >= maxADBForwards {
		return 0, errors.New("too many active forward listeners")
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, fmt.Errorf("local forward listener: %w", err)
	}
	actual := ln.Addr().(*net.TCPAddr).Port
	if _, exists := b.forwards[actual]; exists {
		_ = ln.Close()
		return 0, errors.New("forward port is already registered")
	}
	b.forwards[actual] = &forward{ln: ln, remote: remote}
	go b.acceptForward(ln, remote)
	return actual, nil
}

func (b *broker) removeForwardSpec(spec string) {
	port, err := sandbox.ADBParseForwardLocal(spec)
	if err != nil {
		return
	}
	b.removeForwardPort(port)
}

func (b *broker) removeForwardPort(port int) {
	b.fwdMu.Lock()
	f := b.forwards[port]
	delete(b.forwards, port)
	b.fwdMu.Unlock()
	if f != nil {
		_ = f.ln.Close()
	}
}

func (b *broker) removeAllForwards() {
	b.fwdMu.Lock()
	fwds := b.forwards
	b.forwards = map[int]*forward{}
	b.fwdMu.Unlock()
	for _, f := range fwds {
		_ = f.ln.Close()
	}
}

func (b *broker) acceptForward(ln net.Listener, remote string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go b.tunnelForward(conn, remote)
	}
}

// tunnelForward opens a fresh ADB transport through the SOCKS5 proxy and sends
// the remote forward service (tcp:<port> or localabstract:<name>) on it, then
// pipes the container's loopback client to the device stream.
func (b *broker) tunnelForward(client net.Conn, remote string) {
	defer client.Close()
	up, err := b.dialUpstream()
	if err != nil {
		return
	}
	defer up.Close()
	if err := sandbox.ADBWriteRequest(up, []byte("host:tport:serial:"+b.serial)); err != nil {
		return
	}
	var st [4]byte
	if _, err := io.ReadFull(up, st[:]); err != nil || string(st[:]) != "OKAY" {
		return
	}
	var id [8]byte
	if _, err := io.ReadFull(up, id[:]); err != nil {
		return
	}
	if err := sandbox.ADBWriteRequest(up, []byte(remote)); err != nil {
		return
	}
	if _, err := io.ReadFull(up, st[:]); err != nil || string(st[:]) != "OKAY" {
		return
	}
	pipeBoth(client, up)
}

func pipeBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyFn := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyFn(b, a)
	go copyFn(a, b)
	<-done
	<-done
}
