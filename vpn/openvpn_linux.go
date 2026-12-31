package vpn

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

const (
	// runDir is on tmpfs, so that the VPN file never reaches a disk.
	runDir = "/run/artex-vpn"
	// ovpnStartTimeout is how long openvpn may take to connect to the
	// management socket.
	ovpnStartTimeout = 10 * time.Second
	// ovpnLoginTimeout is added to the time for finding a server that answers.
	ovpnLoginTimeout = time.Minute
	ovpnStopTimeout  = 3 * time.Second
	maxMgmtLine      = 64 << 10
)

// openvpnTunnel runs the openvpn binary. It is used for one connection: when
// that ends, a new process with newly looked up servers takes its place.
type openvpnTunnel struct {
	plumbing
	dir     string
	process *os.Process
	exited  chan struct{} // closed when process has ended
	mgmt    net.Conn
	readers sync.WaitGroup
}

func (t *openvpnTunnel) Up(ctx context.Context, cfg *vpnconf.Config, user, pass string, events func(vpnapi.State, string)) (Info, error) {
	text, servers, fault := replaceRemotes(cfg.OpenVPN, nil)
	if fault != nil {
		return Info{}, fault
	}
	if err := allowServers(ctx, servers); err != nil {
		return Info{}, faultFirewall
	}
	if err := t.start(ctx, text); err != nil {
		return Info{}, err
	}

	client := &ovpnClient{cfg: cfg, user: user, pass: pass, releases: len(servers)}
	up := make(chan *ovpnUp, 1)
	ended := make(chan *Fault, 1)
	t.readers.Go(func() { ended <- t.converse(client, up, events) })

	ctx, cancel := context.WithTimeout(ctx, time.Duration(len(servers))*ovpnServerTimeout+ovpnLoginTimeout)
	defer cancel()
	var result *ovpnUp
	select {
	case result = <-up:
	case fault := <-ended:
		return Info{}, fault
	case <-ctx.Done():
		return Info{}, faultNoAnswer
	}
	if err := narrowServers(ctx, allowServers, servers, result.server); err != nil {
		return Info{}, err
	}
	if result.options.skippedRoutes > 0 {
		events("", "Skipped "+strconv.Itoa(result.options.skippedRoutes)+" routes that lead around the tunnel or name a host.")
	}
	if err := t.pin(ctx, result.server.Addr().Unmap()); err != nil {
		return Info{}, err
	}
	n, err := t.configure(ctx, result.options.network, events)
	if err != nil {
		return Info{}, err
	}
	t.readers.Go(func() {
		fault := <-ended
		state := vpnapi.StateReconnecting
		if fault.Permanent {
			state = vpnapi.StateError
		}
		events(state, fault.Text)
	})
	return Info{Device: tunnelDevice, IPs: n.addrs, Server: result.server.String(), DNS: result.options.dns, Routes: n.routes}, nil
}

// start runs openvpn and waits until it has read its file and connected to the
// management socket.
func (t *openvpnTunnel) start(ctx context.Context, text string) error {
	version, _ := runCommand(ctx, "", "openvpn", "--version")
	major, minor, ok := parseOpenVPNVersion(string(version))
	if !ok {
		return &Fault{Text: "OpenVPN is not installed.", Permanent: true}
	}
	var err error
	if t.dir, err = os.MkdirTemp(runDir, "openvpn-"); err != nil { // mode 0700
		return faultDevice
	}
	config, socket := filepath.Join(t.dir, "client.conf"), filepath.Join(t.dir, "management.sock")
	if os.WriteFile(config, []byte(text), 0o600) != nil {
		return faultDevice
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return faultDevice
	}
	defer listener.Close()

	// Its output is dropped: the messages about options quote the file.
	cmd := exec.Command("openvpn", openvpnArgs(t.dir, config, socket, major, minor)...)
	cmd.Env = childEnv
	cmd.Dir = t.dir
	// Signals to the group of artex-vpn must not stop it before Down does.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cmd.Start() != nil {
		return faultDevice
	}
	t.process, t.exited = cmd.Process, make(chan struct{})
	exited := t.exited
	go func() {
		_ = cmd.Wait()
		listener.Close() // ends Accept if openvpn has refused the file
		close(exited)
	}()
	_ = listener.SetDeadline(time.Now().Add(ovpnStartTimeout))
	defer context.AfterFunc(ctx, func() { listener.Close() })()
	if t.mgmt, err = listener.Accept(); err != nil {
		return &Fault{Text: "OpenVPN could not be started with this file."}
	}
	// openvpn has read the file by now and does not need it again.
	_ = os.Remove(config)
	return nil
}

// converse handles the management connection until the VPN connection has ended,
// and says why. It sends what was negotiated to up.
func (t *openvpnTunnel) converse(client *ovpnClient, up chan<- *ovpnUp, events eventFunc) *Fault {
	send := func(lines []string) bool {
		for _, line := range lines {
			if _, err := t.mgmt.Write([]byte(line + "\n")); err != nil {
				return false
			}
		}
		return true
	}
	if !send(client.start()) {
		return client.ended()
	}
	lines := bufio.NewScanner(t.mgmt)
	lines.Buffer(nil, maxMgmtLine)
	for lines.Scan() {
		step := client.handle(lines.Text())
		if step.log != "" {
			events("", step.log)
		}
		if step.up != nil {
			up <- step.up
		}
		if step.fault != nil {
			return step.fault
		}
		if !send(step.send) {
			break
		}
	}
	return client.ended()
}

func (t *openvpnTunnel) Down() error {
	if t.process != nil {
		_ = t.process.Signal(syscall.SIGTERM)
		select {
		case <-t.exited:
		case <-time.After(ovpnStopTimeout):
			_ = t.process.Kill()
			<-t.exited
		}
		t.process = nil
	}
	if t.mgmt != nil {
		t.mgmt.Close()
	}
	t.readers.Wait()
	if t.dir != "" {
		_ = os.RemoveAll(t.dir)
		t.dir = ""
	}
	return t.clear()
}

func (t *openvpnTunnel) Counters() (rx, tx uint64) { return deviceCounters() }
