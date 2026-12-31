package vpn

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

// wireguardTunnel runs wireguard-go in this process.
type wireguardTunnel struct {
	plumbing
	device *device.Device
	stop   chan struct{} // ends watch
	watch  sync.WaitGroup
}

func (t *wireguardTunnel) Up(ctx context.Context, cfg *vpnconf.Config, _, _ string, events func(vpnapi.State, string)) (Info, error) {
	servers := map[string]netip.AddrPort{}
	var allowed []endpoint
	shown := ""
	for _, p := range cfg.WG.Peers {
		if p.Endpoint == "" {
			continue
		}
		server, err := netip.ParseAddrPort(p.Endpoint)
		if err != nil {
			return Info{}, faultServerName
		}
		servers[p.Endpoint] = server
		allowed = append(allowed, endpoint{proto: "udp", addr: server})
		if shown == "" {
			shown = server.String()
		}
	}
	uapi, err := wireguardUAPI(cfg.WG, servers)
	if err != nil {
		return Info{}, err
	}
	if err := allowServers(ctx, allowed); err != nil {
		return Info{}, faultFirewall
	}
	for _, s := range allowed {
		if err := t.pin(ctx, s.addr.Addr()); err != nil {
			return Info{}, err
		}
	}

	n := wireguardNetwork(cfg.WG)
	link, err := tun.CreateTUN(tunnelDevice, n.mtu)
	if err != nil {
		return Info{}, faultDevice
	}
	t.device = device.NewDevice(link, conn.NewDefaultBind(), wireguardLogger(events))
	// The error can quote the configuration.
	if t.device.IpcSet(uapi) != nil {
		return Info{}, faultDevice
	}
	if n, err = t.configure(ctx, n, events); err != nil {
		return Info{}, err
	}
	if t.device.Up() != nil {
		return Info{}, faultDevice
	}
	if err := t.firstHandshake(ctx); err != nil {
		return Info{}, err
	}
	t.stop = make(chan struct{})
	t.watch.Go(func() { t.watchHandshakes(events) })
	return Info{Device: tunnelDevice, IPs: n.addrs, Server: shown, Routes: n.routes}, nil
}

// wireguardLogger passes the errors of wireguard-go on, except those of IpcSet:
// they are logged with the bare format "%v" and can quote a key.
func wireguardLogger(events eventFunc) *device.Logger {
	return &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			if format != "%v" {
				events("", fmt.Sprintf(format, args...))
			}
		},
	}
}

func (t *wireguardTunnel) lastHandshake() time.Time {
	uapi, err := t.device.IpcGet()
	if err != nil {
		return time.Time{}
	}
	return newestHandshake(uapi)
}

// firstHandshake waits for the server. The keepalive that every peer has makes
// the device start a handshake at once.
func (t *wireguardTunnel) firstHandshake(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, wgFirstHandshake)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !t.lastHandshake().IsZero() {
			return nil
		}
		select {
		case <-ticker.C:
		case <-t.device.Wait():
			return faultDevice
		case <-ctx.Done():
			return faultNoAnswer
		}
	}
}

// watchHandshakes reports the tunnel as lost when its last handshake is too old.
func (t *wireguardTunnel) watchHandshakes(events eventFunc) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if time.Since(t.lastHandshake()) <= wgHandshakeAge {
				continue
			}
		case <-t.device.Wait():
		case <-t.stop:
			return
		}
		events(vpnapi.StateReconnecting, faultLost.Text)
		return
	}
}

func (t *wireguardTunnel) Down() error {
	if t.stop != nil {
		close(t.stop)
	}
	t.watch.Wait()
	t.stop = nil // only now: watchHandshakes reads it
	if t.device != nil {
		t.device.Close() // removes tun0
		t.device = nil
	}
	return t.clear()
}

func (t *wireguardTunnel) Counters() (rx, tx uint64) { return deviceCounters() }
