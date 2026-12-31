package vpn

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

const commandTimeout = 10 * time.Second

// InstallFirewall drops everything that would leave the container outside a
// tunnel. It must succeed before anything else is started.
func InstallFirewall(ctx context.Context) error { return allowServers(ctx, nil) }

// firewallWindow is the dnsWindow of the container.
type firewallWindow struct{}

func (firewallWindow) open(ctx context.Context) error {
	resolvConf, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return err
	}
	return applyFirewall(ctx, nil, &dnsRule{servers: upstreamDNS(string(resolvConf))})
}

func (firewallWindow) close(ctx context.Context) error { return applyFirewall(ctx, nil, nil) }

// allowServers replaces the firewall by one that lets traffic to servers out.
func allowServers(ctx context.Context, servers []endpoint) error {
	return applyFirewall(ctx, servers, nil)
}

func applyFirewall(ctx context.Context, servers []endpoint, dns *dnsRule) error {
	if _, err := runCommand(ctx, nftRuleset(servers, dns), "nft", "-f", "-"); err != nil {
		return errors.New("the nftables rules could not be set")
	}
	return nil
}

// childEnv is the whole environment of the programs started here. That of
// artex-vpn holds the token.
var childEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}

// runCommand returns what the program writes to stdout. Its messages are
// dropped, since they can quote the VPN file.
func runCommand(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = childEnv
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.Output()
}
