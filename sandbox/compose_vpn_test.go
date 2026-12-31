package sandbox

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// artex-vpn is optional and is the only service that may configure a network:
// without the profile and the token nothing changes for an existing install.
func TestComposeVPNIsOptionalAndTheOnlyOneWithNetAdmin(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml"} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile("../" + file)
			if err != nil {
				t.Fatal(err)
			}
			var project struct {
				Services map[string]struct {
					Profiles    []string
					Privileged  bool
					CapDrop     []string `yaml:"cap_drop"`
					CapAdd      []string `yaml:"cap_add"`
					Devices     []string
					Ports       []string
					ReadOnly    bool     `yaml:"read_only"`
					SecurityOpt []string `yaml:"security_opt"`
					Environment map[string]string
				}
			}
			if err := yaml.Unmarshal(raw, &project); err != nil {
				t.Fatal(err)
			}
			for name, s := range project.Services {
				if name != "artex-vpn" && (s.Privileged || len(s.Devices) > 0 || slices.Contains(s.CapAdd, "NET_ADMIN")) {
					t.Errorf("%s can configure a network", name)
				}
			}
			vpn := project.Services["artex-vpn"]
			if !slices.Equal(vpn.Profiles, []string{"vpn"}) {
				t.Errorf("profiles = %v", vpn.Profiles)
			}
			if !slices.Equal(vpn.CapDrop, []string{"ALL"}) || !slices.Equal(vpn.CapAdd, []string{"NET_ADMIN"}) ||
				vpn.Privileged || !vpn.ReadOnly || !slices.Contains(vpn.SecurityOpt, "no-new-privileges:true") {
				t.Errorf("artex-vpn has other privileges than NET_ADMIN: %+v", vpn)
			}
			if len(vpn.Ports) > 0 {
				t.Errorf("artex-vpn publishes %v", vpn.Ports)
			}
			for _, name := range []string{"artex", "artex-runner", "artex-vpn"} {
				if got := project.Services[name].Environment["ARTEX_VPN_TOKEN"]; got != "${ARTEX_VPN_TOKEN:-}" {
					t.Errorf("%s: ARTEX_VPN_TOKEN = %q", name, got)
				}
			}
			for _, name := range []string{"artex", "artex-runner"} {
				if got := project.Services[name].Environment["ARTEX_VPN_SOCKS_ADDR"]; got != "${ARTEX_VPN_SOCKS_ADDR:-artex-vpn:1080}" {
					t.Errorf("%s: ARTEX_VPN_SOCKS_ADDR = %q", name, got)
				}
			}
			if got := "../" + file; !composeNetworkInternal(t, got, "vpn-net") || !slices.Contains(composeServiceNetworks(t, got, "artex"), "vpn-net") {
				t.Error("the panel does not reach artex-vpn on an internal network")
			}
		})
	}
}
