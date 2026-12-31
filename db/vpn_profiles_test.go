package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// openVPN opens the test database without VPN profiles, VPN settings, pool entries
// and global proxy, and leaves it like that.
func openVPN(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	clean := func() {
		for _, q := range []string{`DELETE FROM vpn_profiles`, `DELETE FROM settings WHERE key LIKE 'vpn\_%' OR key='global_proxy'`,
			`DELETE FROM proxy_pool WHERE label LIKE 't-vpn-%'`} {
			if _, err := d.Exec(q); err != nil {
				t.Error(err)
			}
		}
	}
	clean()
	t.Cleanup(func() { clean(); d.Close() })
	return d
}

func addVPN(t *testing.T, d *DB, label string) VPNProfile {
	t.Helper()
	p, err := d.CreateVPNProfile(VPNProfile{Label: label, Kind: "openvpn", Config: "config of " + label,
		Username: "user-" + label, Password: "pass-" + label, DNS: "10.0.0.1", NeedsLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVPNProfileSealedAndRotated(t *testing.T) {
	d := openVPN(t)
	p := addVPN(t, d, "  one ")
	if p.ID == 0 || p.Label != "one" || p.Kind != "openvpn" || p.Active || !p.NeedsLogin || p.DNS != "10.0.0.1" ||
		p.Config != "config of   one " || p.Username != "user-  one " || p.Password != "pass-  one " || p.CreatedAt.IsZero() {
		t.Fatalf("created = %+v", p)
	}
	sealed := func() []string {
		t.Helper()
		var raw [3]string
		if err := d.QueryRow(`SELECT config, username, password FROM vpn_profiles WHERE id=$1`, p.ID).Scan(&raw[0], &raw[1], &raw[2]); err != nil {
			t.Fatal(err)
		}
		for i, v := range raw {
			if !isEncrypted(v) {
				t.Errorf("column %d is stored in clear", i)
			}
		}
		return raw[:]
	}
	before := sealed()

	keyB := []byte(strings.Repeat("v", 32))
	if _, _, err := d.RotateSecretKey(context.Background(), testSecretKey, keyB, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, _, err := d.RotateSecretKey(context.Background(), keyB, testSecretKey, false); err != nil {
			t.Errorf("restore the key: %v", err)
		}
	})
	for i, v := range sealed() {
		if v == before[i] {
			t.Errorf("column %d was not sealed again", i)
		}
	}
	got, err := d.GetVPNProfile(p.ID)
	if err != nil || got.Config != p.Config || got.Username != p.Username || got.Password != p.Password {
		t.Fatalf("after the rotation = %+v, %v", got, err)
	}
}

func TestVPNProfileEdit(t *testing.T) {
	d := openVPN(t)
	p := addVPN(t, d, "a")
	str := func(s string) *string { return &s }

	got, err := d.UpdateVPNProfile(p.ID, VPNProfileEdit{Label: str(" b ")})
	if err != nil || got.Label != "b" || got.Config != p.Config || got.Username != p.Username || got.Password != p.Password || got.DNS != p.DNS {
		t.Fatalf("a label edit = %+v, %v", got, err)
	}
	file := VPNFile{Kind: "wireguard", Config: "other"}
	got, err = d.UpdateVPNProfile(p.ID, VPNProfileEdit{File: &file, Username: str(""), Password: str(""), DNS: str("")})
	if err != nil || got.Kind != "wireguard" || got.Config != "other" || got.NeedsLogin || got.Username != "" || got.Password != "" || got.DNS != "" {
		t.Fatalf("a full edit = %+v, %v", got, err)
	}
	for name, label := range map[string]string{"empty": " ", "too long": strings.Repeat("x", 101)} {
		if _, err := d.UpdateVPNProfile(p.ID, VPNProfileEdit{Label: &label}); !errors.Is(err, ErrVPNProfileInvalid) {
			t.Errorf("%s label: %v", name, err)
		}
		if _, err := d.CreateVPNProfile(VPNProfile{Label: label, Kind: "wireguard", Config: "c"}); !errors.Is(err, ErrVPNProfileInvalid) {
			t.Errorf("%s label on create: %v", name, err)
		}
	}

	// The active profile takes a new label, and the values it already has.
	if _, err := d.ActivateVPNProfile(p.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := d.UpdateVPNProfile(p.ID, VPNProfileEdit{Label: str("c"), File: &file, DNS: str("")}); err != nil || got.Label != "c" || !got.Active {
		t.Errorf("label of the active profile = %+v, %v", got, err)
	}
	for name, edit := range map[string]VPNProfileEdit{
		"file": {File: &VPNFile{Kind: "wireguard", Config: "new"}}, "username": {Username: str("u")}, "password": {Password: str("p")}, "dns": {DNS: str("1.1.1.1")},
	} {
		if _, err := d.UpdateVPNProfile(p.ID, edit); !errors.Is(err, ErrVPNProfileActive) {
			t.Errorf("%s of the active profile: %v", name, err)
		}
	}
	if err := d.DeleteVPNProfile(p.ID); !errors.Is(err, ErrVPNProfileActive) {
		t.Errorf("delete of the active profile: %v", err)
	}
	if err := d.DeactivateVPNProfiles(); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteVPNProfile(p.ID); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"get":      func() error { _, err := d.GetVPNProfile(p.ID); return err }(),
		"update":   func() error { _, err := d.UpdateVPNProfile(p.ID, VPNProfileEdit{Label: str("x")}); return err }(),
		"activate": func() error { _, err := d.ActivateVPNProfile(p.ID); return err }(),
		"delete":   d.DeleteVPNProfile(p.ID),
	} {
		if !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("%s of a missing profile: %v", name, err)
		}
	}
}

func TestVPNProfileLimit(t *testing.T) {
	d := openVPN(t)
	for i := range MaxVPNProfiles {
		addVPN(t, d, fmt.Sprint(i))
	}
	if _, err := d.CreateVPNProfile(VPNProfile{Label: "over", Kind: "openvpn", Config: "c"}); !errors.Is(err, ErrVPNProfileLimit) {
		t.Errorf("one over the limit: %v", err)
	}
	list, err := d.ListVPNProfiles()
	if err != nil || len(list) != MaxVPNProfiles || list[0].Label != "0" || list[0].Config != "config of 0" {
		t.Errorf("list has %d entries, %v", len(list), err)
	}
}

func activeVPN(t *testing.T, d *DB) string {
	t.Helper()
	p, err := d.ActiveVPNProfile()
	if err != nil {
		t.Fatal(err)
	}
	if p == nil {
		return ""
	}
	if p.Config != "" || p.Username != "" || p.Password != "" {
		t.Error("ActiveVPNProfile returns secrets")
	}
	return p.Label
}

func TestActivateVPNClearsProxy(t *testing.T) {
	d := openVPN(t)
	a, b := addVPN(t, d, "a"), addVPN(t, d, "b")
	e, err := d.CreateProxyPoolEntry("t-vpn-pool", "http://t-vpn.example:3128", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ActivateProxyPoolEntry(e.ID, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}

	got, err := d.ActivateVPNProfile(a.ID)
	if err != nil || !got.Active || got.Config != a.Config || got.Password != a.Password {
		t.Fatalf("activate = %+v, %v", got, err)
	}
	if v, _, err := d.GetSetting(GlobalProxySetting); err != nil || v != "" {
		t.Errorf("the global proxy is still set (%v)", err)
	}
	if act, err := d.ActiveProxyPoolEntry(); err != nil || act != nil {
		t.Errorf("a pool entry is still active (%v)", err)
	}
	if got := activeVPN(t, d); got != "a" {
		t.Errorf("active = %q", got)
	}
	if _, err := d.ActivateVPNProfile(b.ID); err != nil {
		t.Fatal(err)
	}
	if got := activeVPN(t, d); got != "b" {
		t.Errorf("after the switch active = %q", got)
	}
}

func TestActivateProxyClearsVPN(t *testing.T) {
	d := openVPN(t)
	p := addVPN(t, d, "a")
	e, err := d.CreateProxyPoolEntry("t-vpn-pool", "http://t-vpn.example:3128", true)
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	for _, c := range []struct {
		name string
		do   func() error
		want string
	}{
		{"refused entry", func() error {
			if _, err := d.ActivateProxyPoolEntry(e.ID, func(string) error { return refused }); !errors.Is(err, refused) {
				return fmt.Errorf("not refused: %v", err)
			}
			return nil
		}, "a"},
		{"no proxy", func() error { return d.SetManualGlobalProxy("") }, "a"},
		{"other settings", func() error { return d.SaveSettings(t.Context(), map[string]string{"workers": "2"}, nil) }, "a"},
		{"pool entry", func() error {
			_, err := d.ActivateProxyPoolEntry(e.ID, func(string) error { return nil })
			return err
		}, ""},
		{"typed in", func() error { return d.SetManualGlobalProxy("http://t-vpn-manual.example:1") }, ""},
	} {
		if _, err := d.ActivateVPNProfile(p.ID); err != nil {
			t.Fatal(err)
		}
		if err := c.do(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := activeVPN(t, d); got != c.want {
			t.Errorf("%s: active VPN = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestVPNOptionsStored(t *testing.T) {
	d := openVPN(t)
	if o, err := d.GetVPNOptions(); err != nil || o != (VPNOptions{KillSwitch: true}) {
		t.Errorf("defaults = %+v, %v", o, err)
	}
	want := VPNOptions{Lockdown: true, LLM: true, Services: true}
	if err := d.SaveVPNOptions(want); err != nil {
		t.Fatal(err)
	}
	if o, err := d.GetVPNOptions(); err != nil || o != want {
		t.Errorf("stored = %+v, %v", o, err)
	}
	if err := d.SetSetting("vpn_lockdown", "maybe"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetVPNOptions(); err == nil {
		t.Error("an unreadable switch was guessed")
	}
}
