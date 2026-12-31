package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// VPN profiles: stored WireGuard and OpenVPN files, at most one active. This layer
// stores what the caller has checked (vpnconf.Parse), keeps the secrets sealed and
// makes the active profile and the global proxy exclude each other. Moving the
// traffic belongs to the caller.
//
// Writers share the transaction of the proxy pool (proxyPoolTx): its lock orders
// them against each other, against a proxy that is activated and against a key
// rotation.
//
// The secrets are in clear on VPNProfile, so a handler must never return the
// struct as is.

const (
	MaxVPNProfiles          = 50
	MaxVPNProfileLabelRunes = 100
)

var (
	ErrVPNProfileInvalid = errors.New("invalid VPN profile")
	ErrVPNProfileLimit   = fmt.Errorf("the limit of %d VPN profiles is reached", MaxVPNProfiles)
	// ErrVPNProfileActive refuses to delete the active profile, or to change
	// anything but its label.
	ErrVPNProfileActive = errors.New("the VPN profile is active: disconnect it first")
)

var (
	colVPNConfig   = secretColumn{"vpn_profiles", "config", false, ""}
	colVPNUsername = secretColumn{"vpn_profiles", "username", false, ""}
	colVPNPassword = secretColumn{"vpn_profiles", "password", false, ""}
)

// VPNProfile is one row of vpn_profiles.
type VPNProfile struct {
	ID         int64
	Label      string
	Kind       string // vpnconf.Kind
	Config     string
	Username   string
	Password   string
	DNS        string // addresses separated by commas; empty: those of the file or the server
	NeedsLogin bool
	Active     bool
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

const vpnProfileCols = `id, label, kind, config, username, password, dns, needs_login, active, created_at, updated_at`

func scanVPNProfile(row interface{ Scan(...any) error }) (VPNProfile, error) {
	var p VPNProfile
	err := row.Scan(&p.ID, &p.Label, &p.Kind, &p.Config, &p.Username, &p.Password, &p.DNS, &p.NeedsLogin, &p.Active, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return VPNProfile{}, err
	}
	for _, f := range []struct {
		col   secretColumn
		value *string
	}{{colVPNConfig, &p.Config}, {colVPNUsername, &p.Username}, {colVPNPassword, &p.Password}} {
		if *f.value, err = openSecret(f.col, *f.value); err != nil {
			return VPNProfile{}, err
		}
	}
	return p, nil
}

func normalizeVPNLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	switch {
	case label == "":
		return "", fmt.Errorf("%w: a label is required", ErrVPNProfileInvalid)
	case utf8.RuneCountInString(label) > MaxVPNProfileLabelRunes:
		return "", fmt.Errorf("%w: the label exceeds %d characters", ErrVPNProfileInvalid, MaxVPNProfileLabelRunes)
	}
	return label, nil
}

// sealVPN returns the sealed config, username and password of p.
func sealVPN(p VPNProfile) (config, username, password string, err error) {
	if config, err = sealSecret(colVPNConfig, p.Config); err != nil {
		return
	}
	if username, err = sealSecret(colVPNUsername, p.Username); err != nil {
		return
	}
	password, err = sealSecret(colVPNPassword, p.Password)
	return
}

// ListVPNProfiles returns every profile, oldest first.
func (d *DB) ListVPNProfiles() ([]VPNProfile, error) {
	rows, err := d.Query(`SELECT ` + vpnProfileCols + ` FROM vpn_profiles ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VPNProfile{}
	for rows.Next() {
		p, err := scanVPNProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetVPNProfile returns one profile, sql.ErrNoRows when it does not exist.
func (d *DB) GetVPNProfile(id int64) (VPNProfile, error) {
	return scanVPNProfile(d.QueryRow(`SELECT `+vpnProfileCols+` FROM vpn_profiles WHERE id=$1`, id))
}

// ActiveVPNProfile returns the id, label and kind of the active profile, nil when
// none is active. It reads no secret, so it also works without the right key.
func (d *DB) ActiveVPNProfile() (*VPNProfile, error) {
	p := VPNProfile{Active: true}
	err := d.QueryRow(`SELECT id, label, kind FROM vpn_profiles WHERE active`).Scan(&p.ID, &p.Label, &p.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// CreateVPNProfile stores a new, inactive profile.
func (d *DB) CreateVPNProfile(p VPNProfile) (out VPNProfile, err error) {
	if p.Label, err = normalizeVPNLabel(p.Label); err != nil {
		return out, err
	}
	err = d.proxyPoolTx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM vpn_profiles`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxVPNProfiles {
			return ErrVPNProfileLimit
		}
		config, username, password, err := sealVPN(p)
		if err != nil {
			return err
		}
		out, err = scanVPNProfile(tx.QueryRow(`
INSERT INTO vpn_profiles(label, kind, config, username, password, dns, needs_login)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING `+vpnProfileCols, p.Label, p.Kind, config, username, password, p.DNS, p.NeedsLogin))
		return err
	})
	return out, err
}

// VPNFile is a VPN file with what its parser said about it.
type VPNFile struct {
	Kind       string
	Config     string
	NeedsLogin bool
}

// VPNProfileEdit is a partial update: a nil field keeps the stored value.
type VPNProfileEdit struct {
	Label    *string
	File     *VPNFile
	Username *string
	Password *string
	DNS      *string
}

// UpdateVPNProfile applies edit to profile id. sql.ErrNoRows when it does not
// exist, ErrVPNProfileActive when it is active and edit changes more than its
// label.
func (d *DB) UpdateVPNProfile(id int64, edit VPNProfileEdit) (out VPNProfile, err error) {
	if edit.Label != nil {
		label, err := normalizeVPNLabel(*edit.Label)
		if err != nil {
			return out, err
		}
		edit.Label = &label
	}
	err = d.proxyPoolTx(func(tx *sql.Tx) error {
		stored, err := scanVPNProfile(tx.QueryRow(`SELECT `+vpnProfileCols+` FROM vpn_profiles WHERE id=$1`, id))
		if err != nil {
			return err
		}
		next := stored
		if edit.File != nil {
			next.Kind, next.Config, next.NeedsLogin = edit.File.Kind, edit.File.Config, edit.File.NeedsLogin
		}
		for dst, v := range map[*string]*string{&next.Username: edit.Username, &next.Password: edit.Password, &next.DNS: edit.DNS} {
			if v != nil {
				*dst = *v
			}
		}
		if stored.Active && next != stored {
			return ErrVPNProfileActive
		}
		if edit.Label != nil {
			next.Label = *edit.Label
		}
		config, username, password, err := sealVPN(next)
		if err != nil {
			return err
		}
		out, err = scanVPNProfile(tx.QueryRow(`
UPDATE vpn_profiles
   SET label=$2, kind=$3, config=$4, username=$5, password=$6, dns=$7, needs_login=$8
 WHERE id=$1
RETURNING `+vpnProfileCols, id, next.Label, next.Kind, config, username, password, next.DNS, next.NeedsLogin))
		return err
	})
	return out, err
}

// DeleteVPNProfile removes a profile. sql.ErrNoRows when it does not exist,
// ErrVPNProfileActive when it is the active one.
func (d *DB) DeleteVPNProfile(id int64) error {
	return d.proxyPoolTx(func(tx *sql.Tx) error {
		var active bool
		if err := tx.QueryRow(`SELECT active FROM vpn_profiles WHERE id=$1`, id).Scan(&active); err != nil {
			return err
		}
		if active {
			return ErrVPNProfileActive
		}
		return oneRow(tx.Exec(`DELETE FROM vpn_profiles WHERE id=$1`, id))
	})
}

// ActivateVPNProfile makes profile id the active one and clears the global proxy
// and the active pool entry, in one transaction. sql.ErrNoRows when the profile
// does not exist.
func (d *DB) ActivateVPNProfile(id int64) (out VPNProfile, err error) {
	err = d.proxyPoolTx(func(tx *sql.Tx) error {
		if err := deactivateVPN(tx); err != nil {
			return err
		}
		if out, err = scanVPNProfile(tx.QueryRow(`UPDATE vpn_profiles SET active=true WHERE id=$1 RETURNING `+vpnProfileCols, id)); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE proxy_pool SET active=false WHERE active`); err != nil {
			return err
		}
		return writeGlobalProxy(tx, "")
	})
	return out, err
}

// DeactivateVPNProfiles leaves no profile active.
func (d *DB) DeactivateVPNProfiles() error { return d.proxyPoolTx(deactivateVPN) }

func deactivateVPN(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE vpn_profiles SET active=false WHERE active`)
	return err
}

// VPNOptions are the switches of the VPN.
type VPNOptions struct {
	KillSwitch bool // block while the connected VPN is down
	Lockdown   bool // block whenever no VPN is connected
	LLM        bool // the LLM goes through the VPN too
	Services   bool // notifications and update checks too
}

// The settings of VPNOptions.
const (
	settingVPNKillSwitch = "vpn_kill_switch"
	settingVPNLockdown   = "vpn_lockdown"
	settingVPNLLM        = "vpn_llm"
	settingVPNServices   = "vpn_services"
)

// GetVPNOptions reads the options: the kill switch is on by default, the others
// are off. A stored value that is not a switch is an error, not a default.
func (d *DB) GetVPNOptions() (VPNOptions, error) {
	o := VPNOptions{KillSwitch: true}
	for key, dst := range map[string]*bool{
		settingVPNKillSwitch: &o.KillSwitch, settingVPNLockdown: &o.Lockdown, settingVPNLLM: &o.LLM, settingVPNServices: &o.Services,
	} {
		v, ok, err := d.GetSetting(key)
		if err != nil {
			return VPNOptions{}, fmt.Errorf("read %s: %w", key, err)
		}
		if !ok {
			continue
		}
		if *dst, err = strconv.ParseBool(v); err != nil {
			return VPNOptions{}, fmt.Errorf("read %s: not a switch", key)
		}
	}
	return o, nil
}

// SaveVPNOptions stores o in one statement.
func (d *DB) SaveVPNOptions(o VPNOptions) error {
	return d.SetSettingsAtomic(context.Background(), map[string]string{
		settingVPNKillSwitch: strconv.FormatBool(o.KillSwitch), settingVPNLockdown: strconv.FormatBool(o.Lockdown),
		settingVPNLLM: strconv.FormatBool(o.LLM), settingVPNServices: strconv.FormatBool(o.Services),
	})
}
