-- Built-in VPN: stored WireGuard and OpenVPN files. Global configuration: the
-- table is not part of a task archive.
--
-- config, username and password are sealed at rest by db/secrets.go (AAD
-- "vpn_profiles.<column>"): the file holds private keys. dns is an optional list
-- of DNS servers, "" for those of the file or the server.
--
-- At most one profile is active: the one the traffic of all tasks leaves
-- through. An active profile and a global proxy exclude each other
-- (db/vpn_profiles.go).
CREATE TABLE IF NOT EXISTS vpn_profiles (
    id          BIGSERIAL PRIMARY KEY,
    label       TEXT NOT NULL CHECK (length(btrim(label)) > 0),
    kind        TEXT NOT NULL CHECK (kind IN ('wireguard', 'openvpn')),
    config      TEXT NOT NULL CHECK (config <> ''),
    username    TEXT NOT NULL DEFAULT '',
    password    TEXT NOT NULL DEFAULT '',
    dns         TEXT NOT NULL DEFAULT '',
    needs_login BOOLEAN NOT NULL DEFAULT false,
    active      BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS vpn_profiles_one_active ON vpn_profiles ((true)) WHERE active;
DROP TRIGGER IF EXISTS trg_vpn_profiles_upd ON vpn_profiles;
CREATE TRIGGER trg_vpn_profiles_upd BEFORE UPDATE ON vpn_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
