# Hosting the Artex Security Console on your own server

This guide moves the console from `D:\artex` to a server you control, so the team
can use it over HTTPS without a tunnel. Two paths:

- **Option A – Linux server (recommended):** cheaper, easy TLS, all tools except a
  few Windows-only ones.
- **Option B – Windows Server / Windows PC:** closest to the current setup; copy
  `D:\artex` and keep using the existing binaries.

Read **Before you start** first — the console is a *wrapper around local CLI tools*.
The server, not the browser, performs all scanning, so the tools must exist on the
server too.

---

## Before you start

1. **Scans originate from the server's IP.** Restrict who can log in and which
   targets are allowed; anyone with the password can make your server scan the
   internet.
2. **Tools are per-OS.** `_toolchain\bin\*.exe` do not run on Linux. Option A
   installs Linux builds of the same tools.
3. **The UI has one shared login** (`ARTEX_USER` / `ARTEX_PASS`). It is HTTP Basic
   auth — only safe behind HTTPS.
4. **No isolation.** Jobs run as the service user with network access. Use a
   dedicated low-privilege user, never root/admin.
5. **Reports contain target data.** Back up and protect `artex-ui/reports`.

---

## Option A — Linux server (Ubuntu 22.04/24.04, Debian 12)

### 1. Base packages and a service user

```bash
sudo adduser --system --group --home /opt/artex artex
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git curl unzip \
  build-essential libssl-dev perl libxml-writer-perl nmap nikto \
  default-jre-headless nginx certbot python3-certbot-nginx ufw
```

### 2. Copy the console code

From your Windows machine:

```powershell
scp -r D:\artex\artex-ui user@server:/tmp/artex-ui
```

On the server:

```bash
sudo mkdir -p /opt/artex
sudo cp -r /tmp/artex-ui /opt/artex/
sudo chown -R artex:artex /opt/artex
```

### 3. Python environment

```bash
sudo -u artex python3 -m venv /opt/artex/venv
sudo -u artex /opt/artex/venv/bin/pip install --upgrade pip
sudo -u artex /opt/artex/venv/bin/pip install fastapi "uvicorn[standard]"
```

### 4. Install the tools (Linux builds)

Put binaries in `/opt/artex/tools/bin` (created below) or system-wide
`/usr/local/bin`. Install what your profiles need — start small.

**Go tools** (as root or with `GOBIN=/usr/local/bin`):

```bash
# Go 1.22+ required
wget https://go.dev/dl/go1.22.5.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.22.5.linux-amd64.tar.gz
export PATH=$PATH:/usr/local/go/bin
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/ffuf/ffuf/v2@latest
nuclei -update-templates
```

**Python tools** (system or a shared venv):

```bash
python3 -m pip install --break-system-packages \
  sslyze semgrep bandit checkov scoutsuite cloud_enum enumerate-iam \
  holehe sherlock-project sqlmap
```

**Release binaries** (examples):

```bash
# trivy
curl -sSL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sudo sh -s -- -b /usr/local/bin
# gitleaks, feroxbuster, amass, kics, kubescape, horusec
# download the linux_amd64 release for each and place in /usr/local/bin
```

**Script tools:**

```bash
# testssl.sh
git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl
sudo ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

# feroxbuster
curl -sSL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | sudo bash -s /usr/local/bin

# joomscan (Perl)
git clone --depth 1 https://github.com/OWASP/joomscan /opt/joomscan
sudo ln -s /opt/joomscan/joomscan.pl /usr/local/bin/joomscan
```

Full tool matrix: anything that has a `linux_amd64` release works (nuclei,
subfinder, amass, trivy, gitleaks, semgrep, kics, kubescape, ffuf, feroxbuster,
naabu, dnsx, httpx, rustscan, ghidra, jadx, apktool, ZAP, SQLMap, Wapiti, Nikto,
Commix, JWT Tool, GraphQLmap, ParamSpider, Arjun, ScoutSuite, cloud_enum,
enumerate-iam, Sherlock, Holehe, Frida, Objection).

**Windows-only — will show “not installed” on Linux:** Mimikatz, GoPhish,
Kerbrute (Windows build), ysoserial, netexec (works on Linux actually), plus any
.exe-only download. Remove those entries from `registry.py` or leave them greyed out.

### 5. Point the console at the tools

The registry reads `ARTEX_ROOT` (default `D:\artex`) and falls back to `PATH`:

```bash
sudo tee /etc/artex/artex.env >/dev/null <<'EOF'
ARTEX_PORT=8799
ARTEX_ROOT=/opt/artex
ARTEX_USER=artex
ARTEX_PASS=CHANGE-ME-LONG-RANDOM
EOF
sudo chmod 600 /etc/artex/artex.env
sudo mkdir -p /opt/artex/artex-ui/reports
sudo chown -R artex:artex /opt/artex
```

Generate the password with `openssl rand -base64 24`.

### 6. systemd service

```ini
# /etc/systemd/system/artex-ui.service
[Unit]
Description=Artex Security Console
After=network-online.target
Wants=network-online.target

[Service]
User=artex
Group=artex
WorkingDirectory=/opt/artex/artex-ui
EnvironmentFile=/etc/artex/artex.env
ExecStart=/opt/artex/venv/bin/uvicorn app:app --host 127.0.0.1 --port ${ARTEX_PORT}
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/artex/artex-ui
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now artex-ui
sudo systemctl status artex-ui --no-pager
curl -u 'artex:CHANGE-ME-LONG-RANDOM' http://127.0.0.1:8799/api/health
```

`CAP_NET_RAW` lets nmap/naabu use SYN scans; drop it for connect-only scanning.
Uvicorn reads `${ARTEX_PORT}` because systemd expands the EnvironmentFile.

### 7. HTTPS reverse proxy (nginx)

```nginx
# /etc/nginx/sites-available/artex
server {
    listen 80;
    server_name scan.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl http2;
    server_name scan.example.com;

    ssl_certificate     /etc/letsencrypt/live/scan.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/scan.example.com/privkey.pem;

    client_max_body_size 8m;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;

    location / {
        proxy_pass http://127.0.0.1:8799;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/artex /etc/nginx/sites-enabled/artex
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d scan.example.com
```

### 8. Firewall

```bash
sudo ufw allow OpenSSH
sudo ufw allow 'Nginx Full'
sudo ufw enable
```

Optionally limit the UI to office IPs:

```bash
sudo ufw allow from 203.0.113.0/24 to any port 443 proto tcp
sudo ufw delete allow 'Nginx Full'
```

### 9. Verify

```bash
curl -I https://scan.example.com/                # 401 expected
curl -u 'artex:CHANGE-ME-LONG-RANDOM' -I https://scan.example.com/   # 200
```

Open `https://scan.example.com`, log in, run **Website Quick Check** against a
host you own.

---

## Option B — Windows Server / Windows PC

1. Copy the whole `D:\artex` folder (or zip it) to the server, e.g. `D:\artex`.
2. Install the same runtimes if missing: Python 3.12, Go, JDK 21. Keep
   `_toolchain\` intact; `registry.py` finds tools there.
3. Create a dedicated local user, grant it read/execute on `D:\artex` and
   write on `artex-ui\reports`.
4. Set credentials for the service environment:
   ```powershell
   $env:ARTEX_USER = "artex"
   $env:ARTEX_PASS = "<long-random>"
   $env:ARTEX_PORT = "8799"
   ```
5. Run as a service with [NSSM](https://nssm.cc/download):
   ```powershell
   nssm install ArtexUI "D:\artex\_toolchain\venvs\ui\Scripts\python.exe" "D:\artex\artex-ui\app.py"
   nssm set ArtexUI AppDirectory "D:\artex\artex-ui"
   nssm set ArtexUI AppEnvironmentExtra ARTEX_USER=artex ARTEX_PASS=<long-random> ARTEX_PORT=8799
   nssm set ArtexUI Start SERVICE_AUTO_START
   nssm start ArtexUI
   ```
6. Put IIS or nginx in front with a TLS certificate (Win-ACME + Let's Encrypt),
   reverse proxy to `http://127.0.0.1:8799`. Open only 443 in Windows Firewall.
7. Windows-only tools (Mimikatz, GoPhish) work here; Linux-only tools stay off.

---

## Hardening checklist

- [ ] Unique long password; rotate it after sharing a link.
- [ ] HTTPS only; never expose port 8799 directly.
- [ ] Firewall allow-list for source IPs where possible.
- [ ] Dedicated non-root service user, `NoNewPrivileges`, filesystem sandbox.
- [ ] Keep `reports/` and `audit.log` on a backed-up volume with restricted access.
- [ ] Monitor `audit.log` for unexpected targets; alert on volume.
- [ ] Remove profiles/tools you don't need from `registry.py` (e.g. drop Expert
      active tools in production).
- [ ] Patch the OS and tools monthly; `nuclei -update-templates` weekly.
- [ ] Set egress filtering/DNS logging so scans can't be used as a proxy.
- [ ] Give each person their own login if possible (add a small user table or put
      the console behind an SSO reverse proxy like oauth2-proxy/Authelia).

## Operations

```bash
sudo systemctl restart artex-ui
sudo journalctl -u artex-ui -f
ls -lh /opt/artex/artex-ui/reports
tail -f /opt/artex/artex-ui/audit.log
```

Backups: `reports/`, `audit.log`, `/etc/artex/artex.env`, and your edited
`registry.py`.

Health endpoint (auth-protected): `GET /api/health` → `{"ok":true,"tools":N,"available":M}`.

## Docker (optional)

```dockerfile
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap nikto perl libxml-writer-perl default-jre-headless ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/artex/artex-ui
COPY artex-ui/ ./
RUN pip install --no-cache-dir fastapi "uvicorn[standard]"
ENV ARTEX_ROOT=/opt/artex ARTEX_PORT=8799
EXPOSE 8799
CMD ["uvicorn","app:app","--host","0.0.0.0","--port","8799"]
```

Add the tool install steps from section 4 to the image, mount
`/opt/artex/artex-ui/reports` as a volume, and publish only through a TLS proxy.
Raw-socket scans need `--cap-add=NET_RAW`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `bind: address already in use` | Another app owns the port; change `ARTEX_PORT` |
| Tools show “not installed” | They are not on `PATH` or in `$ARTEX_ROOT/_toolchain/bin`; install Linux builds |
| Browser asks for password repeatedly | Wrong credentials or proxy stripping `Authorization` |
| Scans time out behind proxy | Increase `proxy_read_timeout`, keep `proxy_buffering off` |
| nmap/naabu raw scans fail | Add `CAP_NET_RAW` (systemd) or `--cap-add=NET_RAW` (Docker) |
| Reports missing after deploy | `reports/` not writable by the service user |

## Do not

- Expose this UI on a public IP without HTTPS and a password.
- Run it as root.
- Point profiles at third-party systems without written authorization.