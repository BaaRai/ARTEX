# Built-in VPN

ARTEX can send the traffic of all tasks through one WireGuard or OpenVPN tunnel. Targets then see the
address of the VPN server and not your own. The tunnel runs in a container of its own, `artex-vpn`,
which is off until you set it up.

- [What you need](#what-you-need)
- [Set it up](#set-it-up)
- [Connect](#connect)
- [What the states mean](#what-the-states-mean)
- [Kill switch and Lockdown](#kill-switch-and-lockdown)
- [What stays outside the VPN](#what-stays-outside-the-vpn)
- [Limits](#limits)
- [Updating](#updating)
- [Turning it off](#turning-it-off)
- [Troubleshooting](#troubleshooting)

## What you need

- ARTEX installed with Docker Compose. Kubernetes is not supported.
- Linux 5.7 or later with `/dev/net/tun` on the machine that runs Docker (for Docker Desktop, that is
  its virtual machine).
- A WireGuard or OpenVPN file from your VPN provider or lab. OpenVPN files must hold their keys and
  certificates inside the file (`<ca>`, `<cert>`, `<key>`), not as names of other files.
- `ARTEX_SANDBOX=required`, which is the default. With `off`, see [Limits](#limits).

## Set it up

1. Print a token. The panel, the runner and `artex-vpn` share it:

   ```bash
   openssl rand -hex 32
   ```

2. Put the printed value into `.env`, next to `docker-compose.yml`. Paste the value itself: no command
   runs in this file.

   ```
   ARTEX_VPN_TOKEN=<the printed value>
   ```

3. Build the image and start everything. `artex` and `artex-runner` are created again, because they get
   the token too:

   ```bash
   docker compose --profile vpn build artex-vpn
   docker compose --profile vpn up -d
   ```

   With the published images use `docker compose -f docker-compose.ghcr.yml --profile vpn up -d`
   instead. The published `artex-vpn` image exists from the first release after 0.7.3.

4. Check that it runs. The state must be `healthy`; that does not mean that a VPN is connected:

   ```bash
   docker compose --profile vpn ps artex-vpn
   ```

`artex-vpn` is the only container with `NET_ADMIN` and `/dev/net/tun`. It publishes no port, and its
firewall drops whatever does not go through the tunnel.

## Connect

1. Open **System settings**. The VPN card is at the top.
2. Press **Upload** and choose the `.conf` or `.ovpn` file. If the file asks for a user name and a
   password, enter them here. The file and the login are stored encrypted and never shown again.
3. Press **Connect** next to the profile.
4. Wait for **Protected**. Within about half a minute the card also shows the exit IP: the address that
   targets see.

You can upload many profiles. One is connected at a time, for all tasks. Pressing **Connect** on another
one switches to it. Traffic is blocked during the change, so your real IP does not show.

Commands that run while you connect, disconnect or switch lose their connections. A web
fetch, search or HTTP tool call that is running then fails and has to be repeated. A server that you
reached directly before Connect knows your real IP already, and may still get a closing packet from it.

**Connecting clears the global proxy** and the selected entry of the proxy pool. In the other direction,
saving a global proxy ends the VPN. The two are never used together. A global proxy is no replacement
for the VPN: with `ARTEX_SANDBOX=required`, commands in the sandbox and
asset enrichment (the automatic lookup and first request to a new asset) do not use it and show your real
IP. Names of targets can also be looked up on your normal DNS. Web search does not use it either: it
has its own **Egress proxy** field in the web search settings, and with that field empty it goes out from
your real IP whenever the VPN is off.

## What the states mean

The badge in the page header and the card show the same thing.

| Shown | Meaning |
|---|---|
| Protected | The VPN is connected, and the runner has confirmed that commands use it. |
| Waiting for confirmation | The runner has not confirmed the new route yet. Commands that are already running may still use the old one and show your real IP. |
| Traffic blocked | The VPN is not up, or Lockdown is on without a VPN. Nothing covered leaves. |
| Not protected | Traffic can show your real IP: no VPN is connected, the global proxy is used, the VPN dropped with the kill switch off, or commands can go around the VPN (`ARTEX_SANDBOX=off`). The card says which. |
| Status unknown | The page has no recent answer from the panel. |

WireGuard has no message for "the server is gone". After its server dies, the card can go on showing
that it is connected for **up to 3 minutes**. Traffic is blocked during that time, not sent directly.
OpenVPN usually notices sooner (about 2 minutes by default, never if the file sets `ping-restart 0` and the server sets nothing).

The exit IP is found by asking the **echo URL** of the proxy check in the settings (`proxy_check_url`),
or `https://api.ipify.org` if none is set. The request goes through the VPN, every 5 minutes while it is
connected.

## Kill switch and Lockdown

- **Kill switch, on by default:** if the connected VPN drops, covered traffic is blocked until it reconnects or you press Disconnect.
- **Lockdown, off by default:** covered traffic is blocked whenever no VPN is connected, including after Disconnect, a crash or a restart. Turning it off asks for confirmation.

Both are enforced only with `ARTEX_SANDBOX=required`. After a restart of ARTEX or of `artex-vpn` the
active profile connects again by itself, and with the kill switch or Lockdown on traffic is blocked until
then.

Without Lockdown, **Disconnect sends traffic directly again**, from your real IP.

While Lockdown is on, you cannot switch to a proxy.

## What stays outside the VPN

**Two switches, both off by default:**

- **LLM through VPN.** While it is off, your model provider sees your real IP.
- **Notifications and updates through VPN.** While it is off, services such as Telegram, your mail server
  and GitHub (update check) see your real IP.

With a switch on, that traffic also follows the kill switch and Lockdown: alerts cannot reach you while
the VPN is down. Changing the LLM switch cuts running model requests; ARTEX sends them again.

**Always direct, by design:**

- the name of the VPN server itself. It is looked up on your normal DNS, because there is no tunnel yet
- the words `artex-vpn` and `artex-runner` while that container is down or restarting. Docker then asks
  your normal DNS server for the container's name. Your DNS server can see that you run ARTEX, but no
  name of a target
- model servers of your own network: loopback and private addresses, names without a dot,
  `host.docker.internal`, and the hosts in `ARTEX_LLM_PRIVATE_ENDPOINTS`
- remote MCP servers
- S3 task-archive storage
- Ghidra and JEPA
- the OpenTelemetry exporter
- ADB devices
- the inbound DNS listener for out-of-band callbacks

These are your own services or ones you chose. If one of them must not see your real IP, do not use it
together with a sensitive target.

Everything else is covered: commands of workers, the HTTP tools of the panel, asset enrichment with its
DNS lookups, the shared browser, web search, CVE lookup and polling for out-of-band callbacks.

## Limits

- **TCP and DNS only.** UDP scans, ping and inbound reverse shells do not work through the VPN. The
  panel refuses UDP to targets while the VPN is on.
- **Asset enrichment reads only A and AAAA records** while the VPN is on.
- **IPv6 is blocked** when the VPN file has no IPv6 address.
- **A lab file that routes only some networks** reaches only those. Other destinations are blocked, not
  sent directly.
- **With `ARTEX_SANDBOX=off`** commands run on the host itself. They are told to use the VPN but can go
  around it and show your real IP. Lockdown is not available, and the page says "Not protected". The
  same is true there for a Playwright MCP server that you renamed or start with your own
  `PLAYWRIGHT_MCP_CONFIG`: that browser does not get the settings that keep it on the VPN.
- **Targets and services on the ARTEX machine itself** (`127.0.0.1`, `localhost`) are refused by the panel
  while the VPN is on. So is a local mail relay when notifications use the VPN. Notification servers on
  your private network are then out of reach too.
- **Custom HTTP tools with a proxy** use HTTP/1.1 once `ARTEX_VPN_TOKEN` is set.
- **One proxy setting excludes the VPN:** Connect is refused while `ARTEX_EGRESS_UPSTREAM_PROXY` is set.
- **Logins with one-time codes** are not supported.
- **A change of the route can take up to 45 seconds** when the runner hangs. The card says "Waiting for
  confirmation" meanwhile.

## Updating

- `./update.sh` and `./install.sh` build and start `artex-vpn` too when `ARTEX_VPN_TOKEN` is set in
  `.env`.
- By hand, add the profile to both commands, or the old `artex-vpn` stays:

  ```bash
  docker compose --profile vpn build artex artex-runner artex-vpn
  docker compose --profile build-only build artex-worker artex-egress-proxy
  docker compose --profile vpn up -d
  ```

- The first update to a version with this feature creates `artex` and `artex-runner` again once, also if
  you do not use the VPN: they join one more internal network.
- With a token set, update or roll back the panel, the runner and the egress proxy image together, or
  tasks fail. A runner that does not know the VPN is also refused at Connect.
- Before you go back to a version without this feature, disconnect and delete the VPN profiles.

## Turning it off

1. Turn Lockdown off and press **Disconnect**. Traffic is direct from then on.
2. Remove `ARTEX_VPN_TOKEN` from `.env`.
3. Stop the container, then create the others again without the token:

   ```bash
   docker compose --profile vpn rm -sf artex-vpn
   docker compose up -d
   ```

**Removing the token turns the whole feature off, Lockdown included: traffic goes direct.** If a profile
was still active or Lockdown was still on, the log of `artex` has a warning and the card says so. The
stored profiles stay and work again when the token is back.

## Troubleshooting

`docker compose logs artex-vpn` and the log in the card show what the tunnel does. Keys, logins and the
token are left out of both.

| What you see | What to do |
|---|---|
| "The VPN is off: ARTEX_VPN_TOKEN is not set." | Do steps 1 to 3 of [Set it up](#set-it-up). `docker compose restart` does not read `.env` again; use `up -d`. |
| "The artex-vpn container does not answer." | Start it with `docker compose --profile vpn up -d`. If it ends at once, read its log: `/dev/net/tun` must exist, and the token must be valid (next row). |
| `artex-vpn` and `artex-runner` end at once, and no task can run | The token is too short or invalid. It must have at least 32 characters and no spaces. Put a new one into `.env` and run `docker compose --profile vpn up -d`. |
| "The artex-vpn container refuses the token" | The containers have different tokens. Run `docker compose --profile vpn up -d`. |
| "The sandbox runner cannot use the VPN." | The runner is old or has no token. Build or pull it again and run `up -d`. |
| "ARTEX_EGRESS_UPSTREAM_PROXY is set" | Remove that setting, then `docker compose up -d artex-runner`. |
| The file is refused with "commands are not allowed", "not allowed" or "embed it in the file" | The error names the line. Remove lines that run commands (`PostUp`, `up`, `plugin`), and put keys and certificates into the file. |
| The profile was refused or the login is wrong | Correct the profile, then press **Try again**. A refused profile is not sent again by itself. |
| "The stored global proxy cannot be used" | Open **System settings**, clear the global proxy and save. |
| "The agents could not be switched to the global proxy" | ARTEX tries again every second. If the message stays, set another LLM profile as active in the LLM settings (you can change back afterwards), or restart ARTEX. Saving the same profile again usually does not work in this state, because the name of its server cannot be looked up while traffic is blocked. |
| Names cannot be resolved while connected | The file names no DNS server, or one that does not answer inside the tunnel. Disconnect, press **Edit** and enter DNS servers, up to 4 IP addresses. |
| Every target fails while the card says "Traffic blocked" | This is the kill switch or Lockdown at work. Connect, or press **Disconnect** and turn Lockdown off if you accept showing your real IP. |
| A task stays paused after a restart of Docker, of the machine or of `artex-runner` | The VPN connects again by itself, but the task was paused because its commands had no container. Resume the task. |

Do not rename the Compose service `artex-vpn`: the panel controls it under that name. Leave
`ARTEX_VPN_SOCKS_ADDR` at its default, `artex-vpn:1080`. An IP address does not work there, because the
container has another address towards the panel than towards the tasks.

To check it yourself, `scripts/test-vpn.sh stack` runs the whole product against VPN servers in
containers and looks for leaks. It needs no VPN account and publishes no port. Stop your own ARTEX
first, or use another Docker engine: two runners on one engine take over each other's containers, so the
test refuses to start next to one.
