#!/bin/sh
# The VPN server of scripts/test-vpn.sh: wireguard (kernel) or openvpn. The first
# start makes the keys, the files client1.conf and client2.conf, and a list of
# what must never be shown.
#
# client1 names the server by a name that Docker's resolver has to ask the DNS
# server of the container for, and has no IPv6 inside the tunnel. client2 uses a
# name that Docker knows itself, and has IPv6. For OpenVPN it uses TCP.
#
# VPN_NAME is the name in client1, INSIDE_NAMES what the DNS server inside the VPN
# knows, as arguments of dnsmasq.
set -eu
VPN_NAME="${VPN_NAME:-vpn.outside.test}"
INSIDE_NAMES="${INSIDE_NAMES:---address=/echo.inside.test/$NET4.53}"
umask 077
cd /keys

wireguard_keys() {
  wg genkey >server.key
  wg genkey >client.key
  wg genpsk >psk
  for n in 1 2; do
    address=10.66.0.2/32 host="$VPN_NAME"
    if [ "$n" = 2 ]; then address="$address, fd66::2/128" host=server; fi
    cat >"client$n.conf" <<EOF
[Interface]
PrivateKey = $(cat client.key)
Address = $address
DNS = 10.66.0.1
[Peer]
PublicKey = $(wg pubkey <server.key)
PresharedKey = $(cat psk)
Endpoint = $host:51820
AllowedIPs = 0.0.0.0/0, ::/0
EOF
  done
}

certificate() { # name, extended key usage
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
  printf 'keyUsage=digitalSignature\nextendedKeyUsage=%s\n' "$2" >"$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.crt"
}

openvpn_keys() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=ca -keyout ca.key -out ca.crt
  certificate server serverAuth
  certificate client clientAuth
  openvpn --genkey tls-crypt tls-crypt.key
  for n in 1 2; do
    remote="$VPN_NAME 1194 udp"
    if [ "$n" = 2 ]; then remote="server 1195 tcp"; fi
    cat >"client$n.conf" <<EOF
client
dev tun
nobind
remote $remote
remote-cert-tls server
auth-user-pass
<ca>
$(cat ca.crt)
</ca>
<cert>
$(openssl x509 -in client.crt)
</cert>
<key>
$(cat client.key)
</key>
<tls-crypt>
$(cat tls-crypt.key)
</tls-crypt>
EOF
  done
}

if [ ! -e ready ]; then
  # Characters that OpenVPN's management interface needs quoted.
  printf 'user-%s' "$(openssl rand -hex 8)" >user
  printf 'pa"ss\\w0rd %s' "$(openssl rand -hex 8)" >pass
  "$1_keys"
  # One value per line. The end of the password also stands alone, since JSON and
  # OpenVPN's management interface change how the quote and backslash are written.
  {
    cat user; echo
    cat pass; echo
    sed 's/.* //' pass; echo
    sed -n 's/^PrivateKey = //p; s/^PresharedKey = //p' client1.conf
    awk 'length >= 16' client1.conf client2.conf
  } | grep . >secrets
  touch ready
fi

nft -f - <<EOF
table inet nat {
	chain postrouting {
		type nat hook postrouting priority srcnat;
		oifname "eth0" masquerade
	}
}
EOF

case "$1" in
  wireguard)
    ip link add wg0 type wireguard
    wg set wg0 listen-port 51820 private-key server.key \
      peer "$(wg pubkey <client.key)" preshared-key psk allowed-ips 10.66.0.2/32,fd66::2/128
    ip address add 10.66.0.1/24 dev wg0
    ip address add fd66::1/64 dev wg0
    ip link set wg0 up
    ;;
  openvpn)
    cat >/tmp/login.sh <<'EOF'
#!/bin/sh
[ "$(cat "$1")" = "$(cat /keys/user; echo; cat /keys/pass)" ]
EOF
    chmod 700 /tmp/login.sh
    cat >/tmp/server.conf <<EOF
dev-type tun
topology subnet
ca ca.crt
cert server.crt
key server.key
dh none
tls-crypt tls-crypt.key
keepalive 1 5
script-security 2
auth-user-pass-verify /tmp/login.sh via-file
push "redirect-gateway def1"
push "dhcp-option DNS 10.66.0.1"
EOF
    openvpn --config /tmp/server.conf --dev tun0 --proto udp --port 1194 --server 10.66.0.0 255.255.255.0 &
    openvpn --config /tmp/server.conf --dev tun1 --proto tcp-server --port 1195 --server 10.67.0.0 255.255.255.0 \
      --server-ipv6 fd66::/64 --push "redirect-gateway ipv6" &
    ;;
esac

# The DNS server inside the VPN. Both tunnels of OpenVPN name 10.66.0.1.
# shellcheck disable=SC2086 # several arguments
exec dnsmasq --keep-in-foreground --no-resolv --no-hosts --log-queries --log-facility=- \
  --bind-dynamic --listen-address=10.66.0.1 $INSIDE_NAMES
