package vpn

import (
	"net"
	"net/netip"
	"strings"

	"github.com/Autumn-27/artex/internal/vpnconf"
)

// ovpnClient is the client side of OpenVPN's management interface: it takes
// each line that openvpn sends and says what to answer and what it means. Lines
// can hold secrets, such as session tokens, so only the ones in ovpnLogged go
// to the log.
type ovpnClient struct {
	cfg        *vpnconf.Config
	user, pass string
	// releases is how often openvpn may still start to connect. It waits for a
	// release before each server.
	releases int

	pushed    []string // options of the server
	connected bool
}

// ovpnStep is the reaction to a line.
type ovpnStep struct {
	send  []string // commands to answer with
	log   string
	up    *ovpnUp // set when connected
	fault *Fault  // set when the connection has ended
}

// ovpnUp is what openvpn negotiated.
type ovpnUp struct {
	server  netip.AddrPort
	options ovpnOptions
}

// start returns the commands to send first.
func (c *ovpnClient) start() []string { return []string{"log on", "state on"} }

// ovpnLogged are the starts of the log lines that help to find a problem.
// None of them quotes the file or the login. The reason of AUTH_FAILED is not
// among them: a request for a one-time code repeats the user name in base64.
var ovpnLogged = []string{
	"TLS Error", "TLS handshake failed", "TLS: Initial packet", "VERIFY ERROR", "VERIFY EKU ERROR", "VERIFY KU ERROR",
	"Connection reset", "Inactivity timeout", "Initialization Sequence Completed", "Peer Connection Initiated",
	"UDP link remote", "UDPv4 link remote", "UDPv6 link remote", "TCP_CLIENT link remote", "TCPv4_CLIENT link remote",
	"TCPv6_CLIENT link remote", "TCP: connect to", "Server poll timeout", "SIGUSR1", "SIGTERM",
}

func (c *ovpnClient) handle(line string) ovpnStep {
	kind, rest, ok := strings.Cut(line, ":")
	if !ok || !strings.HasPrefix(kind, ">") {
		return ovpnStep{} // the answer to a command
	}
	switch kind {
	case ">HOLD":
		if c.connected {
			return ovpnStep{fault: faultLost}
		}
		if c.releases == 0 {
			return ovpnStep{fault: faultNoAnswer}
		}
		c.releases--
		c.pushed = nil
		return ovpnStep{send: []string{"hold release"}}
	case ">PASSWORD":
		return c.password(rest)
	case ">STATE":
		return c.state(strings.Split(rest, ","))
	case ">LOG":
		// time,flags,text
		parts := strings.SplitN(rest, ",", 3)
		if len(parts) == 3 {
			return c.logged(parts[2])
		}
	case ">FATAL":
		return ovpnStep{fault: c.ended()}
	}
	return ovpnStep{}
}

func (c *ovpnClient) ended() *Fault {
	if c.connected {
		return faultLost
	}
	return faultConnect
}

func (c *ovpnClient) password(s string) ovpnStep {
	switch {
	case strings.HasPrefix(s, "Need 'Auth' username/password"):
		if strings.Contains(s, " SC:") {
			return ovpnStep{fault: faultOneTimeCode}
		}
		if c.user == "" {
			return ovpnStep{fault: faultNeedsLogin}
		}
		return ovpnStep{send: []string{
			`username "Auth" ` + ovpnQuote(c.user),
			`password "Auth" ` + ovpnQuote(c.pass),
		}}
	case strings.HasPrefix(s, "Need 'Private Key'"):
		return ovpnStep{fault: faultEncryptedKey}
	case strings.HasPrefix(s, "Need "):
		return ovpnStep{fault: faultConnect}
	case strings.HasPrefix(s, "Verification Failed: 'Auth'"):
		// The login was accepted before. This is about the session token, which
		// a server that has restarted refuses with the message of a wrong login.
		// The next attempt sends the login itself and stops if that is wrong.
		if c.connected {
			return ovpnStep{fault: faultLost}
		}
		switch _, reason, _ := strings.Cut(s, "['"); {
		case strings.HasPrefix(reason, "CRV1:"):
			return ovpnStep{fault: faultOneTimeCode}
		// The server is busy, or a session has expired: the login is not wrong.
		case strings.HasPrefix(reason, "TEMP"), strings.HasPrefix(reason, "SESSION:"):
			return ovpnStep{fault: faultConnect}
		}
		return ovpnStep{fault: faultLogin}
	case strings.HasPrefix(s, "Verification Failed: 'Private Key'"):
		return ovpnStep{fault: faultEncryptedKey}
	}
	return ovpnStep{} // a session token
}

// state handles time,name,description,tunnel address,server,port,...
func (c *ovpnClient) state(fields []string) ovpnStep {
	if len(fields) < 2 {
		return ovpnStep{}
	}
	switch fields[1] {
	case "RECONNECTING", "EXITING":
		// Before the first connection openvpn may go on to its next server; the
		// hold decides.
		if c.connected || fields[1] == "EXITING" {
			return ovpnStep{fault: c.ended()}
		}
	case "CONNECTED":
		if c.connected {
			return ovpnStep{}
		}
		up := &ovpnUp{options: ovpnOptions{network: network{mtu: ovpnDefaultMTU}}}
		if len(fields) > 5 {
			up.server, _ = netip.ParseAddrPort(net.JoinHostPort(strings.Trim(fields[4], "[]"), fields[5]))
		}
		up.options.applyFile(c.cfg)
		for _, option := range c.pushed {
			up.options.apply(option)
		}
		if !up.server.IsValid() || len(up.options.addrs) == 0 {
			return ovpnStep{fault: faultConnect}
		}
		c.connected = true
		return ovpnStep{up: up}
	}
	return ovpnStep{}
}

func (c *ovpnClient) logged(text string) ovpnStep {
	// The management interface has no other way to tell the pushed options. Long
	// lists come as several messages.
	if rest, ok := strings.CutPrefix(text, "PUSH: Received control message: 'PUSH_REPLY"); ok {
		rest = strings.TrimSuffix(strings.TrimSpace(rest), "'")
		for option := range strings.SplitSeq(rest, ",") {
			if option = strings.TrimSpace(option); option != "" {
				c.pushed = append(c.pushed, option)
			}
		}
		return ovpnStep{}
	}
	for _, start := range ovpnLogged {
		if strings.HasPrefix(text, start) {
			return ovpnStep{log: text}
		}
	}
	return ovpnStep{}
}

// ovpnQuote quotes an argument of a management command. The Manager has refused
// control characters, which would end the line.
func ovpnQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
