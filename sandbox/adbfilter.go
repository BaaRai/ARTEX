package sandbox

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"time"
)

const adbControlTimeout = 15 * time.Second

// relayADBFiltered proxies one SOCKS5 stream already authorized to an exact
// ADB endpoint. It enforces the ADB protocol allowlist for the task's pinned
// device serial before forwarding dangerous host commands (host:kill, another
// device transport, host:forward) and filters device listings to that serial.
// It returns the bytes relayed and whether a request was refused.
func relayADBFiltered(client net.Conn, clientBuf *bufio.Reader, upstream net.Conn, serial string) (int64, bool) {
	deadline := time.Now().Add(adbControlTimeout)
	_ = client.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)

	if !ValidADBSerial(serial) {
		_ = ADBWriteFail(client, "artex-adb: ARTEX_ADB_SERIAL is not configured for this task")
		return 0, true
	}
	req, err := ADBReadRequest(clientBuf)
	if err != nil {
		return 0, false
	}
	n := int64(len(req) + 4)
	s := string(req)

	if reqSerial, tport, ok := ADBTransportSerial(s); ok {
		if reqSerial != serial {
			_ = ADBWriteFail(client, "artex-adb: device is not allowed for this task")
			return n, true
		}
		if err := ADBWriteRequest(upstream, req); err != nil {
			return n, false
		}
		ackOK, err := ADBRelayTransportAck(client, upstream, tport)
		if err != nil {
			return n, false
		}
		if !ackOK {
			return n, true
		}
		next, err := ADBReadRequest(clientBuf)
		if err != nil {
			return n, false
		}
		n += int64(len(next) + 4)
		nextStr := string(next)
		if nextStr == "host:features" {
			if err := ADBWriteRequest(upstream, next); err != nil {
				return n, false
			}
			m, ok, err := ADBRelaySmartStatusPayload(client, upstream)
			if err != nil {
				return n, false
			}
			return n + m, !ok
		}
		if !ADBAllowedDeviceService(nextStr) {
			_ = ADBWriteFail(client, "artex-adb: device service is not allowed for this task")
			return n, true
		}
		if err := ADBWriteRequest(upstream, next); err != nil {
			return n, false
		}
		_ = client.SetDeadline(time.Time{})
		_ = upstream.SetDeadline(time.Time{})
		return n + relayBidirectional(client, clientBuf, upstream), false
	}

	switch {
	case s == "host:version" || s == "host:features" || ADBIsFeaturesRequest(s, serial):
		if err := ADBWriteRequest(upstream, req); err != nil {
			return n, false
		}
		m, ok, err := ADBRelaySmartStatusPayload(client, upstream)
		if err != nil {
			return n, false
		}
		return n + m, !ok
	case s == "host:devices" || s == "host:devices-l":
		if err := ADBWriteRequest(upstream, req); err != nil {
			return n, false
		}
		status, payload, err := ADBReadSmartStatusPayload(upstream)
		if err != nil {
			return n, false
		}
		if status == "OKAY" {
			filtered := ADBFilterDevicesPayload(payload, serial)
			_ = ADBWriteOK(client, filtered)
			n += int64(len(filtered))
		} else {
			_ = ADBWriteFailPayload(client, payload)
			n += int64(len(payload))
		}
		return n, status == "FAIL"
	case s == "host:list-forward":
		// The real adb server would return forwards from every task sharing
		// this endpoint. Every forward is scoped to the in-container broker,
		// so the endpoint has none to report.
		_ = ADBWriteOK(client, nil)
		return n, false
	default:
		_ = ADBWriteFail(client, "artex-adb: host request is not allowed for this task")
		return n, true
	}
}

// ADBRelaySmartStatusPayload reads one OKAY/FAIL status and its length-prefixed
// payload from upstream and forwards it to client. It returns the relayed bytes,
// whether the status was OKAY, and any I/O or protocol error.
func ADBRelaySmartStatusPayload(client, upstream net.Conn) (int64, bool, error) {
	status, payload, err := ADBReadSmartStatusPayload(upstream)
	if err != nil {
		return 0, false, err
	}
	if status == "OKAY" {
		if err := ADBWriteOK(client, payload); err != nil {
			return 0, false, err
		}
		return int64(len(payload) + 8), true, nil
	}
	if err := ADBWriteFailPayload(client, payload); err != nil {
		return 0, false, err
	}
	return int64(len(payload) + 8), false, nil
}

// ADBRelayTransportAck forwards the server's response to a transport select:
// OKAY plus an 8-byte transport id for host:tport, plain OKAY for
// host:transport, or FAIL plus its message. It returns ok=true only when the
// upstream server acknowledged the transport with OKAY; on upstream FAIL it
// relays the FAIL frame to client and returns ok=false, err=nil.
func ADBRelayTransportAck(client, upstream net.Conn, tport bool) (bool, error) {
	var st [4]byte
	if _, err := io.ReadFull(upstream, st[:]); err != nil {
		return false, err
	}
	if string(st[:]) == "FAIL" {
		payload, err := ADBReadLengthPayload(upstream)
		if err != nil {
			return false, err
		}
		return false, ADBWriteFailPayload(client, payload)
	}
	if string(st[:]) != "OKAY" {
		return false, fmt.Errorf("unexpected ADB status %q", st[:])
	}
	if tport {
		var id [8]byte
		if _, err := io.ReadFull(upstream, id[:]); err != nil {
			return false, err
		}
		_, err := client.Write(append(st[:], id[:]...))
		return err == nil, err
	}
	_, err := client.Write(st[:])
	return err == nil, err
}
