// Command h2capture is a one-origin TLS listener that captures the h2
// requests a real browser sends and prints the HPACK header order. Point a
// browser at https://127.0.0.1:19443/ (with certificate errors accepted) and
// it answers the first request with a 302 + Set-Cookie so the browser's
// follow-up request — which carries cookie and referer — is captured too.
// The captured order is the reference the fingerprint package reorders
// against.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"time"

	"golang.org/x/net/http2/hpack"
)

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

func main() {
	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:19443")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Fprintln(os.Stderr, "h2capture listening on 127.0.0.1:19443")
	// Loop: a browser may open speculation/preconnect connections before the
	// real one. Handle each until one yields two requests (original + the
	// redirect follow-up).
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		done, err := handleConn(conn, cert)
		if err != nil {
			fmt.Fprintf(os.Stderr, "connection error: %v\n", err)
			continue
		}
		if done {
			return
		}
	}
}

func handleConn(conn net.Conn, cert tls.Certificate) (bool, error) {
	tc := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		return false, fmt.Errorf("handshake: %w", err)
	}
	fmt.Fprintf(os.Stderr, "connection from %s, ALPN=%q\n", tc.RemoteAddr(), tc.ConnectionState().NegotiatedProtocol)

	// Server SETTINGS first.
	if err := writeFrame(tc, 0x04, 0x00, 0, nil); err != nil {
		return false, err
	}

	// Client connection preface.
	preface := make([]byte, len(h2Preface))
	if _, err := io.ReadFull(tc, preface); err != nil {
		return false, fmt.Errorf("read preface: %w", err)
	}
	if string(preface) != h2Preface {
		return false, fmt.Errorf("unexpected preface %q", preface)
	}

	br := newFrameReader(tc)
	// One decoder per connection: the second request's HPACK block indexes
	// dynamic-table entries created by the first one.
	dec := hpack.NewDecoder(65536, nil)
	var block []byte
	requests := 0
	for requests < 4 {
		tc.SetReadDeadline(time.Now().Add(8 * time.Second))
		typ, flags, payload, err := br.next()
		if err != nil {
			return false, err
		}
		if typ != 0x01 && typ != 0x09 {
			fmt.Fprintf(os.Stderr, "frame type=0x%02x len=%d flags=0x%02x (skipped)\n", typ, len(payload), flags)
			continue
		}
		p := payload
		if typ == 0x01 {
			if flags&0x08 != 0 { // PADDED: leading padding-length octet
				p = p[1:]
			}
			if flags&0x20 != 0 { // PRIORITY: stream dependency + weight
				p = p[5:]
			}
			if flags&0x08 != 0 { // trailing padding octets
				p = p[:len(p)-int(payload[0])]
			}
		}
		block = append(block, p...)
		if flags&0x04 == 0 { // END_HEADERS not set: wait for CONTINUATION
			continue
		}
		fields, err := dump(requests+1, dec, block)
		if err != nil {
			return false, err
		}
		block = nil
		requests++
		if requests == 1 {
			if err := writeHtmlResponse(tc); err != nil {
				return false, err
			}
		}
		// The meta-refresh target is a top-level document navigation carrying
		// cookie + referer; stop once it has been seen (a favicon/image
		// request may precede it).
		if hasCookie(fields) && fieldValue(fields, "sec-fetch-dest") == "document" {
			return true, nil
		}
	}
	return true, nil
}

func hasField(fields []hpack.HeaderField, name string) bool {
	return fieldValue(fields, name) != ""
}

func hasCookie(fields []hpack.HeaderField) bool {
	return hasField(fields, "cookie")
}

func fieldValue(fields []hpack.HeaderField, name string) string {
	for _, f := range fields {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

type frameReader struct {
	r   io.Reader
	hdr [9]byte
}

func newFrameReader(r io.Reader) *frameReader { return &frameReader{r: r} }

// next reads one frame: 9-octet header followed by the payload.
func (fr *frameReader) next() (typ byte, flags byte, payload []byte, err error) {
	if _, err = io.ReadFull(fr.r, fr.hdr[:]); err != nil {
		return
	}
	length := int(fr.hdr[0])<<16 | int(fr.hdr[1])<<8 | int(fr.hdr[2])
	typ = fr.hdr[3]
	flags = fr.hdr[4]
	if length > 1<<20 {
		return 0, 0, nil, fmt.Errorf("frame too large: %d", length)
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(fr.r, payload); err != nil {
		return
	}
	return
}

func writeFrame(w io.Writer, typ, flags byte, stream uint32, payload []byte) error {
	var hdr [9]byte
	hdr[0] = byte(len(payload) >> 16)
	hdr[1] = byte(len(payload) >> 8)
	hdr[2] = byte(len(payload))
	hdr[3] = typ
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:], stream)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// writeHtmlResponse answers stream 1 with a 200 + Set-Cookie + meta refresh
// so the browser follows up with a page-initiated navigation — which carries
// both cookie and referer (a 302 from a typed navigation does not: the typed
// navigation has no referrer and redirects inherit the empty one).
func writeHtmlResponse(tc net.Conn) error {
	html := []byte(`<!doctype html><meta http-equiv="refresh" content="0;url=/second">x`)
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "text/html; charset=utf-8"},
		{Name: "content-length", Value: fmt.Sprint(len(html))},
		{Name: "set-cookie", Value: "artexfp=1; Path=/"},
	} {
		if err := enc.WriteField(f); err != nil {
			return err
		}
	}
	if err := writeFrame(tc, 0x01, 0x04, 1, buf.Bytes()); err != nil {
		return err
	}
	return writeFrame(tc, 0x00, 0x01, 1, html)
}

func dump(idx int, d *hpack.Decoder, block []byte) ([]hpack.HeaderField, error) {
	fields, err := d.DecodeFull(block)
	if err != nil {
		return nil, fmt.Errorf("hpack decode: %w", err)
	}
	fmt.Printf("== request #%d: %d header fields, wire order ==\n", idx, len(fields))
	for i, f := range fields {
		fmt.Printf("%2d  %-28s %s\n", i, f.Name, truncate(f.Value, 90))
	}
	return fields, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "h2capture"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}