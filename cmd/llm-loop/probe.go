package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

type countingConn struct {
	net.Conn
	bytesWritten int64
	bytesRead    int64
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.bytesWritten += int64(n)
	return n, err
}

func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.bytesRead += int64(n)
	return n, err
}

// probeTLS performs a real TCP dial + TLS handshake and records
// numeric telemetry. No raw error strings go into the LLM prompt —
// only enums and numbers (anti-prompt-injection).
func probeTLS(host, port string, timeout time.Duration) Telemetry {
	addr := net.JoinHostPort(host, port)
	t := Telemetry{
		ProbeID:    fmt.Sprintf("tls_%s_%s", host, port),
		Transport:  "tls_tunnel",
		SNIPresent: true,
	}

	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.RstAfterMs = int(time.Since(start).Milliseconds())
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Timeout = true
			t.ErrorType = "ERR_TIMEOUT"
		} else {
			t.ErrorType = "ERR_CONN_RESET"
		}
		return t
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	cc := &countingConn{Conn: rawConn}
	tlsConn := tls.Client(cc, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})

	err = tlsConn.Handshake()
	t.RstAfterMs = int(time.Since(start).Milliseconds())
	t.ClientHelloBytes = int(cc.bytesWritten)

	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Timeout = true
			t.ErrorType = "ERR_TIMEOUT"
		} else if cc.bytesRead == 0 ||
			strings.Contains(err.Error(), "EOF") ||
			strings.Contains(err.Error(), "reset") {
			t.RstAfterBytes = int(cc.bytesWritten)
			t.ErrorType = "ERR_CONN_RESET"
		} else {
			t.ErrorType = "ERR_TLS_HANDSHAKE"
		}
		return t
	}

	t.ServerHelloSeen = true
	t.ErrorType = "NONE"
	t.Success = true
	return t
}

func probeReal() []Telemetry {
	timeout := 2 * time.Second
	return []Telemetry{
		func() Telemetry {
			t := probeTLS("example.com", "443", timeout)
			t.AttemptIndex = 1
			return t
		}(),
		func() Telemetry {
			t := probeTLS("example.com", "80", timeout)
			t.AttemptIndex = 2
			return t
		}(),
		func() Telemetry {
			t := probeTLS("192.0.2.1", "443", timeout)
			t.AttemptIndex = 3
			return t
		}(),
		// real WS-over-TLS handshake
		func() Telemetry {
			t := probeWS("example.com", "443", timeout)
			t.AttemptIndex = 4
			return t
		}(),
	}
}

func probeWS(host, port string, timeout time.Duration) Telemetry {
	addr := net.JoinHostPort(host, port)
	t := Telemetry{
		ProbeID:    fmt.Sprintf("ws_%s_%s", host, port),
		Transport:  "wstunnel",
		SNIPresent: true,
	}

	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.Dial("tcp", addr)
	if err != nil {
		t.RstAfterMs = int(time.Since(start).Milliseconds())
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Timeout = true
			t.ErrorType = "ERR_TIMEOUT"
		} else {
			t.ErrorType = "ERR_CONN_RESET"
		}
		return t
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	cc := &countingConn{Conn: rawConn}
	tlsConn := tls.Client(cc, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})

	if err := tlsConn.Handshake(); err != nil {
		t.RstAfterMs = int(time.Since(start).Milliseconds())
		t.ClientHelloBytes = int(cc.bytesWritten)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Timeout = true
			t.ErrorType = "ERR_TIMEOUT"
		} else if cc.bytesRead == 0 || strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "reset") {
			t.RstAfterBytes = int(cc.bytesWritten)
			t.ErrorType = "ERR_CONN_RESET"
		} else {
			t.ErrorType = "ERR_TLS_HANDSHAKE"
		}
		return t
	}

	t.ServerHelloSeen = true

	req := "GET / HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		t.RstAfterMs = int(time.Since(start).Milliseconds())
		t.ErrorType = "ERR_CONN_RESET"
		return t
	}

	buf := make([]byte, 256)
	n, err := tlsConn.Read(buf)
	t.RstAfterMs = int(time.Since(start).Milliseconds())
	t.ClientHelloBytes = int(cc.bytesWritten)

	if err != nil || n == 0 {
		t.ErrorType = "ERR_CONN_RESET"
		return t
	}

	status := 0
	fmt.Sscanf(string(buf[:n]), "HTTP/1.1 %d", &status)
	t.HTTPStatus = status
	if status == 101 {
		t.ErrorType = "NONE"
		t.Success = true
	} else if status >= 200 && status < 500 {
		t.ErrorType = "ERR_WS_UPGRADE_REJECTED"
		t.Success = true
	} else {
		t.ErrorType = "ERR_CONN_RESET"
	}
	return t
}
