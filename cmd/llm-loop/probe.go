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
	return t
}

func probeReal() []Telemetry {
	timeout := 2 * time.Second
	return []Telemetry{
		// 1) Real HTTPS host: should complete TLS handshake.
		func() Telemetry {
			t := probeTLS("example.com", "443", timeout)
			t.AttemptIndex = 1
			return t
		}(),
		// 2) Plain HTTP port 80 receiving a TLS ClientHello: server replies non-TLS/close.
		func() Telemetry {
			t := probeTLS("example.com", "80", timeout)
			t.AttemptIndex = 2
			return t
		}(),
		// 3) TEST-NET-1 blackhole IP: simulates silent DPI drop -> timeout.
		func() Telemetry {
			t := probeTLS("192.0.2.1", "443", timeout)
			t.AttemptIndex = 3
			return t
		}(),
	}
}
