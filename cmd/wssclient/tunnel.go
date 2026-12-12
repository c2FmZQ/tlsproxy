// MIT License
//
// Copyright (c) 2026 TTBT Enterprises LLC
// Copyright (c) 2026 Robin Thellend <rthellend@rthellend.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/c2FmZQ/ech"
	echquic "github.com/c2FmZQ/ech/quic"
	"github.com/c2FmZQ/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/c2FmZQ/tlsproxy/cmd/internal/clienttls"
)

const (
	bufferSize = 32 * 1024
	// pingInterval is how often a ping is sent to the server.
	pingInterval = 20 * time.Second
	// readTimeout is how long to wait for anything from the server,
	// including pongs, before assuming that the connection is dead.
	readTimeout = 60 * time.Second
)

// handshakeTimeout bounds the QUIC, TCP, TLS, and WebSocket handshakes of
// each attempt. A variable for tests.
var handshakeTimeout = 30 * time.Second

// controlWriteTimeout bounds writing a ping or pong. When it expires while
// the frame is being written, i.e. the network hasn't taken any data for
// that long, the connection can't be used anymore. A variable for tests.
var controlWriteTimeout = 30 * time.Second

// handshakeError is returned when the server doesn't accept the WebSocket
// handshake.
type handshakeError struct {
	status     int
	statusText string
	location   string
}

func (e *handshakeError) Error() string {
	if e.location != "" {
		return "websocket handshake failed: " + e.statusText + " (redirected to " + e.location + ")"
	}
	return "websocket handshake failed: " + e.statusText
}

// isAuthFailure reports whether the server rejected the request because of
// missing or insufficient credentials. tlsproxy answers 403, or redirects
// to its login page. Other redirects, e.g. to clean up the path, happen
// after authentication.
func (e *handshakeError) isAuthFailure() bool {
	switch {
	case e.status == http.StatusUnauthorized || e.status == http.StatusForbidden:
		return true
	case e.status >= 300 && e.status < 400:
		u, err := url.Parse(e.location)
		return err == nil && strings.HasPrefix(u.Path, "/.sso/")
	default:
		return false
	}
}

// errH3WithProxy is returned when h3 is the only protocol, and a proxy is
// used.
var errH3WithProxy = errors.New("h3 can't be used through an HTTP proxy: add h2 or http/1.1 to -protocols")

type dialer struct {
	opts      clienttls.Options
	protocols protocols
	proxy     *url.URL
	rootCAs   func(*tls.Config) // For tests.

	// h3 is the HTTP/3 transport, created on first use. It is shared by
	// all the connections, and closed by close.
	h3 *http3.Transport
}

// close releases the resources of the dialer. The connections that it
// opened can't be used after that.
func (d *dialer) close() {
	if d.h3 != nil {
		d.h3.Close()
	}
}

// dial opens a WebSocket connection to wsURL, with token as bearer token if
// it isn't empty.
//
// With both h2 and http/1.1, the server chooses with ALPN. When the server
// negotiates HTTP/2 but doesn't support WebSockets over HTTP/2, or this
// binary can't use HTTP/2 Extended CONNECT, dial tries again with HTTP/1.1.
// It doesn't after a timeout: a server that stalls over HTTP/2 is unlikely
// to answer over HTTP/1.1, and each attempt can take handshakeTimeout.
func (d *dialer) dial(ctx context.Context, wsURL *url.URL, token string) (*websocket.Conn, error) {
	conn, negotiatedH2, err := d.dialProtocols(ctx, wsURL, token, d.protocols)
	if err == nil || !d.protocols.h2 || !d.protocols.http1 || ctx.Err() != nil {
		return conn, err
	}
	var he *handshakeError
	var ne net.Error
	switch {
	case errors.Is(err, websocket.ErrHTTP2ExtendedConnectUnavailable):
		// Don't try HTTP/2 again.
		d.protocols.h2 = false
	case !negotiatedH2:
		return nil, err
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return nil, err
	case errors.As(err, &he) && he.status != http.StatusMethodNotAllowed:
		// The server answered over HTTP/2, e.g. to require
		// authentication.
		return nil, err
	}
	conn, _, err = d.dialProtocols(ctx, wsURL, token, protocols{http1: true})
	return conn, err
}

// dialProtocols opens a WebSocket connection with one of protos. It also
// reports whether a TLS connection negotiated HTTP/2. When it uses a proxy,
// the websocket package does the TLS handshakes, and falls back from HTTP/2
// to HTTP/1.1 itself.
func (d *dialer) dialProtocols(ctx context.Context, wsURL *url.URL, token string, protos protocols) (_ *websocket.Conn, negotiatedH2 bool, _ error) {
	tc, err := d.opts.TLSConfig()
	if err != nil {
		return nil, false, err
	}
	if d.rootCAs != nil {
		d.rootCAs(tc)
	}

	wd := &websocket.Dialer{
		HandshakeTimeout: handshakeTimeout,
		ReadBufferSize:   bufferSize,
		WriteBufferSize:  bufferSize,
		Protocols:        &http.Protocols{},
	}
	wd.Protocols.SetHTTP1(protos.http1)
	wd.Protocols.SetHTTP2(protos.h2)
	if d.proxy != nil {
		if d.opts.RequireECH() {
			return nil, false, clienttls.ErrECHWithProxy
		}
		if !protos.h2 && !protos.http1 {
			return nil, false, errH3WithProxy
		}
		// The dialer does the TLS handshake with the server through
		// the proxy's CONNECT tunnel, and sets the ALPN protocols.
		wd.Proxy = http.ProxyURL(d.proxy)
		wd.TLSClientConfig = tc
	} else {
		tc.ServerName = wsURL.Hostname()
		if protos.h3 {
			wd.HTTP3Transport = d.http3Transport(tc)
		}
		tcpConfig := tc.Clone()
		if protos.h2 {
			tcpConfig.NextProtos = append(tcpConfig.NextProtos, "h2")
		}
		if protos.http1 {
			tcpConfig.NextProtos = append(tcpConfig.NextProtos, "http/1.1")
		}
		wd.NetDialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			ed := ech.NewDialer()
			clienttls.ConfigureDialer(d.opts, ed)
			conn, err := ed.Dial(ctx, network, addr, tcpConfig)
			if err == nil && conn.ConnectionState().NegotiatedProtocol == "h2" {
				negotiatedH2 = true
			}
			return conn, err
		}
	}

	header := http.Header{}
	if token != "" {
		header.Set("Authorization", "Bearer "+token)
	}
	conn, resp, err := wd.DialContext(ctx, wsURL.String(), header)
	if errors.Is(err, websocket.ErrBadHandshake) && resp != nil {
		he := &handshakeError{status: resp.StatusCode, statusText: resp.Status}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			he.location = resp.Header.Get("Location")
		}
		return nil, negotiatedH2, he
	}
	if err != nil {
		return nil, negotiatedH2, err
	}
	return conn, negotiatedH2, nil
}

// http3Transport returns the HTTP/3 transport, which uses tc, with ECH if
// the options require it.
func (d *dialer) http3Transport(tc *tls.Config) *http3.Transport {
	if d.h3 == nil {
		d.h3 = &http3.Transport{
			TLSClientConfig: tc.Clone(),
			Dial: func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				ed := echquic.NewDialer(qc)
				clienttls.ConfigureDialer(d.opts, ed)
				return ed.Dial(ctx, "udp", addr, tc)
			},
		}
	}
	return d.h3
}

// tunnel copies stdin to the WebSocket connection, and the connection to
// stdout, until the server closes the connection or ctx is cancelled.
//
// WebSocket connections can't be half-closed. When stdin reaches EOF, tunnel
// stops sending but keeps copying the server's data to stdout until the
// server closes the connection.
func tunnel(ctx context.Context, conn *websocket.Conn, stdin io.Reader, stdout io.Writer) error {
	// Deferred calls run in reverse order: cancel the goroutines below,
	// then wait for them.
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// fatal receives the error that broke the connection when a write
	// timed out. It ends the session with that error.
	fatal := make(chan error, 1)
	fail := func(err error) {
		select {
		case fatal <- err:
		default:
		}
		cancel()
	}
	// writeControl writes a ping or pong. It returns false when the
	// session should stop sending them.
	writeControl := func(messageType int, data []byte) bool {
		err := conn.WriteControl(messageType, data, time.Now().Add(controlWriteTimeout))
		var ne net.Error
		switch {
		case err == nil:
			return true
		case errors.Is(err, os.ErrDeadlineExceeded):
			// The network didn't take the frame in time. The
			// connection is broken, and all later writes would
			// fail.
			fail(err)
			return false
		case errors.As(err, &ne) && ne.Timeout():
			// Timed out waiting for the connection while a large
			// data message is being sent. Nothing was written: skip
			// this one.
			return true
		default:
			// The connection is closing. The reader decides how the
			// session ends.
			return false
		}
	}

	extendDeadline := func() {
		conn.SetReadDeadline(time.Now().Add(readTimeout))
	}
	extendDeadline()
	conn.SetPingHandler(func(data string) error {
		extendDeadline()
		writeControl(websocket.PongMessage, []byte(data))
		return nil
	})
	conn.SetPongHandler(func(string) error {
		extendDeadline()
		return nil
	})

	// Close the connection when ctx is cancelled, e.g. on a signal or
	// when the server closed the connection.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		conn.Close()
	}()

	// Pings keep the connection alive through middleboxes, and the pongs
	// show that the server is still there.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !writeControl(websocket.PingMessage, nil) {
					return
				}
			}
		}
	}()

	// stdin -> server. This goroutine isn't waited for: reading stdin
	// can't be interrupted, and the program exits when tunnel returns.
	//
	// A write error doesn't end the session: when the server closes the
	// connection while data is being sent, writes fail before the reader
	// sees the close. The reader decides how the session ended. If the
	// connection is broken, reads fail too, or time out. Data writes have
	// no deadline, so they only time out after a ping or pong did, which
	// already ended the session.
	writeErr := make(chan error, 1)
	go func() {
		buf := make([]byte, bufferSize)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				if err := conn.WriteMessage(websocket.BinaryMessage, buf[:n]); err != nil {
					if !errors.Is(err, websocket.ErrCloseSent) {
						writeErr <- err
					}
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// server -> stdout.
	for {
		messageType, r, err := conn.NextReader()
		if err != nil {
			// A write that timed out broke the connection, and
			// data from stdin may have been lost.
			select {
			case err := <-fatal:
				return err
			default:
			}
			// CloseAbnormalClosure means that the server closed the
			// TCP connection without a close message, which is how
			// tlsproxy ends the session when its backend closes the
			// connection. It is the equivalent of EOF on a TCP
			// connection. CloseNoStatusReceived is a close message
			// without a status code. Timeouts and resets are other
			// errors.
			if ctx.Err() != nil || websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseNoStatusReceived, websocket.CloseAbnormalClosure) {
				return nil
			}
			// A write error, if any, is the more likely cause.
			select {
			case err := <-writeErr:
				return err
			default:
			}
			return err
		}
		extendDeadline()
		if messageType != websocket.BinaryMessage {
			return fmt.Errorf("unexpected message type %d", messageType)
		}
		if _, err := io.Copy(stdout, r); err != nil {
			return err
		}
	}
}
