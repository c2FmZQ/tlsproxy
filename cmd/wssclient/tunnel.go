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
	"github.com/c2FmZQ/websocket"

	"github.com/c2FmZQ/tlsproxy/cmd/internal/clienttls"
)

const (
	bufferSize = 32 * 1024
	// pingInterval is how often a ping is sent to the server.
	pingInterval = 20 * time.Second
	// readTimeout is how long to wait for anything from the server,
	// including pongs, before assuming that the connection is dead.
	readTimeout = 60 * time.Second
	// handshakeTimeout bounds the TCP, TLS, and WebSocket handshakes.
	handshakeTimeout = 30 * time.Second
)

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

type dialer struct {
	opts    clienttls.Options
	proxy   *url.URL
	rootCAs func(*tls.Config) // For tests.
}

// dial opens a WebSocket connection to wsURL, with token as bearer token if
// it isn't empty.
func (d *dialer) dial(ctx context.Context, wsURL *url.URL, token string) (*websocket.Conn, error) {
	tc, err := d.opts.TLSConfig()
	if err != nil {
		return nil, err
	}
	// The proxy's WebSocket endpoints use HTTP/1.1 upgrades.
	tc.NextProtos = []string{"http/1.1"}
	if d.rootCAs != nil {
		d.rootCAs(tc)
	}

	wd := &websocket.Dialer{
		HandshakeTimeout: handshakeTimeout,
		ReadBufferSize:   bufferSize,
		WriteBufferSize:  bufferSize,
	}
	if d.proxy != nil {
		if d.opts.RequireECH() {
			return nil, clienttls.ErrECHWithProxy
		}
		// The dialer does the TLS handshake with the server through
		// the proxy's CONNECT tunnel.
		wd.Proxy = http.ProxyURL(d.proxy)
		wd.TLSClientConfig = tc
	} else {
		tc.ServerName = wsURL.Hostname()
		wd.NetDialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			ed := ech.NewDialer()
			clienttls.ConfigureDialer(d.opts, ed)
			return ed.Dial(ctx, network, addr, tc)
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
		return nil, he
	}
	if err != nil {
		return nil, err
	}
	return conn, nil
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
