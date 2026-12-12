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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c2FmZQ/websocket"
	// Before Go 1.28, the HTTP/2 server only enables Extended CONNECT
	// with GODEBUG=http2xconnect=1, which it reads when the program
	// starts.
	_ "github.com/c2FmZQ/websocket/h2xconnect"
)

// h2ClientSupported reports whether this binary can use WebSockets over
// HTTP/2. On Go 1.27, it requires -tags http2legacy.
func h2ClientSupported(t *testing.T) bool {
	t.Helper()
	m := newMockServerWith(t, serverOptions{h2: true})
	r := m.run(t, t.TempDir(), "-protocols=h2", m.wsURL("/open"))
	if errors.Is(r.err, websocket.ErrHTTP2ExtendedConnectUnavailable) {
		return false
	}
	if r.err != nil {
		t.Fatalf("run -protocols=h2: %v\nstderr: %s", r.err, r.stderr.String())
	}
	return true
}

func TestParseProtocols(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    protocols
		wantErr string
	}{
		{in: "h3", want: protocols{h3: true}},
		{in: "h2,http/1.1", want: protocols{h2: true, http1: true}},
		{in: " HTTP/1.1 , h3 ", want: protocols{h3: true, http1: true}},
		{in: "h3,h2,http/1.1", want: protocols{h3: true, h2: true, http1: true}},
		{in: "", wantErr: "at least one"},
		{in: ",", wantErr: "at least one"},
		{in: "h2,spdy", wantErr: `unknown protocol "spdy"`},
		{in: "http/1.0", wantErr: `unknown protocol "http/1.0"`},
	} {
		got, err := parseProtocols(tc.in)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("parseProtocols(%q) = %v, want %q", tc.in, err, tc.wantErr)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("parseProtocols(%q) = %+v, %v, want %+v", tc.in, got, err, tc.want)
		}
	}
}

func TestProtocols(t *testing.T) {
	h2OK := h2ClientSupported(t)
	// With a server that supports h2, the default protocols use h2 when
	// this binary supports it, and http/1.1 otherwise.
	defaultProto := int32(1)
	if h2OK {
		defaultProto = 2
	}

	for _, tc := range []struct {
		name      string
		server    serverOptions
		protocols string // Empty for the default.
		wantProto int32
		wantErr   string
		needH2    bool
	}{
		{name: "default, HTTP/1.1 server", wantProto: 1},
		{name: "default, HTTP/2 server", server: serverOptions{h2: true}, wantProto: defaultProto},
		{name: "default, HTTP/2 405", server: serverOptions{h2: true, h2NotAllowed: true}, wantProto: 1},
		{name: "h2, HTTP/2 server", server: serverOptions{h2: true}, protocols: "h2", wantProto: 2, needH2: true},
		{name: "h2, HTTP/2 405", server: serverOptions{h2: true, h2NotAllowed: true}, protocols: "h2", wantErr: "405", needH2: true},
		{name: "h2, HTTP/1.1 server", protocols: "h2", wantErr: "no application protocol"},
		{name: "http/1.1, HTTP/2 server", server: serverOptions{h2: true}, protocols: "http/1.1", wantProto: 1},
		{name: "h3", server: serverOptions{h3: true}, protocols: "h3", wantProto: 3},
		{name: "all, HTTP/3 server", server: serverOptions{h2: true, h3: true}, protocols: "h3,h2,http/1.1", wantProto: 3},
		{name: "h3 and http/1.1, HTTP/3 405", server: serverOptions{h3: true, h3NotAllowed: true}, protocols: "h3,http/1.1", wantProto: 1},
		{name: "h3, HTTP/3 405", server: serverOptions{h3: true, h3NotAllowed: true}, protocols: "h3", wantErr: "405"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needH2 && !h2OK {
				t.Skip("HTTP/2 Extended CONNECT client unavailable; on Go 1.27 run with -tags http2legacy")
			}
			m := newMockServerWith(t, tc.server)
			var args []string
			if tc.protocols != "" {
				args = append(args, "-protocols="+tc.protocols)
			}
			r := m.run(t, t.TempDir(), append(args, m.wsURL("/open"))...)
			if tc.wantErr != "" {
				if r.err == nil || !strings.Contains(r.err.Error(), tc.wantErr) {
					t.Fatalf("run = %v, want %q", r.err, tc.wantErr)
				}
				return
			}
			if r.err != nil {
				t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
			}
			if got, want := r.stdout.String(), "HELLO"; got != want {
				t.Errorf("stdout = %q, want %q", got, want)
			}
			if got := m.wsProto.Load(); got != tc.wantProto {
				t.Errorf("Server got HTTP/%d, want HTTP/%d", got, tc.wantProto)
			}
		})
	}
}

func TestHTTP3Auth(t *testing.T) {
	// Device authorization, then the access token over HTTP/3.
	m := newMockServerWith(t, serverOptions{h3: true})
	r := m.run(t, t.TempDir(), "-protocols=h3", "-client-id=cid", "-qr=false", m.wsURL("/auth"))
	if r.err != nil {
		t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got, want := m.authRequestProtos(), []int{3}; !slices.Equal(got, want) {
		t.Errorf("/auth requests = HTTP/%v, want HTTP/%v", got, want)
	}
}

func TestAuthFailureDoesNotFallBack(t *testing.T) {
	// A 403 over HTTP/3 or HTTP/2 is an authentication failure: wssclient
	// doesn't try again with another protocol.
	h2OK := h2ClientSupported(t)
	for _, tc := range []struct {
		name      string
		server    serverOptions
		protocols string
		wantProto int
		needH2    bool
	}{
		{name: "h3", server: serverOptions{h3: true}, protocols: "h3,http/1.1", wantProto: 3},
		{name: "h2", server: serverOptions{h2: true}, protocols: "h2,http/1.1", wantProto: 2, needH2: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needH2 && !h2OK {
				t.Skip("HTTP/2 Extended CONNECT client unavailable; on Go 1.27 run with -tags http2legacy")
			}
			m := newMockServerWith(t, tc.server)
			r := m.run(t, t.TempDir(), "-protocols="+tc.protocols, m.wsURL("/auth"))
			if r.err == nil || !strings.Contains(r.err.Error(), "-client-id") {
				t.Fatalf("run without token = %v, want an authentication hint", r.err)
			}
			if got, want := m.authRequestProtos(), []int{tc.wantProto}; !slices.Equal(got, want) {
				t.Errorf("/auth requests = HTTP/%v, want HTTP/%v", got, want)
			}
		})
	}
}

func TestH2TimeoutDoesNotFallBack(t *testing.T) {
	// When the server negotiates HTTP/2 and then doesn't answer, wssclient
	// doesn't try again with HTTP/1.1, which would double the wait.
	if !h2ClientSupported(t) {
		t.Skip("HTTP/2 Extended CONNECT client unavailable; on Go 1.27 run with -tags http2legacy")
	}
	old := handshakeTimeout
	handshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })

	m := newMockServerWith(t, serverOptions{h2: true, h2Stall: true})
	r := m.run(t, t.TempDir(), m.wsURL("/open"))
	if !errors.Is(r.err, context.DeadlineExceeded) {
		t.Fatalf("run = %v, want %v", r.err, context.DeadlineExceeded)
	}
	if got := m.wsCalls.Load(); got != 0 {
		t.Errorf("WebSocket connections = %d, want 0", got)
	}
}

func TestHTTP3MTLS(t *testing.T) {
	clientCAs, certFile, keyFile := writeClientCert(t)
	m := newMockServerWith(t, serverOptions{h3: true, configTLS: func(tc *tls.Config) {
		tc.ClientAuth = tls.RequireAndVerifyClientCert
		tc.ClientCAs = clientCAs
	}})
	r := m.run(t, t.TempDir(), "-protocols=h3", "-cert="+certFile, "-key="+keyFile, m.wsURL("/open"))
	if r.err != nil {
		t.Fatalf("run with client certificate: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got := m.wsProto.Load(); got != 3 {
		t.Errorf("Server got HTTP/%d, want HTTP/3", got)
	}
	r = m.run(t, t.TempDir(), "-protocols=h3", m.wsURL("/open"))
	if r.err == nil {
		t.Fatal("run without client certificate succeeded")
	}
}

func TestProtocolsThroughProxy(t *testing.T) {
	h2OK := h2ClientSupported(t)
	var connects atomic.Int32
	proxy := connectProxy(t, &connects)
	proxyURL, _ := url.Parse(proxy.URL)

	run := func(m *mockServer, args ...string) (*testRun, error) {
		var r testRun
		a := m.newApp(t, t.TempDir(), "hello", &r)
		a.proxy = func(*http.Request) (*url.URL, error) { return proxyURL, nil }
		return &r, a.run(context.Background(), append(args, m.wsURL("/open")))
	}

	t.Run("h3 only", func(t *testing.T) {
		// HTTP/3 can't go through the proxy. wssclient fails before
		// device authorization.
		m := newMockServerWith(t, serverOptions{h3: true})
		if _, err := run(m, "-protocols=h3", "-client-id=cid", "-qr=false"); err == nil || !strings.Contains(err.Error(), "proxy") {
			t.Errorf("run -protocols=h3 through proxy = %v, want a proxy error", err)
		}
		if got := m.authCalls.Load(); got != 0 {
			t.Errorf("device authorizations = %d, want 0", got)
		}
	})

	for _, tc := range []struct {
		name      string
		server    serverOptions
		protocols string
		wantProto int32
		needH2    bool
	}{
		// With another protocol, HTTP/3 is skipped.
		{name: "h3 and http/1.1", server: serverOptions{h3: true}, protocols: "h3,http/1.1", wantProto: 1},
		{name: "h2", server: serverOptions{h2: true}, protocols: "h2", wantProto: 2, needH2: true},
		// The websocket package falls back to HTTP/1.1 on a new
		// connection through the proxy.
		{name: "h2 and http/1.1, HTTP/2 405", server: serverOptions{h2: true, h2NotAllowed: true}, protocols: "h2,http/1.1", wantProto: 1, needH2: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needH2 && !h2OK {
				t.Skip("HTTP/2 Extended CONNECT client unavailable; on Go 1.27 run with -tags http2legacy")
			}
			m := newMockServerWith(t, tc.server)
			connects.Store(0)
			r, err := run(m, "-protocols="+tc.protocols)
			if err != nil {
				t.Fatalf("run through proxy: %v\nstderr: %s", err, r.stderr.String())
			}
			if got, want := r.stdout.String(), "HELLO"; got != want {
				t.Errorf("stdout = %q, want %q", got, want)
			}
			if got := m.wsProto.Load(); got != tc.wantProto {
				t.Errorf("Server got HTTP/%d, want HTTP/%d", got, tc.wantProto)
			}
			if got := connects.Load(); got < 1 {
				t.Errorf("proxy CONNECTs = %d, want >= 1", got)
			}
		})
	}
}

func TestH2WithoutExtendedConnect(t *testing.T) {
	// The HTTP/2 server only reads http2xconnect when the program starts,
	// so this test runs in a subprocess without Extended CONNECT.
	const env = "WSSCLIENT_TEST_NO_XCONNECT"
	if os.Getenv(env) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestH2WithoutExtendedConnect$", "-test.v")
		cmd.Env = append(os.Environ(), env+"=1", "GODEBUG=http2xconnect=0")
		out, err := cmd.CombinedOutput()
		t.Logf("Subprocess output:\n%s", out)
		if err != nil {
			t.Fatalf("Subprocess: %v", err)
		}
		return
	}

	m := newMockServerWith(t, serverOptions{h2: true})
	// The default protocols fall back to HTTP/1.1.
	r := m.run(t, t.TempDir(), m.wsURL("/open"))
	if r.err != nil {
		t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got := m.wsProto.Load(); got != 1 {
		t.Errorf("Server got HTTP/%d, want HTTP/1.1", got)
	}
	// HTTP/2 only fails.
	if r := m.run(t, t.TempDir(), "-protocols=h2", m.wsURL("/open")); r.err == nil {
		t.Error("run -protocols=h2 succeeded")
	} else {
		t.Logf("run -protocols=h2: %v", r.err)
	}
}
