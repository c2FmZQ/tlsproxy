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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c2FmZQ/websocket"
	"github.com/quic-go/quic-go/http3"

	"github.com/c2FmZQ/tlsproxy/cmd/internal/deviceauth"
)

func makeToken(exp time.Time, id int32) string {
	enc := base64.RawURLEncoding
	payload, _ := json.Marshal(map[string]any{"exp": exp.Unix(), "jti": id})
	return enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString(payload) + ".sig"
}

// mockServer is a minimal tlsproxy: a local OIDC server with device
// authorization, and WebSocket endpoints that echo one message and close.
type mockServer struct {
	server *httptest.Server

	authCalls  atomic.Int32
	tokenCalls atomic.Int32
	wsCalls    atomic.Int32
	// wsProto is the HTTP major version of the last WebSocket
	// connection.
	wsProto atomic.Int32

	mu          sync.Mutex
	validTokens map[string]bool
	// authProtos are the HTTP major versions of the requests to /auth,
	// including the rejected ones.
	authProtos []int
	// rejectAll makes the auth endpoint reject every token, like a
	// token without the endpoint's scope.
	rejectAll bool
}

func newMockServer(t *testing.T) *mockServer {
	t.Helper()
	return newMockServerTLS(t, nil)
}

// newMockServerTLS is like newMockServer, and calls configTLS to change the
// server's TLS config, e.g. to require client certificates.
func newMockServerTLS(t *testing.T, configTLS func(*tls.Config)) *mockServer {
	t.Helper()
	return newMockServerWith(t, serverOptions{configTLS: configTLS})
}

// serverOptions are the options of newMockServerWith.
type serverOptions struct {
	// configTLS changes the server's TLS config, e.g. to require client
	// certificates.
	configTLS func(*tls.Config)
	// h2 enables HTTP/2 (with Extended CONNECT enabled unless h2NoXConnect is set).
	h2 bool
	// h2NoXConnect disables HTTP/2 Extended CONNECT on the server.
	h2NoXConnect bool
	// h3 also serves HTTP/3 on the same port.
	h3 bool
	// h2NotAllowed and h3NotAllowed make the server answer 405 to
	// Extended CONNECT requests over HTTP/2 or HTTP/3, like a server
	// that doesn't accept WebSockets over that protocol.
	h2NotAllowed, h3NotAllowed bool
	// h2Stall makes the server never answer Extended CONNECT requests
	// over HTTP/2.
	h2Stall bool
}

// connectNotAllowed answers 405 to CONNECT requests, and passes the other
// requests to h.
func connectNotAllowed(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func newMockServerWith(t *testing.T, opts serverOptions) *mockServer {
	t.Helper()
	m := &mockServer{validTokens: make(map[string]bool)}
	mux := http.NewServeMux()
	discovery := func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(deviceauth.OpenIDConfiguration{
			DeviceAuthorizationEndpoint: m.server.URL + "/device/authorization",
			TokenEndpoint:               m.server.URL + "/token",
		})
	}
	mux.HandleFunc("/.well-known/openid-configuration", discovery)
	// Like a local OIDC server with pathPrefix: /prefix
	mux.HandleFunc("/prefix/.well-known/openid-configuration", discovery)
	// tlsproxy redirects to clean up paths, after authentication.
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/auth", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/device/authorization", func(w http.ResponseWriter, r *http.Request) {
		m.authCalls.Add(1)
		json.NewEncoder(w).Encode(deviceauth.Response{
			DeviceCode:      "dev-code",
			UserCode:        "ABCD-EFGH",
			VerificationURI: m.server.URL + "/device/verification",
			ExpiresIn:       60,
			Interval:        1,
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		n := m.tokenCalls.Add(1)
		token := makeToken(time.Now().Add(time.Hour), n)
		m.mu.Lock()
		m.validTokens[token] = true
		m.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]string{"access_token": token, "token_type": "Bearer"})
	})
	mux.HandleFunc("/open", m.echo)
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.authProtos = append(m.authProtos, r.ProtoMajor)
		ok := !m.rejectAll && m.validTokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		m.mu.Unlock()
		if !ok {
			if r.URL.Query().Has("login-redirect") {
				http.Redirect(w, r, "/.sso/login?redirect=x", http.StatusFound)
				return
			}
			http.Error(w, "authentication required", http.StatusForbidden)
			return
		}
		m.echo(w, r)
	})
	m.server = httptest.NewUnstartedServer(mux)
	if opts.h2NotAllowed {
		m.server.Config.Handler = connectNotAllowed(mux)
	}
	if opts.h2Stall {
		m.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				<-r.Context().Done()
				return
			}
			mux.ServeHTTP(w, r)
		})
	}
	m.server.TLS = &tls.Config{}
	if opts.configTLS != nil {
		opts.configTLS(m.server.TLS)
	}
	m.server.EnableHTTP2 = opts.h2
	if opts.h2 && !opts.h2NoXConnect {
		m.server.Config.HTTP2 = &http.HTTP2Config{
			EnableConnectProtocol: true,
		}
	}
	m.server.StartTLS()
	t.Cleanup(m.server.Close)

	if opts.h3 {
		// The same address as the TLS server, over UDP.
		addr := m.server.Listener.Addr().(*net.TCPAddr)
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: addr.Port})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		h3 := &http3.Server{
			TLSConfig: http3.ConfigureTLSConfig(m.server.TLS.Clone()),
			Handler:   mux,
		}
		if opts.h3NotAllowed {
			h3.Handler = connectNotAllowed(mux)
		}
		go h3.Serve(udpConn)
		t.Cleanup(func() {
			h3.Close()
			udpConn.Close()
		})
	}
	return m
}

func (m *mockServer) echo(w http.ResponseWriter, r *http.Request) {
	m.wsCalls.Add(1)
	m.wsProto.Store(int32(r.ProtoMajor))
	conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	mt, msg, err := conn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage {
		return
	}
	conn.WriteMessage(websocket.BinaryMessage, bytes.ToUpper(msg))
	conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	// Wait for the client's close reply.
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	conn.ReadMessage()
}

func (m *mockServer) wsURL(path string) string {
	return "wss" + strings.TrimPrefix(m.server.URL, "https") + path
}

// authRequestProtos returns the HTTP major versions of the requests to
// /auth.
func (m *mockServer) authRequestProtos() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.authProtos)
}

func (m *mockServer) revokeAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.validTokens)
}

type testRun struct {
	stdout, stderr bytes.Buffer
	err            error
}

func (m *mockServer) newApp(t *testing.T, cacheDir string, stdin string, run *testRun) *app {
	pool := x509.NewCertPool()
	pool.AddCert(m.server.Certificate())
	return &app{
		stdin:    strings.NewReader(stdin),
		stdout:   &run.stdout,
		stderr:   &run.stderr,
		now:      time.Now,
		getenv:   func(string) string { return "" },
		cacheDir: func() (string, error) { return cacheDir, nil },
		proxy:    func(*http.Request) (*url.URL, error) { return nil, nil },
		openBrowser: func(string, string) error {
			t.Error("unexpected browser launch")
			return nil
		},
		rootCAs: func(tc *tls.Config) { tc.RootCAs = pool },
	}
}

func (m *mockServer) run(t *testing.T, cacheDir string, args ...string) *testRun {
	t.Helper()
	var r testRun
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r.err = m.newApp(t, cacheDir, "hello", &r).run(ctx, append([]string{"-insecuredns"}, args...))
	return &r
}

func TestTunnelWithoutAuth(t *testing.T) {
	m := newMockServer(t)
	r := m.run(t, t.TempDir(), m.wsURL("/open"))
	if r.err != nil {
		t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
}

func TestDeviceAuthAndTokenCache(t *testing.T) {
	m := newMockServer(t)
	cacheDir := t.TempDir()

	r := m.run(t, cacheDir, "-client-id=cid", "-scopes=ws", "-qr=false", "-cache-token", m.wsURL("/auth"))
	if r.err != nil {
		t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	// The instructions go to stderr: stdout is the tunnel.
	if !strings.Contains(r.stderr.String(), "enter ABCD-EFGH as User Code") {
		t.Errorf("stderr missing instructions: %q", r.stderr.String())
	}
	files, _ := filepath.Glob(filepath.Join(cacheDir, "wssclient", "*.token"))
	if len(files) != 1 {
		t.Fatalf("cached tokens = %v, want 1", files)
	}
	if fi, err := os.Stat(files[0]); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode = %v, %v, want 0600", fi.Mode().Perm(), err)
	}

	// The second run uses the cached token.
	r = m.run(t, cacheDir, "-client-id=cid", "-scopes=ws", "-qr=false", "-cache-token", m.wsURL("/auth"))
	if r.err != nil {
		t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got := m.authCalls.Load(); got != 1 {
		t.Errorf("device authorizations = %d, want 1", got)
	}
	if r.stderr.Len() != 0 {
		t.Errorf("unexpected stderr: %q", r.stderr.String())
	}

	// A different scope is a different cache entry.
	if r = m.run(t, cacheDir, "-client-id=cid", "-scopes=other", "-qr=false", "-cache-token", m.wsURL("/auth")); r.err != nil {
		t.Fatalf("run: %v", r.err)
	}
	if got := m.authCalls.Load(); got != 2 {
		t.Errorf("device authorizations = %d, want 2", got)
	}
}

func TestRejectedCachedTokenIsReplaced(t *testing.T) {
	m := newMockServer(t)
	cacheDir := t.TempDir()
	if r := m.run(t, cacheDir, "-client-id=cid", "-qr=false", "-cache-token", m.wsURL("/auth")); r.err != nil {
		t.Fatalf("run: %v", r.err)
	}
	m.revokeAll()
	r := m.run(t, cacheDir, "-client-id=cid", "-qr=false", "-cache-token", m.wsURL("/auth"))
	if r.err != nil {
		t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got := m.authCalls.Load(); got != 2 {
		t.Errorf("device authorizations = %d, want 2", got)
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
}

// Tokens are only cached with -cache-token.
func TestNoTokenCacheByDefault(t *testing.T) {
	for _, args := range [][]string{nil, {"-cache-token=false"}} {
		m := newMockServer(t)
		cacheDir := t.TempDir()
		for range 2 {
			if r := m.run(t, cacheDir, append(append([]string{"-client-id=cid", "-qr=false"}, args...), m.wsURL("/auth"))...); r.err != nil {
				t.Fatalf("run(%v): %v", args, r.err)
			}
		}
		if got := m.authCalls.Load(); got != 2 {
			t.Errorf("run(%v): device authorizations = %d, want 2", args, got)
		}
		if files, _ := filepath.Glob(filepath.Join(cacheDir, "wssclient", "*")); len(files) != 0 {
			t.Errorf("run(%v): unexpected cache files: %v", args, files)
		}
	}
}

func TestAuthFailureHints(t *testing.T) {
	m := newMockServer(t)
	cacheDir := t.TempDir()

	r := m.run(t, cacheDir, m.wsURL("/auth"))
	if r.err == nil || !strings.Contains(r.err.Error(), "403") || !strings.Contains(r.err.Error(), "-client-id") {
		t.Errorf("run without -client-id = %v, want 403 and -client-id hint", r.err)
	}

	m.mu.Lock()
	m.rejectAll = true
	m.mu.Unlock()
	r = m.run(t, cacheDir, "-client-id=cid", "-qr=false", "-cache-token", m.wsURL("/auth"))
	if r.err == nil || !strings.Contains(r.err.Error(), "-scopes") {
		t.Errorf("run with rejected token = %v, want -scopes hint", r.err)
	}
	// Only one device authorization: a new token isn't retried.
	if got := m.authCalls.Load(); got != 1 {
		t.Errorf("device authorizations = %d, want 1", got)
	}
	// The rejected token isn't cached.
	if files, _ := filepath.Glob(filepath.Join(cacheDir, "wssclient", "*.token")); len(files) != 0 {
		t.Errorf("rejected token was cached: %v", files)
	}
}

func TestBrowser(t *testing.T) {
	m := newMockServer(t)
	for _, tc := range []struct {
		args []string
		env  string
		want string
	}{
		{env: "env-browser", want: "env-browser"},
		{args: []string{"-browser=my-browser"}, env: "env-browser", want: "my-browser"},
		{args: []string{"-browser=none"}, env: "env-browser", want: ""},
		{args: []string{"-browser="}, env: "env-browser", want: ""},
		{env: "", want: ""},
	} {
		var r testRun
		var launched string
		a := m.newApp(t, t.TempDir(), "hello", &r)
		a.getenv = func(k string) string {
			if k == "BROWSER" {
				return tc.env
			}
			return ""
		}
		a.openBrowser = func(browser, _ string) error {
			launched = browser
			return nil
		}
		args := append([]string{"-insecuredns", "-client-id=cid", "-qr=false"}, tc.args...)
		if err := a.run(context.Background(), append(args, m.wsURL("/auth"))); err != nil {
			t.Fatalf("run(%v): %v", tc.args, err)
		}
		if launched != tc.want {
			t.Errorf("run(%v, BROWSER=%q) launched %q, want %q", tc.args, tc.env, launched, tc.want)
		}
	}
}

// connectProxy is an HTTP proxy that only supports CONNECT.
func connectProxy(t *testing.T, connects *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		connects.Add(1)
		backend, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer backend.Close()
		// Hijack before answering, and read from the hijacked buffer: the
		// server's background read may already have consumed the start
		// of the client's TLS handshake.
		client, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
			return
		}
		go io.Copy(backend, brw)
		io.Copy(client, backend)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestThroughProxy(t *testing.T) {
	m := newMockServer(t)
	var connects atomic.Int32
	proxy := connectProxy(t, &connects)
	proxyURL, _ := url.Parse(proxy.URL)

	var r testRun
	a := m.newApp(t, t.TempDir(), "hello", &r)
	a.proxy = func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	if err := a.run(context.Background(), []string{m.wsURL("/open")}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got := connects.Load(); got != 1 {
		t.Errorf("proxy CONNECTs = %d, want 1", got)
	}

	// Device authorization through the proxy too.
	connects.Store(0)
	r = testRun{}
	a = m.newApp(t, t.TempDir(), "hello", &r)
	a.proxy = func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	if err := a.run(context.Background(), []string{"-client-id=cid", "-qr=false", m.wsURL("/auth")}); err != nil {
		t.Fatalf("run with -client-id: %v\nstderr: %s", err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	// At least one for the OIDC requests, and one for the WebSocket.
	if got := connects.Load(); got < 2 {
		t.Errorf("proxy CONNECTs = %d, want >= 2", got)
	}

	// ECH can't be negotiated through the proxy.
	a = m.newApp(t, t.TempDir(), "hello", &r)
	a.proxy = func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	if err := a.run(context.Background(), []string{"-publicname=public.example.com", m.wsURL("/open")}); err == nil || !strings.Contains(err.Error(), "ECH") {
		t.Errorf("run with ECH through proxy = %v, want ECH error", err)
	}
}

func TestArgs(t *testing.T) {
	m := newMockServer(t)
	for _, tc := range []struct {
		args    []string
		wantErr string
	}{
		{args: nil, wantErr: "exactly one WebSocket URL"},
		{args: []string{"wss://a/", "wss://b/"}, wantErr: "exactly one WebSocket URL"},
		{args: []string{"-scopes=x", "wss://example.com/ws"}, wantErr: "-scopes requires -client-id"},
		{args: []string{"-cache-token", "wss://example.com/ws"}, wantErr: "-cache-token requires -client-id"},
		{args: []string{"-oidc-url=https://example.com/p", "wss://example.com/ws"}, wantErr: "-oidc-url requires -client-id"},
		{args: []string{"-client-id=c", "-oidc-url=https://other.example.com/p", "wss://example.com/ws"}, wantErr: "same host"},
		{args: []string{"-client-id=c", "-oidc-url=http://example.com/p", "wss://example.com/ws"}, wantErr: "https is required"},
		{args: []string{"-client-id=c", "-oidc-url=https://example.com/p?x=1", "wss://example.com/ws"}, wantErr: "query"},
		{args: []string{"-client-id=c", "-oidc-url=https://example.com:8443/p", "wss://example.com/ws"}, wantErr: "same host"},
		{args: []string{"wss:///ws"}, wantErr: "missing host"},
		{args: []string{"-key=k", "wss://example.com/ws"}, wantErr: "both -key and -cert"},
		{args: []string{"https://example.com/ws"}, wantErr: "scheme must be wss"},
		{args: []string{"ws://example.com/ws"}, wantErr: "wss is required"},
		{args: []string{"wss://user@example.com/ws"}, wantErr: "user info"},
		{args: []string{"-protocols=", "wss://example.com/ws"}, wantErr: "at least one"},
		{args: []string{"-protocols=h4", "wss://example.com/ws"}, wantErr: "unknown protocol"},
		{args: []string{"-protocols=h2,h3", "ws://localhost/ws"}, wantErr: "ws:// URLs require http/1.1"},
	} {
		var r testRun
		err := m.newApp(t, t.TempDir(), "", &r).run(context.Background(), tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("run(%v) = %v, want %q", tc.args, err, tc.wantErr)
		}
	}
}

func TestParseWebSocketURL(t *testing.T) {
	for raw, wantBase := range map[string]string{
		"wss://example.com/ws":      "https://example.com",
		"wss://example.com:8443/ws": "https://example.com:8443",
		"ws://localhost:8080/ws":    "http://localhost:8080",
		"ws://127.0.0.1/ws":         "http://127.0.0.1",
	} {
		_, base, err := parseWebSocketURL(raw)
		if err != nil {
			t.Errorf("parseWebSocketURL(%q): %v", raw, err)
			continue
		}
		if base.String() != wantBase {
			t.Errorf("parseWebSocketURL(%q) base = %q, want %q", raw, base, wantBase)
		}
	}
}

func TestVersionFlag(t *testing.T) {
	var r testRun
	a := &app{stdout: &r.stdout, stderr: &r.stderr}
	if err := a.run(context.Background(), []string{"-v"}); err != nil {
		t.Fatalf("-v: %v", err)
	}
	if !strings.HasPrefix(r.stdout.String(), Version+" ") {
		t.Errorf("unexpected -v output: %q", r.stdout.String())
	}
}

func TestTokenCache(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := &tokenCache{dir: filepath.Join(t.TempDir(), "wssclient"), now: func() time.Time { return now }}
	base, cid := "https://example.com", "cid"

	if got := c.load(base, cid, nil); got != "" {
		t.Errorf("load from empty cache = %q", got)
	}
	for _, tc := range []struct {
		token string
		want  bool
	}{
		{token: makeToken(now.Add(time.Hour), 1), want: true},
		{token: makeToken(now.Add(30*time.Second), 2), want: false}, // within the margin
		{token: makeToken(now.Add(-time.Hour), 3), want: false},
		{token: "not-a-jwt", want: false},
		{token: "a.!!!.c", want: false},
		{token: "a." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x"}`)) + ".c", want: false}, // no exp
	} {
		if err := c.save(base, cid, []string{"b", "a"}, tc.token); err != nil {
			t.Fatalf("save: %v", err)
		}
		// Scope order doesn't matter.
		got := c.load(base, cid, []string{"a", "b"})
		if (got == tc.token) != tc.want || (!tc.want && got != "") {
			t.Errorf("load(%q) = %q, want cached=%v", tc.token, got, tc.want)
		}
	}
	c.remove(base, cid, []string{"a", "b"})
	if files, _ := filepath.Glob(filepath.Join(c.dir, "*")); len(files) != 0 {
		t.Errorf("files left after remove: %v", files)
	}

	// A nil cache stores nothing.
	var nc *tokenCache
	if err := nc.save(base, cid, nil, "x"); err != nil || nc.load(base, cid, nil) != "" {
		t.Errorf("nil cache: save=%v", err)
	}
	nc.remove(base, cid, nil)
}

func TestTunnelReportsServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		conn.WriteMessage(websocket.TextMessage, []byte("text"))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		conn.ReadMessage()
	}))
	defer srv.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := tunnel(context.Background(), conn, strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), fmt.Sprint(websocket.TextMessage)) {
		t.Errorf("tunnel = %v, want unexpected message type error", err)
	}
}

// tlsproxy closes the TCP connection without a close message when its
// backend closes the connection. That is the end of the stream, not an
// error.
func TestTunnelServerClosesWithoutCloseMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		conn.WriteMessage(websocket.BinaryMessage, []byte("bye"))
		conn.NetConn().Close()
	}))
	defer srv.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := tunnel(context.Background(), conn, strings.NewReader(""), &out); err != nil {
		t.Errorf("tunnel = %v, want nil", err)
	}
	if out.String() != "bye" {
		t.Errorf("stdout = %q, want %q", out.String(), "bye")
	}
}

func TestTunnelServerClosesWithoutStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		conn.WriteMessage(websocket.BinaryMessage, []byte("bye"))
		// A close message without a status code.
		conn.WriteControl(websocket.CloseMessage, nil, time.Now().Add(time.Second))
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		conn.ReadMessage()
	}))
	defer srv.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := tunnel(context.Background(), conn, strings.NewReader(""), &out); err != nil {
		t.Errorf("tunnel = %v, want nil", err)
	}
	if out.String() != "bye" {
		t.Errorf("stdout = %q, want %q", out.String(), "bye")
	}
}

// pipeListener accepts one connection.
type pipeListener struct {
	ch        chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// pipeConn returns a WebSocket connection to handler over net.Pipe, which
// has no buffers: a write waits until the other side reads, like when the
// network stalls.
func pipeConn(t *testing.T, handler func(*websocket.Conn)) *websocket.Conn {
	t.Helper()
	cli, srv := net.Pipe()
	l := &pipeListener{ch: make(chan net.Conn, 1), done: make(chan struct{})}
	l.ch <- srv
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("Upgrade: %v", err)
			return
		}
		defer conn.Close()
		handler(conn)
	})}
	go hs.Serve(l)
	t.Cleanup(func() { hs.Close() })
	d := websocket.Dialer{NetDialContext: func(context.Context, string, string) (net.Conn, error) { return cli, nil }}
	conn, _, err := d.Dial("ws://example.com/ws", nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	return conn
}

func setControlWriteTimeout(t *testing.T, d time.Duration) {
	orig := controlWriteTimeout
	controlWriteTimeout = d
	t.Cleanup(func() { controlWriteTimeout = orig })
}

// A stall that is shorter than controlWriteTimeout doesn't lose data.
func TestTunnelShortStall(t *testing.T) {
	setControlWriteTimeout(t, 2*time.Second)
	got := make(chan string, 1)
	conn := pipeConn(t, func(conn *websocket.Conn) {
		conn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(time.Second))
		// Don't read the pong for a while.
		time.Sleep(500 * time.Millisecond)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			mt, msg, err := conn.ReadMessage()
			if err != nil {
				got <- ""
				return
			}
			if mt == websocket.BinaryMessage {
				got <- string(msg)
				break
			}
		}
		conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		conn.ReadMessage()
	})
	pr, pw := io.Pipe()
	go func() {
		time.Sleep(time.Second)
		pw.Write([]byte("hello"))
	}()
	var out bytes.Buffer
	if err := tunnel(context.Background(), conn, pr, &out); err != nil {
		t.Errorf("tunnel = %v, want nil", err)
	}
	if g := <-got; g != "hello" {
		t.Errorf("server got %q, want %q", g, "hello")
	}
}

// A stall that is longer than controlWriteTimeout breaks the connection,
// and is an error, even when the server then closes the connection.
func TestTunnelLongStall(t *testing.T) {
	setControlWriteTimeout(t, 200*time.Millisecond)
	conn := pipeConn(t, func(conn *websocket.Conn) {
		conn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(time.Second))
		// Don't read the pong.
		time.Sleep(time.Second)
		conn.NetConn().Close()
	})
	pr, _ := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	err := tunnel(ctx, conn, pr, &out)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("tunnel = %v, want %v", err, os.ErrDeadlineExceeded)
	}
}

func TestWarnAboutSSHScope(t *testing.T) {
	m := newMockServer(t)
	// The token is exposed to the backend even when it isn't cached.
	for _, tc := range []struct {
		args       []string
		warn       bool
		warnCached bool
	}{
		{args: []string{"-scopes=ssh", "-cache-token"}, warn: true, warnCached: true},
		{args: []string{"-scopes=ws, ssh", "-cache-token"}, warn: true, warnCached: true},
		{args: []string{"-scopes=ssh"}, warn: true},
		{args: []string{"-scopes=ssh", "-cache-token=false"}, warn: true},
		{args: []string{"-scopes=ssh-tunnel", "-cache-token"}},
		{args: []string{"-cache-token"}},
	} {
		args := append([]string{"-client-id=cid", "-qr=false"}, tc.args...)
		r := m.run(t, t.TempDir(), append(args, m.wsURL("/auth"))...)
		if r.err != nil {
			t.Fatalf("run(%v): %v", tc.args, r.err)
		}
		if got := strings.Contains(r.stderr.String(), `Warning: -scopes includes "ssh"`); got != tc.warn {
			t.Errorf("run(%v) warning = %v, want %v\nstderr: %s", tc.args, got, tc.warn, r.stderr.String())
		}
		if got := strings.Contains(r.stderr.String(), "stored on disk"); got != tc.warnCached {
			t.Errorf("run(%v) warning about the cache = %v, want %v\nstderr: %s", tc.args, got, tc.warnCached, r.stderr.String())
		}
	}
}

func TestOIDCURL(t *testing.T) {
	m := newMockServer(t)
	r := m.run(t, t.TempDir(), "-client-id=cid", "-qr=false", "-oidc-url="+m.server.URL+"/prefix/", m.wsURL("/auth"))
	if r.err != nil {
		t.Fatalf("run: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got := m.authCalls.Load(); got != 1 {
		t.Errorf("device authorizations = %d, want 1", got)
	}
}

func TestIsAuthFailure(t *testing.T) {
	for _, tc := range []struct {
		status   int
		location string
		want     bool
	}{
		{http.StatusUnauthorized, "", true},
		{http.StatusForbidden, "", true},
		{http.StatusFound, "/.sso/login?redirect=x", true},
		{http.StatusFound, "https://ssh.example.com/.sso/login?redirect=x", true},
		{http.StatusMovedPermanently, "/ws", false},
		{http.StatusFound, "", false},
		{http.StatusNotFound, "", false},
		{http.StatusInternalServerError, "", false},
	} {
		he := &handshakeError{status: tc.status, location: tc.location}
		if got := he.isAuthFailure(); got != tc.want {
			t.Errorf("isAuthFailure(%d, %q) = %v, want %v", tc.status, tc.location, got, tc.want)
		}
	}
}

func TestRedirects(t *testing.T) {
	m := newMockServer(t)
	cacheDir := t.TempDir()
	if r := m.run(t, cacheDir, "-client-id=cid", "-qr=false", "-cache-token", m.wsURL("/auth")); r.err != nil {
		t.Fatalf("run: %v", r.err)
	}

	// A redirect that isn't to the login page isn't an auth failure:
	// the cached token is kept.
	r := m.run(t, cacheDir, "-client-id=cid", "-qr=false", "-cache-token", m.wsURL("/moved"))
	if r.err == nil || !strings.Contains(r.err.Error(), "redirected to /auth") || strings.Contains(r.err.Error(), "-scopes") {
		t.Errorf("run(/moved) = %v, want redirect error without -scopes hint", r.err)
	}
	if got := m.authCalls.Load(); got != 1 {
		t.Errorf("device authorizations = %d, want 1", got)
	}
	if files, _ := filepath.Glob(filepath.Join(cacheDir, "wssclient", "*.token")); len(files) != 1 {
		t.Errorf("cached tokens = %v, want 1", files)
	}

	// A redirect to the login page is an auth failure: the rejected
	// cached token is replaced.
	m.revokeAll()
	r = m.run(t, cacheDir, "-client-id=cid", "-qr=false", "-cache-token", m.wsURL("/auth?login-redirect"))
	if r.err != nil {
		t.Errorf("run(login-redirect): %v", r.err)
	}
	if got := m.authCalls.Load(); got != 2 {
		t.Errorf("device authorizations = %d, want 2", got)
	}
}

// endlessReader is like stdin with data that keeps coming.
type endlessReader struct{}

func (endlessReader) Read(b []byte) (int, error) {
	time.Sleep(50 * time.Microsecond)
	for i := range b {
		b[i] = 'x'
	}
	return len(b), nil
}

// When the server closes the connection while data is being sent, the
// failed writes aren't errors.
func TestTunnelServerClosesWhileSending(t *testing.T) {
	for range 50 {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for range 3 {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
			conn.WriteMessage(websocket.BinaryMessage, []byte("bye"))
			conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
			// Drain until the client's close reply.
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		}))
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var out bytes.Buffer
		err = tunnel(ctx, conn, endlessReader{}, &out)
		cancel()
		srv.Close()
		if err != nil {
			t.Fatalf("tunnel = %v, want nil", err)
		}
		if out.String() != "bye" {
			t.Fatalf("stdout = %q, want %q", out.String(), "bye")
		}
	}
}

// writeClientCert creates a CA, and a client certificate signed by it. It
// returns the CA's pool, and the certificate and key files.
func writeClientCert(t *testing.T) (*x509.CertPool, string, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test client CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, certFile, keyFile
}

func TestMTLS(t *testing.T) {
	clientCAs, certFile, keyFile := writeClientCert(t)
	m := newMockServerTLS(t, func(tc *tls.Config) {
		tc.ClientAuth = tls.RequireAndVerifyClientCert
		tc.ClientCAs = clientCAs
	})

	// mTLS only.
	r := m.run(t, t.TempDir(), "-cert="+certFile, "-key="+keyFile, m.wsURL("/open"))
	if r.err != nil {
		t.Fatalf("run with client certificate: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}

	// mTLS and SSO: the OIDC requests use the client certificate too.
	r = m.run(t, t.TempDir(), "-cert="+certFile, "-key="+keyFile, "-client-id=cid", "-qr=false", m.wsURL("/auth"))
	if r.err != nil {
		t.Fatalf("run with client certificate and -client-id: %v\nstderr: %s", r.err, r.stderr.String())
	}
	if got, want := r.stdout.String(), "HELLO"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if got := m.authCalls.Load(); got != 1 {
		t.Errorf("device authorizations = %d, want 1", got)
	}

	// Without the client certificate.
	for _, args := range [][]string{
		{m.wsURL("/open")},
		{"-client-id=cid", "-qr=false", m.wsURL("/auth")},
	} {
		r = m.run(t, t.TempDir(), args...)
		t.Logf("run(%v) without client certificate: %v", args, r.err)
		if r.err == nil || !strings.Contains(r.err.Error(), "certificate") {
			t.Errorf("run(%v) without client certificate = %v, want certificate error", args, r.err)
		}
	}
	if got := m.wsCalls.Load(); got != 2 {
		t.Errorf("WebSocket connections = %d, want 2", got)
	}
}

func TestHostPort(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.com/p":      "example.com:443",
		"https://EXAMPLE.com:443/p":  "example.com:443",
		"https://example.com:8443/p": "example.com:8443",
		"http://localhost/p":         "localhost:80",
		"https://[::1]/p":            "[::1]:443",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := hostPort(u); got != want {
			t.Errorf("hostPort(%q) = %q, want %q", raw, got, want)
		}
	}

	// -oidc-url with the default port is on the same host.
	_, base, err := parseWebSocketURL("wss://example.com/ws")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parseOIDCURL("https://example.com:443/oidc/", base); err != nil || got != "https://example.com:443/oidc" {
		t.Errorf("parseOIDCURL = %q, %v", got, err)
	}
}

// The OIDC requests use the proxy that the environment selects for the
// OIDC URL.
func TestOIDCRequestsUseProxyForTheirURL(t *testing.T) {
	m := newMockServer(t)
	var connects atomic.Int32
	proxy := connectProxy(t, &connects)
	proxyURL, _ := url.Parse(proxy.URL)
	var asked []string
	var mu sync.Mutex

	var r testRun
	a := m.newApp(t, t.TempDir(), "hello", &r)
	a.proxy = func(req *http.Request) (*url.URL, error) {
		mu.Lock()
		asked = append(asked, req.URL.String())
		mu.Unlock()
		return proxyURL, nil
	}
	if err := a.run(context.Background(), []string{"-insecuredns", "-client-id=cid", "-qr=false", "-oidc-url=" + m.server.URL + "/prefix", m.wsURL("/auth")}); err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, r.stderr.String())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{
		m.server.URL + "/prefix",
		m.server.URL + "/prefix/.well-known/openid-configuration",
		m.server.URL + "/device/authorization",
		m.server.URL + "/token",
	} {
		if !slices.Contains(asked, want) {
			t.Errorf("proxy wasn't selected for %s; asked for %v", want, asked)
		}
	}
}
