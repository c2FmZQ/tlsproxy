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

package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/c2FmZQ/websocket"
	jwt "github.com/golang-jwt/jwt/v5"

	"github.com/c2FmZQ/tlsproxy/certmanager"
)

// TestWebSocketsAuthentication checks the authentication combinations
// that wssclient supports: none, mTLS, SSO, both, and SSO with an
// exception for the WebSocket endpoint, with access tokens and browser
// sessions. It also checks that access tokens for the WebSocket endpoint
// and for the SSH CA can't be used in place of each other.
func TestWebSocketsAuthentication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	clientCA, err := certmanager.New("client-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	clientCert, err := clientCA.GetCert("client.example.com")
	if err != nil {
		t.Fatalf("GetCert: %v", err)
	}

	// TCP echo server, the service behind the WebSocket endpoints.
	echoLn, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	sso := func(rules ...*SSORule) *BackendSSO {
		return &BackendSSO{
			Provider: "test-idp",
			Rules:    rules,
			LocalOIDCServer: &LocalOIDCServer{
				Scopes: Strings{"ssh", "wss"},
				Clients: []*LocalOIDCClient{
					{ID: "ssh-cert"},
					{ID: "wssclient"},
				},
			},
		}
	}
	clientAuth := &ClientAuth{RootCAs: Strings{clientCA.RootCAPEM()}}
	ws := func(host string, scopes ...string) *WebSocketConfig {
		c := &WebSocketConfig{
			Endpoint: "https://" + host + "/ws",
			Address:  echoLn.Addr().String(),
		}
		if len(scopes) > 0 {
			c.Scopes = scopes
		}
		return c
	}
	sshCA := func(host string) *ConfigSSHCertificateAuthority {
		return &ConfigSSHCertificateAuthority{
			Name:                host + " SSH CA",
			CertificateEndpoint: "https://" + host + "/cert",
		}
	}

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			OIDCProviders: []*ConfigOIDC{
				{
					Name:          "test-idp",
					AuthEndpoint:  "https://idp/authorization",
					TokenEndpoint: "https://idp/token",
					RedirectURL:   "https://login.example.com/redirect",
					ClientID:      "CLIENTID",
					ClientSecret:  "CLIENTSECRET",
				},
			},
			SSHCertificateAuthorities: []*ConfigSSHCertificateAuthority{
				sshCA("sso.example.com"),
				sshCA("ssoex.example.com"),
			},
			WebSockets: []*WebSocketConfig{
				ws("open.example.com"),
				ws("mtls.example.com"),
				ws("sso.example.com", "wss"),
				ws("ssoex.example.com"),
				ws("ssoexscopes.example.com", "wss"),
				ws("both.example.com", "wss"),
			},
			Backends: []*Backend{
				{ServerNames: Strings{"login.example.com"}, Mode: "LOCAL", SSO: sso()},
				{ServerNames: Strings{"open.example.com"}, Mode: "LOCAL"},
				{ServerNames: Strings{"mtls.example.com"}, Mode: "LOCAL", ClientAuth: clientAuth},
				{ServerNames: Strings{"sso.example.com"}, Mode: "LOCAL", SSO: sso()},
				{ServerNames: Strings{"ssoex.example.com"}, Mode: "LOCAL", SSO: sso(&SSORule{Exceptions: Strings{"/ws"}})},
				{ServerNames: Strings{"ssoexscopes.example.com"}, Mode: "LOCAL", SSO: sso(&SSORule{Exceptions: Strings{"/ws"}})},
				{ServerNames: Strings{"both.example.com"}, Mode: "LOCAL", ClientAuth: clientAuth, SSO: sso()},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer proxy.Stop()

	// token returns a device access token, like the local OIDC server
	// issues to ssh-cert and wssclient.
	token := func(host, clientID string, scopes ...string) string {
		now := time.Now().UTC()
		tok, err := proxy.tokenManager.CreateToken(jwt.MapClaims{
			"iat":       now.Unix(),
			"exp":       now.Add(time.Hour).Unix(),
			"iss":       "https://login.example.com/",
			"aud":       "https://" + host + "/",
			"sub":       "12345",
			"email":     "alice@example.com",
			"provider":  "test-idp",
			"client_id": clientID,
			"scope":     scopes,
		}, "")
		if err != nil {
			t.Fatalf("CreateToken: %v", err)
		}
		return tok
	}
	tlsConfig := func(host string, withCert bool) *tls.Config {
		tc := &tls.Config{
			ServerName: host,
			RootCAs:    extCA.RootCACertPool(),
			NextProtos: []string{"http/1.1"},
		}
		if withCert {
			tc.Certificates = []tls.Certificate{*clientCert}
		}
		return tc
	}
	dialTLS := func(host string, withCert bool) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &tls.Dialer{Config: tlsConfig(host, withCert)}
			return d.DialContext(ctx, network, proxy.listener.Addr().String())
		}
	}
	header := func(tok string) http.Header {
		if tok == "" {
			return nil
		}
		return http.Header{"Authorization": {"Bearer " + tok}}
	}
	// browserSession returns the Cookie header of a browser session.
	// Browser sessions have no scopes.
	browserSession := func(host string) string {
		req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if err := setAuthCookie(req, "alice@example.com", host, "https://login.example.com/", proxy.tokenManager); err != nil {
			t.Fatalf("setAuthCookie: %v", err)
		}
		return req.Header.Get("Cookie")
	}

	// wsEcho connects to the WebSocket endpoint and sends a message that
	// the echo server sends back.
	wsEcho := func(host, tok, cookie string, withCert bool) error {
		dialer := websocket.Dialer{NetDialTLSContext: dialTLS(host, withCert)}
		h := header(tok)
		if cookie != "" {
			h = http.Header{"Cookie": {cookie}}
		}
		conn, resp, err := dialer.DialContext(ctx, "wss://"+host+"/ws", h)
		if err != nil {
			if resp != nil {
				return fmt.Errorf("status %d", resp.StatusCode)
			}
			return err
		}
		defer conn.Close()
		if err := conn.WriteMessage(websocket.BinaryMessage, []byte("hello")); err != nil {
			return err
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		if string(msg) != "hello" {
			return fmt.Errorf("got %q, want %q", msg, "hello")
		}
		return nil
	}

	wssToken := token("sso.example.com", "wssclient", "wss")
	sshToken := token("sso.example.com", "ssh-cert", "ssh")
	for _, tc := range []struct {
		desc     string
		host     string
		token    string
		cookie   string
		withCert bool
		wantErr  string
	}{
		{desc: "open", host: "open.example.com"},

		{desc: "mtls with cert", host: "mtls.example.com", withCert: true},
		{desc: "mtls without cert", host: "mtls.example.com", wantErr: "certificate required"},

		{desc: "sso with wss token", host: "sso.example.com", token: wssToken},
		{desc: "sso without token", host: "sso.example.com", wantErr: "status 403"},
		{desc: "sso with ssh token", host: "sso.example.com", token: sshToken, wantErr: "status 403"},
		{desc: "sso with sso token", host: "sso.example.com", token: token("sso.example.com", "wssclient", "sso"), wantErr: "status 403"},
		{desc: "sso with token for another host", host: "sso.example.com", token: token("both.example.com", "wssclient", "wss"), wantErr: "status 403"},

		{desc: "sso with browser session", host: "sso.example.com", cookie: browserSession("sso.example.com")},

		{desc: "sso exception without token", host: "ssoex.example.com"},

		// The endpoint's scopes apply even though no SSO rule does.
		{desc: "sso exception and scopes with wss token", host: "ssoexscopes.example.com", token: token("ssoexscopes.example.com", "wssclient", "wss")},
		{desc: "sso exception and scopes without token", host: "ssoexscopes.example.com", wantErr: "status 403"},
		{desc: "sso exception and scopes with ssh token", host: "ssoexscopes.example.com", token: token("ssoexscopes.example.com", "ssh-cert", "ssh"), wantErr: "status 403"},

		{desc: "mtls and sso", host: "both.example.com", token: token("both.example.com", "wssclient", "wss"), withCert: true},
		{desc: "mtls and sso without token", host: "both.example.com", withCert: true, wantErr: "status 403"},
		{desc: "mtls and sso without cert", host: "both.example.com", token: token("both.example.com", "wssclient", "wss"), wantErr: "certificate required"},
	} {
		err := wsEcho(tc.host, tc.token, tc.cookie, tc.withCert)
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: %v", tc.desc, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.desc, err, tc.wantErr)
		}
	}

	// The SSH CA's certificate endpoint requires SSO and the ssh scope,
	// also when the WebSocket endpoint is exempt from SSO.
	certStatus := func(host, tok string) int {
		client := &http.Client{
			Transport: &http.Transport{DialTLSContext: dialTLS(host, false)},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/cert", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		for k, v := range header(tok) {
			req.Header[k] = v
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s/cert: %v", host, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, tc := range []struct {
		desc  string
		host  string
		token string
		want  int
	}{
		{desc: "without token", host: "sso.example.com", want: http.StatusForbidden},
		{desc: "with ssh token", host: "sso.example.com", token: sshToken, want: http.StatusOK},
		{desc: "with wss token", host: "sso.example.com", token: wssToken, want: http.StatusForbidden},
		{desc: "sso exception without token", host: "ssoex.example.com", want: http.StatusForbidden},
		{desc: "sso exception with ssh token", host: "ssoex.example.com", token: token("ssoex.example.com", "ssh-cert", "ssh"), want: http.StatusOK},
		{desc: "sso exception with wss token", host: "ssoex.example.com", token: token("ssoex.example.com", "wssclient", "wss"), want: http.StatusForbidden},
	} {
		if got := certStatus(tc.host, tc.token); got != tc.want {
			t.Errorf("/cert %s: status = %d, want %d", tc.desc, got, tc.want)
		}
	}
}
