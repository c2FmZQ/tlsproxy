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

package deviceauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type mockServer struct {
	server        *httptest.Server
	clientID      string
	expectedToken string

	tokenCalls atomic.Int32

	pendingResponses int32
	denyAuth         bool
	expireToken      bool
}

func newMockServer(t *testing.T, clientID string) *mockServer {
	t.Helper()
	m := &mockServer{
		clientID:      clientID,
		expectedToken: "test-access-token",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(OpenIDConfiguration{
			Issuer:                      m.server.URL,
			DeviceAuthorizationEndpoint: m.server.URL + "/device/authorization",
			TokenEndpoint:               m.server.URL + "/token",
			ScopesSupported:             []string{"openid", "ssh"},
		})
	})
	mux.HandleFunc("/device/authorization", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_id") != m.clientID {
			http.Error(w, "invalid client_id", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Response{
			DeviceCode:              "dev-code-123",
			UserCode:                "ABCD-EFGH",
			VerificationURI:         m.server.URL + "/device/verification",
			VerificationURIComplete: m.server.URL + "/device/verification?user_code=ABCD-EFGH",
			ExpiresIn:               60,
			Interval:                1,
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		n := m.tokenCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Form.Get("grant_type") != grantType || r.Form.Get("device_code") != "dev-code-123" || r.Form.Get("client_id") != m.clientID {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(tokenResponse{Error: "invalid_request"})
			return
		}
		switch {
		case m.denyAuth:
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(tokenResponse{Error: "access_denied"})
		case m.expireToken:
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(tokenResponse{Error: "expired_token"})
		case n <= m.pendingResponses:
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(tokenResponse{Error: "authorization_pending"})
		default:
			json.NewEncoder(w).Encode(tokenResponse{AccessToken: m.expectedToken, TokenType: "Bearer"})
		}
	})
	m.server = httptest.NewTLSServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func TestDiscover(t *testing.T) {
	mock := newMockServer(t, "cid")
	doc, err := Discover(context.Background(), mock.server.Client(), mock.server.URL+"/")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if got, want := doc.DeviceAuthorizationEndpoint, mock.server.URL+"/device/authorization"; got != want {
		t.Errorf("DeviceAuthorizationEndpoint = %q, want %q", got, want)
	}
	if got, want := doc.TokenEndpoint, mock.server.URL+"/token"; got != want {
		t.Errorf("TokenEndpoint = %q, want %q", got, want)
	}
}

func TestDiscoverRejectsInsecureEndpoints(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(OpenIDConfiguration{
			DeviceAuthorizationEndpoint: "http://idp.example.com/device",
			TokenEndpoint:               "https://idp.example.com/token",
		})
	}))
	defer srv.Close()
	if _, err := Discover(context.Background(), srv.Client(), srv.URL); err == nil || !strings.Contains(err.Error(), "device_authorization_endpoint") {
		t.Errorf("Discover() = %v, want device_authorization_endpoint error", err)
	}
}

func TestFlowToken(t *testing.T) {
	mock := newMockServer(t, "cid")
	mock.pendingResponses = 1
	var out, errOut bytes.Buffer
	var opened string
	f := &Flow{
		Client:             mock.server.Client(),
		DeviceAuthEndpoint: mock.server.URL + "/device/authorization",
		TokenEndpoint:      mock.server.URL + "/token",
		ClientID:           "cid",
		Scopes:             []string{"ssh"},
		Out:                &out,
		Err:                &errOut,
		ShowQR:             true,
		Browser:            "my-browser",
		OpenBrowser: func(browser, verifyURL string) error {
			opened = browser + " " + verifyURL
			return nil
		},
	}
	tok, err := f.Token(context.Background())
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok != mock.expectedToken {
		t.Errorf("token = %q, want %q", tok, mock.expectedToken)
	}
	verifyURL := mock.server.URL + "/device/verification?user_code=ABCD-EFGH"
	if want := "my-browser " + verifyURL; opened != want {
		t.Errorf("opened %q, want %q", opened, want)
	}
	for _, want := range []string{"\x1b[30;107m", "Requesting access to: ssh\n", "enter ABCD-EFGH as User Code", "  " + verifyURL + "\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
	if errOut.Len() != 0 {
		t.Errorf("unexpected warnings: %s", errOut.String())
	}
}

func TestFlowTokenBrowserErrorIsAWarning(t *testing.T) {
	mock := newMockServer(t, "cid")
	var out, errOut bytes.Buffer
	f := &Flow{
		Client:             mock.server.Client(),
		DeviceAuthEndpoint: mock.server.URL + "/device/authorization",
		TokenEndpoint:      mock.server.URL + "/token",
		ClientID:           "cid",
		Out:                &out,
		Err:                &errOut,
		Browser:            "my-browser",
		OpenBrowser: func(string, string) error {
			return fmt.Errorf("no such browser")
		},
	}
	if _, err := f.Token(context.Background()); err != nil {
		t.Fatalf("Token: %v", err)
	}
	if !strings.Contains(errOut.String(), "Warning: my-browser: no such browser") {
		t.Errorf("missing browser warning: %q", errOut.String())
	}
	if strings.Contains(out.String(), "Requesting access to") {
		t.Errorf("unexpected scopes line without scopes: %q", out.String())
	}
}

func TestPollTokenErrorsAndPending(t *testing.T) {
	mock := newMockServer(t, "poll-client")

	// 1. authorization_pending followed by success.
	mock.pendingResponses = 1
	auth := &Response{DeviceCode: "dev-code-123", Interval: 1, ExpiresIn: 10}
	tok, err := PollToken(context.Background(), mock.server.Client(), mock.server.URL+"/token", "poll-client", auth)
	if err != nil {
		t.Fatalf("PollToken(pending->ok): %v", err)
	}
	if tok != mock.expectedToken {
		t.Errorf("token = %q, want %q", tok, mock.expectedToken)
	}

	// 2. access_denied.
	mock.denyAuth = true
	if _, err := PollToken(context.Background(), mock.server.Client(), mock.server.URL+"/token", "poll-client", auth); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("expected access_denied error, got: %v", err)
	}

	// 3. expired_token.
	mock.denyAuth = false
	mock.expireToken = true
	if _, err := PollToken(context.Background(), mock.server.Client(), mock.server.URL+"/token", "poll-client", auth); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expected expired_token error, got: %v", err)
	}
}

type flakyRoundTripper struct {
	failCount int
	calls     int
	base      http.RoundTripper
}

func (f *flakyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls++
	if f.calls <= f.failCount {
		return nil, io.ErrUnexpectedEOF
	}
	return f.base.RoundTrip(req)
}

func TestPollTokenRetriesTransientNetworkErrors(t *testing.T) {
	mock := newMockServer(t, "retry-client")
	auth := &Response{DeviceCode: "dev-code-123", Interval: 1, ExpiresIn: 30}

	// 1 transient error -> succeeds on retry.
	rt := &flakyRoundTripper{failCount: 1, base: mock.server.Client().Transport}
	tok, err := PollToken(context.Background(), &http.Client{Transport: rt}, mock.server.URL+"/token", "retry-client", auth)
	if err != nil {
		t.Fatalf("PollToken(1 transient error): %v", err)
	}
	if tok != mock.expectedToken || rt.calls != 2 {
		t.Errorf("tok=%q calls=%d, want %q, 2", tok, rt.calls, mock.expectedToken)
	}

	// maxPollNetworkErrors consecutive errors -> returns error.
	rt2 := &flakyRoundTripper{failCount: maxPollNetworkErrors, base: mock.server.Client().Transport}
	if _, err := PollToken(context.Background(), &http.Client{Transport: rt2}, mock.server.URL+"/token", "retry-client", auth); err == nil {
		t.Errorf("expected error after %d consecutive network failures", maxPollNetworkErrors)
	}
}

func TestVerifyURLValidation(t *testing.T) {
	bad := []string{
		"",
		"-evil",
		"javascript:alert(1)",
		"https://example.com/\nfoo",
		"ftp://example.com/verify",
	}
	for _, u := range bad {
		r := &Response{VerificationURI: u}
		if _, err := r.VerifyURL(); err == nil {
			t.Errorf("VerifyURL(%q) unexpectedly succeeded", u)
		}
	}
	good := &Response{
		VerificationURI:         "https://ssh.example.com/device/verification",
		VerificationURIComplete: "https://ssh.example.com/device/verification?user_code=1234",
	}
	got, err := good.VerifyURL()
	if err != nil || got != good.VerificationURIComplete {
		t.Errorf("VerifyURL = (%q, %v), want %q", got, err, good.VerificationURIComplete)
	}
}

func TestValidateURLRejectsRemoteHTTP(t *testing.T) {
	for _, u := range []string{
		"https://ssh.example.com",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	} {
		if err := ValidateURL(u); err != nil {
			t.Errorf("ValidateURL(%q) unexpected error: %v", u, err)
		}
	}
	for _, u := range []string{
		"http://ssh.example.com",
		"http://192.168.1.10/cert",
		"ftp://ssh.example.com",
	} {
		if err := ValidateURL(u); err == nil {
			t.Errorf("ValidateURL(%q) unexpectedly succeeded", u)
		}
	}
}

func TestBrowserDisabled(t *testing.T) {
	for spec, want := range map[string]bool{
		"":        true,
		"  ":      true,
		"none":    true,
		"NONE":    true,
		"firefox": false,
	} {
		if got := BrowserDisabled(spec); got != want {
			t.Errorf("BrowserDisabled(%q) = %v, want %v", spec, got, want)
		}
	}
}

func TestBuildBrowserArgs(t *testing.T) {
	// %s substitution vs default append.
	got := buildBrowserArgs([]string{"firefox", "--new-tab", "%s"}, "https://ssh.example.com/v")
	if want := "--new-tab https://ssh.example.com/v"; strings.Join(got, " ") != want {
		t.Errorf("buildBrowserArgs(%%s) = %q, want %q", strings.Join(got, " "), want)
	}
	got = buildBrowserArgs([]string{"firefox", "--new-window"}, "https://ssh.example.com/v")
	if want := "--new-window https://ssh.example.com/v"; strings.Join(got, " ") != want {
		t.Errorf("buildBrowserArgs(append) = %q, want %q", strings.Join(got, " "), want)
	}
}

func TestLaunchBrowserNonBlockingAndFallback(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "url.txt")
	// Script records its args and sleeps briefly so cmd.Run() would block
	// while cmd.Start() returns immediately.
	script := filepath.Join(dir, "fake-browser.sh")
	body := fmt.Sprintf("#!/bin/sh\necho \"$@\" > %q\nsleep 2\n", outFile)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	spec := "nonexistent-browser-for-test" + string(os.PathListSeparator) + script + " --new-window"
	start := time.Now()
	if err := LaunchBrowser(spec, "https://ssh.example.com/verify"); err != nil {
		t.Fatalf("LaunchBrowser: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Errorf("LaunchBrowser blocked for %v; expected immediate return", elapsed)
	}

	// Wait briefly for the script to write outFile.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(outFile); err == nil && len(data) > 0 {
			got := strings.TrimSpace(string(data))
			want := "--new-window https://ssh.example.com/verify"
			if got != want {
				t.Errorf("browser args = %q, want %q", got, want)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fake browser did not write %s", outFile)
}

func TestWriteQRCodeColors(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteQRCode(&buf, "https://ssh.example.com/device/verification?user_code=ABCD"); err != nil {
		t.Fatalf("WriteQRCode: %v", err)
	}
	s := buf.String()
	if !strings.Contains(s, "\x1b[30;107m") || !strings.Contains(s, "\x1b[0m") {
		t.Errorf("QR output missing ANSI black-on-white color escapes")
	}
}
