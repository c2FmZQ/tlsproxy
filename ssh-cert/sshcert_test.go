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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c2FmZQ/ech"
	"golang.org/x/crypto/ssh"
)

func genSSHKeyPair(t *testing.T) (ssh.PublicKey, ssh.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return sshPub, signer
}

func writeSSHPubKey(t *testing.T, dir, name string) (string, ssh.PublicKey) {
	t.Helper()
	pub, _ := genSSHKeyPair(t)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, ssh.MarshalAuthorizedKey(pub), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
	return p, pub
}

func signSSHCert(t *testing.T, ca ssh.Signer, pub ssh.PublicKey, validAfter, validBefore uint64) []byte {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          1,
		CertType:        ssh.UserCert,
		KeyId:           "alice@example.com",
		ValidPrincipals: []string{"alice@example.com"},
		ValidAfter:      validAfter,
		ValidBefore:     validBefore,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	return ssh.MarshalAuthorizedKey(cert)
}

func genTestTLSCert(t *testing.T, dir, prefix string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, isCA bool) (certFile, keyFile string, cert *x509.Certificate, key *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: prefix},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}
	parent := tmpl
	signer := priv
	if caCert != nil && caKey != nil {
		parent = caCert
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &priv.PublicKey, signer)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile = filepath.Join(dir, prefix+".crt")
	keyFile = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", certFile, err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", keyFile, err)
	}
	return certFile, keyFile, parsed, priv
}

func TestCertPathForKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/home/alice/.ssh/id_ed25519.pub", "/home/alice/.ssh/id_ed25519-cert.pub"},
		{"/home/alice/.ssh/mykey", "/home/alice/.ssh/mykey-cert.pub"},
	}
	for _, tc := range cases {
		if got := certPathForKey(tc.in); got != tc.want {
			t.Errorf("certPathForKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLoadPublicKey(t *testing.T) {
	dir := t.TempDir()
	_, ca := genSSHKeyPair(t)
	pub1, _ := genSSHKeyPair(t)
	pub2, _ := genSSHKeyPair(t)

	// Valid key with comments and blank lines.
	validPath := filepath.Join(dir, "id_ed25519.pub")
	content := "# comment\n\n" + string(ssh.MarshalAuthorizedKey(pub1)) + "\n# trailing\n"
	if err := os.WriteFile(validPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	entry, err := loadPublicKey(validPath)
	if err != nil {
		t.Fatalf("loadPublicKey(valid): %v", err)
	}
	if !bytes.Equal(entry.pubKey.Marshal(), pub1.Marshal()) {
		t.Errorf("parsed key mismatch")
	}
	if entry.certPath != filepath.Join(dir, "id_ed25519-cert.pub") {
		t.Errorf("certPath = %q", entry.certPath)
	}

	// Multiple keys.
	multiPath := filepath.Join(dir, "multi.pub")
	os.WriteFile(multiPath, append(ssh.MarshalAuthorizedKey(pub1), ssh.MarshalAuthorizedKey(pub2)...), 0o644)
	if _, err := loadPublicKey(multiPath); err == nil {
		t.Error("expected error for file with multiple keys")
	}

	// Empty file.
	emptyPath := filepath.Join(dir, "empty.pub")
	os.WriteFile(emptyPath, []byte("# only comment\n"), 0o644)
	if _, err := loadPublicKey(emptyPath); err == nil {
		t.Error("expected error for empty key file")
	}

	// Certificate passed instead of public key.
	certPath := filepath.Join(dir, "cert.pub")
	os.WriteFile(certPath, signSSHCert(t, ca, pub1, 0, ssh.CertTimeInfinity), 0o644)
	if _, err := loadPublicKey(certPath); err == nil {
		t.Error("expected error when certificate is passed as public key")
	}
}

func TestIsCertCurrent(t *testing.T) {
	dir := t.TempDir()
	_, ca := genSSHKeyPair(t)
	pub1, _ := genSSHKeyPair(t)
	pub2, _ := genSSHKeyPair(t)

	now := time.Unix(1_700_000_000, 0)
	margin := time.Minute
	certPath := filepath.Join(dir, "id_ed25519-cert.pub")

	// Missing file.
	if isCertCurrent(certPath, pub1, now, margin) {
		t.Error("missing cert should not be current")
	}

	// Valid cert with > margin remaining.
	os.WriteFile(certPath, signSSHCert(t, ca, pub1, uint64(now.Add(-5*time.Minute).Unix()), uint64(now.Add(10*time.Minute).Unix())), 0o644)
	if !isCertCurrent(certPath, pub1, now, margin) {
		t.Error("valid cert should be current")
	}

	// Mismatched public key.
	if isCertCurrent(certPath, pub2, now, margin) {
		t.Error("cert for different key should not be current")
	}

	// Expiring within margin (30s left, margin 1m).
	os.WriteFile(certPath, signSSHCert(t, ca, pub1, uint64(now.Add(-5*time.Minute).Unix()), uint64(now.Add(30*time.Second).Unix())), 0o644)
	if isCertCurrent(certPath, pub1, now, margin) {
		t.Error("cert expiring within margin should not be current")
	}

	// Not yet valid.
	os.WriteFile(certPath, signSSHCert(t, ca, pub1, uint64(now.Add(5*time.Minute).Unix()), uint64(now.Add(10*time.Minute).Unix())), 0o644)
	if isCertCurrent(certPath, pub1, now, margin) {
		t.Error("not-yet-valid cert should not be current")
	}

	// Infinite validity.
	os.WriteFile(certPath, signSSHCert(t, ca, pub1, uint64(now.Add(-time.Minute).Unix()), ssh.CertTimeInfinity), 0o644)
	if !isCertCurrent(certPath, pub1, now, margin) {
		t.Error("infinite cert should be current")
	}
}

func TestConfigSaveLoadAndPermissions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sub", "config.yaml")

	orig := &Config{
		BaseURL:            "https://ssh.example.com",
		DeviceAuthEndpoint: "https://ssh.example.com/device/authorization",
		TokenEndpoint:      "https://ssh.example.com/token",
		ClientID:           "client-1",
		Scopes:             []string{"ssh"},
		Keys:               []string{"/home/alice/.ssh/id_ed25519.pub"},
		TTL:                8 * time.Hour,
		RefreshMargin:      2 * time.Minute,
		QR:                 boolPtr(false),
		Browser:            stringPtr("xdg-open"),
		ECHPublicName:      "public.example.com",
		InsecureDNS:        true,
	}
	if err := saveConfig(cfgPath, orig); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config file perm = %o, want 0600", perm)
	}
	loaded, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if loaded.BaseURL != orig.BaseURL ||
		loaded.DeviceAuthEndpoint != orig.DeviceAuthEndpoint ||
		loaded.TokenEndpoint != orig.TokenEndpoint ||
		loaded.ClientID != orig.ClientID ||
		loaded.TTL != orig.TTL ||
		loaded.RefreshMargin != orig.RefreshMargin ||
		loaded.showQR() != false ||
		loaded.browserValue() != orig.browserValue() ||
		loaded.ECHPublicName != orig.ECHPublicName ||
		loaded.InsecureDNS != true {
		t.Errorf("loaded config mismatch: got %+v, want %+v", loaded, orig)
	}
}

type mockSSHServer struct {
	server        *httptest.Server
	ca            ssh.Signer
	clientID      string
	expectedToken string

	discoveryCalls atomic.Int32
	authCalls      atomic.Int32
	tokenCalls     atomic.Int32
	certCalls      atomic.Int32

	pendingResponses int32
	slowDownOnce     bool
	denyAuth         bool
	expireToken      bool
	failCertOnCall   int32
	certTTL          time.Duration
	lastCertTTL      atomic.Int64
	lastContentType  atomic.Value
	now              func() time.Time
}

func newMockSSHServer(t *testing.T, clientID string) *mockSSHServer {
	t.Helper()
	_, ca := genSSHKeyPair(t)
	m := &mockSSHServer{
		ca:            ca,
		clientID:      clientID,
		expectedToken: "test-access-token",
		certTTL:       10 * time.Minute,
		now:           time.Now,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		m.discoveryCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(openIDConfiguration{
			Issuer:                      m.server.URL,
			DeviceAuthorizationEndpoint: m.server.URL + "/device/authorization",
			TokenEndpoint:               m.server.URL + "/token",
			ScopesSupported:             []string{"openid", "ssh"},
		})
	})
	mux.HandleFunc("/device/authorization", func(w http.ResponseWriter, r *http.Request) {
		m.authCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_id") != m.clientID {
			http.Error(w, "invalid client_id", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(deviceAuthResponse{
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
		if r.Form.Get("grant_type") != deviceGrantType || r.Form.Get("device_code") != "dev-code-123" || r.Form.Get("client_id") != m.clientID {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(tokenResponse{Error: "invalid_request"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if m.denyAuth {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(tokenResponse{Error: "access_denied"})
			return
		}
		if m.expireToken {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(tokenResponse{Error: "expired_token"})
			return
		}
		if n <= m.pendingResponses {
			w.WriteHeader(http.StatusBadRequest)
			if m.slowDownOnce && n == 1 {
				json.NewEncoder(w).Encode(tokenResponse{Error: "slow_down"})
			} else {
				json.NewEncoder(w).Encode(tokenResponse{Error: "authorization_pending"})
			}
			return
		}
		json.NewEncoder(w).Encode(tokenResponse{
			AccessToken: m.expectedToken,
			TokenType:   "Bearer",
		})
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		callNum := m.certCalls.Add(1)
		if m.failCertOnCall > 0 && callNum == m.failCertOnCall {
			http.Error(w, "simulated batch failure", http.StatusInternalServerError)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+m.expectedToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		ct := r.Header.Get("Content-Type")
		m.lastContentType.Store(ct)
		body, _ := io.ReadAll(r.Body)

		var keyLines []string
		ttl := m.certTTL
		switch ct {
		case "text/plain":
			for line := range strings.SplitSeq(string(body), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					keyLines = append(keyLines, line)
				}
			}
		case "application/x-www-form-urlencoded":
			vals, err := url.ParseQuery(string(body))
			if err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			keyLines = vals["key"]
			if tStr := vals.Get("ttl"); tStr != "" {
				sec, err := strconv.ParseInt(tStr, 10, 64)
				if err != nil || sec <= 0 {
					http.Error(w, "bad ttl", http.StatusBadRequest)
					return
				}
				ttl = time.Duration(sec) * time.Second
				m.lastCertTTL.Store(sec)
			}
		default:
			http.Error(w, "bad content-type", http.StatusBadRequest)
			return
		}
		if len(keyLines) == 0 || len(keyLines) > maxKeysPerRequest {
			http.Error(w, fmt.Sprintf("invalid key count %d", len(keyLines)), http.StatusBadRequest)
			return
		}

		now := m.now()
		var out bytes.Buffer
		for _, kl := range keyLines {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(kl))
			if err != nil {
				http.Error(w, "invalid key", http.StatusBadRequest)
				return
			}
			out.Write(signSSHCert(t, m.ca, pub, uint64(now.Add(-time.Minute).Unix()), uint64(now.Add(ttl).Unix())))
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write(out.Bytes())
	})

	m.server = httptest.NewTLSServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func TestEndToEndCLI(t *testing.T) {
	dir := t.TempDir()
	key1Path, pub1 := writeSSHPubKey(t, dir, "id_ed25519.pub")
	key2Path, pub2 := writeSSHPubKey(t, dir, "id_ecdsa.pub")
	cfgPath := filepath.Join(dir, "config.yaml")

	now := time.Unix(1_700_000_000, 0)
	mock := newMockSSHServer(t, "my-client")
	mock.now = func() time.Time { return now }

	var openedBrowser, openedURL string
	newTestApp := func() (*app, *bytes.Buffer, *bytes.Buffer) {
		var stdout, stderr bytes.Buffer
		return &app{
			stdin:  strings.NewReader(""),
			stdout: &stdout,
			stderr: &stderr,
			now:    func() time.Time { return now },
			newClient: func(*Config) (*http.Client, error) {
				return mock.server.Client(), nil
			},
			openBrowser: func(browser, u string) error {
				openedBrowser = browser
				openedURL = u
				return nil
			},
			getenv: func(string) string { return "" },
		}, &stdout, &stderr
	}

	// 1. Running without config gives a helpful error.
	a, _, _ := newTestApp()
	if err := a.run(context.Background(), []string{"-config", cfgPath}); err == nil || !strings.Contains(err.Error(), "ssh-cert config") {
		t.Fatalf("expected missing config error, got: %v", err)
	}

	// 2. Configure with subcommand flags.
	a, stdout, _ := newTestApp()
	err := a.run(context.Background(), []string{
		"config",
		"-config", cfgPath,
		"-base-url", mock.server.URL,
		"-client-id", "my-client",
		"-browser", "my-browser",
		key1Path, key2Path,
	})
	if err != nil {
		t.Fatalf("config failed: %v", err)
	}
	if mock.discoveryCalls.Load() != 1 {
		t.Errorf("discovery calls = %d, want 1", mock.discoveryCalls.Load())
	}
	if !strings.Contains(stdout.String(), "Configuration saved to") {
		t.Errorf("unexpected config output: %s", stdout.String())
	}

	// 3. Partial update with -ttl preserves existing settings.
	a, _, _ = newTestApp()
	if err := a.run(context.Background(), []string{"-config", cfgPath, "config", "-ttl", "2h"}); err != nil {
		t.Fatalf("config update failed: %v", err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.TTL != 2*time.Hour || cfg.ClientID != "my-client" || len(cfg.Keys) != 2 {
		t.Fatalf("partial update corrupted config: %+v", cfg)
	}

	// 4. Show config.
	a, stdout, _ = newTestApp()
	if err := a.run(context.Background(), []string{"config", "-config", cfgPath, "-show"}); err != nil {
		t.Fatalf("config -show failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "clientId: my-client") {
		t.Errorf("config -show output missing clientId: %s", stdout.String())
	}

	// 5. First run fetches both certificates via form-urlencoded with ttl=7200.
	a, stdout, _ = newTestApp()
	if err := a.run(context.Background(), []string{"-config", cfgPath}); err != nil {
		t.Fatalf("first run failed: %v", err)
	}
	if mock.authCalls.Load() != 1 || mock.certCalls.Load() != 1 {
		t.Errorf("calls: auth=%d cert=%d, want 1, 1", mock.authCalls.Load(), mock.certCalls.Load())
	}
	if got := mock.lastCertTTL.Load(); got != 7200 {
		t.Errorf("requested TTL = %d, want 7200", got)
	}
	if got := mock.lastContentType.Load(); got != "application/x-www-form-urlencoded" {
		t.Errorf("content-type = %v, want application/x-www-form-urlencoded", got)
	}
	if openedBrowser != "my-browser" || !strings.Contains(openedURL, "ABCD-EFGH") {
		t.Errorf("browser = (%q, %q)", openedBrowser, openedURL)
	}
	if !strings.Contains(stdout.String(), "█") {
		t.Errorf("expected QR code in stdout")
	}

	cert1 := certPathForKey(key1Path)
	cert2 := certPathForKey(key2Path)
	if !isCertCurrent(cert1, pub1, now, time.Minute) || !isCertCurrent(cert2, pub2, now, time.Minute) {
		t.Fatalf("certificates should be current after first run")
	}

	// 6. Second run skips both certificates without calling the server.
	a, stdout, _ = newTestApp()
	if err := a.run(context.Background(), []string{"-config", cfgPath}); err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if mock.authCalls.Load() != 1 || mock.certCalls.Load() != 1 {
		t.Errorf("second run should not hit server: auth=%d cert=%d", mock.authCalls.Load(), mock.certCalls.Load())
	}
	if !strings.Contains(stdout.String(), "is current") {
		t.Errorf("expected 'is current' message, got: %s", stdout.String())
	}

	// 7. Expire only cert1; third run should refresh only cert1.
	os.WriteFile(cert1, signSSHCert(t, mock.ca, pub1, uint64(now.Add(-2*time.Hour).Unix()), uint64(now.Add(-time.Minute).Unix())), 0o644)
	a, stdout, _ = newTestApp()
	if err := a.run(context.Background(), []string{"-config", cfgPath}); err != nil {
		t.Fatalf("third run failed: %v", err)
	}
	if mock.authCalls.Load() != 2 || mock.certCalls.Load() != 2 {
		t.Errorf("third run calls: auth=%d cert=%d, want 2, 2", mock.authCalls.Load(), mock.certCalls.Load())
	}
	if !strings.Contains(stdout.String(), cert2+" is current") || !strings.Contains(stdout.String(), "saved in "+cert1) {
		t.Errorf("unexpected third run output: %s", stdout.String())
	}

	// 8. -force refreshes both even though both are current.
	a, _, _ = newTestApp()
	if err := a.run(context.Background(), []string{"-config", cfgPath, "-force", "-ttl", "0", "-qr=false"}); err != nil {
		t.Fatalf("-force run failed: %v", err)
	}
	if mock.authCalls.Load() != 3 || mock.certCalls.Load() != 3 {
		t.Errorf("-force calls: auth=%d cert=%d, want 3, 3", mock.authCalls.Load(), mock.certCalls.Load())
	}
	if got := mock.lastContentType.Load(); got != "text/plain" {
		t.Errorf("-ttl=0 content-type = %v, want text/plain", got)
	}
}

func TestInteractiveConfig(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := writeSSHPubKey(t, dir, "id_ed25519.pub")
	cfgPath := filepath.Join(dir, "config.yaml")
	mock := newMockSSHServer(t, "interactive-client")

	input := strings.Join([]string{
		mock.server.URL,      // Base URL
		"interactive-client", // Client ID
		keyPath,              // Keys
		"",                   // Cert endpoint (default)
		"",                   // Scopes (default ssh)
		"4h",                 // TTL
		"2m",                 // Refresh margin
		"n",                  // Show QR
		"",                   // Browser
		"n",                  // Configure mTLS / ECH?
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	a := &app{
		stdin:  strings.NewReader(input),
		stdout: &stdout,
		stderr: &stderr,
		now:    time.Now,
		newClient: func(*Config) (*http.Client, error) {
			return mock.server.Client(), nil
		},
		getenv: func(string) string { return "" },
	}
	if err := a.run(context.Background(), []string{"config", "-config", cfgPath}); err != nil {
		t.Fatalf("interactive config failed: %v", err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.BaseURL != mock.server.URL || cfg.ClientID != "interactive-client" || cfg.TTL != 4*time.Hour || cfg.RefreshMargin != 2*time.Minute || cfg.showQR() != false {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.DeviceAuthEndpoint != mock.server.URL+"/device/authorization" {
		t.Errorf("DeviceAuthEndpoint = %q", cfg.DeviceAuthEndpoint)
	}
}

func TestBatchingMoreThan10KeysAndPartialFailure(t *testing.T) {
	dir := t.TempDir()
	mock := newMockSSHServer(t, "batch-client")
	now := time.Unix(1_700_000_000, 0)
	mock.now = func() time.Time { return now }

	keyPaths := make([]string, 0, 12)
	pubKeys := make([]ssh.PublicKey, 0, 12)
	for i := range 12 {
		p, pub := writeSSHPubKey(t, dir, fmt.Sprintf("key%d.pub", i))
		keyPaths = append(keyPaths, p)
		pubKeys = append(pubKeys, pub)
	}

	cfg := &Config{
		BaseURL:            mock.server.URL,
		DeviceAuthEndpoint: mock.server.URL + "/device/authorization",
		TokenEndpoint:      mock.server.URL + "/token",
		ClientID:           "batch-client",
		Keys:               keyPaths,
	}

	// Simulate failure on the 2nd batch: the first 10 certs must still be saved.
	mock.failCertOnCall = 2
	var stdout, stderr bytes.Buffer
	a := &app{
		stdout: &stdout,
		stderr: &stderr,
		now:    func() time.Time { return now },
		newClient: func(*Config) (*http.Client, error) {
			return mock.server.Client(), nil
		},
		getenv: func(string) string { return "" },
	}
	err := a.refreshCerts(context.Background(), cfg, refreshOptions{showQR: false})
	if err == nil || !strings.Contains(err.Error(), "simulated batch failure") {
		t.Fatalf("expected batch 2 failure, got: %v", err)
	}
	if mock.certCalls.Load() != 2 {
		t.Errorf("certCalls = %d, want 2", mock.certCalls.Load())
	}
	for i := range 10 {
		if !isCertCurrent(certPathForKey(keyPaths[i]), pubKeys[i], now, time.Minute) {
			t.Errorf("batch 1 cert #%d was not preserved on disk", i)
		}
	}
	for i := 10; i < 12; i++ {
		if isCertCurrent(certPathForKey(keyPaths[i]), pubKeys[i], now, time.Minute) {
			t.Errorf("batch 2 cert #%d unexpectedly exists", i)
		}
	}

	// Re-running after the transient error should only fetch the 2 remaining keys.
	mock.failCertOnCall = 0
	if err := a.refreshCerts(context.Background(), cfg, refreshOptions{showQR: false}); err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if mock.certCalls.Load() != 3 {
		t.Errorf("certCalls = %d, want 3", mock.certCalls.Load())
	}
	for i := range 12 {
		if !isCertCurrent(certPathForKey(keyPaths[i]), pubKeys[i], now, time.Minute) {
			t.Errorf("cert #%d should be current after retry", i)
		}
	}
}

func TestPollDeviceTokenErrorsAndPending(t *testing.T) {
	mock := newMockSSHServer(t, "poll-client")

	// 1. authorization_pending followed by success.
	mock.pendingResponses = 1
	auth := &deviceAuthResponse{DeviceCode: "dev-code-123", Interval: 1, ExpiresIn: 10}
	tok, err := pollDeviceToken(context.Background(), mock.server.Client(), mock.server.URL+"/token", "poll-client", auth)
	if err != nil {
		t.Fatalf("pollDeviceToken(pending->ok): %v", err)
	}
	if tok != mock.expectedToken {
		t.Errorf("token = %q, want %q", tok, mock.expectedToken)
	}

	// 2. access_denied.
	mock.denyAuth = true
	if _, err := pollDeviceToken(context.Background(), mock.server.Client(), mock.server.URL+"/token", "poll-client", auth); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("expected access_denied error, got: %v", err)
	}

	// 3. expired_token.
	mock.denyAuth = false
	mock.expireToken = true
	if _, err := pollDeviceToken(context.Background(), mock.server.Client(), mock.server.URL+"/token", "poll-client", auth); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expected expired_token error, got: %v", err)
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
		r := &deviceAuthResponse{VerificationURI: u}
		if _, err := r.verifyURL(); err == nil {
			t.Errorf("verifyURL(%q) unexpectedly succeeded", u)
		}
	}
	good := &deviceAuthResponse{
		VerificationURI:         "https://ssh.example.com/device/verification",
		VerificationURIComplete: "https://ssh.example.com/device/verification?user_code=1234",
	}
	got, err := good.verifyURL()
	if err != nil || got != good.VerificationURIComplete {
		t.Errorf("verifyURL = (%q, %v), want %q", got, err, good.VerificationURIComplete)
	}
}

func TestNewHTTPClientMTLSAndECH(t *testing.T) {
	dir := t.TempDir()
	_, _, caCert, caKey := genTestTLSCert(t, dir, "ca", nil, nil, true)
	srvCertFile, srvKeyFile, _, _ := genTestTLSCert(t, dir, "server", caCert, caKey, false)
	cliCertFile, cliKeyFile, _, _ := genTestTLSCert(t, dir, "client", caCert, caKey, false)

	srvTLS, err := tls.LoadX509KeyPair(srvCertFile, srvKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	var gotClientCN string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			gotClientCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvTLS},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	cfg := &Config{
		TLSKey:      cliKeyFile,
		TLSCert:     cliCertFile,
		InsecureDNS: true,
	}
	client, err := newHTTPClient(cfg)
	if err != nil {
		t.Fatalf("newHTTPClient: %v", err)
	}
	// Trust our test CA on the ech.Transport's TLSConfig.
	et := client.Transport.(*ech.Transport)
	et.TLSConfig.RootCAs = pool

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("mTLS GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotClientCN != "client" {
		t.Errorf("server saw client CN = %q, want %q", gotClientCN, "client")
	}

	// Verify ECH fields are wired properly on ech.Transport.
	echBytes := []byte("fake-ech-config-list")
	echCfg := &Config{
		ECH:           base64.StdEncoding.EncodeToString(echBytes),
		ECHPublicName: "public.example.com",
		InsecureDNS:   true,
	}
	echClient, err := newHTTPClient(echCfg)
	if err != nil {
		t.Fatalf("newHTTPClient(ech): %v", err)
	}
	echTransport := echClient.Transport.(*ech.Transport)
	if !echTransport.Dialer.RequireECH {
		t.Error("expected RequireECH = true")
	}
	if echTransport.Dialer.PublicName != "public.example.com" {
		t.Errorf("PublicName = %q", echTransport.Dialer.PublicName)
	}
	if !bytes.Equal(echTransport.TLSConfig.EncryptedClientHelloConfigList, echBytes) {
		t.Errorf("ECHConfigList mismatch")
	}
}

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	a := &app{stdout: &stdout, stderr: &stderr}
	if err := a.run(context.Background(), []string{"-v"}); err != nil {
		t.Fatalf("-v failed: %v", err)
	}
	if !strings.HasPrefix(stdout.String(), Version+" ") {
		t.Errorf("unexpected -v output: %q", stdout.String())
	}
}

func TestHelpQRFlagHasNoMisleadingDefault(t *testing.T) {
	var stdout, stderr bytes.Buffer
	a := &app{stdout: &stdout, stderr: &stderr}
	if err := a.run(context.Background(), []string{"-h"}); err != nil {
		t.Fatalf("-h failed: %v", err)
	}
	help := stderr.String()
	if !strings.Contains(help, "-qr") {
		t.Fatalf("help missing -qr flag: %s", help)
	}
	if strings.Contains(help, "(default true)") {
		t.Errorf("help should not show '(default true)' for -qr: %s", help)
	}
}

func TestLoadConfigExpandsTilde(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home dir")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `baseUrl: https://ssh.example.com
deviceAuthEndpoint: https://ssh.example.com/device/authorization
tokenEndpoint: https://ssh.example.com/token
clientId: cid
keys:
  - ~/.ssh/id_ed25519.pub
tlsCert: ~/client.crt
tlsKey: ~/client.key
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if got, want := cfg.Keys[0], filepath.Join(home, ".ssh", "id_ed25519.pub"); got != want {
		t.Errorf("Keys[0] = %q, want %q", got, want)
	}
	if got, want := cfg.TLSCert, filepath.Join(home, "client.crt"); got != want {
		t.Errorf("TLSCert = %q, want %q", got, want)
	}
	if got, want := cfg.TLSKey, filepath.Join(home, "client.key"); got != want {
		t.Errorf("TLSKey = %q, want %q", got, want)
	}
}

func TestNoOpRunSkipsMissingMTLSFiles(t *testing.T) {
	dir := t.TempDir()
	_, ca := genSSHKeyPair(t)
	keyPath, pub := writeSSHPubKey(t, dir, "id_ed25519.pub")
	now := time.Unix(1_700_000_000, 0)
	if err := os.WriteFile(certPathForKey(keyPath), signSSHCert(t, ca, pub, uint64(now.Add(-time.Minute).Unix()), uint64(now.Add(time.Hour).Unix())), 0o644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := &Config{
		BaseURL:            "https://ssh.example.com",
		DeviceAuthEndpoint: "https://ssh.example.com/device/authorization",
		TokenEndpoint:      "https://ssh.example.com/token",
		ClientID:           "cid",
		Keys:               []string{keyPath},
		TLSCert:            filepath.Join(dir, "missing.crt"),
		TLSKey:             filepath.Join(dir, "missing.key"),
	}
	if err := saveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	a := &app{
		stdout:    &stdout,
		stderr:    &stderr,
		now:       func() time.Time { return now },
		newClient: newHTTPClient,
		getenv:    func(string) string { return "" },
	}
	if err := a.run(context.Background(), []string{"-config", cfgPath}); err != nil {
		t.Fatalf("no-op run should succeed when mTLS files are missing, got: %v", err)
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
	if err := launchBrowser(spec, "https://ssh.example.com/verify"); err != nil {
		t.Fatalf("launchBrowser: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Errorf("launchBrowser blocked for %v; expected immediate return", elapsed)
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
	if err := writeQRCode(&buf, "https://ssh.example.com/device/verification?user_code=ABCD"); err != nil {
		t.Fatalf("writeQRCode: %v", err)
	}
	s := buf.String()
	if !strings.Contains(s, "\x1b[30;107m") || !strings.Contains(s, "\x1b[0m") {
		t.Errorf("QR output missing ANSI black-on-white color escapes")
	}
}

func TestBrowserDisableAndPercentS(t *testing.T) {
	// %s substitution vs default append.
	got := buildBrowserArgs([]string{"firefox", "--new-tab", "%s"}, "https://ssh.example.com/v")
	if want := "--new-tab https://ssh.example.com/v"; strings.Join(got, " ") != want {
		t.Errorf("buildBrowserArgs(%%s) = %q, want %q", strings.Join(got, " "), want)
	}
	got = buildBrowserArgs([]string{"firefox", "--new-window"}, "https://ssh.example.com/v")
	if want := "--new-window https://ssh.example.com/v"; strings.Join(got, " ") != want {
		t.Errorf("buildBrowserArgs(append) = %q, want %q", strings.Join(got, " "), want)
	}

	dir := t.TempDir()
	keyPath, _ := writeSSHPubKey(t, dir, "id_ed25519.pub")
	cfgPath := filepath.Join(dir, "config.yaml")
	mock := newMockSSHServer(t, "cid")

	saveCfg := func(browser *string) {
		cfg := &Config{
			BaseURL:            mock.server.URL,
			DeviceAuthEndpoint: mock.server.URL + "/device/authorization",
			TokenEndpoint:      mock.server.URL + "/token",
			ClientID:           "cid",
			Keys:               []string{keyPath},
			Browser:            browser,
		}
		if err := saveConfig(cfgPath, cfg); err != nil {
			t.Fatal(err)
		}
	}

	runWithEnv := func(args []string, envBrowser string) string {
		var stdout, stderr bytes.Buffer
		var launched string
		a := &app{
			stdout: &stdout,
			stderr: &stderr,
			now:    time.Now,
			newClient: func(*Config) (*http.Client, error) {
				return mock.server.Client(), nil
			},
			openBrowser: func(browser, _ string) error {
				launched = browser
				return nil
			},
			getenv: func(k string) string {
				if k == "BROWSER" {
					return envBrowser
				}
				return ""
			},
		}
		if err := a.run(context.Background(), append([]string{"-config", cfgPath, "-force", "-qr=false"}, args...)); err != nil {
			t.Fatalf("run(%v): %v", args, err)
		}
		return launched
	}

	// Default (browser omitted): falls back to $BROWSER.
	saveCfg(nil)
	if got := runWithEnv(nil, "env-browser"); got != "env-browser" {
		t.Errorf("omitted browser got %q, want env-browser", got)
	}
	// Explicit -browser="" overrides $BROWSER and disables opening.
	if got := runWithEnv([]string{"-browser="}, "env-browser"); got != "" {
		t.Errorf("-browser=\"\" got %q, want empty", got)
	}
	// Explicit -browser=none overrides $BROWSER and disables opening.
	if got := runWithEnv([]string{"-browser=none"}, "env-browser"); got != "" {
		t.Errorf("-browser=none got %q, want empty", got)
	}
	// Config browser: "" disables $BROWSER permanently.
	saveCfg(stringPtr(""))
	if got := runWithEnv(nil, "env-browser"); got != "" {
		t.Errorf("config browser:\"\" got %q, want empty", got)
	}
	// Config browser: none disables $BROWSER permanently.
	saveCfg(stringPtr("none"))
	if got := runWithEnv(nil, "env-browser"); got != "" {
		t.Errorf("config browser:none got %q, want empty", got)
	}
}

func TestShortCertificateWarnsAgainstRefreshMargin(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := writeSSHPubKey(t, dir, "id_ed25519.pub")
	now := time.Unix(1_700_000_000, 0)
	mock := newMockSSHServer(t, "cid")
	mock.now = func() time.Time { return now }
	mock.certTTL = 30 * time.Second // shorter than 1m refreshMargin

	cfg := &Config{
		BaseURL:            mock.server.URL,
		DeviceAuthEndpoint: mock.server.URL + "/device/authorization",
		TokenEndpoint:      mock.server.URL + "/token",
		ClientID:           "cid",
		Keys:               []string{keyPath},
		RefreshMargin:      time.Minute,
	}
	var stdout, stderr bytes.Buffer
	a := &app{
		stdout: &stdout,
		stderr: &stderr,
		now:    func() time.Time { return now },
		newClient: func(*Config) (*http.Client, error) {
			return mock.server.Client(), nil
		},
		getenv: func(string) string { return "" },
	}
	if err := a.refreshCerts(context.Background(), cfg, refreshOptions{showQR: false}); err != nil {
		t.Fatalf("refreshCerts: %v", err)
	}
	if !strings.Contains(stderr.String(), "within refreshMargin") {
		t.Errorf("expected refreshMargin warning on stderr, got: %q", stderr.String())
	}
}

func TestValidateHTTPURLRejectsRemoteHTTP(t *testing.T) {
	for _, u := range []string{
		"https://ssh.example.com",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	} {
		if err := validateHTTPURL(u); err != nil {
			t.Errorf("validateHTTPURL(%q) unexpected error: %v", u, err)
		}
	}
	for _, u := range []string{
		"http://ssh.example.com",
		"http://192.168.1.10/cert",
		"ftp://ssh.example.com",
	} {
		if err := validateHTTPURL(u); err == nil {
			t.Errorf("validateHTTPURL(%q) unexpectedly succeeded", u)
		}
	}
}

func TestRedirectErrorIncludesScheme(t *testing.T) {
	client, err := newHTTPClient(&Config{InsecureDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	req1, _ := http.NewRequest(http.MethodGet, "http://example.com/cert", nil)
	req2, _ := http.NewRequest(http.MethodGet, "https://example.com/cert", nil)
	err = client.CheckRedirect(req2, []*http.Request{req1})
	if err == nil {
		t.Fatal("expected redirect error")
	}
	if !strings.Contains(err.Error(), "http://example.com") || !strings.Contains(err.Error(), "https://example.com") {
		t.Errorf("redirect error missing schemes: %v", err)
	}
}

func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := "baseUrl: https://ssh.example.com\ncertEndpont: https://ssh.example.com/cert\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "certEndpont") {
		t.Errorf("expected unknown field error for certEndpont, got: %v", err)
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

func TestPollDeviceTokenRetriesTransientNetworkErrors(t *testing.T) {
	mock := newMockSSHServer(t, "retry-client")
	auth := &deviceAuthResponse{DeviceCode: "dev-code-123", Interval: 1, ExpiresIn: 30}

	// 1 transient error -> succeeds on retry.
	rt := &flakyRoundTripper{failCount: 1, base: mock.server.Client().Transport}
	tok, err := pollDeviceToken(context.Background(), &http.Client{Transport: rt}, mock.server.URL+"/token", "retry-client", auth)
	if err != nil {
		t.Fatalf("pollDeviceToken(1 transient error): %v", err)
	}
	if tok != mock.expectedToken || rt.calls != 2 {
		t.Errorf("tok=%q calls=%d, want %q, 2", tok, rt.calls, mock.expectedToken)
	}

	// maxPollNetworkErrors consecutive errors -> returns error.
	rt2 := &flakyRoundTripper{failCount: maxPollNetworkErrors, base: mock.server.Client().Transport}
	if _, err := pollDeviceToken(context.Background(), &http.Client{Transport: rt2}, mock.server.URL+"/token", "retry-client", auth); err == nil {
		t.Errorf("expected error after %d consecutive network failures", maxPollNetworkErrors)
	}
}

func TestConfigFlagOrderingErrors(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := writeSSHPubKey(t, dir, "id_ed25519.pub")
	cfgPath := filepath.Join(dir, "config.yaml")

	var stdout, stderr bytes.Buffer
	a := &app{stdout: &stdout, stderr: &stderr, getenv: func(string) string { return "" }}

	// Top-level flag before 'config' subcommand must fail.
	err := a.run(context.Background(), []string{"-force", "config", "-config", cfgPath})
	if err == nil || !strings.Contains(err.Error(), "not valid before 'config'") {
		t.Errorf("expected error for -force before config, got: %v", err)
	}

	// Flag placed after key file gives flag-ordering hint.
	err = a.run(context.Background(), []string{"config", "-config", cfgPath, "-base-url", "https://ssh.example.com", "-client-id", "cid", keyPath, "-ttl=1h"})
	if err == nil || !strings.Contains(err.Error(), "flags must be placed before key files") {
		t.Errorf("expected flag-ordering hint, got: %v", err)
	}
}
