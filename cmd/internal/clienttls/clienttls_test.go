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

package clienttls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c2FmZQ/ech"
	"golang.org/x/crypto/ocsp"
)

type testCert struct {
	certFile, keyFile string
	cert              *x509.Certificate
	key               *ecdsa.PrivateKey
}

// genTestCert creates a certificate signed by parent, or a self-signed CA
// when parent is nil, and writes it and its key to dir.
func genTestCert(t *testing.T, dir, name string, parent *testCert, isCA bool, eku ...x509.ExtKeyUsage) *testCert {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
		ExtKeyUsage:  eku,
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	parentCert, signer := tmpl, priv
	if parent != nil {
		parentCert, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &priv.PublicKey, signer)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	tc := &testCert{
		certFile: filepath.Join(dir, name+".crt"),
		keyFile:  filepath.Join(dir, name+".key"),
		cert:     cert,
		key:      priv,
	}
	if err := os.WriteFile(tc.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tc.keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tc
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opts    Options
		wantErr string
	}{
		{name: "empty"},
		{name: "mtls", opts: Options{CertFile: "c", KeyFile: "k"}},
		{name: "cert only", opts: Options{CertFile: "c"}, wantErr: "both -key and -cert"},
		{name: "key only", opts: Options{KeyFile: "k"}, wantErr: "both -key and -cert"},
		{name: "good ech", opts: Options{ECH: base64.StdEncoding.EncodeToString([]byte("x"))}},
		{name: "bad ech", opts: Options{ECH: "!!!"}, wantErr: "invalid base64 ECH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.opts.Validate()
			if tc.wantErr == "" && err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestHTTPClientMTLSAndECH(t *testing.T) {
	dir := t.TempDir()
	ca := genTestCert(t, dir, "ca", nil, true)
	srv := genTestCert(t, dir, "server", ca, false, x509.ExtKeyUsageServerAuth)
	cli := genTestCert(t, dir, "client", ca, false, x509.ExtKeyUsageClientAuth)

	srvTLS, err := tls.LoadX509KeyPair(srv.certFile, srv.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)

	var gotClientCN string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			gotClientCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		w.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvTLS},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	server.StartTLS()
	defer server.Close()

	client, err := Options{CertFile: cli.certFile, KeyFile: cli.keyFile, InsecureDNS: true}.HTTPClient()
	if err != nil {
		t.Fatalf("HTTPClient: %v", err)
	}
	// Trust our test CA on the ech.Transport's TLSConfig.
	client.Transport.(*ech.Transport).TLSConfig.RootCAs = pool

	resp, err := client.Get(server.URL)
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
	echClient, err := Options{
		ECH:           base64.StdEncoding.EncodeToString(echBytes),
		ECHPublicName: "public.example.com",
		InsecureDNS:   true,
	}.HTTPClient()
	if err != nil {
		t.Fatalf("HTTPClient(ech): %v", err)
	}
	et := echClient.Transport.(*ech.Transport)
	if !et.Dialer.RequireECH {
		t.Error("expected RequireECH = true")
	}
	if et.Dialer.PublicName != "public.example.com" {
		t.Errorf("PublicName = %q", et.Dialer.PublicName)
	}
	if !bytes.Equal(et.TLSConfig.EncryptedClientHelloConfigList, echBytes) {
		t.Errorf("ECHConfigList mismatch")
	}
	if et.Resolver == ech.DefaultResolver {
		t.Error("InsecureDNS: transport uses DefaultResolver")
	}
}

func TestHTTPClientMissingKeyFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := (Options{CertFile: filepath.Join(dir, "missing.crt"), KeyFile: filepath.Join(dir, "missing.key")}).HTTPClient(); err == nil {
		t.Error("HTTPClient with missing key files unexpectedly succeeded")
	}
}

func TestConfigureDialer(t *testing.T) {
	d := ech.NewDialer()
	ConfigureDialer(Options{}, d)
	if d.RequireECH || d.PublicName != "" || d.Resolver != ech.DefaultResolver {
		t.Errorf("default options: RequireECH=%v PublicName=%q DefaultResolver=%v", d.RequireECH, d.PublicName, d.Resolver == ech.DefaultResolver)
	}
	ConfigureDialer(Options{ECHPublicName: "public.example.com", InsecureDNS: true}, d)
	if !d.RequireECH || d.PublicName != "public.example.com" || d.Resolver == ech.DefaultResolver {
		t.Errorf("ECH options: RequireECH=%v PublicName=%q DefaultResolver=%v", d.RequireECH, d.PublicName, d.Resolver == ech.DefaultResolver)
	}
}

func TestRedirectErrorIncludesScheme(t *testing.T) {
	client, err := Options{InsecureDNS: true}.HTTPClient()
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
	req3, _ := http.NewRequest(http.MethodGet, "http://EXAMPLE.com/other", nil)
	if err := client.CheckRedirect(req3, []*http.Request{req1}); err != nil {
		t.Errorf("same-origin redirect: %v", err)
	}
}

func TestVerifyOCSP(t *testing.T) {
	dir := t.TempDir()
	ca := genTestCert(t, dir, "ca", nil, true)
	leaf := genTestCert(t, dir, "leaf", ca, false, x509.ExtKeyUsageServerAuth)
	responder := genTestCert(t, dir, "responder", ca, false, x509.ExtKeyUsageOCSPSigning)
	notResponder := genTestCert(t, dir, "not-responder", ca, false, x509.ExtKeyUsageServerAuth)
	now := time.Now()

	makeResp := func(signer *testCert, status int, thisUpdate, nextUpdate time.Time) []byte {
		t.Helper()
		tmpl := ocsp.Response{
			Status:       status,
			SerialNumber: leaf.cert.SerialNumber,
			ThisUpdate:   thisUpdate,
			NextUpdate:   nextUpdate,
		}
		if status == ocsp.Revoked {
			tmpl.RevokedAt = thisUpdate
		}
		if signer != ca {
			tmpl.Certificate = signer.cert
		}
		der, err := ocsp.CreateResponse(ca.cert, signer.cert, tmpl, crypto.Signer(signer.key))
		if err != nil {
			t.Fatalf("CreateResponse: %v", err)
		}
		return der
	}
	chain := [][]*x509.Certificate{{leaf.cert, ca.cert}}

	for _, tc := range []struct {
		name    string
		cs      tls.ConnectionState
		wantErr string
	}{
		{
			name: "good",
			cs:   tls.ConnectionState{VerifiedChains: chain, OCSPResponse: makeResp(ca, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))},
		},
		{
			name: "good from delegated responder",
			cs:   tls.ConnectionState{VerifiedChains: chain, OCSPResponse: makeResp(responder, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))},
		},
		{
			name:    "no response",
			cs:      tls.ConnectionState{VerifiedChains: chain},
			wantErr: "no ocsp response",
		},
		{
			name:    "no verified chain",
			cs:      tls.ConnectionState{OCSPResponse: makeResp(ca, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))},
			wantErr: "no verified chain",
		},
		{
			name:    "revoked",
			cs:      tls.ConnectionState{VerifiedChains: chain, OCSPResponse: makeResp(ca, ocsp.Revoked, now.Add(-time.Hour), now.Add(time.Hour))},
			wantErr: "status is not good",
		},
		{
			name:    "expired",
			cs:      tls.ConnectionState{VerifiedChains: chain, OCSPResponse: makeResp(ca, ocsp.Good, now.Add(-2*time.Hour), now.Add(-time.Hour))},
			wantErr: "response is expired",
		},
		{
			name:    "not yet valid",
			cs:      tls.ConnectionState{VerifiedChains: chain, OCSPResponse: makeResp(ca, ocsp.Good, now.Add(time.Hour), now.Add(2*time.Hour))},
			wantErr: "not yet valid",
		},
		{
			name:    "no NextUpdate and too old",
			cs:      tls.ConnectionState{VerifiedChains: chain, OCSPResponse: makeResp(ca, ocsp.Good, now.Add(-25*time.Hour), time.Time{})},
			wantErr: "too old",
		},
		{
			name:    "responder without OCSPSigning",
			cs:      tls.ConnectionState{VerifiedChains: chain, OCSPResponse: makeResp(notResponder, ocsp.Good, now.Add(-time.Hour), now.Add(time.Hour))},
			wantErr: "not authorized",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyOCSP(tc.cs, now)
			if tc.wantErr == "" && err != nil {
				t.Errorf("verifyOCSP() = %v, want nil", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("verifyOCSP() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestProxyHTTPClient(t *testing.T) {
	proxyURL, _ := url.Parse("http://proxy.example.com:3128")
	client, err := Options{}.ProxyHTTPClient(http.ProxyURL(proxyURL))
	if err != nil {
		t.Fatalf("ProxyHTTPClient: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if got, err := client.Transport.(*http.Transport).Proxy(req); err != nil || got.String() != proxyURL.String() {
		t.Errorf("Proxy = %v, %v, want %v", got, err, proxyURL)
	}
	if client.CheckRedirect == nil {
		t.Error("CheckRedirect isn't set")
	}
	if _, err := (Options{ECHPublicName: "public.example.com"}).ProxyHTTPClient(http.ProxyURL(proxyURL)); !errors.Is(err, ErrECHWithProxy) {
		t.Errorf("ProxyHTTPClient with ECH = %v, want %v", err, ErrECHWithProxy)
	}
}
