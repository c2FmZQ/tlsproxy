// MIT License
//
// Copyright (c) 2023 TTBT Enterprises LLC
// Copyright (c) 2023 Robin Thellend <rthellend@rthellend.com>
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
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c2FmZQ/ech"
	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/storage/autocertcache"
	"github.com/c2FmZQ/storage/crypto"
	"github.com/c2FmZQ/tpm"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/go-tpm-tools/simulator"
	"github.com/pires/go-proxyproto"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/c2FmZQ/tlsproxy/certmanager"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/netw"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/ocspcache"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/pki"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/tokenmanager"
)

func TestProxyBackends(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	intCA, err := certmanager.New("internal-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			PKI: []*ConfigPKI{
				{Name: "TEST CA"},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	pkiCert, err := newPKICert(proxy.pkis["TEST CA"], "tls-pki-internal.example.com")
	if err != nil {
		t.Fatalf("newPKICert: %v", err)
	}

	// Backends without TLS.
	be1 := newTCPServer(t, ctx, "backend1", nil)
	be2 := newTCPServer(t, ctx, "backend2", nil)
	// Backends with TLS enabled.
	be3 := newTCPServer(t, ctx, "backend3", intCA)
	be4 := newTCPServer(t, ctx, "backend4", caWithClientAuth{intCA, extCA})
	// Backends with special proto.
	be5 := newTCPServer(t, ctx, "backend5", intCA)
	be6 := newTCPServer(t, ctx, "backend6", intCA)
	// Backend for TLS passthrough
	be7 := newTCPServer(t, ctx, "backend7", extCA)
	// Backends for HTTP and HTTPS.
	be8 := newHTTPServer(t, ctx, "backend8", nil)
	be9 := newHTTPServer(t, ctx, "backend9", intCA)
	// Backend with PKI cert.
	be10 := newTCPServer(t, ctx, "backend10", pkiCert)
	// Backends with HTTP/HTTPS and proxy protocol
	be11 := newHTTPServerProxyProtocol(t, ctx, "backend11", nil)
	be12 := newHTTPServerProxyProtocol(t, ctx, "backend12", intCA)
	// Backend with TCP and proxy protocol
	be13 := newProxyProtocolServer(t, ctx, "backend12", nil)

	trueValue := true
	h2Value := "h2"

	cfg := &Config{
		MaxOpen: newPtr(100),
		PKI: []*ConfigPKI{
			{Name: "TEST CA"},
		},
		DefaultServerName: newPtr("http.example.com"),
		Backends: []*Backend{
			// Plaintext backends.
			{
				ServerNames: Strings{
					"example.com",
					"www.example.com",
				},
				Addresses: Strings{
					be1.listener.Addr().String(),
					be2.listener.Addr().String(),
				},
			},
			// TLS backends.
			{
				ServerNames: Strings{
					"øäåé©©.example.com",
				},
				Addresses: Strings{
					be3.listener.Addr().String(),
				},
				Mode:              "TLS",
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "øäåé©©-internal.example.com",
			},
			// TLS backends, require clients to present a certificate.
			{
				ServerNames: Strings{
					"secure.example.com",
				},
				Addresses: Strings{
					be4.listener.Addr().String(),
				},
				Mode:              "TLS",
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "secure-internal.example.com",
				ClientAuth: &ClientAuth{
					RootCAs: Strings{intCA.RootCAPEM()},
				},
			},
			// TLS backend with imap proto.
			{
				ServerNames: Strings{
					"secure.example.com",
				},
				Addresses: Strings{
					be5.listener.Addr().String(),
				},
				Mode:              "TLS",
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "imap-internal.example.com",
				ALPNProtos:        &Strings{"imap"},
			},
			// TLS backend without ALPN.
			{
				ServerNames: Strings{
					"noproto.example.com",
				},
				Addresses: Strings{
					be6.listener.Addr().String(),
				},
				Mode:              "TLS",
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "noproto-internal.example.com",
				ALPNProtos:        &Strings{},
			},
			// TLS passthrough
			{
				ServerNames: Strings{
					"passthrough.example.com",
				},
				Addresses: Strings{
					be7.listener.Addr().String(),
				},
				Mode: "TLSPASSTHROUGH",
			},
			// HTTP
			{
				ServerNames: Strings{
					"http.example.com",
				},
				Addresses: Strings{
					be8.String(),
				},
				Mode: "HTTP",
				ForwardHTTPHeaders: map[string]string{
					"x-test": "foo",
				},
				PathOverrides: []*PathOverride{
					{
						Paths: Strings{
							"/foo/",
						},
						Addresses: Strings{
							be9.String(),
						},
						Mode:              "HTTPS",
						ForwardRootCAs:    Strings{intCA.RootCAPEM()},
						ForwardServerName: "https-internal.example.com",
						ForwardHTTPHeaders: &map[string]string{
							"x-test": "bar",
						},
					},
					{
						Paths: Strings{
							"/bar/",
						},
						Addresses: Strings{
							be9.String(),
						},
						Mode:              "HTTPS",
						ForwardRootCAs:    Strings{intCA.RootCAPEM()},
						ForwardServerName: "https-internal.example.com",
						SanitizePath:      &trueValue,
					},
				},
				SanitizePath: new(bool), // false
			},
			// HTTP H2C
			{
				ServerNames: Strings{
					"h2c.example.com",
				},
				Addresses: Strings{
					be8.String(),
				},
				Mode:         "HTTP",
				BackendProto: &h2Value,
			},
			// HTTPS
			{
				ServerNames: Strings{
					"https.example.com",
				},
				Addresses: Strings{
					be9.String(),
				},
				Mode:              "HTTPS",
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "https-internal.example.com",
				ClientAuth: &ClientAuth{
					RootCAs:             Strings{intCA.RootCAPEM()},
					AddClientCertHeader: Strings{"cert", "dns", "subject", "hash"},
				},
			},
			// TLS backend w/ PKI
			{
				ServerNames: Strings{
					"tls-pki.example.com",
				},
				Addresses: Strings{
					be10.listener.Addr().String(),
				},
				Mode:              "TLS",
				ForwardRootCAs:    Strings{"TEST CA"},
				ForwardServerName: "tls-pki-internal.example.com",
				ClientAuth: &ClientAuth{
					RootCAs: Strings{intCA.RootCAPEM()},
				},
			},
			// HTTP + PROXY Protocol
			{
				ServerNames: Strings{
					"http-proxy.example.com",
				},
				Addresses: Strings{
					be11.String(),
				},
				Mode:                 "HTTP",
				ProxyProtocolVersion: "v1",
			},
			// HTTPS + PROXY Protocol
			{
				ServerNames: Strings{
					"https-proxy.example.com",
				},
				Addresses: Strings{
					be12.String(),
				},
				Mode:                 "HTTPS",
				ProxyProtocolVersion: "v2",
				ForwardRootCAs:       Strings{intCA.RootCAPEM()},
				ForwardServerName:    "https-proxy-internal.example.com",
			},
			// TCP + PROXY Protocol
			{
				ServerNames: Strings{
					"tcp-proxy.example.com",
				},
				Addresses: Strings{
					be13.listener.Addr().String(),
				},
				Mode:                 "TCP",
				ProxyProtocolVersion: "v2",
			},
			// HTTPS loop
			{
				ServerNames: Strings{
					"loop.example.com",
				},
				Addresses: Strings{
					proxy.listener.Addr().String(),
				},
				Mode:              "HTTPS",
				ForwardRootCAs:    Strings{extCA.RootCAPEM()},
				ForwardServerName: "loop.example.com",
			},
		},
	}
	if err := proxy.Reconfigure(cfg); err != nil {
		t.Fatalf("proxy.Reconfigure: %v", err)
	}

	if _, err := proxyProtoGet("example.com", proxy.listener.Addr().String(), "Hello!\n", extCA); err == nil {
		t.Errorf("proxyProtoGet should have failed")
	}

	get := func(host, certName string, protos []string, httpPath string) (string, string, error) {
		var certs []tls.Certificate
		if certName != "" {
			c, err := intCA.GetCert(certName)
			if err != nil {
				t.Fatalf("intCA.GetCert: %v", err)
			}
			certs = append(certs, *c)
		}
		var body string
		var localAddr string
		var err error
		if httpPath != "" {
			body, localAddr, err = httpGet(host, proxy.listener.Addr().String(), httpPath, extCA, certs)
		} else {
			body, localAddr, err = tlsGet(host, proxy.listener.Addr().String(), "Hello!\n", extCA, certs, protos)
		}
		return body, localAddr, err
	}

	for _, tc := range []struct {
		desc, host, want string
		certName         string
		protos           []string
		http             string
		expError         bool
	}{
		{desc: "Hit backend1", host: "example.com", want: "Hello from backend1\n"},
		{desc: "Hit backend2", host: "example.com", want: "Hello from backend2\n"},
		{desc: "Hit backend1 http2", host: "example.com", want: "Hello from backend1\n", protos: []string{"h2", "http/1.1"}},
		{desc: "Hit backend2 http/1.1", host: "example.com", want: "Hello from backend2\n", protos: []string{"http/1.1"}},
		{desc: "Hit backend1 again", host: "www.example.com", want: "Hello from backend1\n"},
		{desc: "Hit backend2 again", host: "www.example.com", want: "Hello from backend2\n"},
		{desc: "Hit backend3", host: "øäåé©©.example.com", want: "Hello from backend3\n"},
		{desc: "Hit backend3 http2", host: "øäåé©©.example.com", want: "Hello from backend3\n", protos: []string{"h2"}},
		{desc: "Hit backend4", host: "secure.example.com", want: "Hello from backend4\n", certName: "client.example.com"},
		{desc: "Hit backend4 no cert", host: "secure.example.com", expError: true},
		{desc: "Hit backend4 bad proto", host: "secure.example.com", certName: "client.example.com", protos: []string{"ftp"}, expError: true},
		{desc: "Hit backend5 proto:imap", host: "secure.example.com", want: "Hello from backend5\n", protos: []string{"imap"}},
		{desc: "Hit backend5 proto:h2", host: "secure.example.com", protos: []string{"ftp"}, expError: true},
		{desc: "Hit backend6", host: "noproto.example.com", want: "Hello from backend6\n"},
		{desc: "Hit backend6 random proto", host: "noproto.example.com", want: "Hello from backend6\n", protos: []string{"foo", "bar"}},
		{desc: "Unknown server name", host: "foo.example.com", expError: true},
		{desc: "Hit backend7", host: "passthrough.example.com", want: "Hello from backend7\n"},
		{desc: "Hit backend8", host: "http.example.com", want: "[backend8] /", http: "/"},
		{desc: "Hit backend8 /abc/.../xyz/", host: "http.example.com", want: "[backend8] /abc/.../xyz/", http: "/abc/.../xyz/"},
		{desc: "Hit backend8 /foo", host: "http.example.com", want: "[backend9] /foo/", http: "/foo"},
		{desc: "Hit backend8 /foo//", host: "http.example.com", want: "[backend9] /foo//", http: "/foo//"},
		{desc: "Hit backend8 /bar//", host: "http.example.com", want: "[backend9] /bar/", http: "/bar//"},
		{desc: "Hit backend8 header", host: "http.example.com", want: "[backend8] /?header=x-test\nx-test=foo\n", http: "/?header=x-test"},
		{desc: "Hit backend8 header /foo", host: "http.example.com", want: "[backend9] /foo/?header=x-test\nx-test=bar\n", http: "/foo/?header=x-test"},
		{desc: "Hit backend8 header /bar", host: "http.example.com", want: "[backend9] /bar/?header=x-test\nx-test=foo\n", http: "/bar/?header=x-test"},
		{desc: "Hit backend8 h2c", host: "h2c.example.com", want: "[backend8] /", http: "/"},
		{desc: "Hit backend9", host: "https.example.com", want: "[backend9] /", http: "/", certName: "client.example.com"},
		{desc: "Hit backend9 /abc/../xyz/", host: "https.example.com", want: "[backend9] /xyz/", http: "/abc/../xyz/", certName: "client.example.com"},
		{desc: "Hit backend10", host: "tls-pki.example.com", want: "Hello from backend10\n", certName: "client.example.com"},
		{desc: "Hit backend11", host: "http-proxy.example.com", want: "[backend11] LOCALADDR /", http: "/"},
		{desc: "Hit backend12", host: "https-proxy.example.com", want: "[backend12] LOCALADDR /", http: "/"},
		{desc: "Hit backend13", host: "tcp-proxy.example.com", want: "Hello LOCALADDR from backend12\n"},
		{desc: "Hit loop", host: "loop.example.com", want: "508 Loop Detected", http: "/"},
		{desc: "Hit default backend with IP address as host", host: "", want: "421 Misdirected Request", http: "/"},
	} {
		got, localAddr, err := get(tc.host, tc.certName, tc.protos, tc.http)
		if tc.expError != (err != nil) {
			t.Fatalf("%s: Got error %v, want %v. Body: %q err: %v", tc.desc, (err != nil), tc.expError, got, err)
			continue
		}
		if err != nil {
			continue
		}
		want := strings.Replace(tc.want, "LOCALADDR", localAddr, 1)
		if tc.http != "" {
			if !strings.Contains(got, want) {
				t.Errorf("%s: Got %q, want %q", tc.desc, got, want)
			}
		} else if got != want {
			t.Errorf("%s: Got %q, want %q", tc.desc, got, want)
		}
	}

	pc, err := x509.ParseCertificate(pkiCert.cert.Certificate[0])
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	if err := proxy.pkis["TEST CA"].RevokeCertificate(pc.SerialNumber, 0); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	if got, _, err := get("tls-pki.example.com", "client.example.com", nil, ""); got != "" {
		t.Errorf("get with revoked cert should return nothing: %q, %v", got, err)
	}
}

func TestAuthnAuthz(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	intCA, err := certmanager.New("internal-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(100),
		PKI: []*ConfigPKI{
			{Name: "TEST CA"},
		},
		Backends: []*Backend{
			{
				ServerNames: Strings{
					"noacl.example.com",
				},
				Mode: "CONSOLE",
				ClientAuth: &ClientAuth{
					RootCAs: Strings{intCA.RootCAPEM()},
				},
			},
			{
				ServerNames: Strings{
					"emptyacl.example.com",
				},
				Mode: "CONSOLE",
				ClientAuth: &ClientAuth{
					RootCAs: Strings{intCA.RootCAPEM()},
					ACL:     &Strings{},
				},
			},
			{
				ServerNames: Strings{
					"acl.example.com",
				},
				Mode: "CONSOLE",
				ClientAuth: &ClientAuth{
					RootCAs: Strings{intCA.RootCAPEM()},
					ACL: &Strings{
						"CN=client1",
						"DNS:client2",
					},
				},
			},
			{
				ServerNames: Strings{
					"pkitest.example.com",
				},
				Mode: "CONSOLE",
				ClientAuth: &ClientAuth{
					RootCAs: Strings{"TEST CA"},
					ACL: &Strings{
						"EMAIL:bob@example.com",
					},
				},
			},
		},
	}
	proxy := newTestProxy(cfg, extCA)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	if got, want := len(proxy.pkis), 1; got != want {
		t.Fatalf("len(pkis) = %d, want %d", got, want)
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rawCert, err := proxy.pkis["TEST CA"].IssueCertificate(&x509.CertificateRequest{
		PublicKey:      &privKey.PublicKey,
		EmailAddresses: []string{"bob@example.com"},
	})
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	pkiCert, err := x509.ParseCertificate(rawCert)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	pkiTLSCert := tls.Certificate{
		Certificate: [][]byte{rawCert},
		PrivateKey:  privKey,
	}

	get := func(host, certName string) (string, error) {
		var certs []tls.Certificate
		if certName == "pki" {
			certs = append(certs, pkiTLSCert)
		} else if certName != "" {
			c, err := intCA.GetCert(certName)
			if err != nil {
				t.Fatalf("intCA.GetCert: %v", err)
			}
			certs = append(certs, *c)
		}
		body, _, err := httpGet(host, proxy.listener.Addr().String(), "/", extCA, certs)
		if err != nil {
			return "", err
		}
		return body, nil
	}

	for _, tc := range []struct {
		desc, host, want string
		certName         string
		expError         bool
	}{
		{desc: "no ACL, no cert", host: "noacl.example.com", expError: true},
		{desc: "no ACL, with cert", host: "noacl.example.com", certName: "foo", want: "HTTP/2.0 200 OK"},
		{desc: "empty ACL, with cert", host: "emptyacl.example.com", certName: "foo", expError: true},
		{desc: "ACL, no cert", host: "acl.example.com", expError: true},
		{desc: "ACL, client1", host: "acl.example.com", certName: "client1", want: "HTTP/2.0 200 OK"},
		{desc: "ACL, client2", host: "acl.example.com", certName: "client2", want: "HTTP/2.0 200 OK"},
		{desc: "ACL, wrong cert", host: "acl.example.com", certName: "foo", expError: true},
		{desc: "PKI client", host: "pkitest.example.com", certName: "pki", want: "HTTP/2.0 200 OK"},
		{desc: "Check console1", host: "acl.example.com", certName: "client1", want: "allow X509 [SUBJECT:CN=client1;DNS:client1] to acl.example.com"},
		{desc: "Check console2", host: "acl.example.com", certName: "client1", want: "allow X509 [SUBJECT:CN=client2;DNS:client2] to acl.example.com"},
		{desc: "Check console3", host: "acl.example.com", certName: "client1", want: "allow X509 [SUBJECT:CN=foo;DNS:foo] to noacl.example.com"},
		{desc: "Check console4", host: "acl.example.com", certName: "client1", want: "deny X509 [SUBJECT:CN=foo;DNS:foo] to acl.example.com"},
		{desc: "Check console5", host: "acl.example.com", certName: "client1", want: "deny X509 [SUBJECT:CN=foo;DNS:foo] to emptyacl.example.com"},
		{desc: "Check console6", host: "acl.example.com", certName: "client1", want: "allow X509 [EMAIL:bob@example.com] to pkitest.example.com"},
	} {
		got, err := get(tc.host, tc.certName)
		if tc.expError != (err != nil) {
			t.Errorf("%s: Got error %v, want %v", tc.desc, (err != nil), tc.expError)
			t.Logf("Body: %q err: %v", got, err)
			continue
		}
		if err != nil {
			continue
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: Got %q, want %q", tc.desc, got, tc.want)
		}
	}

	// Open a connection before the cert is revoked.
	conn, err := tls.Dial("tcp", proxy.listener.Addr().String(), &tls.Config{
		ServerName:   "pkitest.example.com",
		RootCAs:      extCA.RootCACertPool(),
		Certificates: []tls.Certificate{pkiTLSCert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()
	// Make sure the connection is fully established.
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: pkitest.example.com\r\n\r\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	connReader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(connReader, nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if err := proxy.pkis["TEST CA"].RevokeCertificate(pkiCert.SerialNumber, 0); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	if _, err := get("pkitest.example.com", "pki"); err == nil {
		t.Error("get with revoked cert should have failed")
	}

	// The existing connection is closed.
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := connReader.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Read on connection with revoked cert: %v", err)
	}
}

func TestLocalTLSCerts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	beCert, err := extCA.GetCert("*.example.com")
	if err != nil {
		t.Fatalf("extCA.GetCert: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")

	f, err := os.Create(certFile)
	if err != nil {
		t.Fatalf("os.Create(%q): %v", certFile, err)
	}
	for _, c := range beCert.Certificate {
		if err := pem.Encode(f, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: c,
		}); err != nil {
			t.Fatalf("pem.Encode: %v", err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	if f, err = os.Create(keyFile); err != nil {
		t.Fatalf("os.Create(%q): %v", keyFile, err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(beCert.PrivateKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	if err := pem.Encode(f, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pk,
	}); err != nil {
		t.Fatalf("pem.Encode: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	// Backend for HTTP
	be := newHTTPServer(t, ctx, "http", nil)

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			TLSCertificates: []*TLSCertificate{
				{
					ServerNames: Strings{"http.example.com"},
					KeyFile:     "BADFILE",
					CertFile:    "BADFILE",
				},
				{
					ServerNames: Strings{"http2.example.com", "http3.example.com"},
					KeyFile:     keyFile,
					CertFile:    certFile,
				},
				{
					ServerNames: Strings{"*.example.com"},
					KeyFile:     keyFile,
					CertFile:    certFile,
				},
			},
			Backends: []*Backend{
				// HTTP
				{
					ServerNames: Strings{
						"http.example.com",
						"http2.example.com",
						"http3.example.com",
						"foo.example.com",
						"bar.example.ORG",
					},
					Addresses: Strings{
						be.String(),
					},
					Mode: "HTTP",
				},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	get := func(host string) (string, error) {
		body, _, err := httpGet(host, proxy.listener.Addr().String(), "/", extCA, nil)
		return body, err
	}

	for _, tc := range []struct {
		desc, host, want string
		expError         bool
	}{
		{desc: "Hit http", host: "http.example.com", expError: true},
		{desc: "Hit http2", host: "http2.example.com", want: "[http] /"},
		{desc: "Hit http3", host: "http3.example.com", want: "[http] /"},
		{desc: "Hit foo", host: "foo.example.com", want: "[http] /"},
		{desc: "Hit bar", host: "bar.example.org", want: "[http] /"},
	} {
		got, err := get(tc.host)
		if tc.expError != (err != nil) {
			t.Fatalf("%s: Got error %v, want %v. Body: %q err: %v", tc.desc, (err != nil), tc.expError, got, err)
			continue
		}
		if err != nil {
			continue
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: Got %q, want %q", tc.desc, got, tc.want)
		}
	}
}

func TestConcurrency(t *testing.T) {
	openFileLimit()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ca, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	be1 := newHTTPServer(t, ctx, "http-server", nil)
	be2 := newHTTPServer(t, ctx, "https-server", ca)
	be3 := newHTTPServer(t, ctx, "tcp-server", nil)
	be4 := newHTTPServer(t, ctx, "tls-server", ca)
	be5 := newHTTPServer(t, ctx, "passthru.example.com", ca)

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(5000),
			Backends: []*Backend{
				{
					ServerNames: Strings{
						"http.example.com",
					},
					Mode: "HTTP",
					Addresses: Strings{
						be1.String(),
					},
					ForwardRateLimit: 1000,
				},
				{
					ServerNames: Strings{
						"https.example.com",
					},
					Mode: "HTTPS",
					Addresses: Strings{
						be2.String(),
					},
					ForwardRateLimit:  1000,
					ForwardRootCAs:    Strings{ca.RootCAPEM()},
					ForwardServerName: "https-server",
				},
				{
					ServerNames: Strings{
						"tcp.example.com",
					},
					Mode:       "TCP",
					ALPNProtos: &Strings{},
					Addresses: Strings{
						be3.String(),
					},
					ForwardRateLimit: 1000,
				},
				{
					ServerNames: Strings{
						"tls.example.com",
					},
					Mode:       "TLS",
					ALPNProtos: &Strings{},
					Addresses: Strings{
						be4.String(),
					},
					ForwardRateLimit:  1000,
					ForwardRootCAs:    Strings{ca.RootCAPEM()},
					ForwardServerName: "tls-server",
				},
				{
					ServerNames: Strings{
						"passthru.example.com",
					},
					Mode: "TLSPASSTHROUGH",
					Addresses: Strings{
						be5.String(),
					},
					ForwardRateLimit: 1000,
				},
			},
		},
		ca,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	hosts := []string{
		"http.example.com",
		"https.example.com",
		"tcp.example.com",
		"tls.example.com",
		"passthru.example.com",
	}
	failCh := make(chan bool)
	client := func(id int, wg *sync.WaitGroup) {
		defer wg.Done()
		host := hosts[id%len(hosts)]
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{
			RootCAs:    ca.RootCACertPool(),
			ServerName: host,
		}
		client := http.Client{
			Transport: transport,
		}
		for n := 0; n < 50; n++ {
			req := &http.Request{
				Method: "GET",
				URL: &url.URL{
					Scheme: "https",
					Host:   proxy.listener.Addr().String(),
					Path:   "/",
				},
				Host: host,
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("[%d] get failed: %v", id, err)
				failCh <- true
				return
			}
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Errorf("[%d] body read: %v", id, err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Errorf("[%d] body close: %v", id, err)
			}
			if resp.StatusCode != 200 {
				t.Errorf("[%d] Status: %s", id, resp.Status)
				failCh <- true
				return
			}
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go client(i, &wg)
	}
	go func() {
		wg.Wait()
		close(failCh)
	}()
	if _, ok := <-failCh; ok {
		t.FailNow()
	}
}

func TestBackendHTTPHeaders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	be := newHTTPServer(t, ctx, "backend", nil)

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			Backends: []*Backend{
				// HTTP
				{
					ServerNames: Strings{
						"www.example.com",
					},
					Addresses: Strings{
						be.String(),
					},
					Mode: "HTTP",
					ForwardHTTPHeaders: map[string]string{
						"x-test": "FOO ${REMOTE_ADDR} ${SERVER_NAME} ${NETWORK} // ${JWT:email}",
					},
				},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	get := func(httpPath string) (string, string, error) {
		return httpGet("www.example.com", proxy.listener.Addr().String(), httpPath, extCA, nil)
	}

	got, localAddr, err := get("/?header=x-test")
	if err != nil {
		t.Fatalf("Got err: %v, body: %q", err, got)
	}
	want := "HTTP/2.0 200 OK\n[backend] /?header=x-test\nx-test=FOO " + localAddr + " www.example.com tcp //\n"
	if got != want {
		t.Errorf("Body = %q, want %q", got, want)
	}
}

func TestBandwidthLimit(t *testing.T) {
	t.Skip()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ca, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	be := newHTTPServer(t, ctx, "server", nil)

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(2000),
			BWLimits: []*BWLimit{
				{
					Name:    "slowingress",
					Ingress: 100000,
					Egress:  10000000,
				},
				{
					Name:    "slowegress",
					Ingress: 10000000,
					Egress:  100000,
				},
			},
			Backends: []*Backend{
				{
					ServerNames: Strings{
						"slowingress.example.com",
					},
					Mode: "HTTP",
					Addresses: Strings{
						be.String(),
					},
					BWLimit:          "slowingress",
					ForwardRateLimit: 1000,
				},
				{
					ServerNames: Strings{
						"slowegress.example.com",
					},
					Mode: "HTTP",
					Addresses: Strings{
						be.String(),
					},
					BWLimit:          "slowegress",
					ForwardRateLimit: 1000,
				},
			},
		},
		ca,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	get := func(host string) time.Duration {
		start := time.Now()
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{
			RootCAs:    ca.RootCACertPool(),
			ServerName: host,
		}
		client := http.Client{
			Transport: transport,
		}
		req := &http.Request{
			Method: "POST",
			URL: &url.URL{
				Scheme: "https",
				Host:   proxy.listener.Addr().String(),
				Path:   "/",
			},
			Body: io.NopCloser(bytes.NewReader(make([]byte, 300000))),
			Host: host,
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Errorf("[%s] get failed: %v", host, err)
			return 0
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Errorf("[%s] body read: %v", host, err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Errorf("[%s] body close: %v", host, err)
		}
		if resp.StatusCode != 200 {
			t.Errorf("[%s] Status: %s", host, resp.Status)
			return 0
		}
		return time.Since(start)
	}
	if d := get("slowingress.example.com"); d < time.Second {
		t.Errorf("[ingress] d = %s < 1s", d)
	}
	if d := get("slowegress.example.com"); d > time.Second {
		t.Errorf("[egress] d = %s > 1s", d)
	}
}

func TestIncomingProxyProto(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	be1 := newProxyProtocolServer(t, ctx, "backend1", nil)

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			AcceptProxyHeaderFrom: Strings{
				"127.0.0.1/32",
				"::1/128",
			},
			Backends: []*Backend{
				{
					ServerNames: Strings{
						"example.com",
					},
					Addresses: Strings{
						be1.listener.Addr().String(),
					},
					ProxyProtocolVersion: "v2",
				},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	got, err := proxyProtoGet("example.com", proxy.listener.Addr().String(), "Hello\n", extCA)
	if err != nil {
		t.Fatalf("proxyProtoGet() returned %v", err)
	}
	if want := "Hello 1.2.3.4:12345 from backend1\n"; got != want {
		t.Errorf("Body = %q, want %q", got, want)
	}
}

func TestProxyProtoIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	be1 := newHTTPServerProxyProtocol(t, ctx, "backend1", nil)

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			Backends: []*Backend{
				{
					ServerNames: Strings{
						"www.example.com",
					},
					Addresses: Strings{
						be1.String(),
					},
					Mode:                 "HTTP",
					ProxyProtocolVersion: "v1",
				},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	for i := 0; i < 5; i++ {
		p := fmt.Sprintf("/%d", i)
		got, localAddr, err := httpGet("www.example.com", proxy.listener.Addr().String(), p, extCA, nil)
		if err != nil {
			t.Errorf("%s: %v", p, err)
		}
		if want := fmt.Sprintf("[backend1] %s %s", localAddr, p); !strings.Contains(got, want) {
			t.Errorf("%s: Got %q, want %q", p, got, want)
		}
	}
}

func TestProxyTPM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	be1 := newHTTPServer(t, ctx, "backend1", nil)
	dir := t.TempDir()
	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(dir),
		HWBacked: newPtr(true),
		MaxOpen:  newPtr(100),
		Backends: []*Backend{
			{
				ServerNames: Strings{
					"www.example.com",
				},
				Addresses: Strings{
					be1.String(),
				},
				Mode: "HTTP",
			},
		},
	}
	proxy := newTestProxy(cfg, extCA)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	if _, _, err := httpGet("www.example.com", proxy.listener.Addr().String(), "/", extCA, nil); err != nil {
		t.Fatalf("httpGet: %v", err)
	}

	mkFile := filepath.Join(dir, "mk")
	if err := proxy.mk.Save([]byte("foo"), mkFile); err != nil {
		t.Fatalf("mk.Save: %v", err)
	}
	if _, err := crypto.ReadMasterKey([]byte("foo"), mkFile); err == nil {
		t.Fatal("crypto.ReadMasterKey without TPM should fail")
	}
}

func TestCheckIP(t *testing.T) {
	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(100),
		Backends: []*Backend{
			{
				ServerNames: Strings{"example.com"},
				Addresses:   Strings{"192.168.0.1:80"},
				AllowIPs: &Strings{
					"192.168.10.0/24",
				},
				DenyIPs: &Strings{
					"192.168.10.1/32",
				},
			},
			{
				ServerNames: Strings{"www.example.com"},
				Addresses:   Strings{"192.168.0.2:80"},
				AllowIPs: &Strings{
					"192.168.20.0/24",
				},
			},
			{
				ServerNames: Strings{"foo.example.com"},
				Addresses:   Strings{"192.168.0.3:80"},
				DenyIPs: &Strings{
					"192.168.30.0/24",
				},
			},
		},
	}
	if err := cfg.Check(); err != nil {
		t.Fatalf("cfg.Check: %v", err)
	}
	for _, tc := range []struct {
		desc  string
		addr  net.Addr
		allow bool
		be    *Backend
	}{
		{
			desc:  "BE0 Deny 127.0.0.1",
			addr:  &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)},
			allow: false,
			be:    cfg.Backends[0],
		},
		{
			desc:  "BE0 Deny 192.168.10.1",
			addr:  &net.TCPAddr{IP: net.IPv4(192, 168, 10, 1)},
			allow: false,
			be:    cfg.Backends[0],
		},
		{
			desc:  "BE0 Allow 192.168.10.2",
			addr:  &net.TCPAddr{IP: net.IPv4(192, 168, 10, 2)},
			allow: true,
			be:    cfg.Backends[0],
		},
		{
			desc:  "BE1 Allow 192.168.20.111",
			addr:  &net.TCPAddr{IP: net.IPv4(192, 168, 20, 111)},
			allow: true,
			be:    cfg.Backends[1],
		},
		{
			desc:  "BE1 Deny 5.5.5.5",
			addr:  &net.TCPAddr{IP: net.IPv4(5, 5, 5, 5)},
			allow: false,
			be:    cfg.Backends[1],
		},
		{
			desc:  "BE2 Deny 192.168.30.111",
			addr:  &net.TCPAddr{IP: net.IPv4(192, 168, 30, 111)},
			allow: false,
			be:    cfg.Backends[2],
		},
		{
			desc:  "BE2 Allow 40.40.40.40",
			addr:  &net.TCPAddr{IP: net.IPv4(40, 40, 40, 40)},
			allow: true,
			be:    cfg.Backends[2],
		},
	} {
		if got := tc.be.checkIP(tc.addr); (got == nil) != tc.allow {
			t.Errorf("%s: Got %v, want error %v", tc.desc, got, tc.allow)
		}
	}
}

func newTestProxy(cfg *Config, cm *certmanager.CertManager) *Proxy {
	mkOpts := []crypto.Option{
		crypto.WithLogger(logger{}),
		crypto.WithStrictWipe(false),
	}
	var tpmSim *tpm.TPM
	if cfg.HWBacked != nil && *cfg.HWBacked {
		rwc, err := simulator.Get()
		if err != nil {
			panic(err)
		}
		tpm, err := tpm.New(tpm.WithTPM(rwc))
		if err != nil {
			panic(err)
		}
		tpmSim = tpm
		mkOpts = append(mkOpts, crypto.WithTPM(tpmSim))
	}
	mk, err := crypto.CreateMasterKey(mkOpts...)
	if err != nil {
		panic(err)
	}
	store := storage.New(filepath.Join(*cfg.CacheDir, "test"), mk)
	tm, err := tokenmanager.New(store, tpmSim, nil)
	if err != nil {
		panic(err)
	}
	p := &Proxy{
		certManager:  cm,
		mk:           mk,
		tpm:          tpmSim,
		store:        store,
		tokenManager: tm,
		bwLimits:     make(map[string]*bwLimit),
		inConns:      newConnTracker(),
		outConns:     newConnTracker(),
	}
	p.ocspCache = ocspcache.New(store, p.extLogger())
	if err := p.Reconfigure(cfg); err != nil {
		panic(err)
	}
	return p
}

func tlsGet(name, addr, msg string, rootCA *certmanager.CertManager, clientCerts []tls.Certificate, protos []string) (string, string, error) {
	name = idnaToASCII(name)
	c, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName:         name,
		InsecureSkipVerify: name == "",
		RootCAs:            rootCA.RootCACertPool(),
		Certificates:       clientCerts,
		NextProtos:         protos,
	})
	if err != nil {
		return "", "", err
	}
	localAddr := c.LocalAddr().String()
	defer c.Close()
	if _, err := c.Write([]byte(msg)); err != nil {
		return "", "", err
	}
	b, err := io.ReadAll(c)
	return string(b), localAddr, err
}

func proxyProtoGet(name, addr, msg string, rootCA *certmanager.CertManager) (string, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return "", err
	}
	header := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 12345}, &net.TCPAddr{IP: net.IPv4(5, 6, 7, 8), Port: 23456})
	header.Command = proxyproto.PROXY
	if _, err := header.WriteTo(c); err != nil {
		c.Close()
		return "", err
	}
	tlsConn := tls.Client(c, &tls.Config{
		ServerName:         idnaToASCII(name),
		InsecureSkipVerify: name == "",
		RootCAs:            rootCA.RootCACertPool(),
	})
	defer tlsConn.Close()
	if _, err := tlsConn.Write([]byte(msg)); err != nil {
		return "", err
	}
	b, err := io.ReadAll(tlsConn)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func httpGet(name, addr, path string, rootCA *certmanager.CertManager, clientCerts []tls.Certificate) (string, string, error) {
	return httpOp(name, addr, path, "GET", nil, rootCA, clientCerts)
}

func httpOp(name, addr, path, method string, body io.ReadCloser, rootCA *certmanager.CertManager, clientCerts []tls.Certificate) (string, string, error) {
	var localAddr string
	var mu sync.Mutex
	name = idnaToASCII(name)
	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				c, err := tls.Dial("tcp", addr, &tls.Config{
					ServerName:         name,
					InsecureSkipVerify: name == "",
					RootCAs:            rootCA.RootCACertPool(),
					Certificates:       clientCerts,
					NextProtos:         []string{"h2", "http/1.1"},
				})
				if err != nil {
					return nil, err
				}
				mu.Lock()
				localAddr = c.LocalAddr().String()
				mu.Unlock()
				return c, nil
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 5 * time.Second,
	}
	host := name
	if host == "" {
		host = addr
	}
	req, err := http.NewRequest(method, "https://"+host+path, body)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Host", host)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", err
	}
	mu.Lock()
	defer mu.Unlock()
	return resp.Proto + " " + resp.Status + "\n" + string(b), localAddr, nil
}

func newHTTPServer(t *testing.T, ctx context.Context, name string, ca *certmanager.CertManager) net.Addr {
	var l net.Listener
	var err error
	if ca == nil {
		l, err = net.Listen("tcp", "localhost:0")
	} else {
		tlsCfg := ca.TLSConfig()
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		l, err = tls.Listen("tcp", "localhost:0", tlsCfg)
	}
	if err != nil {
		t.Fatalf("[%s] Listen: %v", name, err)
	}
	s := &http.Server{
		Handler: h2c.NewHandler(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				t.Logf("[%s] ContentLength=%d", name, r.ContentLength)
				if v := r.Header.Get(xFCCHeader); v != "" {
					t.Logf("[%s] %s: %s", name, xFCCHeader, v)
				}
				if v := r.Header.Get("Content-Length"); v != "" {
					if l, err := strconv.Atoi(v); err != nil || l < 0 {
						t.Errorf("[%s] Content-Length: %q", name, v)
					}
				}
				switch r.Method {
				case "GET":
					fmt.Fprintf(w, "[%s] %s\n", name, r.RequestURI)
				case "POST":
					b, _ := io.ReadAll(r.Body)
					fmt.Fprintf(w, "[%s] POST %s %s\n", name, r.RequestURI, b)
				default:
					fmt.Fprintf(w, "[%s] %s %s\n", name, r.Method, r.RequestURI)
				}
				r.ParseForm()
				if h := r.Form.Get("header"); h != "" {
					fmt.Fprintf(w, "%s=%s\n", h, r.Header.Get(h))
				}
			}), &http2.Server{}),
		ErrorLog: log.New(os.Stderr, "["+name+"] ", 0),
	}
	go s.Serve(l)
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	return l.Addr()
}

func newHTTPServerProxyProtocol(t *testing.T, ctx context.Context, name string, ca *certmanager.CertManager) net.Addr {
	netListener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("[%s] Listen: %v", name, err)
	}
	proxyListener := &proxyproto.Listener{
		Listener:          netListener,
		ReadHeaderTimeout: time.Second,
	}
	var l net.Listener = proxyListener
	if ca != nil {
		tlsCfg := ca.TLSConfig()
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
		l = tls.NewListener(l, tlsCfg)
	}
	s := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			switch conn := req.Context().Value(connCtxKey).(type) {
			case *proxyproto.Conn:
				f, _ := conn.ProxyHeader().Format()
				t.Logf("[%s] PROXY HEADER: %q", name, f)
			case *tls.Conn:
				f, _ := conn.NetConn().(*proxyproto.Conn).ProxyHeader().Format()
				t.Logf("[%s] TLS PROXY HEADER: %q", name, f)
			default:
				t.Fatalf("Unexpected conn type: %T", conn)
			}
			fmt.Fprintf(w, "[%s] %s %s\n", name, req.RemoteAddr, req.RequestURI)
		}),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connCtxKey, c)
		},
		ErrorLog: log.New(os.Stderr, "["+name+"] ", 0),
	}
	go s.Serve(l)
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	return proxyListener.Addr()
}

type tcProvider interface {
	TLSConfig() *tls.Config
}

type caWithClientAuth struct {
	tcProvider
	rootCA interface {
		RootCACertPool() *x509.CertPool
	}
}

func (ca caWithClientAuth) TLSConfig() *tls.Config {
	tc := ca.tcProvider.TLSConfig()
	tc.ClientAuth = tls.RequireAndVerifyClientCert
	tc.ClientCAs = ca.rootCA.RootCACertPool()
	return tc
}

func newTCPServer(t *testing.T, ctx context.Context, name string, ca tcProvider) *tcpServer {
	var l net.Listener
	var err error
	var configList []byte
	if ca == nil {
		l, err = net.Listen("tcp", "localhost:0")
	} else {
		tc := ca.TLSConfig()
		echKey, cfg, err := ech.NewConfig(123, []byte("public.example.com"))
		if err != nil {
			t.Fatalf("[%s] ech.NewConfig: %v", name, err)
		}
		configList, err = ech.ConfigList([]ech.Config{cfg})
		if err != nil {
			t.Fatalf("[%s] ech.ConfigList: %v", name, err)
		}
		tc.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{
			Config:      cfg,
			PrivateKey:  echKey.Bytes(),
			SendAsRetry: true,
		}}
		l, err = tls.Listen("tcp", "localhost:0", tc)
	}
	if err != nil {
		t.Fatalf("[%s] Listen: %v", name, err)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					break
				}
				t.Errorf("[%s] Accept: %v", name, err)
				continue
			}
			t.Logf("[%s] Received connection from %s", name, conn.RemoteAddr())
			go func(c net.Conn) {
				fmt.Fprintf(c, "Hello from %s\n", name)
				c.Close()
			}(conn)
		}
	}()
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	return &tcpServer{
		t:             t,
		listener:      l,
		echConfigList: configList,
	}
}

func newProxyProtocolServer(t *testing.T, ctx context.Context, name string, ca tcProvider) *tcpServer {
	var l net.Listener
	var err error
	if ca == nil {
		l, err = net.Listen("tcp", "localhost:0")
	} else {
		l, err = tls.Listen("tcp", "localhost:0", ca.TLSConfig())
	}
	if err != nil {
		t.Fatalf("[%s] Listen: %v", name, err)
	}
	l = &proxyproto.Listener{
		Listener:          l,
		ReadHeaderTimeout: time.Second,
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					break
				}
				t.Errorf("[%s] Accept: %v", name, err)
				continue
			}
			t.Logf("[%s] Received connection from %s", name, conn.RemoteAddr())
			f, _ := conn.(*proxyproto.Conn).ProxyHeader().Format()
			t.Logf("[%s] PROXY HEADER: %q", name, f)
			if got, want := isProxyProtoConn(conn), true; got != want {
				t.Errorf("isProxyProtoConn() = %v, want %v", got, want)
			}
			if got, want := localNetConn(conn), conn.(*proxyproto.Conn).Raw(); got != want {
				t.Errorf("localNetConn() = %v, want %v", got, want)
			}
			go func(c net.Conn) {
				fmt.Fprintf(c, "Hello %s from %s\n", c.RemoteAddr(), name)
				c.Close()
			}(conn)
		}
	}()
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	return &tcpServer{
		t:        t,
		listener: l,
	}
}

type tcpServer struct {
	t             *testing.T
	listener      net.Listener
	echConfigList []byte
}

type pkiCert struct {
	cert tls.Certificate
}

func newPKICert(m *pki.PKIManager, name string) (*pkiCert, error) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	rawCert, err := m.IssueCertificate(&x509.CertificateRequest{
		PublicKey: &privKey.PublicKey,
		DNSNames:  []string{name},
	})
	if err != nil {
		return nil, err
	}
	c := &pkiCert{
		cert: tls.Certificate{
			Certificate: [][]byte{rawCert},
			PrivateKey:  privKey,
		},
	}
	return c, nil
}

func (c *pkiCert) TLSConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{c.cert},
	}
}

func newPtr[T any](v T) *T {
	return &v
}

type closeTrackingConn struct {
	testConn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *closeTrackingConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func TestReAuthorizeNilBackendAndClientAuth(t *testing.T) {
	intCA, err := certmanager.New("internal-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			Backends: []*Backend{
				{
					ServerNames:  Strings{"example.com"},
					Mode:         "LOCAL",
					DocumentRoot: ".",
					ClientAuth: &ClientAuth{
						RootCAs: Strings{intCA.RootCAPEM()},
					},
				},
			},
		},
		extCA,
	)

	// 1. Connection with serverNameKey set but backendKey still nil must not panic in reAuthorize().
	tc1 := &closeTrackingConn{}
	c1 := netw.NewConnForTest(tc1)
	c1.SetAnnotation(serverNameKey, "example.com")
	proxy.inConns.add(c1)

	// 2. Connection established without clientCert when ClientAuth (ACL==nil) is enabled must be closed.
	tc2 := &closeTrackingConn{}
	c2 := netw.NewConnForTest(tc2)
	c2.SetAnnotation(serverNameKey, "example.com")
	c2.SetAnnotation(backendKey, proxy.cfg.Backends[0])
	c2.SetAnnotation(handshakeDoneKey, time.Now())
	proxy.inConns.add(c2)

	proxy.reAuthorize()

	if !tc2.closed.Load() {
		t.Errorf("reAuthorize() did not close connection without clientCert when ClientAuth is enabled")
	}
}

func TestProxyListenerCloseAndDocRootCleanup(t *testing.T) {
	ch := make(chan net.Conn, 1)
	l := &proxyListener{
		ch:       ch,
		closedCh: make(chan struct{}),
	}
	if err := l.Close(); err != nil {
		t.Fatalf("l.Close: %v", err)
	}
	tc := &closeTrackingConn{}
	ch <- tc
	close(ch)

	deadline := time.Now().Add(time.Second)
	for !tc.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !tc.closed.Load() {
		t.Errorf("proxyListener.Close() drained connection without closing it")
	}

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	docDir1 := t.TempDir()
	docDir2 := t.TempDir()
	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			Backends: []*Backend{
				{
					ServerNames:  Strings{"local.example.com"},
					Mode:         "LOCAL",
					DocumentRoot: docDir1,
				},
				{
					ServerNames: Strings{"http.example.com"},
					Mode:        "HTTP",
					Addresses:   Strings{"127.0.0.1:8080"},
					PathOverrides: []*PathOverride{
						{
							Paths:        Strings{"/sub/"},
							DocumentRoot: docDir2,
						},
					},
				},
			},
		},
		extCA,
	)
	be1 := proxy.cfg.Backends[0]
	be2 := proxy.cfg.Backends[1]
	root1 := be1.documentRoot
	root2 := be2.PathOverrides[0].documentRoot
	if root1 == nil || root2 == nil {
		t.Fatalf("documentRoot not initialized")
	}
	be1.close(nil)
	be2.close(nil)
	// The document roots are closed after the HTTP server is closed,
	// asynchronously.
	rootsClosed := func() bool {
		_, err1 := root1.Stat(".")
		_, err2 := root2.Stat(".")
		return err1 != nil && err2 != nil
	}
	deadline = time.Now().Add(time.Second)
	for !rootsClosed() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := root1.Stat("."); err == nil {
		t.Errorf("be.documentRoot was not closed by be.close(nil)")
	}
	if _, err := root2.Stat("."); err == nil {
		t.Errorf("po.documentRoot was not closed by be.close(nil)")
	}
}

func TestRevokeUnusedCertificatesPartialFailure(t *testing.T) {
	ctx := context.Background()
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("CreateAESMasterKeyForTest: %v", err)
	}
	store := storage.New(t.TempDir(), mk)
	cache := autocertcache.New("certs", store)

	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	acctDER, err := x509.MarshalECPrivateKey(acctKey)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	if err := cache.Put(ctx, acmeAccountKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: acctDER})); err != nil {
		t.Fatalf("cache.Put(account): %v", err)
	}

	putCert := func(keyName, dnsName string, notBefore, notAfter time.Time) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("MarshalECPrivateKey: %v", err)
		}
		templ := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: dnsName},
			DNSNames:     []string{dnsName},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
		}
		cDER, err := x509.CreateCertificate(rand.Reader, templ, templ, &k.PublicKey, k)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		var buf bytes.Buffer
		pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cDER})
		if err := cache.Put(ctx, keyName, buf.Bytes()); err != nil {
			t.Fatalf("cache.Put(%s): %v", keyName, err)
		}
	}

	now := time.Now()
	// cert1 is already expired; cert2 is unexpired and will fail revocation against ACME.
	putCert("cert1", "expired.example.com", now.Add(-2*time.Hour), now.Add(-time.Hour))
	putCert("cert2", "unexpired.example.com", now.Add(-time.Hour), now.Add(time.Hour))

	p := &Proxy{
		cfg: &Config{
			RevokeUnusedCertificates: newPtr(true),
		},
		certManager: &autocert.Manager{
			Cache: cache,
		},
	}
	_ = p.revokeUnusedCertificates(ctx)

	// Even when cert2 fails revocation, expired cert1 must already be deleted from the cache.
	if _, err := cache.Get(ctx, "cert1"); err == nil {
		t.Errorf("Expired cert1 remained in cache after partial failure in revokeUnusedCertificates")
	}

	if got := int(capRlimitCur(^uint64(0))); got <= 0 {
		t.Errorf("capRlimitCur(RLIM_INFINITY) = %d, want > 0", got)
	}
}

func TestPKIOCSPPost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(100),
		PKI: []*ConfigPKI{
			{
				Name:       "TEST CA",
				OCSPServer: Strings{"https://pki.example.com/pki/ocsp"},
			},
		},
		Backends: []*Backend{
			{
				ServerNames: Strings{"pki.example.com"},
				Mode:        "CONSOLE",
			},
		},
	}
	proxy := newTestProxy(cfg, extCA)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	caCert, err := proxy.pkis["TEST CA"].CACert()
	if err != nil {
		t.Fatalf("CACert: %v", err)
	}
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	rawCert, err := proxy.pkis["TEST CA"].IssueCertificate(&x509.CertificateRequest{
		PublicKey:      &privKey.PublicKey,
		EmailAddresses: []string{"bob@example.com"},
	})
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	leafCert, err := x509.ParseCertificate(rawCert)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}

	ocspReq, err := ocsp.CreateRequest(leafCert, caCert, nil)
	if err != nil {
		t.Fatalf("ocsp.CreateRequest: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return tls.Dial("tcp", proxy.listener.Addr().String(), &tls.Config{
					ServerName: "pki.example.com",
					RootCAs:    extCA.RootCACertPool(),
					NextProtos: []string{"h2", "http/1.1"},
				})
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 5 * time.Second,
	}
	req, err := http.NewRequest(http.MethodPost, "https://pki.example.com/pki/ocsp", bytes.NewReader(ocspReq))
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do(POST /pki/ocsp): %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /pki/ocsp status = %d, body = %q", resp.StatusCode, body)
	}
	ocspResp, err := ocsp.ParseResponseForCert(body, leafCert, caCert)
	if err != nil {
		t.Fatalf("ocsp.ParseResponseForCert: %v", err)
	}
	if ocspResp.Status != ocsp.Good {
		t.Errorf("ocspResp.Status = %v, want %v", ocspResp.Status, ocsp.Good)
	}
}

func TestReconfigureEnablesES384(t *testing.T) {
	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		HWBacked: newPtr(true),
		MaxOpen:  newPtr(100),
		OIDCProviders: []*ConfigOIDC{
			{
				Name:          "test-idp",
				AuthEndpoint:  "https://idp/authorization",
				TokenEndpoint: "https://idp/token",
				RedirectURL:   "https://example.com/redirect",
				ClientID:      "CLIENTID",
				ClientSecret:  "CLIENTSECRET",
				Domain:        "example.com",
			},
		},
		Backends: []*Backend{
			{
				ServerNames: []string{"example.com"},
				Mode:        "LOCAL",
				SSO: &BackendSSO{
					Provider: "test-idp",
					LocalOIDCServer: &LocalOIDCServer{
						Clients: []*LocalOIDCClient{{ID: "foo"}},
					},
				},
			},
		},
	}
	p := newTestProxy(cfg, nil)
	t.Cleanup(func() { p.tpm.Close() })

	// With a TPM, P-384 keys are only created when ES384 is configured.
	claims := jwt.MapClaims{"sub": "test"}
	if _, err := p.tokenManager.CreateToken(claims, "ES384"); err == nil {
		t.Fatal("CreateToken(ES384) succeeded before ES384 was configured")
	}

	cfg = cfg.clone()
	cfg.Backends[0].SSO.LocalOIDCServer.AccessTokenAlgorithm = "ES384"
	if err := p.Reconfigure(cfg); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	tok, err := p.tokenManager.CreateToken(claims, "ES384")
	if err != nil {
		t.Fatalf("CreateToken(ES384): %v", err)
	}
	if _, err := p.tokenManager.ValidateToken(tok); err != nil {
		t.Errorf("ValidateToken: %v", err)
	}
}
