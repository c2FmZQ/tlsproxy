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

// Package clienttls holds the TLS client settings shared by the CLI tools:
// mTLS client certificates, Encrypted Client Hello (ECH), and the DNS
// resolver used to find ECH configs.
package clienttls

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/c2FmZQ/ech"
)

// Options are the TLS client settings that the CLI tools expose as flags.
type Options struct {
	// CertFile and KeyFile are the TLS client certificate and key to use
	// for mTLS. Both or neither must be set.
	CertFile string
	KeyFile  string
	// ECH is a base64-encoded ECH ConfigList.
	ECH string
	// ECHPublicName is the ECH public name used to retrieve the ECH
	// ConfigList from the server.
	ECHPublicName string
	// InsecureDNS selects the default Go resolver instead of
	// DNS-over-HTTPS.
	InsecureDNS bool
}

// Validate checks the syntax of the options without reading any files.
func (o Options) Validate() error {
	if (o.KeyFile == "") != (o.CertFile == "") {
		return errors.New("both -key and -cert must be specified together for mTLS")
	}
	if o.ECH != "" {
		if _, err := base64.StdEncoding.DecodeString(o.ECH); err != nil {
			return fmt.Errorf("invalid base64 ECH config list: %w", err)
		}
	}
	return nil
}

// TLSConfig returns a tls.Config with the client certificate and the ECH
// ConfigList, if they are set.
func (o Options) TLSConfig() (*tls.Config, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	tc := &tls.Config{}
	if o.KeyFile != "" {
		c, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load TLS client key pair: %w", err)
		}
		tc.Certificates = []tls.Certificate{c}
	}
	if o.ECH != "" {
		// Already validated above.
		tc.EncryptedClientHelloConfigList, _ = base64.StdEncoding.DecodeString(o.ECH)
	}
	return tc, nil
}

// RequireECH reports whether connections must use ECH.
func (o Options) RequireECH() bool {
	return o.ECH != "" || o.ECHPublicName != ""
}

// Resolver returns the DNS resolver to use.
func (o Options) Resolver() *ech.Resolver {
	if o.InsecureDNS {
		return ech.InsecureGoResolver()
	}
	return ech.DefaultResolver
}

// ConfigureDialer applies the ECH and resolver options to d.
func ConfigureDialer[T any](o Options, d *ech.Dialer[T]) {
	d.RequireECH = o.RequireECH()
	d.PublicName = o.ECHPublicName
	d.Resolver = o.Resolver()
}

// HTTPClient returns an http.Client that uses these options for every
// connection. It refuses to follow redirects to a different scheme or host,
// so that credentials and request bodies are never sent to another origin.
func (o Options) HTTPClient() (*http.Client, error) {
	tc, err := o.TLSConfig()
	if err != nil {
		return nil, err
	}
	transport := ech.NewTransport()
	transport.Resolver = o.Resolver()
	ConfigureDialer(o, transport.Dialer)
	transport.TLSConfig = tc

	return &http.Client{
		Transport:     transport,
		CheckRedirect: sameOriginRedirects,
	}, nil
}

// ErrECHWithProxy is returned when ECH is required with an HTTP proxy.
var ErrECHWithProxy = errors.New("ECH can't be used through an HTTP proxy")

// ProxyHTTPClient is like HTTPClient, but it connects through the HTTP proxy
// that proxy returns, e.g. http.ProxyFromEnvironment. It doesn't support ECH.
func (o Options) ProxyHTTPClient(proxy func(*http.Request) (*url.URL, error)) (*http.Client, error) {
	if o.RequireECH() {
		return nil, ErrECHWithProxy
	}
	tc, err := o.TLSConfig()
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:             proxy,
			TLSClientConfig:   tc,
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: sameOriginRedirects,
	}, nil
}

func sameOriginRedirects(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	orig := via[0].URL
	if req.URL.Scheme != orig.Scheme || !strings.EqualFold(req.URL.Host, orig.Host) {
		return fmt.Errorf("refusing cross-origin redirect from %s://%s to %s://%s", orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}
