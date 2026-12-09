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
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultRefreshMargin = time.Minute
	defaultScope         = "ssh"
	maxDiscoverySize     = 1 << 20
)

// Config holds the saved configuration for ssh-cert.
type Config struct {
	// BaseURL is the base URL of the tlsproxy service (e.g. "https://ssh.example.com").
	BaseURL string `yaml:"baseUrl"`
	// CertEndpoint is the SSH CA certificate endpoint URL. Defaults to BaseURL + "/cert".
	CertEndpoint string `yaml:"certEndpoint,omitempty"`
	// DeviceAuthEndpoint is the OAuth2 device authorization endpoint URL.
	DeviceAuthEndpoint string `yaml:"deviceAuthEndpoint"`
	// TokenEndpoint is the OAuth2 token endpoint URL.
	TokenEndpoint string `yaml:"tokenEndpoint"`
	// ClientID is the OAuth2 client ID for device authorization.
	ClientID string `yaml:"clientId"`
	// Scopes is the list of OAuth2 scopes to request. Defaults to ["ssh"].
	Scopes []string `yaml:"scopes,omitempty"`
	// Keys is the list of SSH public key files (*.pub).
	Keys []string `yaml:"keys"`
	// TTL is the requested certificate lifetime. When zero, the server default is used.
	TTL time.Duration `yaml:"ttl,omitempty"`
	// RefreshMargin is how early before expiration a certificate should be refreshed.
	// Defaults to 1m.
	RefreshMargin time.Duration `yaml:"refreshMargin,omitempty"`

	// QR controls whether a QR code is shown for the verification URL. Defaults to true.
	QR *bool `yaml:"qr,omitempty"`
	// Browser is an optional command to open the verification URL.
	// When nil (omitted), $BROWSER is used. Set to "" or "none" to disable
	// opening a browser even when $BROWSER is set.
	Browser *string `yaml:"browser,omitempty"`

	// TLSKey is the path to the TLS client private key file for mTLS.
	TLSKey string `yaml:"tlsKey,omitempty"`
	// TLSCert is the path to the TLS client certificate file for mTLS.
	TLSCert string `yaml:"tlsCert,omitempty"`
	// ECH is a base64-encoded ECH ConfigList.
	ECH string `yaml:"ech,omitempty"`
	// ECHPublicName is the ECH Public Name used to retrieve the ECH ConfigList.
	ECHPublicName string `yaml:"echPublicName,omitempty"`
	// InsecureDNS uses the default Go DNS resolver instead of DNS-over-HTTPS.
	InsecureDNS bool `yaml:"insecureDns,omitempty"`
}

func (c *Config) certEndpoint() string {
	if c.CertEndpoint != "" {
		return c.CertEndpoint
	}
	return strings.TrimRight(c.BaseURL, "/") + "/cert"
}

func (c *Config) scopes() []string {
	if len(c.Scopes) == 0 {
		return []string{defaultScope}
	}
	return c.Scopes
}

func (c *Config) refreshMargin() time.Duration {
	if c.RefreshMargin <= 0 {
		return defaultRefreshMargin
	}
	return c.RefreshMargin
}

func (c *Config) showQR() bool {
	if c.QR == nil {
		return true
	}
	return *c.QR
}

func boolPtr(v bool) *bool {
	return &v
}

func stringPtr(v string) *string {
	return &v
}

func (c *Config) browserValue() string {
	if c.Browser == nil {
		return ""
	}
	return *c.Browser
}

// defaultConfigPath returns the default configuration file path inside
// os.UserConfigDir().
func defaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("user config dir: %w", err)
	}
	return filepath.Join(dir, "ssh-cert", "config.yaml"), nil
}

// loadConfig reads and parses a YAML configuration file, rejecting unknown
// fields and expanding any leading "~" in configured file paths.
func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	for i, k := range cfg.Keys {
		p, err := expandPath(k)
		if err != nil {
			return nil, fmt.Errorf("expand key path %q: %w", k, err)
		}
		cfg.Keys[i] = p
	}
	if cfg.TLSKey != "" {
		p, err := expandPath(cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("expand tlsKey path %q: %w", cfg.TLSKey, err)
		}
		cfg.TLSKey = p
	}
	if cfg.TLSCert != "" {
		p, err := expandPath(cfg.TLSCert)
		if err != nil {
			return nil, fmt.Errorf("expand tlsCert path %q: %w", cfg.TLSCert, err)
		}
		cfg.TLSCert = p
	}
	return &cfg, nil
}

// saveConfig writes the configuration atomically to path with restrictive
// permissions.
func saveConfig(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return atomicWriteFile(path, data, 0o600)
}

// expandPath expands a leading "~" and converts path to an absolute path.
func expandPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if p == "~" {
			p = home
		} else {
			p = filepath.Join(home, p[2:])
		}
	}
	return filepath.Abs(p)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid URL %q: missing host", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("invalid URL %q: https is required (http is only allowed for localhost)", raw)
	default:
		return fmt.Errorf("invalid URL %q: scheme must be https", raw)
	}
}

func (c *Config) validateTLSSyntax() error {
	if (c.TLSKey == "") != (c.TLSCert == "") {
		return errors.New("both -key and -cert must be specified together for mTLS")
	}
	if c.ECH != "" {
		if _, err := base64.StdEncoding.DecodeString(c.ECH); err != nil {
			return fmt.Errorf("invalid base64 ECH config list: %w", err)
		}
	}
	return nil
}

func (c *Config) validateTLSFiles() error {
	if err := c.validateTLSSyntax(); err != nil {
		return err
	}
	if c.TLSKey != "" {
		if _, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey); err != nil {
			return fmt.Errorf("load TLS client key pair: %w", err)
		}
	}
	return nil
}

func (c *Config) validate() error {
	if c.BaseURL == "" {
		return errors.New("baseUrl must be set")
	}
	if err := validateHTTPURL(c.BaseURL); err != nil {
		return fmt.Errorf("baseUrl: %w", err)
	}
	if err := validateHTTPURL(c.certEndpoint()); err != nil {
		return fmt.Errorf("certEndpoint: %w", err)
	}
	if c.DeviceAuthEndpoint == "" {
		return errors.New("deviceAuthEndpoint must be set (run 'ssh-cert config' to discover it)")
	}
	if err := validateHTTPURL(c.DeviceAuthEndpoint); err != nil {
		return fmt.Errorf("deviceAuthEndpoint: %w", err)
	}
	if c.TokenEndpoint == "" {
		return errors.New("tokenEndpoint must be set (run 'ssh-cert config' to discover it)")
	}
	if err := validateHTTPURL(c.TokenEndpoint); err != nil {
		return fmt.Errorf("tokenEndpoint: %w", err)
	}
	if c.ClientID == "" {
		return errors.New("clientId must be set")
	}
	if len(c.Keys) == 0 {
		return errors.New("at least one SSH public key must be configured")
	}
	if c.TTL < 0 {
		return errors.New("ttl must not be negative")
	}
	if c.RefreshMargin < 0 {
		return errors.New("refreshMargin must not be negative")
	}
	return c.validateTLSSyntax()
}

type openIDConfiguration struct {
	Issuer                      string   `json:"issuer"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	ScopesSupported             []string `json:"scopes_supported"`
}

// discoverOIDC fetches <baseURL>/.well-known/openid-configuration and returns
// the discovered endpoints.
func discoverOIDC(ctx context.Context, client *http.Client, baseURL string) (*openIDConfiguration, error) {
	discoveryURL := strings.TrimRight(baseURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", discoveryURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoverySize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", discoveryURL, err)
	}
	if len(body) > maxDiscoverySize {
		return nil, fmt.Errorf("%s: response too large", discoveryURL)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d: %s", discoveryURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var doc openIDConfiguration
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode %s: %w", discoveryURL, err)
	}
	if doc.DeviceAuthorizationEndpoint == "" {
		return nil, fmt.Errorf("%s: missing device_authorization_endpoint", discoveryURL)
	}
	if err := validateHTTPURL(doc.DeviceAuthorizationEndpoint); err != nil {
		return nil, fmt.Errorf("%s: device_authorization_endpoint: %w", discoveryURL, err)
	}
	if doc.TokenEndpoint == "" {
		return nil, fmt.Errorf("%s: missing token_endpoint", discoveryURL)
	}
	if err := validateHTTPURL(doc.TokenEndpoint); err != nil {
		return nil, fmt.Errorf("%s: token_endpoint: %w", discoveryURL, err)
	}
	return &doc, nil
}
