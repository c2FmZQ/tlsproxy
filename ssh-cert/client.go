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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/c2FmZQ/ech"
	"rsc.io/qr"
)

const (
	deviceGrantType      = "urn:ietf:params:oauth:grant-type:device_code"
	maxKeysPerRequest    = 10
	maxResponseSize      = 1 << 20
	defaultAuthTimeout   = 10 * time.Minute
	defaultPollInterval  = 5 * time.Second
	maxPollNetworkErrors = 3
)

// newHTTPClient builds an *http.Client configured with ECH and optional mTLS
// settings matching tlsclient.
func newHTTPClient(cfg *Config) (*http.Client, error) {
	tc := &tls.Config{}
	if cfg.TLSKey != "" && cfg.TLSCert != "" {
		c, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("load TLS client key pair: %w", err)
		}
		tc.Certificates = []tls.Certificate{c}
	}
	if cfg.ECH != "" {
		configList, err := base64.StdEncoding.DecodeString(cfg.ECH)
		if err != nil {
			return nil, fmt.Errorf("decode ECH config list: %w", err)
		}
		tc.EncryptedClientHelloConfigList = configList
	}

	transport := ech.NewTransport()
	if cfg.InsecureDNS {
		transport.Resolver = ech.InsecureGoResolver()
	}
	transport.Dialer.RequireECH = cfg.ECH != "" || cfg.ECHPublicName != ""
	transport.Dialer.PublicName = cfg.ECHPublicName
	transport.TLSConfig = tc

	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			// Never forward credentials or POST bodies across hosts/schemes.
			orig := via[0].URL
			if req.URL.Scheme != orig.Scheme || !strings.EqualFold(req.URL.Host, orig.Host) {
				return fmt.Errorf("refusing cross-origin redirect from %s://%s to %s://%s", orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
			}
			return nil
		},
	}, nil
}

type deviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

func (r *deviceAuthResponse) verifyURL() (string, error) {
	u := r.VerificationURIComplete
	if u == "" {
		u = r.VerificationURI
	}
	if u == "" {
		return "", errors.New("server response missing verification_uri")
	}
	if strings.HasPrefix(u, "-") {
		return "", fmt.Errorf("invalid verification URL: %q", u)
	}
	for _, ch := range u {
		if ch < 0x20 || ch == 0x7f {
			return "", fmt.Errorf("invalid verification URL: %q", u)
		}
	}
	if err := validateHTTPURL(u); err != nil {
		return "", err
	}
	return u, nil
}

// requestDeviceAuth starts an RFC 8628 device authorization flow.
func requestDeviceAuth(ctx context.Context, client *http.Client, endpoint, clientID string, scopes []string) (*deviceAuthResponse, error) {
	form := url.Values{
		"client_id": {clientID},
	}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseSize {
		return nil, errors.New("device authorization response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device authorization failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out deviceAuthResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode device authorization response: %w", err)
	}
	if out.DeviceCode == "" {
		return nil, errors.New("device authorization response missing device_code")
	}
	return &out, nil
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// pollDeviceToken polls the RFC 8628 token endpoint until an access token is
// returned, authorization is denied/expired, or ctx is cancelled.
func pollDeviceToken(ctx context.Context, client *http.Client, tokenEndpoint, clientID string, auth *deviceAuthResponse) (string, error) {
	interval := time.Duration(auth.Interval) * time.Second
	if interval <= 0 {
		interval = defaultPollInterval
	}
	timeout := defaultAuthTimeout
	if auth.ExpiresIn > 0 {
		timeout = time.Duration(auth.ExpiresIn) * time.Second
	}
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(ctx, timeout)
	defer cancel()

	formBody := url.Values{
		"grant_type":  {deviceGrantType},
		"device_code": {auth.DeviceCode},
		"client_id":   {clientID},
	}.Encode()

	// Poll immediately first so long-polling servers (like tlsproxy) can
	// return as soon as the user approves. Retry a few consecutive
	// transient network errors so a dropped connection does not abort
	// an in-progress authorization.
	consecutiveErrors := 0
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(formBody))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			consecutiveErrors++
			if consecutiveErrors >= maxPollNetworkErrors {
				return "", err
			}
			if err := sleepWithContext(ctx, interval); err != nil {
				return "", err
			}
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
		resp.Body.Close()
		if readErr != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			consecutiveErrors++
			if consecutiveErrors >= maxPollNetworkErrors {
				return "", readErr
			}
			if err := sleepWithContext(ctx, interval); err != nil {
				return "", err
			}
			continue
		}
		consecutiveErrors = 0
		if len(body) > maxResponseSize {
			return "", errors.New("token response too large")
		}

		var tok tokenResponse
		if err := json.Unmarshal(body, &tok); err != nil {
			return "", fmt.Errorf("token endpoint (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		if resp.StatusCode == http.StatusOK && tok.AccessToken != "" {
			return tok.AccessToken, nil
		}

		switch tok.Error {
		case "authorization_pending":
			// Wait interval below.
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied":
			return "", errors.New("authorization denied")
		case "expired_token":
			return "", errors.New("device code expired")
		default:
			if tok.Error != "" {
				if tok.ErrorDescription != "" {
					return "", fmt.Errorf("token error: %s: %s", tok.Error, tok.ErrorDescription)
				}
				return "", fmt.Errorf("token error: %s", tok.Error)
			}
			return "", fmt.Errorf("token endpoint returned HTTP %d without access_token", resp.StatusCode)
		}

		if err := sleepWithContext(ctx, interval); err != nil {
			return "", err
		}
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	select {
	case <-ctx.Done():
		timer.Stop()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// fetchCertificateBatch requests signed SSH certificates from certEndpoint for
// a single batch of up to maxKeysPerRequest keys.
func fetchCertificateBatch(ctx context.Context, client *http.Client, certEndpoint, token string, batch []*keyEntry, ttl time.Duration) ([]issuedCert, error) {
	var (
		bodyReader  io.Reader
		contentType string
	)
	if ttl > 0 {
		form := url.Values{}
		for _, e := range batch {
			form.Add("key", e.pubLine)
		}
		ttlSec := max(int64(ttl/time.Second), 1)
		form.Set("ttl", strconv.FormatInt(ttlSec, 10))
		bodyReader = strings.NewReader(form.Encode())
		contentType = "application/x-www-form-urlencoded"
	} else {
		var sb strings.Builder
		for _, e := range batch {
			sb.WriteString(e.pubLine)
			sb.WriteByte('\n')
		}
		bodyReader = strings.NewReader(sb.String())
		contentType = "text/plain"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, certEndpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s: %w", certEndpoint, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if len(body) > maxResponseSize {
		return nil, errors.New("certificate response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s (HTTP %d): %s", certEndpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return parseCertificates(body, batch)
}

// writeQRCode renders text as a compact half-block Unicode QR code with
// explicit black-on-white ANSI colors so it scans reliably on both light and
// dark terminal backgrounds.
func writeQRCode(w io.Writer, text string) error {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return err
	}
	const (
		quiet = 2
		fgBg  = "\x1b[30;107m" // black foreground on bright white background
		reset = "\x1b[0m"
	)
	var sb strings.Builder
	for y := -quiet; y < code.Size+quiet; y += 2 {
		sb.WriteString(fgBg)
		for x := -quiet; x < code.Size+quiet; x++ {
			top := code.Black(x, y)
			bottom := false
			if y+1 < code.Size+quiet {
				bottom = code.Black(x, y+1)
			}
			switch {
			case top && bottom:
				sb.WriteRune('█')
			case top && !bottom:
				sb.WriteRune('▀')
			case !top && bottom:
				sb.WriteRune('▄')
			default:
				sb.WriteRune(' ')
			}
		}
		sb.WriteString(reset)
		sb.WriteByte('\n')
	}
	_, err = io.WriteString(w, sb.String())
	return err
}
