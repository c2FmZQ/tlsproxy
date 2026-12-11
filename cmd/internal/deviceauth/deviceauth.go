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

// Package deviceauth implements the client side of the OAuth 2.0 Device
// Authorization Grant (RFC 8628), as used by the CLI tools to get an access
// token from a tlsproxy local OIDC server.
package deviceauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	grantType = "urn:ietf:params:oauth:grant-type:device_code"
	// MaxResponseSize is the largest response body that is read from the
	// server.
	MaxResponseSize      = 1 << 20
	defaultAuthTimeout   = 10 * time.Minute
	defaultPollInterval  = 5 * time.Second
	maxPollNetworkErrors = 3
)

// OpenIDConfiguration is the part of the OIDC discovery document that the
// device flow uses.
type OpenIDConfiguration struct {
	Issuer                      string   `json:"issuer"`
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	ScopesSupported             []string `json:"scopes_supported"`
}

// Discover fetches <baseURL>/.well-known/openid-configuration and returns the
// discovered endpoints.
func Discover(ctx context.Context, client *http.Client, baseURL string) (*OpenIDConfiguration, error) {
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

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", discoveryURL, err)
	}
	if len(body) > MaxResponseSize {
		return nil, fmt.Errorf("%s: response too large", discoveryURL)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d: %s", discoveryURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var doc OpenIDConfiguration
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode %s: %w", discoveryURL, err)
	}
	if doc.DeviceAuthorizationEndpoint == "" {
		return nil, fmt.Errorf("%s: missing device_authorization_endpoint", discoveryURL)
	}
	if err := ValidateURL(doc.DeviceAuthorizationEndpoint); err != nil {
		return nil, fmt.Errorf("%s: device_authorization_endpoint: %w", discoveryURL, err)
	}
	if doc.TokenEndpoint == "" {
		return nil, fmt.Errorf("%s: missing token_endpoint", discoveryURL)
	}
	if err := ValidateURL(doc.TokenEndpoint); err != nil {
		return nil, fmt.Errorf("%s: token_endpoint: %w", discoveryURL, err)
	}
	return &doc, nil
}

// ValidateURL checks that raw is an https URL, or an http URL on a loopback
// address.
func ValidateURL(raw string) error {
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

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Response is the device authorization response.
type Response struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// VerifyURL returns the URL that the user should open to authorize the
// request. It rejects URLs that aren't safe to display or pass to a browser
// command.
func (r *Response) VerifyURL() (string, error) {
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
	if err := ValidateURL(u); err != nil {
		return "", err
	}
	return u, nil
}

// Request starts a device authorization flow.
func Request(ctx context.Context, client *http.Client, endpoint, clientID string, scopes []string) (*Response, error) {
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

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxResponseSize {
		return nil, errors.New("device authorization response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device authorization failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out Response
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

// PollToken polls the token endpoint until an access token is returned,
// authorization is denied or expires, or ctx is cancelled.
func PollToken(ctx context.Context, client *http.Client, tokenEndpoint, clientID string, auth *Response) (string, error) {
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
		"grant_type":  {grantType},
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
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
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
		if len(body) > MaxResponseSize {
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
