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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxKeysPerRequest = 10
	maxResponseSize   = 1 << 20
)

// newHTTPClient returns an http.Client that uses the config's TLS settings.
func newHTTPClient(cfg *Config) (*http.Client, error) {
	return cfg.tlsOptions().HTTPClient()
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
