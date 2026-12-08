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

package ocspcache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/c2FmZQ/storage"
	"github.com/hashicorp/go-retryablehttp"
	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/crypto/ocsp"
)

const (
	ocspCacheSize     = 200
	ocspFile          = "ocsp-cache"
	ocspMaxSkew       = 5 * time.Minute
	ocspDefaultMaxAge = 24 * time.Hour
)

var (
	errOCSPRevoked  = errors.New("revoked cert")
	errOCSPUnknown  = errors.New("unknown cert")
	errOCSPProtocol = errors.New("protocol error")
	errOCSPInternal = errors.New("internal error")
)

type logger interface {
	Errorf(f string, args ...any)
	Fatalf(f string, args ...any)
}

func New(store *storage.Storage, logger logger) *OCSPCache {
	var empty []ocspCacheItem
	store.CreateEmptyFile(ocspFile, &empty)
	c, err := lru.New2Q[string, *ocsp.Response](ocspCacheSize)
	if err != nil {
		logger.Fatalf("newOCSPCache: %v", err)
	}
	cache := &OCSPCache{
		store:  store,
		cache:  c,
		client: retryablehttp.NewClient(),
		logger: logger,
	}
	cache.client.Logger = nil
	cache.load()
	return cache
}

type OCSPCache struct {
	store  *storage.Storage
	cache  *lru.TwoQueueCache[string, *ocsp.Response]
	client *retryablehttp.Client
	logger logger
}

type ocspCacheItem struct {
	Key   string
	Value []byte
}

func (c *OCSPCache) load() {
	var items []ocspCacheItem
	if err := c.store.ReadDataFile(ocspFile, &items); err != nil {
		c.logger.Errorf("ERR OCSP ReadDataFile: %v", err)
		return
	}
	now := time.Now()
	for _, item := range items {
		if resp, err := ocsp.ParseResponse(item.Value, nil); err == nil && now.Before(resp.NextUpdate) {
			c.cache.Add(item.Key, resp)
		}
	}
}

func (c *OCSPCache) FlushLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
			if err := c.flush(); err != nil {
				c.logger.Errorf("ERR OCSP flush: %v", err)
			}
		}
	}
}

func (c *OCSPCache) flush() error {
	var items []ocspCacheItem
	now := time.Now()
	for _, k := range c.cache.Keys() {
		if v, ok := c.cache.Peek(k); ok {
			if now.After(v.NextUpdate) {
				continue
			}
			items = append(items, ocspCacheItem{
				Key:   k,
				Value: v.Raw,
			})
		}
	}
	return c.store.SaveDataFile(ocspFile, &items)
}

func (c *OCSPCache) VerifyChains(ctx context.Context, chains [][]*x509.Certificate, stapled []byte) error {
	if stapled != nil && len(chains) > 0 && len(chains[0]) > 1 {
		cert, issuer := chains[0][0], chains[0][1]
		if resp, err := parseResponse(stapled, cert, issuer); err == nil && !resp.NextUpdate.IsZero() && resp.Status == ocsp.Good {
			hash := certHash(cert.Raw)
			cached, ok := c.cache.Get(hash)
			if ok && cached.Status == ocsp.Revoked {
				// Someone is playing tricks on us.
				return errOCSPRevoked
			}
			// Only replace the cached response with a newer one.
			if !ok || resp.ThisUpdate.After(cached.ThisUpdate) {
				c.cache.Add(hash, resp)
			}
		}
	}
	var lastError error
nextChain:
	for _, chain := range chains {
		for i, cert := range chain {
			if len(cert.OCSPServer) == 0 {
				continue
			}
			issuer := cert
			if i+1 < len(chain) {
				issuer = chain[i+1]
			}
			resp, err := c.Response(ctx, cert, issuer, 0)
			if err != nil {
				lastError = err
				continue nextChain
			}
			switch resp.Status {
			case ocsp.Revoked:
				c.logger.Errorf("BAD OCSP: %q is revoked", cert.Subject.String())
				lastError = errOCSPRevoked
				continue nextChain
			case ocsp.Unknown:
				c.logger.Errorf("BAD OCSP: %q is unknown", cert.Subject.String())
				lastError = errOCSPUnknown
				continue nextChain
			case ocsp.Good:
				c.logger.Errorf("INF OCSP: %q is GOOD", cert.Subject.String())
				lastError = nil
			default:
				c.logger.Errorf("BAD OCSP: %q has unexpected status %v", cert.Subject.String(), resp.Status)
				lastError = errOCSPProtocol
				continue nextChain
			}
		}
		// Every cert in the chain is good.
		break
	}
	return lastError
}

func certHash(b []byte) string {
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:])
}

func (c *OCSPCache) Response(ctx context.Context, cert, issuer *x509.Certificate, margin time.Duration) (*ocsp.Response, error) {
	if len(cert.OCSPServer) == 0 {
		return nil, nil
	}
	hash := certHash(cert.Raw)
	now := time.Now()
	cached, ok := c.cache.Get(hash)
	if ok && now.Add(margin).Before(cached.NextUpdate) {
		return cached, nil
	}
	resp, err := c.fetchOCSP(ctx, cert, issuer)
	if err == nil && resp.Status != ocsp.Unknown {
		c.cache.Add(hash, resp)
	}
	if (err != nil || resp.Status == ocsp.Unknown) && ok && now.Before(cached.NextUpdate) {
		return cached, nil
	}
	return resp, err
}

func (c *OCSPCache) fetchOCSP(ctx context.Context, cert, issuer *x509.Certificate) (*ocsp.Response, error) {
	ocspReq, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		c.logger.Errorf("ERR ocsp.CreateRequest: %v", err)
		return nil, errOCSPInternal
	}
	var ocspResp *ocsp.Response
	for _, server := range cert.OCSPServer {
		ocspResp, err = c.fetchOneOCSP(ctx, cert, issuer, ocspReq, server)
		if err != nil || ocspResp.Status == ocsp.Unknown {
			continue
		}
		if err == nil {
			break
		}
	}
	return ocspResp, err
}

func (c *OCSPCache) fetchOneOCSP(ctx context.Context, cert, issuer *x509.Certificate, ocspReq []byte, server string) (*ocsp.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	httpReq, err := retryablehttp.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(ocspReq))
	if err != nil {
		c.logger.Errorf("ERR http.NewRequest: %v", err)
		return nil, errOCSPInternal
	}
	httpReq.Header.Set("content-type", "application/ocsp-request")
	httpReq.Header.Set("accept", "application/ocsp-response")
	httpReq.Header.Set("user-agent", "tlsproxy")

	httpResp, err := c.client.Do(httpReq)
	if err != nil {
		c.logger.Errorf("ERR %s: %v", server, err)
		return nil, errOCSPProtocol
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		c.logger.Errorf("ERR OCSP response for %s from %s: status %d", cert.Subject, server, httpResp.StatusCode)
		return nil, errOCSPProtocol
	}
	body, err := io.ReadAll(&io.LimitedReader{R: httpResp.Body, N: 32768})
	if err != nil {
		c.logger.Errorf("ERR body: %v", err)
		return nil, errOCSPProtocol
	}
	ocspResp, err := parseResponse(body, cert, issuer)
	if err != nil {
		c.logger.Errorf("ERR OCSP response for %s from %s: %v", cert.Subject, server, err)
		return nil, errOCSPProtocol
	}
	return ocspResp, nil
}

// parseResponse parses an OCSP response for cert, and verifies that it is
// signed by issuer, or by a delegated responder that is authorized to sign
// OCSP responses on behalf of issuer, and that it is current.
func parseResponse(raw []byte, cert, issuer *x509.Certificate) (*ocsp.Response, error) {
	resp, err := ocsp.ParseResponseForCert(raw, cert, issuer)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	// ParseResponseForCert verifies that the responder certificate is
	// signed by issuer, but not that it is authorized to sign OCSP
	// responses (RFC 6960 section 4.2.2.2) or within its validity window.
	if rc := resp.Certificate; rc != nil && !rc.Equal(issuer) {
		if err := rc.CheckSignatureFrom(issuer); err != nil {
			return nil, fmt.Errorf("responder certificate signature: %w", err)
		}
		if !slices.Contains(rc.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
			return nil, errors.New("responder certificate is not authorized to sign OCSP responses")
		}
		if now.Before(rc.NotBefore) || now.After(rc.NotAfter) {
			return nil, errors.New("responder certificate is expired or not yet valid")
		}
	}
	if resp.ThisUpdate.After(now.Add(ocspMaxSkew)) {
		return nil, fmt.Errorf("response is not yet valid: %v", resp.ThisUpdate)
	}
	if !resp.NextUpdate.IsZero() {
		if !now.Before(resp.NextUpdate) {
			return nil, fmt.Errorf("response is expired: %v", resp.NextUpdate)
		}
	} else if now.Sub(resp.ThisUpdate) > ocspDefaultMaxAge {
		return nil, fmt.Errorf("response without NextUpdate is too old: %v", resp.ThisUpdate)
	} else {
		// Without NextUpdate, the response is considered valid for
		// ocspDefaultMaxAge after ThisUpdate so that it can be cached.
		resp.NextUpdate = resp.ThisUpdate.Add(ocspDefaultMaxAge)
	}
	return resp, nil
}
