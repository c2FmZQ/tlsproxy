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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"
)

// VerifyOCSP checks that the server stapled a valid OCSP response with a
// good status for its certificate. It can be used as a
// tls.Config.VerifyConnection function.
func VerifyOCSP(cs tls.ConnectionState) error {
	return verifyOCSP(cs, time.Now())
}

func verifyOCSP(cs tls.ConnectionState, now time.Time) error {
	if len(cs.OCSPResponse) == 0 {
		return errors.New("no ocsp response")
	}
	// Use the verified chain, not the certs sent by the server.
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return errors.New("no verified chain")
	}
	chain := cs.VerifiedChains[0]
	cert, issuer := chain[0], chain[0]
	if len(chain) > 1 {
		issuer = chain[1]
	}
	resp, err := ocsp.ParseResponseForCert(cs.OCSPResponse, cert, issuer)
	if err != nil {
		return err
	}
	// The response must be signed by the issuer or by a
	// delegated responder (RFC 6960 section 4.2.2.2).
	if rc := resp.Certificate; rc != nil && !rc.Equal(issuer) {
		if err := rc.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("ocsp responder certificate signature: %w", err)
		}
		if !slices.Contains(rc.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
			return errors.New("ocsp responder is not authorized")
		}
		if now.Before(rc.NotBefore) || now.After(rc.NotAfter) {
			return errors.New("ocsp responder certificate is expired or not yet valid")
		}
	}
	if !resp.NextUpdate.IsZero() {
		if now.After(resp.NextUpdate) {
			return errors.New("ocsp response is expired")
		}
	} else if now.Sub(resp.ThisUpdate) > 24*time.Hour {
		return errors.New("ocsp response without NextUpdate is too old")
	}
	if resp.ThisUpdate.After(now.Add(5 * time.Minute)) {
		return errors.New("ocsp response is not yet valid")
	}
	if resp.Status != ocsp.Good {
		return errors.New("ocsp response status is not good")
	}
	return nil
}
