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

package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/storage/crypto"
	"github.com/c2FmZQ/tpm"
	"github.com/google/go-tpm-tools/simulator"
	"golang.org/x/crypto/ocsp"
)

func newPKIWithKeyType(t *testing.T, store *storage.Storage, keyType string) *PKIManager {
	t.Helper()
	m, err := New(Options{
		Name:                  "pki-test",
		KeyType:               keyType,
		Endpoint:              "https://pki.example.com",
		IssuingCertificateURL: []string{"https://pki.example.com/ca.pem"},
		CRLDistributionPoints: []string{"https://pki.example.com/crl.pem"},
		OCSPServer:            []string{"https://pki.example.com/ocsp"},
		Store:                 store,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return m
}

func issueTestCert(t *testing.T, m *PKIManager) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "leaf"},
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	cr, err := m.ValidateCertificateRequest(csr)
	if err != nil {
		t.Fatalf("ValidateCertificateRequest: %v", err)
	}
	raw, err := m.IssueCertificate(cr)
	if err != nil {
		t.Fatalf("IssueCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func ocspStatus(t *testing.T, m *PKIManager, cert, issuer *x509.Certificate) int {
	t.Helper()
	reqRaw, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		t.Fatalf("ocsp.CreateRequest: %v", err)
	}
	req, err := ocsp.ParseRequest(reqRaw)
	if err != nil {
		t.Fatalf("ocsp.ParseRequest: %v", err)
	}
	respRaw, err := m.OCSPResponse(req)
	if err != nil {
		t.Fatalf("OCSPResponse: %v", err)
	}
	resp, err := ocsp.ParseResponseForCert(respRaw, cert, issuer)
	if err != nil {
		t.Fatalf("ocsp.ParseResponseForCert: %v", err)
	}
	return resp.Status
}

func fetchCRL(t *testing.T, m *PKIManager, target string) *x509.RevocationList {
	t.Helper()
	w := httptest.NewRecorder()
	m.ServeCRL(w, httptest.NewRequest(http.MethodGet, target, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("ServeCRL(%s) = %d", target, w.Code)
	}
	rl, err := x509.ParseRevocationList(w.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}
	return rl
}

func crlHasSerial(rl *x509.RevocationList, cert *x509.Certificate) bool {
	return slices.ContainsFunc(rl.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
		return e.SerialNumber.Cmp(cert.SerialNumber) == 0
	})
}

func TestDefaultKeyType(t *testing.T) {
	m := newPKI(t, nil)
	ca, err := m.CACert()
	if err != nil {
		t.Fatalf("CACert: %v", err)
	}
	if got, want := keyTypeOf(ca.PublicKey), "ecdsa-p384"; got != want {
		t.Errorf("key type = %q, want %q", got, want)
	}
}

func TestDefaultKeyTypeTPM(t *testing.T) {
	rwc, err := simulator.Get()
	if err != nil {
		t.Fatalf("simulator.Get: %v", err)
	}
	tpmSim, err := tpm.New(tpm.WithTPM(rwc))
	if err != nil {
		t.Fatalf("tpm.New: %v", err)
	}
	defer tpmSim.Close()

	// Not all TPMs support P-384, so the default is P-256 with a TPM.
	m := newPKI(t, tpmSim)
	ca, err := m.CACert()
	if err != nil {
		t.Fatalf("CACert: %v", err)
	}
	if got, want := keyTypeOf(ca.PublicKey), "ecdsa-p256"; got != want {
		t.Errorf("key type = %q, want %q", got, want)
	}
}

func TestKeyTypeChange(t *testing.T) {
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(t.TempDir(), mk)

	// A CA that was created with a P-256 key.
	m1 := newPKIWithKeyType(t, store, "ecdsa-p256")
	ca1, err := m1.CACert()
	if err != nil {
		t.Fatalf("CACert: %v", err)
	}
	if got, want := keyTypeOf(ca1.PublicKey), "ecdsa-p256"; got != want {
		t.Fatalf("key type = %q, want %q", got, want)
	}
	leaf1 := issueTestCert(t, m1)
	if err := leaf1.CheckSignatureFrom(ca1); err != nil {
		t.Fatalf("leaf1.CheckSignatureFrom(ca1): %v", err)
	}
	if want := []string{"https://pki.example.com/crl.pem"}; !slices.Equal(leaf1.CRLDistributionPoints, want) {
		t.Errorf("leaf1.CRLDistributionPoints = %v, want %v", leaf1.CRLDistributionPoints, want)
	}

	// Without a key type, the existing key is used, even though the
	// default for new CAs is ecdsa-p384.
	m2 := newPKIWithKeyType(t, store, "")
	if ca, err := m2.CACert(); err != nil || !ca.Equal(ca1) {
		t.Fatalf("CACert = %v, %v, want ca1", ca, err)
	}
	if cas, err := m2.CACerts(); err != nil || len(cas) != 1 {
		t.Fatalf("CACerts = %d, %v, want 1", len(cas), err)
	}

	// The key type changes to P-384.
	m3 := newPKIWithKeyType(t, store, "ecdsa-p384")
	ca3, err := m3.CACert()
	if err != nil {
		t.Fatalf("CACert: %v", err)
	}
	if got, want := keyTypeOf(ca3.PublicKey), "ecdsa-p384"; got != want {
		t.Fatalf("key type = %q, want %q", got, want)
	}
	cas, err := m3.CACerts()
	if err != nil {
		t.Fatalf("CACerts: %v", err)
	}
	if len(cas) != 2 || !cas[0].Equal(ca1) || !cas[1].Equal(ca3) {
		t.Fatalf("CACerts = %v, want [ca1 ca3]", cas)
	}
	// The first key stays first.
	m3.mu.Lock()
	if len(m3.db.Keys) != 2 || !bytes.Equal(m3.db.Keys[0].CACert.Raw, ca1.Raw) || !bytes.Equal(m3.db.Keys[1].CACert.Raw, ca3.Raw) {
		t.Errorf("unexpected stored data: len(Keys) = %d", len(m3.db.Keys))
	}
	m3.mu.Unlock()

	leaf3 := issueTestCert(t, m3)
	if err := leaf3.CheckSignatureFrom(ca3); err != nil {
		t.Fatalf("leaf3.CheckSignatureFrom(ca3): %v", err)
	}
	if want := []string{"https://pki.example.com/crl.pem?keyType=ecdsa-p384"}; !slices.Equal(leaf3.CRLDistributionPoints, want) {
		t.Errorf("leaf3.CRLDistributionPoints = %v, want %v", leaf3.CRLDistributionPoints, want)
	}
	if want := []string{"https://pki.example.com/ca.pem?keyType=ecdsa-p384"}; !slices.Equal(leaf3.IssuingCertificateURL, want) {
		t.Errorf("leaf3.IssuingCertificateURL = %v, want %v", leaf3.IssuingCertificateURL, want)
	}

	// Both certificates are valid with a pool of all the CA certs.
	roots := x509.NewCertPool()
	for _, c := range cas {
		roots.AddCert(c)
	}
	for _, leaf := range []*x509.Certificate{leaf1, leaf3} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			t.Errorf("Verify(%s): %v", leaf.SerialNumber, err)
		}
	}
	ids, err := m3.KeyIDs()
	if err != nil {
		t.Fatalf("KeyIDs: %v", err)
	}
	if len(ids) != 2 {
		t.Errorf("KeyIDs = %v, want 2 ids", ids)
	}

	// The CSR of a CA key is rejected.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, mustParseKey(t, m3, 0))
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	if _, err := m3.ValidateCertificateRequest(csr); err == nil {
		t.Error("ValidateCertificateRequest(first CA key) succeeded, want error")
	}

	// OCSP works for both certificates, with the right delegate.
	if got := ocspStatus(t, m3, leaf1, ca1); got != ocsp.Good {
		t.Errorf("OCSP(leaf1) = %d, want Good", got)
	}
	if got := ocspStatus(t, m3, leaf3, ca3); got != ocsp.Good {
		t.Errorf("OCSP(leaf3) = %d, want Good", got)
	}
	// A certificate issued by the other key is a non-issued certificate.
	if got := ocspStatus(t, m3, leaf3, ca1); got != ocsp.Revoked {
		t.Errorf("OCSP(leaf3, ca1) = %d, want Revoked", got)
	}
	if got := ocspStatus(t, m3, leaf1, ca3); got != ocsp.Revoked {
		t.Errorf("OCSP(leaf1, ca3) = %d, want Revoked", got)
	}

	// Revoke both certificates. Each one is in the CRL of its key.
	if err := m3.RevokeCertificate(leaf1.SerialNumber, RevokeReasonKeyCompromise); err != nil {
		t.Fatalf("RevokeCertificate(leaf1): %v", err)
	}
	if err := m3.RevokeCertificate(leaf3.SerialNumber, RevokeReasonKeyCompromise); err != nil {
		t.Fatalf("RevokeCertificate(leaf3): %v", err)
	}
	if got := ocspStatus(t, m3, leaf1, ca1); got != ocsp.Revoked {
		t.Errorf("OCSP(leaf1) = %d, want Revoked", got)
	}
	if got := ocspStatus(t, m3, leaf3, ca3); got != ocsp.Revoked {
		t.Errorf("OCSP(leaf3) = %d, want Revoked", got)
	}

	crl1 := fetchCRL(t, m3, "https://pki.example.com/crl")
	if err := crl1.CheckSignatureFrom(ca1); err != nil {
		t.Errorf("crl1.CheckSignatureFrom(ca1): %v", err)
	}
	if !crlHasSerial(crl1, leaf1) || crlHasSerial(crl1, leaf3) {
		t.Errorf("crl1 has leaf1 = %v (want true), leaf3 = %v (want false)", crlHasSerial(crl1, leaf1), crlHasSerial(crl1, leaf3))
	}
	crl3 := fetchCRL(t, m3, "https://pki.example.com/crl?keyType=ecdsa-p384")
	if err := crl3.CheckSignatureFrom(ca3); err != nil {
		t.Errorf("crl3.CheckSignatureFrom(ca3): %v", err)
	}
	if crlHasSerial(crl3, leaf1) || !crlHasSerial(crl3, leaf3) {
		t.Errorf("crl3 has leaf1 = %v (want false), leaf3 = %v (want true)", crlHasSerial(crl3, leaf1), crlHasSerial(crl3, leaf3))
	}
	if crl3.Number.Cmp(crl1.Number) <= 0 {
		t.Errorf("crl3.Number = %v, crl1.Number = %v, want increasing", crl3.Number, crl1.Number)
	}

	// Without keyType, the PEM CRL has the CRLs of all the keys, each
	// preceded by its CA cert.
	w := httptest.NewRecorder()
	m3.ServeCRL(w, httptest.NewRequest(http.MethodGet, "https://pki.example.com/crl.pem", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("ServeCRL(crl.pem) = %d", w.Code)
	}
	var blocks []*pem.Block
	for rest := w.Body.Bytes(); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		blocks = append(blocks, b)
	}
	if len(blocks) != 4 {
		t.Fatalf("crl.pem has %d PEM blocks, want 4", len(blocks))
	}
	for i, want := range []struct {
		ca   *x509.Certificate
		leaf *x509.Certificate
	}{{ca1, leaf1}, {ca3, leaf3}} {
		if blocks[2*i].Type != "CERTIFICATE" || !bytes.Equal(blocks[2*i].Bytes, want.ca.Raw) {
			t.Errorf("crl.pem block %d isn't the CA cert", 2*i)
		}
		if blocks[2*i+1].Type != "X509 CRL" {
			t.Fatalf("crl.pem block %d type = %q", 2*i+1, blocks[2*i+1].Type)
		}
		rl, err := x509.ParseRevocationList(blocks[2*i+1].Bytes)
		if err != nil {
			t.Fatalf("ParseRevocationList: %v", err)
		}
		if err := rl.CheckSignatureFrom(want.ca); err != nil {
			t.Errorf("crl.pem CRL %d: CheckSignatureFrom: %v", i, err)
		}
		if !crlHasSerial(rl, want.leaf) {
			t.Errorf("crl.pem CRL %d doesn't have its revoked leaf", i)
		}
	}

	w = httptest.NewRecorder()
	m3.ServeCRL(w, httptest.NewRequest(http.MethodGet, "https://pki.example.com/crl?keyType=rsa-2048", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("ServeCRL(rsa-2048) = %d, want 404", w.Code)
	}

	// The CA cert endpoint returns all the CA certs, or only the one
	// that's requested.
	for _, tc := range []struct {
		target string
		want   []*x509.Certificate
	}{
		{"https://pki.example.com/ca", []*x509.Certificate{ca1, ca3}},
		{"https://pki.example.com/ca?keyType=ecdsa-p384", []*x509.Certificate{ca3}},
		{"https://pki.example.com/ca?keyType=ecdsa-p256", []*x509.Certificate{ca1}},
	} {
		w := httptest.NewRecorder()
		m3.ServeCACert(w, httptest.NewRequest(http.MethodGet, tc.target, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("ServeCACert(%s) = %d", tc.target, w.Code)
		}
		certs, err := x509.ParseCertificates(w.Body.Bytes())
		if err != nil {
			t.Fatalf("ParseCertificates: %v", err)
		}
		var got []*x509.Certificate
		for _, c := range certs {
			if c.IsCA {
				got = append(got, c)
			}
		}
		if !slices.EqualFunc(got, tc.want, func(a, b *x509.Certificate) bool { return a.Equal(b) }) {
			t.Errorf("ServeCACert(%s) returned %d CA certs, want %d", tc.target, len(got), len(tc.want))
		}
	}

	// Switching back to the first key type doesn't create a new key.
	m4 := newPKIWithKeyType(t, store, "ECDSA-P256")
	if ca, err := m4.CACert(); err != nil || !ca.Equal(ca1) {
		t.Fatalf("CACert = %v, %v, want ca1", ca, err)
	}
	if cas, err := m4.CACerts(); err != nil || len(cas) != 2 {
		t.Fatalf("CACerts = %d, %v, want 2", len(cas), err)
	}
}

func mustParseKey(t *testing.T, m *PKIManager, idx int) any {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	commit, err := m.open()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer commit(false, nil)
	key, err := m.parseKeyBytes(m.db.Keys[idx].PrivateKey)
	if err != nil {
		t.Fatalf("parseKeyBytes: %v", err)
	}
	return key
}

func TestMigrateLegacyKey(t *testing.T) {
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(t.TempDir(), mk)

	m1 := newPKIWithKeyType(t, store, "ecdsa-p256")
	ca1, err := m1.CACert()
	if err != nil {
		t.Fatalf("CACert: %v", err)
	}
	leaf := issueTestCert(t, m1)
	if err := m1.RevokeCertificate(leaf.SerialNumber, RevokeReasonKeyCompromise); err != nil {
		t.Fatalf("RevokeCertificate: %v", err)
	}
	fetchCRL(t, m1, "/crl")

	// Rewrite the data in the legacy format, with the key in the deprecated
	// fields.
	var ca *certificateAuthority
	commit, err := store.OpenForUpdate(m1.pkiFile, &ca)
	if err != nil {
		t.Fatalf("OpenForUpdate: %v", err)
	}
	if len(ca.Keys) != 1 {
		t.Fatalf("len(Keys) = %d, want 1", len(ca.Keys))
	}
	k := ca.Keys[0]
	if len(k.DelegateCerts) == 0 || len(k.RevocationLists) == 0 {
		t.Fatalf("missing delegate certs or revocation lists")
	}
	ca.PrivateKey = k.PrivateKey
	ca.CACert = k.CACert
	ca.DelegateKey = k.DelegateKey
	ca.DelegateCerts = k.DelegateCerts
	ca.RevocationLists = k.RevocationLists
	ca.Keys = nil
	if err := commit(true, nil); err != nil {
		t.Fatalf("commit: %v", err)
	}

	m2 := newPKIWithKeyType(t, store, "")
	if ca, err := m2.CACert(); err != nil || !ca.Equal(ca1) {
		t.Fatalf("CACert = %v, %v, want ca1", ca, err)
	}
	if !m2.IsRevoked(leaf.SerialNumber) {
		t.Error("leaf isn't revoked")
	}
	if got := ocspStatus(t, m2, leaf, ca1); got != ocsp.Revoked {
		t.Errorf("OCSP status = %d, want revoked", got)
	}
	if !crlHasSerial(fetchCRL(t, m2, "/crl"), leaf) {
		t.Error("CRL doesn't have the revoked leaf")
	}

	// The key was moved to Keys, and the deprecated fields are empty.
	var got certificateAuthority
	if err := store.ReadDataFile(m2.pkiFile, &got); err != nil {
		t.Fatalf("ReadDataFile: %v", err)
	}
	if len(got.Keys) != 1 || !bytes.Equal(got.Keys[0].CACert.Raw, ca1.Raw) || !bytes.Equal(got.Keys[0].DelegateKey, k.DelegateKey) || len(got.Keys[0].RevocationLists) < len(k.RevocationLists) {
		t.Errorf("unexpected Keys after migration: %d keys", len(got.Keys))
	}
	if got.PrivateKey != nil || got.CACert != nil || got.DelegateKey != nil || got.DelegateCerts != nil || got.RevocationLists != nil {
		t.Error("deprecated fields aren't empty after migration")
	}
}

func TestMLDSAKeyTypes(t *testing.T) {
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(t.TempDir(), mk)

	for _, tc := range []struct {
		keyType string
		params  mldsa.Parameters
	}{
		{"mldsa-44", mldsa.MLDSA44()},
		{"mldsa-65", mldsa.MLDSA65()},
		{"mldsa-87", mldsa.MLDSA87()},
	} {
		t.Run(tc.keyType, func(t *testing.T) {
			m := newPKIWithKeyType(t, store, tc.keyType)
			ca, err := m.CACert()
			if err != nil {
				t.Fatalf("CACert: %v", err)
			}
			if got := keyTypeOf(ca.PublicKey); got != tc.keyType {
				t.Fatalf("keyTypeOf(CA) = %q, want %q", got, tc.keyType)
			}

			leafKey, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatalf("mldsa.GenerateKey: %v", err)
			}
			csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "mldsa-leaf"},
			}, leafKey)
			if err != nil {
				t.Fatalf("CreateCertificateRequest: %v", err)
			}
			cr, err := m.ValidateCertificateRequest(csr)
			if err != nil {
				t.Fatalf("ValidateCertificateRequest: %v", err)
			}
			raw, err := m.IssueCertificate(cr)
			if err != nil {
				t.Fatalf("IssueCertificate: %v", err)
			}
			leaf, err := x509.ParseCertificate(raw)
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			if got := keyTypeOf(leaf.PublicKey); got != tc.keyType {
				t.Errorf("keyTypeOf(leaf) = %q, want %q", got, tc.keyType)
			}
			if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
				t.Errorf("leaf.KeyUsage = %v, want KeyUsageDigitalSignature", leaf.KeyUsage)
			}
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
				t.Errorf("Verify(leaf): %v", err)
			}
			if got := ocspStatus(t, m, leaf, ca); got != ocsp.Good {
				t.Errorf("OCSP(leaf) = %d, want Good", got)
			}
			if err := m.RevokeCertificate(leaf.SerialNumber, RevokeReasonKeyCompromise); err != nil {
				t.Fatalf("RevokeCertificate: %v", err)
			}
			if got := ocspStatus(t, m, leaf, ca); got != ocsp.Revoked {
				t.Errorf("OCSP(leaf) after revoke = %d, want Revoked", got)
			}
			crl := fetchCRL(t, m, "https://pki.example.com/crl?keyType="+tc.keyType)
			if err := crl.CheckSignatureFrom(ca); err != nil {
				t.Errorf("CRL CheckSignatureFrom: %v", err)
			}
			if !crlHasSerial(crl, leaf) {
				t.Errorf("CRL missing revoked leaf")
			}
		})
	}
}

func TestMLDSAKeyTypesTPM(t *testing.T) {
	rwc, err := simulator.Get()
	if err != nil {
		t.Fatalf("simulator.Get: %v", err)
	}
	tpmSim, err := tpm.New(tpm.WithTPM(rwc))
	if err != nil {
		t.Fatalf("tpm.New: %v", err)
	}
	defer tpmSim.Close()

	// ML-DSA keys can't be created with a TPM.
	for _, kt := range []string{"mldsa-44", "mldsa-65", "mldsa-87"} {
		mk, err := crypto.CreateAESMasterKeyForTest()
		if err != nil {
			t.Fatalf("crypto.CreateMasterKey: %v", err)
		}
		_, err = New(Options{
			Name:     "pki-test",
			KeyType:  kt,
			Endpoint: "https://pki.example.com",
			Store:    storage.New(t.TempDir(), mk),
			TPM:      tpmSim,
		})
		if err == nil || !strings.Contains(err.Error(), "unexpected key type") {
			t.Errorf("New(%q) with TPM: err = %v, want unexpected key type", kt, err)
		}
	}
}
