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

// Package pki implements a simple Public Key Infrastructure (PKI) manager that
// can issue and revoke X.509 certificates.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/tpm"
	"golang.org/x/crypto/ocsp"

	"github.com/c2FmZQ/tlsproxy/proxy/internal/pki/keys"
)

const (
	// https://www.rfc-editor.org/rfc/rfc5280.html#section-5.3.1
	RevokeReasonUnspecified          = 0
	RevokeReasonKeyCompromise        = 1
	RevokeReasonCACompromise         = 2
	RevokeReasonAffiliationChanged   = 3
	RevokeReasonSuperseded           = 4
	RevokeReasonCessationOfOperation = 5
	RevokeReasonCertificateHold      = 6
	// value 7 is not used
	RevokeReasonRemoveFromCRL       = 8
	RevokeReasonPriviliegeWithDrawn = 9
	RevokeReasonAACompromise        = 10

	crlRefreshPeriod    = time.Hour
	caCertLifetime      = 10 * 365 * 24 * time.Hour
	caDelegateLifetime  = 10 * 24 * time.Hour
	issuedCertsLifetime = 10 * 365 * 24 * time.Hour
	maxNumCRL           = 128
)

var (
	errAlreadyExists = errors.New("already exists")
	errNotFound      = errors.New("not found")
)

type defaultLogger struct{}

func (defaultLogger) Errorf(format string, args ...any) {
	log.Printf(format, args...)
}

// Options are used to configure the PKI manager.
type Options struct {
	// Name is the names of the PKI manager.
	Name string
	// KeyType is one of ed25519, mldsa-44, mldsa-65, mldsa-87, rsa-2048,
	// rsa-4096, ecdsa-p384, etc. New certificates are signed with a CA key
	// of this type. If the CA doesn't have a key of this type yet, a new
	// key and CA certificate are created. The CA's other keys are kept to
	// manage the certificates that they issued.
	//
	// When empty, the CA's first key is used. If the CA doesn't exist yet,
	// a new ecdsa-p384 key is created, or ecdsa-p256 with a TPM.
	KeyType string
	// Endpoint is the URL that serves the PKI web pages.
	Endpoint string
	// IssuingCertificateURL is a list of URLs that serve the CA certificate.
	IssuingCertificateURL []string
	// CRLDistributionPoints is a list of URLs that server this CA's
	// Certificate Revocation List.
	CRLDistributionPoints []string
	// OCSPServer is a list of URLs that serve the Online Certificate Status
	// Protocol (OCSP) for this CA.
	// https://en.wikipedia.org/wiki/Online_Certificate_Status_Protocol
	OCSPServer []string
	// Admins is the of users who are allowed to perform administrative
	// tasks.
	Admins []string
	// TPM is used for hardware-backed keys.
	TPM *tpm.TPM
	// Store is used to store the PKI manager's data.
	Store *storage.Storage
	// EventRecorder is used to record events.
	EventRecorder interface {
		Record(string)
	}
	Logger interface {
		Errorf(format string, args ...any)
	}
	// AdminMatcher returns true if group contains email.
	AdminMatcher func(acl []string, email string) bool
	// OnRevoke, if set, is called in a new goroutine after a certificate
	// is revoked.
	OnRevoke func()
	// ServerCertificates defines which DNS names users can request in
	// server certificates. When empty, server certificates can't be
	// requested.
	ServerCertificates []ServerCertificatePolicy
}

// ServerCertificatePolicy defines which DNS names can be requested in server
// certificates, and by whom.
type ServerCertificatePolicy struct {
	// DNSNames is a list of DNS name patterns. A pattern is either a
	// DNS name, e.g. foo.example.com, or a wildcard, e.g. *.example.com.
	// A wildcard matches exactly one label, like in TLS certificates.
	DNSNames []string
	// ACL is a list of users and groups who can request these names,
	// using AdminMatcher. When nil, all users can request them.
	ACL *[]string
}

// New returns a new initialized PKI manager. The Certificate Authority's key
// and certificate are created the first time New is called for a given name.
func New(opts Options) (*PKIManager, error) {
	if opts.Logger == nil {
		opts.Logger = defaultLogger{}
	}
	m := &PKIManager{
		opts:    opts,
		pkiFile: "pki-" + url.PathEscape(opts.Name),
	}
	m.opts.Store.CreateEmptyFile(m.pkiFile, &certificateAuthority{})
	if err := m.initCA(); err != nil {
		return nil, err
	}
	return m, nil
}

// PKIManager implements a simple Public Key Infrastructure (PKI) manager that
// can issue and revoke X.509 certificates.
type PKIManager struct {
	opts    Options
	pkiFile string
	// keyType is the type of the CA key that signs new certificates. It is
	// set by initCA.
	keyType string
	mu      sync.Mutex
	db      *certificateAuthority
}

type certificateAuthority struct {
	Name string
	// Keys are the CA keys. There is at most one key of each type. Keys[0]
	// is the CA's first key. The other keys were added when the key type
	// changed.
	Keys        []*caKey
	IssuedCerts []*certificate
	CRLNumber   int64
	Revoked     map[string]bool
	// NumRevocations is incremented every time a cert is revoked.
	NumRevocations int64

	// Deprecated: PrivateKey, CACert, DelegateKey, DelegateCerts, and
	// RevocationLists are the CA's key from before the CA could have
	// multiple keys. They are moved to Keys by migrate() and not used
	// otherwise.
	PrivateKey      []byte
	CACert          *certificate
	DelegateKey     []byte
	DelegateCerts   []*certificate
	RevocationLists []revocationList
}

// caKey is one of the CA's keys, with its self-signed certificate.
type caKey struct {
	PrivateKey      []byte
	CACert          *certificate
	DelegateKey     []byte
	DelegateCerts   []*certificate
	RevocationLists []revocationList
}

// keyType returns the key type of the CA key, e.g. ecdsa-p384, or an empty
// string if the CA certificate is missing or invalid.
func (k *caKey) keyType() string {
	if k.CACert == nil {
		return ""
	}
	cert, err := k.CACert.parse()
	if err != nil {
		return ""
	}
	return keyTypeOf(cert.PublicKey)
}

// keyTypeOf returns the key type of a public key, e.g. ecdsa-p384.
func keyTypeOf(pub crypto.PublicKey) string {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ecdsa-p%d", pub.Curve.Params().BitSize)
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", pub.N.BitLen())
	case ed25519.PublicKey:
		return "ed25519"
	case *mldsa.PublicKey:
		switch pub.Parameters() {
		case mldsa.MLDSA44():
			return "mldsa-44"
		case mldsa.MLDSA65():
			return "mldsa-65"
		case mldsa.MLDSA87():
			return "mldsa-87"
		default:
			return ""
		}
	default:
		return ""
	}
}

// migrate moves the CA key from the deprecated fields to Keys, as the first
// key. It returns true if anything changed.
func (ca *certificateAuthority) migrate() bool {
	if len(ca.PrivateKey) == 0 && ca.CACert == nil {
		return false
	}
	k := &caKey{
		PrivateKey:      ca.PrivateKey,
		CACert:          ca.CACert,
		DelegateKey:     ca.DelegateKey,
		DelegateCerts:   ca.DelegateCerts,
		RevocationLists: ca.RevocationLists,
	}
	ca.Keys = append([]*caKey{k}, ca.Keys...)
	ca.PrivateKey = nil
	ca.CACert = nil
	ca.DelegateKey = nil
	ca.DelegateCerts = nil
	ca.RevocationLists = nil
	return true
}

// key returns the CA key of type kt, and its index in ca.Keys. When kt is
// empty, it returns the first key.
func (ca *certificateAuthority) key(kt string) (*caKey, int) {
	if ca == nil || len(ca.Keys) == 0 {
		return nil, -1
	}
	if kt == "" {
		return ca.Keys[0], 0
	}
	for i, k := range ca.Keys {
		if k.keyType() == kt {
			return k, i
		}
	}
	return nil, -1
}

type certificate struct {
	SHA256       string
	SerialNumber string
	Raw          []byte
	Revocation   *revocation

	cert *x509.Certificate
}

func (c *certificate) parse() (*x509.Certificate, error) {
	if c.cert != nil {
		return c.cert, nil
	}
	cert, err := x509.ParseCertificate(c.Raw)
	if err != nil {
		return nil, err
	}
	c.cert = cert
	return c.cert, nil
}

func (c *certificate) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: c.Raw,
	})
}

func (c *certificate) revoke(code int) {
	c.Revocation = &revocation{
		Time:       time.Now().UTC().Truncate(time.Second),
		ReasonCode: code,
	}
}

type revocation struct {
	Time       time.Time
	ReasonCode int
}

type revocationList struct {
	RawCert []byte
	RawCRL  []byte
	// NumRevocations is the value of certificateAuthority.NumRevocations
	// when the CRL was created.
	NumRevocations int64
}

func (m *PKIManager) open() (func(commit bool, errp *error) error, error) {
	commit, err := m.opts.Store.OpenForUpdate(m.pkiFile, &m.db)
	if err != nil {
		return nil, err
	}
	return func(doCommit bool, errp *error) error {
		err := commit(doCommit, errp)
		if m.db != nil {
			wipe(m.db.PrivateKey)
			for _, k := range m.db.Keys {
				wipe(k.PrivateKey)
			}
		}
		return err
	}, nil
}

// caURLs returns the IssuingCertificateURL and CRLDistributionPoints for
// certificates signed by the CA key of type kt, at index idx. The first key
// uses the configured URLs. The other keys use the same URLs with a keyType
// query parameter.
func (m *PKIManager) caURLs(idx int, kt string) (issuing, crl []string) {
	if idx == 0 {
		return m.opts.IssuingCertificateURL, m.opts.CRLDistributionPoints
	}
	addKeyType := func(in []string) []string {
		var out []string
		for _, s := range in {
			u, err := url.Parse(s)
			if err != nil {
				out = append(out, s)
				continue
			}
			q := u.Query()
			q.Set("keyType", kt)
			u.RawQuery = q.Encode()
			out = append(out, u.String())
		}
		return out
	}
	return addKeyType(m.opts.IssuingCertificateURL), addKeyType(m.opts.CRLDistributionPoints)
}

func (m *PKIManager) initCA() (retErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	commit, err := m.open()
	if err != nil {
		return err
	}
	defer func() {
		commit(false, &retErr)
		if retErr == storage.ErrRolledBack {
			retErr = nil
		}
	}()
	var changed bool
	if m.db == nil {
		m.db = &certificateAuthority{
			Name: m.opts.Name,
		}
		changed = true
	}
	if m.db.migrate() {
		changed = true
	}

	// Make sure that all the existing keys have a valid CA certificate.
	for i, k := range m.db.Keys {
		c, err := m.updateCACert(i, k)
		if err != nil {
			return err
		}
		changed = changed || c
	}

	kt := strings.ToLower(m.opts.KeyType)
	if kt == "" {
		if k, _ := m.db.key(""); k != nil {
			kt = k.keyType()
		} else if m.opts.TPM != nil {
			// Not all TPMs support P-384.
			kt = "ecdsa-p256"
		} else {
			kt = "ecdsa-p384"
		}
	}
	if k, _ := m.db.key(kt); k == nil {
		_, keyBytes, err := m.generateKey(kt)
		if err != nil {
			return err
		}
		k := &caKey{PrivateKey: keyBytes}
		m.db.Keys = append(m.db.Keys, k)
		if _, err := m.updateCACert(len(m.db.Keys)-1, k); err != nil {
			return err
		}
		if len(m.db.Keys) > 1 {
			m.opts.Logger.Errorf("INF PKI %q: created a new %s CA key and certificate (SHA256 fingerprint %s); new certificates are signed with this key", m.opts.Name, kt, k.CACert.SHA256)
		}
		changed = true
	}
	if k, _ := m.db.key(kt); k == nil {
		return fmt.Errorf("unexpected key type %q", kt)
	}
	m.keyType = kt
	return commit(changed, nil)
}

// updateCACert creates or renews the CA certificate of key k, at index idx,
// when needed. It returns true if the certificate changed. m.mu must be held
// and the db must be open.
func (m *PKIManager) updateCACert(idx int, k *caKey) (bool, error) {
	type privateKey interface {
		Public() crypto.PublicKey
	}
	pk, err := m.parseKeyBytes(k.PrivateKey)
	if err != nil {
		return false, err
	}
	privKey, ok := pk.(privateKey)
	if !ok {
		return false, fmt.Errorf("unexpected private key type %T", pk)
	}

	now := time.Now().UTC()
	var needCert, replaceCert bool
	var oldCert *x509.Certificate
	if k.CACert == nil {
		needCert = true
	} else {
		cert, err := k.CACert.parse()
		if err != nil {
			return false, err
		}
		oldCert = cert
		if cert.NotBefore.Add(cert.NotAfter.Sub(cert.NotBefore) / 2).Before(now) {
			needCert = true
		}
		if cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
			// The CA certificate needs the CRLSign key usage to sign
			// CRLs. Re-issue it with the same key and subject, and
			// replace the old certificate.
			needCert, replaceCert = true, true
		}
	}
	if !needCert {
		return false, nil
	}

	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 160))
	if err != nil {
		return false, err
	}
	issuingURLs, crlURLs := m.caURLs(idx, keyTypeOf(privKey.Public()))
	templ := &x509.Certificate{
		SerialNumber:          sn,
		Issuer:                pkix.Name{CommonName: m.opts.Name},
		Subject:               pkix.Name{CommonName: m.opts.Name},
		NotBefore:             now,
		NotAfter:              now.Add(caCertLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		IssuingCertificateURL: issuingURLs,
		CRLDistributionPoints: crlURLs,
		OCSPServer:            m.opts.OCSPServer,
	}
	if oldCert != nil {
		// The key doesn't change. Keep the same SubjectKeyId so
		// that the AuthorityKeyId of previously issued
		// certificates still refers to this CA. (The default
		// derivation changed from SHA-1 to SHA-256 in go 1.25.)
		templ.SubjectKeyId = oldCert.SubjectKeyId
	}
	raw, err := x509.CreateCertificate(rand.Reader, templ, templ, privKey.Public(), privKey)
	if err != nil {
		return false, fmt.Errorf("x509.CreateCertificate: %w", err)
	}
	h256 := sha256.Sum256(raw)

	c := &certificate{
		SHA256:       bytesToHex(h256[:]),
		SerialNumber: bytesToHex(sn.Bytes()),
		Raw:          raw,
	}
	if old := k.CACert; old != nil && replaceCert {
		m.opts.Logger.Errorf("ERR PKI %q: re-issued the CA certificate with the CRLSign key usage; SHA256 fingerprint %s ➔ %s; clients that pin the CA certificate must be updated", m.opts.Name, old.SHA256, c.SHA256)
		m.db.IssuedCerts = slices.DeleteFunc(m.db.IssuedCerts, func(ic *certificate) bool {
			return ic.SHA256 == old.SHA256
		})
	}
	k.CACert = c
	m.db.IssuedCerts = append(m.db.IssuedCerts, c)
	return true, nil
}

func (m *PKIManager) generateKey(keyType string) (any, []byte, error) {
	if m.opts.TPM != nil {
		switch kt := strings.ToLower(keyType); kt {
		case "ecdsa-p224", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521":
			var crv elliptic.Curve
			switch kt {
			case "ecdsa-p224":
				crv = elliptic.P224()
			case "ecdsa-p256":
				crv = elliptic.P256()
			case "ecdsa-p384":
				crv = elliptic.P384()
			case "ecdsa-p521":
				crv = elliptic.P521()
			}
			key, err := m.opts.TPM.CreateKey(tpm.WithECC(crv))
			if err != nil {
				return nil, nil, err
			}
			keyBytes, err := key.Marshal()
			if err != nil {
				return nil, nil, err
			}
			return key, keyBytes, nil

		case "rsa-2048", "rsa-3072", "rsa-4096", "rsa-8192":
			var bits int
			switch kt {
			case "rsa-2048":
				bits = 2048
			case "rsa-3072":
				bits = 3072
			case "rsa-4096":
				bits = 4096
			case "rsa-8192":
				bits = 8192
			}
			key, err := m.opts.TPM.CreateKey(tpm.WithRSA(bits))
			if err != nil {
				return nil, nil, err
			}
			keyBytes, err := key.Marshal()
			if err != nil {
				return nil, nil, err
			}
			return key, keyBytes, nil

		default:
			return nil, nil, fmt.Errorf("unexpected key type: %q", keyType)
		}
	}
	key, err := keys.GenerateKey(keyType)
	if err != nil {
		return nil, nil, err
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	return key, keyBytes, nil
}

func (m *PKIManager) parseKeyBytes(b []byte) (any, error) {
	if m.opts.TPM != nil {
		return m.opts.TPM.UnmarshalKey(b)
	}
	return x509.ParsePKCS8PrivateKey(b)
}

var errAlreadyRotated = errors.New("already rotated")

// needDelegateRotation returns true if the delegate cert of k needs to be
// rotated. m.mu must be held.
func needDelegateRotation(k *caKey) bool {
	if len(k.DelegateCerts) == 0 {
		return true
	}
	c, err := k.DelegateCerts[0].parse()
	return err != nil || c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore)/2).Before(time.Now().UTC()) || c.PublicKeyAlgorithm == x509.Ed25519 || c.IsCA
}

// maybeRotateDelegateCerts rotates the delegate certs of all the CA keys, when
// needed.
func (m *PKIManager) maybeRotateDelegateCerts() error {
	m.mu.Lock()
	if m.db == nil {
		m.mu.Unlock()
		return errors.New("no ca")
	}
	type toRotate struct {
		keyType string
		caCert  *x509.Certificate
	}
	var list []toRotate
	for _, k := range m.db.Keys {
		if !needDelegateRotation(k) {
			continue
		}
		caCert, err := k.CACert.parse()
		if err != nil {
			m.mu.Unlock()
			return err
		}
		list = append(list, toRotate{keyType: keyTypeOf(caCert.PublicKey), caCert: caCert})
	}
	m.mu.Unlock()

	for _, r := range list {
		if err := m.rotateDelegateCert(r.keyType, r.caCert); err != nil {
			return err
		}
	}
	return nil
}

// rotateDelegateCert creates a new delegate cert for the CA key of type kt.
func (m *PKIManager) rotateDelegateCert(kt string, caCert *x509.Certificate) error {
	now := time.Now().UTC()

	delegateKT := kt
	if delegateKT == "ed25519" || strings.HasPrefix(delegateKT, "mldsa-") {
		// The OCSP code only supports RSA and ECDSA.
		delegateKT = "ecdsa-p384"
	}
	delegateKey, keyBytes, err := m.generateKey(delegateKT)
	if err != nil {
		return err
	}

	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 160))
	if err != nil {
		return err
	}
	templ := &x509.Certificate{
		SerialNumber: sn,
		PublicKey:    delegateKey.(crypto.Signer).Public(),
		Issuer:       caCert.Subject,
		Subject:      pkix.Name{CommonName: m.opts.Name + " OCSP"},
		NotBefore:    now,
		NotAfter:     now.Add(caDelegateLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{
			// id-pkix-ocsp-nocheck
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: asn1.NullBytes},
		},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		BasicConstraintsValid: true,
		IsCA:                  false,
		OCSPServer:            m.opts.OCSPServer,
	}
	_, err = m.signCertificate(kt, templ, func(k *caKey, c *certificate) error {
		// Another request may have rotated the cert in the meantime.
		if !needDelegateRotation(k) {
			return errAlreadyRotated
		}
		k.DelegateKey = keyBytes
		old := k.DelegateCerts
		k.DelegateCerts = make([]*certificate, 0, 2)
		k.DelegateCerts = append(k.DelegateCerts, c)
		if len(old) > 0 {
			k.DelegateCerts = append(k.DelegateCerts, old[0])
		}
		return nil
	})
	if err == errAlreadyRotated {
		return nil
	}
	return err
}

// RevocationListPEM returns the current revocation lists of all the CA keys,
// PEM encoded, each preceded by the certificate of the CA key that signed it.
func (m *PKIManager) RevocationListPEM() ([]byte, error) {
	m.mu.Lock()
	if m.db == nil {
		m.mu.Unlock()
		return nil, errNotFound
	}
	kts := make([]string, 0, len(m.db.Keys))
	for _, k := range m.db.Keys {
		kts = append(kts, k.keyType())
	}
	m.mu.Unlock()

	var out []byte
	for _, kt := range kts {
		b, err := m.revocationListPEM(kt)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

func (m *PKIManager) revocationListPEM(kt string) ([]byte, error) {
	cert, crl, err := m.revocationList(kt)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	pem.Encode(&out, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert,
	})
	pem.Encode(&out, &pem.Block{
		Type:  "X509 CRL",
		Bytes: crl,
	})
	return out.Bytes(), nil
}

// RevocationList returns the current revocation list of the CA's first key.
func (m *PKIManager) RevocationList() (cert, crl []byte, retErr error) {
	return m.revocationList("")
}

// revocationList returns the current revocation list of the CA key of type
// kt. When kt is empty, it is the CA's first key.
func (m *PKIManager) revocationList(kt string) (cert, crl []byte, retErr error) {
	if err := m.maybeRotateDelegateCerts(); err != nil {
		return nil, nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	commit, err := m.open()
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		commit(false, &retErr)
		if retErr == storage.ErrRolledBack {
			retErr = nil
		}
	}()

	k, _ := m.db.key(kt)
	if k == nil {
		return nil, nil, errNotFound
	}
	now := time.Now().UTC()

	if len(k.RevocationLists) > 0 {
		last := k.RevocationLists[len(k.RevocationLists)-1]
		rl, err := x509.ParseRevocationList(last.RawCRL)
		if err != nil {
			return nil, nil, err
		}
		// Reuse the last CRL if no certs were revoked since it was
		// created, and it isn't halfway to its NextUpdate.
		if last.NumRevocations == m.db.NumRevocations && rl.NextUpdate.Add(-crlRefreshPeriod/2).After(now) {
			return last.RawCert, rl.Raw, nil
		}
	}

	signCert, err := k.CACert.parse()
	if err != nil {
		return nil, nil, err
	}
	m.db.CRLNumber++
	rl := &x509.RevocationList{
		Issuer:     signCert.Subject,
		Number:     big.NewInt(m.db.CRLNumber),
		ThisUpdate: now,
		NextUpdate: now.Add(crlRefreshPeriod),
	}
	for _, c := range m.db.IssuedCerts {
		if c.Revocation == nil {
			continue
		}
		cert, err := c.parse()
		if err != nil {
			return nil, nil, err
		}
		if now.After(cert.NotAfter) {
			continue
		}
		if len(m.db.Keys) > 1 && !issuedBy(cert, signCert) {
			continue
		}
		rl.RevokedCertificateEntries = append(rl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   cert.SerialNumber,
			RevocationTime: c.Revocation.Time,
			ReasonCode:     c.Revocation.ReasonCode,
		})
	}

	key, err := m.parseKeyBytes(k.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("invalid private key")
	}
	if crl, err = x509.CreateRevocationList(rand.Reader, rl, signCert, signer); err != nil {
		return nil, nil, err
	}
	k.RevocationLists = append(k.RevocationLists, revocationList{
		RawCert:        signCert.Raw,
		RawCRL:         crl,
		NumRevocations: m.db.NumRevocations,
	})
	if n := len(k.RevocationLists) - maxNumCRL; n > 0 {
		k.RevocationLists = k.RevocationLists[n:]
	}

	if err := commit(true, nil); err != nil {
		return nil, nil, err
	}
	return signCert.Raw, crl, nil
}

// issuedBy returns true if cert was signed by ca.
func issuedBy(cert, ca *x509.Certificate) bool {
	if len(cert.AuthorityKeyId) > 0 && bytes.Equal(cert.AuthorityKeyId, ca.SubjectKeyId) {
		return true
	}
	return cert.CheckSignatureFrom(ca) == nil
}

// IsRevoked returns whether the certificate with this serial number of revoked.
func (m *PKIManager) IsRevoked(serialNumber *big.Int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.db == nil {
		return false
	}
	return m.db.Revoked[bytesToHex(serialNumber.Bytes())]
}

// OCSPResponse creates an OCSP Response from the given request.
func (m *PKIManager) OCSPResponse(req *ocsp.Request) ([]byte, error) {
	switch req.HashAlgorithm {
	case crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return nil, errors.New("invalid hash algorithm")
	}
	if !req.HashAlgorithm.Available() {
		return nil, errors.New("invalid hash algorithm")
	}
	if err := m.maybeRotateDelegateCerts(); err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.db == nil {
		return nil, errNotFound
	}

	// Find the CA key that matches the request. If none matches, the
	// response is signed by the current key.
	var k *caKey
	var caCert *x509.Certificate
	for _, kk := range m.db.Keys {
		cert, err := kk.CACert.parse()
		if err != nil {
			return nil, err
		}
		pubKeyBytes, err := publicKeyFromCert(cert)
		if err != nil {
			return nil, err
		}
		h := req.HashAlgorithm.New()
		h.Write(pubKeyBytes)
		pubKeyHash := h.Sum(nil)
		h.Reset()
		h.Write(cert.RawSubject)
		subjectHash := h.Sum(nil)
		if bytes.Equal(req.IssuerNameHash, subjectHash) && bytes.Equal(req.IssuerKeyHash, pubKeyHash) {
			k, caCert = kk, cert
			break
		}
	}
	issuerMatch := k != nil
	if !issuerMatch {
		if k, _ = m.db.key(m.keyType); k == nil {
			return nil, errNotFound
		}
		var err error
		if caCert, err = k.CACert.parse(); err != nil {
			return nil, err
		}
	}
	if len(k.DelegateCerts) == 0 {
		return nil, errNotFound
	}
	delegateCert, err := k.DelegateCerts[0].parse()
	if err != nil {
		return nil, err
	}

	key, err := m.parseKeyBytes(k.DelegateKey)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("invalid private key")
	}

	snh := bytesToHex(req.SerialNumber.Bytes())
	idx := slices.IndexFunc(m.db.IssuedCerts, func(c *certificate) bool {
		return c.SerialNumber == snh
	})
	if idx >= 0 && issuerMatch && len(m.db.Keys) > 1 {
		// A certificate issued by another CA key is a non-issued
		// certificate for this key.
		cert, err := m.db.IssuedCerts[idx].parse()
		if err != nil {
			return nil, err
		}
		if !issuedBy(cert, caCert) {
			idx = -1
		}
	}

	now := time.Now().UTC()

	if !issuerMatch {
		return ocsp.CreateResponse(caCert, delegateCert, ocsp.Response{
			Status:       ocsp.Unknown,
			SerialNumber: req.SerialNumber,
			ThisUpdate:   now,
			NextUpdate:   now.Add(crlRefreshPeriod),
			IssuerHash:   req.HashAlgorithm,
			Certificate:  delegateCert,
		}, signer)
	}
	if idx < 0 {
		return ocsp.CreateResponse(caCert, delegateCert, ocsp.Response{
			Status:           ocsp.Revoked,
			SerialNumber:     req.SerialNumber,
			ThisUpdate:       now,
			NextUpdate:       now.Add(crlRefreshPeriod),
			RevokedAt:        now,
			RevocationReason: RevokeReasonCertificateHold,
			IssuerHash:       req.HashAlgorithm,
			Certificate:      delegateCert,
		}, signer)
	}
	if rev := m.db.IssuedCerts[idx].Revocation; rev != nil {
		return ocsp.CreateResponse(caCert, delegateCert, ocsp.Response{
			Status:           ocsp.Revoked,
			SerialNumber:     req.SerialNumber,
			ThisUpdate:       now,
			NextUpdate:       now.Add(crlRefreshPeriod),
			RevokedAt:        rev.Time,
			RevocationReason: rev.ReasonCode,
			IssuerHash:       req.HashAlgorithm,
			Certificate:      delegateCert,
		}, signer)
	}
	return ocsp.CreateResponse(caCert, delegateCert, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: req.SerialNumber,
		ThisUpdate:   now,
		NextUpdate:   now.Add(crlRefreshPeriod),
		IssuerHash:   req.HashAlgorithm,
		Certificate:  delegateCert,
	}, signer)
}

// RevokeCertificate revokes the certificate with this serial number and set the
// reason code.
func (m *PKIManager) RevokeCertificate(serialNumber *big.Int, reasonCode int) (retErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	commit, err := m.open()
	if err != nil {
		return err
	}
	defer func() {
		commit(false, &retErr)
		if retErr == storage.ErrRolledBack {
			retErr = nil
		}
	}()

	if m.db == nil {
		return errNotFound
	}
	snh := bytesToHex(serialNumber.Bytes())
	for _, c := range m.db.IssuedCerts {
		if c.SerialNumber == snh {
			if cert, err := c.parse(); err == nil && (cert.IsCA || slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning)) {
				return errors.New("cannot revoke CA or OCSP certificate")
			}
			c.revoke(reasonCode)
			if m.db.Revoked == nil {
				m.db.Revoked = make(map[string]bool)
			}
			m.db.Revoked[snh] = true
			m.db.NumRevocations++
			if err := commit(true, nil); err != nil {
				return err
			}
			if m.opts.OnRevoke != nil {
				go m.opts.OnRevoke()
			}
			return nil
		}
	}
	return errNotFound
}

// CACert returns the certificate of the CA key that signs new certificates.
func (m *PKIManager) CACert() (*x509.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	k, _ := m.db.key(m.keyType)
	if k == nil {
		return nil, errNotFound
	}
	return k.CACert.parse()
}

// CACerts returns the certificates of all the CA keys. The certificates issued
// by this CA are signed by one of them.
func (m *PKIManager) CACerts() ([]*x509.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.db == nil || len(m.db.Keys) == 0 {
		return nil, errNotFound
	}
	out := make([]*x509.Certificate, 0, len(m.db.Keys))
	for _, k := range m.db.Keys {
		cert, err := k.CACert.parse()
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, nil
}

// KeyIDs returns the hex-encoded key identifiers that refer to this CA: the
// SubjectKeyId of the CA certificates, and the AuthorityKeyId of all the
// certificates it issued. They can differ if a CA certificate was re-issued
// with a different SubjectKeyId.
func (m *PKIManager) KeyIDs() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.db == nil || len(m.db.Keys) == 0 {
		return nil, errNotFound
	}
	var ids []string
	for _, k := range m.db.Keys {
		ca, err := k.CACert.parse()
		if err != nil {
			return nil, err
		}
		if id := hex.EncodeToString(ca.SubjectKeyId); !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, c := range m.db.IssuedCerts {
		cert, err := c.parse()
		if err != nil {
			return nil, err
		}
		if len(cert.AuthorityKeyId) == 0 {
			continue
		}
		if id := hex.EncodeToString(cert.AuthorityKeyId); !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// ValidateCertificateRequest parses and validates a certificate signing
// request.
func (m *PKIManager) ValidateCertificateRequest(csr []byte) (*x509.CertificateRequest, error) {
	cr, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return nil, err
	}
	if err := cr.CheckSignature(); err != nil {
		return nil, err
	}
	switch pub := cr.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, errors.New("rsa key too small")
		}
		if pub.E < 3 || pub.E%2 == 0 {
			return nil, errors.New("invalid rsa public exponent")
		}
	case *ecdsa.PublicKey:
		if pub.Curve.Params().BitSize < 256 {
			return nil, errors.New("ecdsa curve too small")
		}
	case ed25519.PublicKey:
	case *mldsa.PublicKey:
	default:
		return nil, errors.New("unsupported public key type")
	}
	caCerts, err := m.CACerts()
	if err != nil {
		return nil, err
	}
	for _, caCert := range caCerts {
		if bytes.Equal(cr.RawSubjectPublicKeyInfo, caCert.RawSubjectPublicKeyInfo) {
			return nil, errors.New("cannot sign CA public key")
		}
	}
	return cr, nil
}

// IssueCertificate issues a new certificate.
func (m *PKIManager) IssueCertificate(cr *x509.CertificateRequest) (cert []byte, retErr error) {
	now := time.Now().UTC()
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 160))
	if err != nil {
		return nil, err
	}
	var eku []x509.ExtKeyUsage
	if len(cr.DNSNames) > 0 || len(cr.IPAddresses) > 0 {
		eku = append(eku, x509.ExtKeyUsageServerAuth)
	} else {
		eku = append(eku, x509.ExtKeyUsageClientAuth)
	}
	keyUsage := x509.KeyUsageDataEncipherment | x509.KeyUsageDigitalSignature
	if cr.PublicKeyAlgorithm == x509.MLDSA {
		// RFC 9881 Section 5: ML-DSA is a signature-only algorithm.
		keyUsage = x509.KeyUsageDigitalSignature
	}
	templ := &x509.Certificate{
		Version:               cr.Version,
		SerialNumber:          sn,
		PublicKeyAlgorithm:    cr.PublicKeyAlgorithm,
		PublicKey:             cr.PublicKey,
		Subject:               cr.Subject,
		NotBefore:             now,
		NotAfter:              now.Add(issuedCertsLifetime),
		KeyUsage:              keyUsage,
		BasicConstraintsValid: true,
		ExtKeyUsage:           eku,
		OCSPServer:            m.opts.OCSPServer,
		DNSNames:              cr.DNSNames,
		EmailAddresses:        cr.EmailAddresses,
		IPAddresses:           cr.IPAddresses,
		URIs:                  cr.URIs,
	}
	return m.signCertificate(m.keyType, templ, nil)
}

// signCertificate signs a new certificate with the CA key of type kt. It sets
// the certificate's IssuingCertificateURL and CRLDistributionPoints for that
// key. If next is set, it is called before the changes are committed.
func (m *PKIManager) signCertificate(kt string, cert *x509.Certificate, next func(*caKey, *certificate) error) (raw []byte, retErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	commit, err := m.open()
	if err != nil {
		return nil, err
	}
	defer func() {
		commit(false, &retErr)
		if retErr == storage.ErrRolledBack {
			retErr = nil
		}
	}()

	k, idx := m.db.key(kt)
	if k == nil {
		return nil, errNotFound
	}
	caCert, err := k.CACert.parse()
	if err != nil {
		return nil, err
	}
	key, err := m.parseKeyBytes(k.PrivateKey)
	if err != nil {
		return nil, err
	}
	cert.IssuingCertificateURL, cert.CRLDistributionPoints = m.caURLs(idx, kt)

	if raw, err = x509.CreateCertificate(rand.Reader, cert, caCert, cert.PublicKey, key); err != nil {
		return nil, fmt.Errorf("x509.CreateCertificate: %v", err)
	}

	h256 := sha256.Sum256(raw)
	c := &certificate{
		SHA256:       bytesToHex(h256[:]),
		SerialNumber: bytesToHex(cert.SerialNumber.Bytes()),
		Raw:          raw,
	}
	m.db.IssuedCerts = append(m.db.IssuedCerts, c)

	if next != nil {
		if err := next(k, c); err != nil {
			return nil, err
		}
	}
	if err := commit(true, nil); err != nil {
		return nil, err
	}

	return raw, nil
}

func publicKeyFromCert(cert *x509.Certificate) ([]byte, error) {
	var pkInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &pkInfo); err != nil {
		return nil, err
	}
	return pkInfo.PublicKey.RightAlign(), nil
}

func bytesToHex(b []byte) string {
	h := make([]string, 0, len(b))
	for _, v := range b {
		h = append(h, fmt.Sprintf("%02x", v))
	}
	return strings.Join(h, ":")
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// canRequestServerCerts returns true if email is allowed to request server
// certificates for at least some DNS names.
func (m *PKIManager) canRequestServerCerts(email string) bool {
	for _, p := range m.opts.ServerCertificates {
		if p.ACL == nil || m.opts.AdminMatcher(*p.ACL, email) {
			return true
		}
	}
	return false
}

// canRequestDNSName returns true if email is allowed to request a server
// certificate for name.
func (m *PKIManager) canRequestDNSName(email, name string) bool {
	for _, p := range m.opts.ServerCertificates {
		if !slices.ContainsFunc(p.DNSNames, func(pattern string) bool { return DNSNameMatches(pattern, name) }) {
			continue
		}
		if p.ACL == nil || m.opts.AdminMatcher(*p.ACL, email) {
			return true
		}
	}
	return false
}

// DNSNameMatches returns true if name matches pattern. The pattern is either a
// DNS name, or a wildcard that matches exactly one label, e.g. *.example.com
// matches foo.example.com, but not foo.bar.example.com. A wildcard name only
// matches the same wildcard pattern.
func DNSNameMatches(pattern, name string) bool {
	pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	if name == "" {
		return false
	}
	if pattern == name {
		return true
	}
	suffix, ok := strings.CutPrefix(pattern, "*")
	if !ok || !strings.HasPrefix(suffix, ".") {
		return false
	}
	label, ok := strings.CutSuffix(name, suffix)
	return ok && label != "" && !strings.ContainsAny(label, ".*")
}
