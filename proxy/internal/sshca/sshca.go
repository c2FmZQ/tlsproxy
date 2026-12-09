// MIT License
//
// Copyright (c) 2024 TTBT Enterprises LLC
// Copyright (c) 2024 Robin Thellend <rthellend@rthellend.com>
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

// Package sshca implements a simple certificate authority for SSH.
package sshca

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/tpm"
	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/tlsproxy/proxy/internal/fromctx"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/pki/keys"
)

const (
	defaultCertsLifetime    = 10 * time.Minute
	defaultMaxCertsLifetime = 7 * 24 * time.Hour
	maxKeysPerRequest       = 10
	// maxKeySize is the maximum size of one encoded key or certificate.
	maxKeySize = 16384
	// maxRequestBodySize is the maximum size of a POST request body. It
	// leaves room for maxKeysPerRequest keys of maxKeySize, with newlines
	// and form encoding.
	maxRequestBodySize = 200 << 10
)

//go:embed cert.html
var certHTML string
var certTemplate *template.Template

func init() {
	certTemplate = template.Must(template.New("ssh-cert").Parse(certHTML))
}

type defaultLogger struct{}

func (defaultLogger) Errorf(format string, args ...any) {
	log.Printf(format, args...)
}

// Options are used to configure the CA.
type Options struct {
	// Name is the name of the CA.
	Name string `yaml:"name"`
	// KeyType is the type of cryptographic key to use with this CA. Valid
	// values are: ecdsa-p256, ecdsa-p384, ecdsa-p521, ed25519,
	// mldsa44-ed25519 (or ssh-mldsa44-ed25519), rsa-2048, rsa-3072, and
	// rsa-4096. It is only used when the CA's key is created. The default
	// is ecdsa-p384, or ecdsa-p256 with a TPM.
	KeyType string `yaml:"keyType,omitempty"`
	// PublicKeyEndpoint is the URL where the CA's public key is published.
	PublicKeyEndpoint string `yaml:"publicKeyEndpoint"`
	// CertificateEndpoint is the URL where certificates are issued. It
	// receives up to 10 public keys, one per line, in a POST request and
	// returns one certificate per key, one per line, in the same order.
	CertificateEndpoint string `yaml:"certificateEndpoint"`
	// MaximumCertificateLifetime specified the maximum certificate
	// lifetime. The default value is 1 week.
	MaximumCertificateLifetime time.Duration `yaml:"maximumCertificateLifetime,omitempty"`
	// GroupPrincipals is a list of group names that are added as
	// principals to the certificates of users who are members of these
	// groups. The principals have the "group:" prefix, e.g. a member of
	// ssh-users gets the group:ssh-users principal. GroupsForEmail must be
	// set when GroupPrincipals is not empty.
	GroupPrincipals []string `yaml:"groupPrincipals,omitempty"`
	// GroupsForEmail returns the names of the groups that the user with
	// this email address is a member of.
	GroupsForEmail func(email string) []string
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
}

// New returns a new initialized CA.
func New(opts Options) (*SSHCA, error) {
	if opts.Logger == nil {
		opts.Logger = defaultLogger{}
	}
	if len(opts.GroupPrincipals) > 0 && opts.GroupsForEmail == nil {
		return nil, errors.New("GroupsForEmail must be set when GroupPrincipals is not empty")
	}
	ca := &SSHCA{
		opts:   opts,
		caFile: "sshca-" + url.PathEscape(opts.Name),
	}
	if ca.opts.KeyType == "" {
		// Not all TPMs support P-384.
		ca.opts.KeyType = "ecdsa-p384"
		if ca.opts.TPM != nil {
			ca.opts.KeyType = "ecdsa-p256"
		}
	}
	ca.opts.Store.CreateEmptyFile(ca.caFile, &certificateAuthority{})
	if err := ca.initCA(); err != nil {
		return nil, err
	}
	return ca, nil
}

// SSHCA implements a simple certificate authority for SSH keys.
type SSHCA struct {
	opts   Options
	caFile string
	mu     sync.Mutex
	db     *certificateAuthority
	signer ssh.Signer
}

type certificateAuthority struct {
	Name       string
	PrivateKey []byte
}

func (ca *SSHCA) open() (func(commit bool, errp *error) error, error) {
	commit, err := ca.opts.Store.OpenForUpdate(ca.caFile, &ca.db)
	if err != nil {
		return nil, err
	}
	return func(doCommit bool, errp *error) error {
		err := commit(doCommit, errp)
		for i := range ca.db.PrivateKey {
			ca.db.PrivateKey[i] = 0
		}
		return err
	}, nil
}

func (ca *SSHCA) initCA() (retErr error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()

	commit, err := ca.open()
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
	if ca.db == nil {
		ca.db = &certificateAuthority{
			Name: ca.opts.Name,
		}
		changed = true
	}

	if len(ca.db.PrivateKey) == 0 {
		_, keyBytes, err := ca.generateKey(ca.opts.KeyType)
		if err != nil {
			return err
		}
		ca.db.PrivateKey = keyBytes
		changed = true
	}

	key, err := ca.parseKeyBytes(ca.db.PrivateKey)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return err
	}
	ca.signer = signer

	return commit(changed, nil)
}

func (ca *SSHCA) generateKey(keyType string) (any, []byte, error) {
	if ca.opts.TPM != nil {
		switch kt := strings.ToLower(keyType); kt {
		case "ecdsa-p256", "ecdsa-p384", "ecdsa-p521":
			var crv elliptic.Curve
			switch kt {
			case "ecdsa-p256":
				crv = elliptic.P256()
			case "ecdsa-p384":
				crv = elliptic.P384()
			case "ecdsa-p521":
				crv = elliptic.P521()
			}
			key, err := ca.opts.TPM.CreateKey(tpm.WithECC(crv))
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
			key, err := ca.opts.TPM.CreateKey(tpm.WithRSA(bits))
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
	switch kt := strings.ToLower(keyType); {
	case kt == "mldsa44-ed25519" || kt == ssh.KeyAlgoMLDSA44Ed25519:
		key, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
		if err != nil {
			return nil, nil, err
		}
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			return nil, nil, fmt.Errorf("ssh.MarshalPrivateKey: %v", err)
		}
		return key, pem.EncodeToMemory(block), nil
	case strings.HasPrefix(kt, "mldsa-"):
		// Pure ML-DSA keys aren't supported for the CA. Use the composite
		// mldsa44-ed25519 instead.
		return nil, nil, fmt.Errorf("unexpected key type: %q", keyType)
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

func (ca *SSHCA) parseKeyBytes(b []byte) (any, error) {
	if ca.opts.TPM != nil {
		return ca.opts.TPM.UnmarshalKey(b)
	}
	if bytes.HasPrefix(b, []byte("-----BEGIN ")) {
		return ssh.ParseRawPrivateKey(b)
	}
	return x509.ParsePKCS8PrivateKey(b)
}

func (ca *SSHCA) ServePublicKey(w http.ResponseWriter, req *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.signer == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	out := ssh.MarshalAuthorizedKey(ca.signer.PublicKey())
	w.Header().Set("cache-control", "public, max-age=86400")
	w.Header().Set("content-type", "text/plain")
	w.Header().Set("content-length", fmt.Sprintf("%d", len(out)))
	w.Write(out)
}

// GroupPrincipalPrefix is the prefix of group principals. A colon can't
// appear in a unix username. So, a group principal can't match a local
// account name.
const GroupPrincipalPrefix = "group:"

// principals returns the list of principals to include in the certificate of
// the user with this email address. It returns false if a certificate should
// not be issued to this user.
func (ca *SSHCA) principals(email string) ([]string, bool) {
	// The email address is itself a principal. It must not look like a
	// group principal.
	if strings.HasPrefix(email, GroupPrincipalPrefix) {
		return nil, false
	}
	principals := []string{email}
	if len(ca.opts.GroupPrincipals) == 0 {
		return principals, true
	}
	var groups []string
	for _, g := range ca.opts.GroupsForEmail(email) {
		if slices.Contains(ca.opts.GroupPrincipals, g) && !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	slices.Sort(groups)
	for _, g := range groups {
		principals = append(principals, GroupPrincipalPrefix+g)
	}
	return principals, true
}

func (ca *SSHCA) ServeCertificate(w http.ResponseWriter, req *http.Request) {
	// Don't hold the lock while reading the request.
	ca.mu.Lock()
	signer := ca.signer
	ca.mu.Unlock()
	if signer == nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var email string
	if claims := fromctx.Claims(req.Context()); claims != nil {
		if e, ok := claims["email"].(string); ok && e != "" {
			email = e
		}
	}
	if email == "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	principals, ok := ca.principals(email)
	if !ok {
		ca.opts.Logger.Errorf("ERR email %q has the group principal prefix", email)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		w.Header().Set("cache-control", "private")
		w.Header().Set("content-type", "text/html")

		data := struct {
			Email      string
			Principals []string
			Name       string
			CA         string
		}{
			Email:      email,
			Principals: principals,
			Name:       ca.opts.Name,
			CA:         string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline' 'self'; script-src 'unsafe-inline' 'self'; frame-ancestors 'none'")
		if err := certTemplate.Execute(w, data); err != nil {
			ca.opts.Logger.Errorf("ERR cert.html: %v", err)
		}
		return
	}
	if req.Method != http.MethodPost {
		ca.opts.Logger.Errorf("ERR method: %v", req.Method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	maxTTL := defaultMaxCertsLifetime
	if ca.opts.MaximumCertificateLifetime != 0 {
		maxTTL = ca.opts.MaximumCertificateLifetime
	}
	ttl := min(defaultCertsLifetime, maxTTL)
	var keys [][]byte
	// appendKeyLines appends the non-empty, non-comment lines of b to keys.
	// It returns false when there are more than maxKeysPerRequest keys.
	appendKeyLines := func(b []byte) bool {
		for line := range bytes.Lines(b) {
			if line = bytes.TrimSpace(line); len(line) > 0 && line[0] != '#' {
				keys = append(keys, line)
				if len(keys) > maxKeysPerRequest {
					return false
				}
			}
		}
		return true
	}

	ct := req.Header.Get("content-type")
	if ct != "text/plain" && ct != "application/x-www-form-urlencoded" {
		ca.opts.Logger.Errorf("ERR content-type: %q", ct)
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	defer req.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxRequestBodySize))
	if err != nil {
		ca.opts.Logger.Errorf("ERR body: %v", err)
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	switch ct {
	case "text/plain":
		appendKeyLines(body)

	case "application/x-www-form-urlencoded":
		// Only the request body is used. The URL's query string is
		// ignored.
		form, err := url.ParseQuery(string(body))
		if err != nil {
			ca.opts.Logger.Errorf("ERR form: %v", err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		for _, k := range form["key"] {
			if !appendKeyLines([]byte(k)) {
				break
			}
		}
		if t := form.Get("ttl"); t != "" {
			tt, err := strconv.ParseInt(t, 10, 64)
			if err != nil || tt <= 0 {
				ca.opts.Logger.Errorf("ERR ttl: %q %v", t, err)
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			// Cap before multiplying to avoid overflow.
			ttl = time.Second * time.Duration(min(tt, int64(maxTTL/time.Second)))
		}
	}

	if len(keys) == 0 {
		ca.opts.Logger.Errorf("ERR key: missing key")
		http.Error(w, "invalid key", http.StatusBadRequest)
		return
	}
	if len(keys) > maxKeysPerRequest {
		ca.opts.Logger.Errorf("ERR too many keys: %d", len(keys))
		http.Error(w, "too many keys", http.StatusBadRequest)
		return
	}

	caPub := signer.PublicKey().Marshal()
	seen := make(map[string]bool, len(keys))
	pubKeys := make([]ssh.PublicKey, 0, len(keys))
	for i, key := range keys {
		// keyError reports a problem with this key. The key number is
		// 1-based and only included when there is more than one key.
		keyError := func(logMsg, msg string) {
			if len(keys) > 1 {
				logMsg = fmt.Sprintf("key #%d: %s", i+1, logMsg)
				msg = fmt.Sprintf("key #%d: %s", i+1, msg)
			}
			ca.opts.Logger.Errorf("ERR %s", logMsg)
			http.Error(w, msg, http.StatusBadRequest)
		}
		if len(key) > maxKeySize {
			keyError(fmt.Sprintf("key too large: %d", len(key)), "key too large")
			return
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(key)
		if err != nil {
			keyError(fmt.Sprintf("key: %v", err), "invalid key")
			return
		}
		if c, ok := pub.(*ssh.Certificate); ok {
			pub = c.Key
		}
		pubBytes := pub.Marshal()
		if bytes.Equal(pubBytes, caPub) {
			keyError("cannot sign CA public key", "invalid key")
			return
		}
		if seen[string(pubBytes)] {
			keyError("duplicate key", "duplicate key")
			return
		}
		seen[string(pubBytes)] = true
		switch kt := pub.Type(); kt {
		case ssh.KeyAlgoRSA:
			if cryptoPub, ok := pub.(ssh.CryptoPublicKey); ok {
				if rsaPub, ok := cryptoPub.CryptoPublicKey().(*rsa.PublicKey); ok && rsaPub.N.BitLen() < 2048 {
					keyError(fmt.Sprintf("rsa key too small: %d", rsaPub.N.BitLen()), "rsa key too small")
					return
				}
			}
		case ssh.KeyAlgoECDSA256:
		case ssh.KeyAlgoSKECDSA256:
		case ssh.KeyAlgoECDSA384:
		case ssh.KeyAlgoECDSA521:
		case ssh.KeyAlgoED25519:
		case ssh.KeyAlgoSKED25519:
		case ssh.KeyAlgoMLDSA44:
		case ssh.KeyAlgoMLDSA65:
		case ssh.KeyAlgoMLDSA87:
		case ssh.KeyAlgoMLDSA44Ed25519:
		default:
			keyError(fmt.Sprintf("unexpected ssh key type: %v", kt), "unexpected key type")
			return
		}
		pubKeys = append(pubKeys, pub)
	}

	out := new(bytes.Buffer)
	now := time.Now().UTC()
	for _, pub := range pubKeys {
		rnd := make([]byte, 8)
		if _, err := io.ReadFull(rand.Reader, rnd); err != nil {
			ca.opts.Logger.Errorf("ERR rand: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		cert := &ssh.Certificate{
			Key:             pub,
			Serial:          binary.BigEndian.Uint64(rnd),
			CertType:        ssh.UserCert,
			KeyId:           email,
			ValidPrincipals: principals,
			ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
			ValidBefore:     uint64(now.Add(ttl).Unix()),
			Permissions: ssh.Permissions{
				Extensions: map[string]string{
					"permit-X11-forwarding":   "",
					"permit-agent-forwarding": "",
					"permit-port-forwarding":  "",
					"permit-pty":              "",
					"permit-user-rc":          "",
				},
			},
		}
		ca.mu.Lock()
		err := cert.SignCert(rand.Reader, signer)
		ca.mu.Unlock()
		if err != nil {
			ca.opts.Logger.Errorf("ERR SignCert: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		out.Write(ssh.MarshalAuthorizedKey(cert))
	}
	if ca.opts.EventRecorder != nil {
		for range pubKeys {
			ca.opts.EventRecorder.Record("ssh certificate issued")
		}
	}
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("content-type", "text/plain")
	w.Header().Set("content-length", fmt.Sprintf("%d", out.Len()))
	w.Write(out.Bytes())
}
