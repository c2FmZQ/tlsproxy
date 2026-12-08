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

// Package tokenmanager implements a simple JSON Web Token (JWT) and JSON Web
// Key (JWK) management system. It manages key rotation, token creation, and
// token validation.
package tokenmanager

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/tlsproxy/jwks"
	"github.com/c2FmZQ/tpm"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/hashicorp/go-retryablehttp"
)

const (
	tokenKeyFile = "token-keys"
)

// SigningAlgorithms is the list of algorithms that can be used to sign tokens
// with CreateToken. EdDSA is not available when keys are backed by a TPM.
var SigningAlgorithms = []string{"ES256", "ES384", "RS256", "EdDSA"}

// validationAlgorithms is the list of algorithms accepted when validating
// tokens.
var validationAlgorithms = []string{"ES256", "ES384", "RS256", "EdDSA"}

type tokenKeys struct {
	HMACKey []byte
	Keys    []*tokenKey
}

type privateKey interface {
	Public() crypto.PublicKey
}

type tokenKey struct {
	ID           string
	Type         string
	Key          []byte
	privKey      privateKey
	CreationTime time.Time
}

type logger interface {
	Errorf(format string, args ...any)
}

type defaultLogger struct{}

func (defaultLogger) Errorf(format string, args ...any) {
	log.Printf(format, args...)
}

// TokenManager implements a simple JSON Web Token (JWT) and JSON Web Key (JWK)
// management system. It manages key rotation, token creation, and token
// validation.
type TokenManager struct {
	store  *storage.Storage
	tpm    *tpm.TPM
	logger logger
	client *retryablehttp.Client

	mu      sync.Mutex
	keys    tokenKeys
	remotes map[string]*jwks.Remote
	// es384 is true when ECDSA P-384 keys are created, to sign ES384
	// tokens. It is always true when the keys aren't backed by a TPM.
	// Otherwise, it is set by EnableES384.
	es384 bool
	// createP384Key creates a new ECDSA P-384 key. Tests can replace it.
	createP384Key func() (*tokenKey, error)
}

// New returns a new TokenManager.
func New(store *storage.Storage, tpm *tpm.TPM, logger logger) (*TokenManager, error) {
	if logger == nil {
		logger = defaultLogger{}
	}
	tm := TokenManager{
		store:   store,
		tpm:     tpm,
		logger:  logger,
		client:  retryablehttp.NewClient(),
		remotes: make(map[string]*jwks.Remote),
		es384:   tpm == nil,
	}
	tm.createP384Key = tm.createNewP384TokenKey
	tm.client.Logger = nil
	store.CreateEmptyFile(tokenKeyFile, &tm.keys)
	if err := tm.rotateKeys(false); err != nil {
		return nil, err
	}
	return &tm, nil
}

// KeyRotationLoop takes care of key rotation. It runs until ctx is canceled.
func (tm *TokenManager) KeyRotationLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
			if err := tm.rotateKeys(false); err != nil && err != storage.ErrRolledBack {
				tm.logger.Errorf("ERR tokenManager.rotateKeys(): %v", err)
			}
		}
	}
}

func (tm *TokenManager) SetTrustedIssuers(issuers []jwks.Issuer) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	inUse := make(map[string]bool, len(issuers))
	for _, iss := range issuers {
		inUse[iss.Issuer] = true
		r, ok := tm.remotes[iss.Issuer]
		if !ok {
			r = jwks.NewRemote(tm.client, tm.logger)
			tm.remotes[iss.Issuer] = r
		}
		r.SetIssuers([]jwks.Issuer{iss})
	}
	for k, r := range tm.remotes {
		if !inUse[k] {
			r.Stop()
			delete(tm.remotes, k)
		}
	}
}

func (tm *TokenManager) HMAC(b []byte) []byte {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	mac := hmac.New(sha256.New, tm.keys.HMACKey)
	mac.Write(b)
	h := mac.Sum(nil)
	return h[:]
}

// EnableES384 makes the token manager create ECDSA P-384 keys, which are needed
// to sign ES384 tokens. When the keys are backed by a TPM, P-384 keys are only
// created after EnableES384 is called, and it fails if the TPM doesn't support
// them. Without a TPM, P-384 keys are always created. Once enabled, ES384 stays
// enabled.
func (tm *TokenManager) EnableES384() error {
	tm.mu.Lock()
	if tm.es384 {
		tm.mu.Unlock()
		return nil
	}
	tm.es384 = true
	tm.mu.Unlock()
	if err := tm.rotateKeys(true); err != nil && err != storage.ErrRolledBack {
		tm.mu.Lock()
		tm.es384 = false
		tm.mu.Unlock()
		return err
	}
	return nil
}

// rotateKeys creates new keys and removes old ones, when needed. When ES384 is
// enabled, it also creates an ECDSA P-384 key with each new set of keys, and
// when no P-384 key exists. If the P-384 key can't be created, rotateKeys
// returns an error when requireP384 is true. Otherwise, it logs the error and
// tries again at the next rotation, so that the other keys keep rotating.
func (tm *TokenManager) rotateKeys(requireP384 bool) (retErr error) {
	var keys tokenKeys
	commit, err := tm.store.OpenForUpdate(tokenKeyFile, &keys)
	if err != nil {
		return err
	}
	defer commit(false, &retErr)
	var changed bool

	// Reuse the keys that are already parsed, and parse the others.
	tm.mu.Lock()
	hasKeys := len(tm.keys.Keys) > 0
	es384 := tm.es384
	parsed := make(map[string]privateKey, len(tm.keys.Keys))
	for _, k := range tm.keys.Keys {
		parsed[k.ID] = k.privKey
	}
	tm.mu.Unlock()
	for _, k := range keys.Keys {
		if pk, ok := parsed[k.ID]; ok {
			k.privKey = pk
			continue
		}
		tm.parseKey(k)
	}
	keys.Keys = slices.DeleteFunc(keys.Keys, func(k *tokenKey) bool {
		return k.privKey == nil
	})

	if len(keys.HMACKey) == 0 {
		keys.HMACKey = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, keys.HMACKey); err != nil {
			return err
		}
		changed = true
	}
	var needP384 bool
	if len(keys.Keys) == 0 {
		tk, err := tm.createNewTokenKeys()
		if err != nil {
			return err
		}
		keys.Keys = append(keys.Keys, tk...)
		changed = true
		needP384 = es384
	}

	newest := keys.Keys[len(keys.Keys)-1]
	now := time.Now().UTC()

	if newest.CreationTime.Add(24 * time.Hour).Before(now) {
		tk, err := tm.createNewTokenKeys()
		if err != nil {
			return err
		}
		keys.Keys = append(keys.Keys, tk...)
		changed = true
		needP384 = es384
	}
	if keys.Keys[0].CreationTime.Add(7 * 24 * time.Hour).Before(now) {
		keys.Keys = keys.Keys[1:]
		changed = true
	}

	// The ECDSA P-384 keys were added after the other key types, and with a
	// TPM, they are only created when ES384 is enabled. Create one with
	// each new set of keys, and right away if none exists, instead of
	// waiting up to 24 hours for the next rotation. This runs after old
	// keys are removed, so that removing the last P-384 key doesn't leave
	// none until the next rotation.
	if es384 && !slices.ContainsFunc(keys.Keys, isP384Key) {
		needP384 = true
	}
	if needP384 {
		tk, err := tm.createP384Key()
		if err != nil {
			if requireP384 {
				return err
			}
			tm.logger.Errorf("ERR %v", err)
		} else {
			keys.Keys = append(keys.Keys, tk)
			changed = true
		}
	}
	if !changed && hasKeys {
		return nil
	}
	tm.mu.Lock()
	tm.keys = keys
	tm.mu.Unlock()
	return commit(true, nil)
}

// parseKey sets k.privKey from k.Key. It logs an error and leaves k.privKey
// nil if the key can't be parsed.
func (tm *TokenManager) parseKey(k *tokenKey) {
	if tm.tpm != nil {
		privKey, err := tm.tpm.UnmarshalKey(k.Key)
		if err != nil {
			tm.logger.Errorf("ERR tpm.UnmarshalKey: %v", err)
			return
		}
		k.privKey = privKey
		return
	}
	privKey, err := x509.ParsePKCS8PrivateKey(k.Key)
	if err != nil {
		tm.logger.Errorf("ERR x509.ParsePKCS8PrivateKey: %v", err)
		return
	}
	pk, ok := privKey.(privateKey)
	if !ok {
		tm.logger.Errorf("ERR unexpected private key type %T", privKey)
		return
	}
	k.privKey = pk
}

// createNewTokenKeys creates a new set of keys, without ECDSA P-384 keys.
func (tm *TokenManager) createNewTokenKeys() ([]*tokenKey, error) {
	var out []*tokenKey
	if tm.tpm != nil {
		ecKey, err := tm.createNewTPMECDSATokenKey(elliptic.P256())
		if err != nil {
			return nil, err
		}
		rsaKey, err := tm.createNewTPMRSATokenKey()
		if err != nil {
			return nil, err
		}
		out = append(out, ecKey, rsaKey)
	} else {
		ecKey, err := createNewECDSATokenKey(elliptic.P256())
		if err != nil {
			return nil, err
		}
		rsaKey, err := createNewRSATokenKey()
		if err != nil {
			return nil, err
		}
		edKey, err := createNewED25519TokenKey()
		if err != nil {
			return nil, err
		}
		out = append(out, ecKey, rsaKey, edKey)
	}
	return out, nil
}

// createNewP384TokenKey creates a new ECDSA P-384 key. It fails if the keys are
// backed by a TPM that doesn't support P-384.
func (tm *TokenManager) createNewP384TokenKey() (*tokenKey, error) {
	if tm.tpm == nil {
		return createNewECDSATokenKey(elliptic.P384())
	}
	tk, err := tm.createNewTPMECDSATokenKey(elliptic.P384())
	if err != nil {
		return nil, fmt.Errorf("TPM can't create ECDSA P-384 key: %w", err)
	}
	return tk, nil
}

func isP384Key(k *tokenKey) bool {
	if k.privKey == nil {
		return false
	}
	pub, ok := k.privKey.Public().(*ecdsa.PublicKey)
	return ok && pub.Curve == elliptic.P384()
}

func createNewECDSATokenKey(curve elliptic.Curve) (*tokenKey, error) {
	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return nil, err
	}
	privKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}
	b, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	tk := &tokenKey{
		ID:           hex.EncodeToString(id[:]),
		Key:          b,
		privKey:      privKey,
		CreationTime: time.Now(),
	}
	return tk, nil
}

func (tm *TokenManager) createNewTPMECDSATokenKey(curve elliptic.Curve) (*tokenKey, error) {
	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return nil, err
	}
	privKey, err := tm.tpm.CreateKey(tpm.WithECC(curve))
	if err != nil {
		return nil, err
	}
	b, err := privKey.Marshal()
	if err != nil {
		return nil, err
	}
	tk := &tokenKey{
		ID:           hex.EncodeToString(id[:]),
		Key:          b,
		privKey:      privKey,
		CreationTime: time.Now(),
	}
	return tk, nil
}

func createNewRSATokenKey() (*tokenKey, error) {
	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return nil, err
	}
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	b, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	tk := &tokenKey{
		ID:           hex.EncodeToString(id[:]),
		Key:          b,
		privKey:      privKey,
		CreationTime: time.Now(),
	}
	return tk, nil
}

func (tm *TokenManager) createNewTPMRSATokenKey() (*tokenKey, error) {
	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return nil, err
	}
	privKey, err := tm.tpm.CreateKey(tpm.WithRSA(2048))
	if err != nil {
		return nil, err
	}
	b, err := privKey.Marshal()
	if err != nil {
		return nil, err
	}
	tk := &tokenKey{
		ID:           hex.EncodeToString(id[:]),
		Key:          b,
		privKey:      privKey,
		CreationTime: time.Now(),
	}
	return tk, nil
}

func createNewED25519TokenKey() (*tokenKey, error) {
	var id [16]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return nil, err
	}
	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mPrivKey, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	tk := &tokenKey{
		ID:           hex.EncodeToString(id[:]),
		Key:          mPrivKey,
		privKey:      privKey,
		CreationTime: time.Now(),
	}
	return tk, nil
}

// CreateToken creates a new JSON Web Token (JWT) with the provided claims.
func (tm *TokenManager) CreateToken(claims jwt.Claims, alg string) (string, error) {
	tm.mu.Lock()
	if alg == "" {
		if tm.tpm != nil {
			alg = "ES256"
		} else {
			alg = "EdDSA"
		}
	}

	method := jwt.GetSigningMethod(alg)
	if method == nil {
		tm.mu.Unlock()
		return "", errors.New("unknown signing method")
	}
	var tk *tokenKey
	for _, k := range tm.keys.Keys {
		switch m := method.(type) {
		case *jwt.SigningMethodECDSA:
			pub, ok := k.privKey.Public().(*ecdsa.PublicKey)
			if !ok || pub.Curve.Params().BitSize != m.CurveBits {
				continue
			}
		case *jwt.SigningMethodEd25519:
			if _, ok := k.privKey.Public().(ed25519.PublicKey); !ok {
				continue
			}
		case *jwt.SigningMethodRSA:
			if _, ok := k.privKey.Public().(*rsa.PublicKey); !ok {
				continue
			}
		default:
			continue
		}
		// Pick the most recent key that's at least 2 hours old.
		if tk == nil || k.CreationTime.Add(2*time.Hour).Before(time.Now()) {
			tk = k
		}
	}
	if tk == nil {
		tm.mu.Unlock()
		return "", errors.New("no matching key found")
	}
	keyID := tk.ID
	privKey := tk.privKey
	tm.mu.Unlock()

	tok := jwt.NewWithClaims(&tpmSigningMethod{method}, claims)
	tok.Header["kid"] = keyID
	return tok.SignedString(privKey)
}

type tpmSigningMethod struct {
	jwt.SigningMethod
}

func (m *tpmSigningMethod) Sign(signingString string, key interface{}) ([]byte, error) {
	k, ok := key.(*tpm.Key)
	if !ok {
		return m.SigningMethod.Sign(signingString, key)
	}
	switch sm := m.SigningMethod.(type) {
	case *jwt.SigningMethodECDSA:
		if sm.CurveBits != k.Curve().Params().BitSize {
			return nil, jwt.ErrInvalidKey
		}
		hasher := sm.Hash.New()
		hasher.Write([]byte(signingString))
		sig, err := k.Sign(nil, hasher.Sum(nil), sm.Hash)
		if err != nil {
			return nil, err
		}
		var ss []*big.Int
		if _, err := asn1.Unmarshal(sig, &ss); err != nil {
			return nil, err
		}
		if len(ss) != 2 {
			return nil, errors.New("invalid ecdsa signature")
		}
		sz := sm.CurveBits / 8
		out := make([]byte, 2*sz)
		ss[0].FillBytes(out[:sz])
		ss[1].FillBytes(out[sz:])
		return out, nil

	case *jwt.SigningMethodRSA:
		hasher := sm.Hash.New()
		hasher.Write([]byte(signingString))
		return k.Sign(nil, hasher.Sum(nil), sm.Hash)

	default:
		return m.SigningMethod.Sign(signingString, key)
	}
}

func (tm *TokenManager) getKey(tok *jwt.Token) (interface{}, error) {
	kid, ok := tok.Header["kid"].(string)
	if !ok {
		return nil, errors.New("kid header missing")
	}

	tm.mu.Lock()
	defer tm.mu.Unlock()
	for _, tk := range tm.keys.Keys {
		if tk.ID == kid {
			return tk.privKey.Public(), nil
		}
	}
	return nil, errors.New("not found")
}

func (tm *TokenManager) getRemoteKey(issuer string) jwt.Keyfunc {
	return func(tok *jwt.Token) (interface{}, error) {
		kid, ok := tok.Header["kid"].(string)
		if !ok {
			return nil, errors.New("kid header missing")
		}
		tm.mu.Lock()
		r := tm.remotes[issuer]
		tm.mu.Unlock()
		if r == nil {
			return nil, errors.New("not found")
		}
		pk, err := r.GetKey(kid)
		if err != nil {
			return nil, err
		}
		return pk, nil
	}
}

// ValidateToken validates a JSON Web Token (JWT) signed by one of the local
// keys.
func (tm *TokenManager) ValidateToken(t string, opts ...jwt.ParserOption) (*jwt.Token, error) {
	opts = append(opts, jwt.WithValidMethods(validationAlgorithms))
	return jwt.ParseWithClaims(t, jwt.MapClaims{}, tm.getKey, opts...)
}

// ValidateRemoteToken validates a JSON Web Token (JWT) signed by one of the
// keys of a trusted issuer. The token's iss claim must be that issuer.
func (tm *TokenManager) ValidateRemoteToken(t, issuer string, opts ...jwt.ParserOption) (*jwt.Token, error) {
	opts = append(opts, jwt.WithIssuer(issuer), jwt.WithValidMethods(validationAlgorithms))
	return jwt.ParseWithClaims(t, jwt.MapClaims{}, tm.getRemoteKey(issuer), opts...)
}

// ServeJWKS returns the current public keys as a JSON Web Key Set (JWKS).
func (tm *TokenManager) ServeJWKS(w http.ResponseWriter, req *http.Request) {
	tm.mu.Lock()
	var out jwks.JWKS
	for _, key := range tm.keys.Keys {
		if k := jwks.PublicKeyToJWK(key.privKey.Public()); k != nil {
			k.ID = key.ID
			out.Keys = append(out.Keys, *k)
		}
	}
	tm.mu.Unlock()

	content, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(content)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Etag", etag)

	if e := req.Header.Get("If-None-Match"); e == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Write(content)
}
