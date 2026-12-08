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

package tokenmanager

import (
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/storage/crypto"
	"github.com/c2FmZQ/tpm"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/go-tpm-tools/simulator"
)

func TestTokenManager(t *testing.T) {
	rwc, err := simulator.Get()
	if err != nil {
		panic(err)
	}
	tpmSim, err := tpm.New(tpm.WithTPM(rwc))
	if err != nil {
		panic(err)
	}
	defer tpmSim.Close()

	for _, tc := range []struct {
		name string
		tpm  *tpm.TPM
	}{
		{"Without TPM", nil},
		{"With TPM", tpmSim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mk, err := crypto.CreateAESMasterKeyForTest()
			if err != nil {
				t.Fatalf("crypto.CreateMasterKey: %v", err)
			}
			store := storage.New(dir, mk)
			tm1, err := New(store, tc.tpm, nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			tok, err := tm1.CreateToken(jwt.MapClaims{
				"iat": time.Now().Unix(),
				"exp": time.Now().Add(5 * time.Minute).Unix(),
				"sub": "test@example.com",
				"iss": "https://login.example.com",
				"aud": "https://login.example.com",
			}, "ES256")
			if err != nil {
				t.Fatalf("tm.CreateToken: %v", err)
			}
			t.Logf("TOKEN: %s", tok)

			tm2, err := New(store, tc.tpm, nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			for _, tm := range []*TokenManager{tm1, tm2} {
				if _, err := tm.ValidateToken(tok,
					jwt.WithAudience("https://login.example.com"),
					jwt.WithIssuer("https://login.example.com"),
					jwt.WithSubject("test@example.com"),
				); err != nil {
					t.Fatalf("tm.ValidateToken: %v", err)
				}
			}

			tok2, err := tm1.CreateToken(jwt.MapClaims{
				"iat": time.Now().Add(-10 * time.Minute).Unix(),
				"exp": time.Now().Add(5 * time.Minute).Unix(),
				"sub": "test@example.com",
				"iss": "https://login.example.com",
				"aud": "https://login.example.com",
			}, "RS256")
			if err != nil {
				t.Fatalf("tm.CreateToken: %v", err)
			}
			t.Logf("TOKEN2: %s", tok2)
			if _, err := tm1.ValidateToken(tok2); err != nil {
				t.Fatalf("tm.ValidateToken: %v", err)
			}

			if tc.tpm != nil {
				return
			}
			tok3, err := tm1.CreateToken(jwt.MapClaims{
				"iat": time.Now().Add(-10 * time.Minute).Unix(),
				"exp": time.Now().Add(5 * time.Minute).Unix(),
				"sub": "test@example.com",
				"iss": "https://login.example.com",
				"aud": "https://login.example.com",
			}, "EdDSA")
			if err != nil {
				t.Fatalf("tm.CreateToken: %v", err)
			}
			t.Logf("TOKEN3: %s", tok3)
			if _, err := tm1.ValidateToken(tok3); err != nil {
				t.Fatalf("tm.ValidateToken: %v", err)
			}
		})
	}
}

func TestTokenManagerHMACRaceAndMissingKey(t *testing.T) {
	rwc, err := simulator.Get()
	if err != nil {
		t.Fatalf("simulator.Get: %v", err)
	}
	tpmSim, err := tpm.New(tpm.WithTPM(rwc))
	if err != nil {
		t.Fatalf("tpm.New: %v", err)
	}
	defer tpmSim.Close()

	dir := t.TempDir()
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(dir, mk)
	tm, err := New(store, tpmSim, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. Calling CreateToken with an unsupported key type (EdDSA on TPM) must return an error, not panic.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("CreateToken panicked on missing key: %v", r)
			}
		}()
		if _, err := tm.CreateToken(jwt.MapClaims{"sub": "test"}, "EdDSA"); err == nil {
			t.Errorf("CreateToken(EdDSA) on TPM succeeded, want error")
		}
	}()

	// 2. Concurrent HMAC() and rotateKeys() must not race on tm.keys.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			tm.mu.Lock()
			tm.keys.Keys = nil
			tm.mu.Unlock()
			_ = tm.rotateKeys(false)
		}
	}()
	for i := 0; i < 100; i++ {
		_ = tm.HMAC([]byte("test"))
	}
	<-done
}

func TestTokenManagerAlgorithms(t *testing.T) {
	rwc, err := simulator.Get()
	if err != nil {
		t.Fatalf("simulator.Get: %v", err)
	}
	tpmSim, err := tpm.New(tpm.WithTPM(rwc))
	if err != nil {
		t.Fatalf("tpm.New: %v", err)
	}
	defer tpmSim.Close()

	for _, tc := range []struct {
		name string
		tpm  *tpm.TPM
	}{
		{"Without TPM", nil},
		{"With TPM", tpmSim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mk, err := crypto.CreateAESMasterKeyForTest()
			if err != nil {
				t.Fatalf("crypto.CreateMasterKey: %v", err)
			}
			store := storage.New(t.TempDir(), mk)
			tm, err := New(store, tc.tpm, nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if tc.tpm != nil {
				// With a TPM, P-384 keys are only created when
				// ES384 is enabled.
				if slices.ContainsFunc(tm.keys.Keys, isP384Key) {
					t.Fatal("unexpected P-384 key")
				}
				if _, err := tm.CreateToken(jwt.MapClaims{"sub": "test"}, "ES384"); err == nil {
					t.Fatal("CreateToken(ES384) succeeded before EnableES384")
				}
			}
			for range 2 {
				if err := tm.EnableES384(); err != nil {
					t.Fatalf("EnableES384: %v", err)
				}
			}
			if n := len(slices.DeleteFunc(slices.Clone(tm.keys.Keys), func(k *tokenKey) bool { return !isP384Key(k) })); n != 1 {
				t.Fatalf("%d P-384 keys, want 1", n)
			}
			for _, alg := range SigningAlgorithms {
				if alg == "EdDSA" && tc.tpm != nil {
					continue
				}
				tok, err := tm.CreateToken(jwt.MapClaims{"sub": "test"}, alg)
				if err != nil {
					t.Fatalf("CreateToken(%q): %v", alg, err)
				}
				parsed, err := tm.ValidateToken(tok)
				if err != nil {
					t.Fatalf("ValidateToken(%q): %v", alg, err)
				}
				if got := parsed.Method.Alg(); got != alg {
					t.Errorf("alg = %q, want %q", got, alg)
				}
			}
		})
	}
}

func TestTokenManagerAddsP384Key(t *testing.T) {
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(t.TempDir(), mk)
	tm, err := New(store, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	es256, err := tm.CreateToken(jwt.MapClaims{"sub": "test"}, "ES256")
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	// Remove the P-384 keys, like in the data of older versions.
	var keys tokenKeys
	commit, err := store.OpenForUpdate(tokenKeyFile, &keys)
	if err != nil {
		t.Fatalf("OpenForUpdate: %v", err)
	}
	var oldIDs []string
	keys.Keys = slices.DeleteFunc(keys.Keys, func(k *tokenKey) bool {
		pk, err := x509.ParsePKCS8PrivateKey(k.Key)
		if err != nil {
			t.Fatalf("ParsePKCS8PrivateKey: %v", err)
		}
		k.privKey = pk.(privateKey)
		return isP384Key(k)
	})
	for _, k := range keys.Keys {
		oldIDs = append(oldIDs, k.ID)
	}
	if err := commit(true, nil); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if len(oldIDs) != 3 {
		t.Fatalf("len(oldIDs) = %d, want 3", len(oldIDs))
	}

	tm2, err := New(store, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var newIDs []string
	for _, k := range tm2.keys.Keys {
		newIDs = append(newIDs, k.ID)
	}
	if len(newIDs) != 4 || !slices.Equal(newIDs[:3], oldIDs) || !isP384Key(tm2.keys.Keys[3]) {
		t.Errorf("keys = %v, want %v + a P-384 key", newIDs, oldIDs)
	}
	if _, err := tm2.ValidateToken(es256); err != nil {
		t.Errorf("ValidateToken(ES256): %v", err)
	}
	if _, err := tm2.CreateToken(jwt.MapClaims{"sub": "test"}, "ES384"); err != nil {
		t.Errorf("CreateToken(ES384): %v", err)
	}

	// A restart doesn't add another key.
	tm3, err := New(store, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := len(tm3.keys.Keys); got != 4 {
		t.Errorf("len(keys) = %d, want 4", got)
	}
}

func TestTokenManagerReplacesExpiredP384Key(t *testing.T) {
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(t.TempDir(), mk)
	if _, err := New(store, nil, nil); err != nil {
		t.Fatalf("New: %v", err)
	}

	// The only P-384 key is old enough to be removed, and the newer keys
	// don't include one, like with a TPM when ES384 was disabled for a
	// while.
	var keys tokenKeys
	commit, err := store.OpenForUpdate(tokenKeyFile, &keys)
	if err != nil {
		t.Fatalf("OpenForUpdate: %v", err)
	}
	var p384, others []*tokenKey
	for _, k := range keys.Keys {
		pk, err := x509.ParsePKCS8PrivateKey(k.Key)
		if err != nil {
			t.Fatalf("ParsePKCS8PrivateKey: %v", err)
		}
		k.privKey = pk.(privateKey)
		if isP384Key(k) {
			p384 = append(p384, k)
		} else {
			others = append(others, k)
		}
	}
	if len(p384) != 1 {
		t.Fatalf("%d P-384 keys, want 1", len(p384))
	}
	oldID := p384[0].ID
	p384[0].CreationTime = time.Now().UTC().Add(-8 * 24 * time.Hour)
	keys.Keys = append(p384, others...)
	if err := commit(true, nil); err != nil {
		t.Fatalf("commit: %v", err)
	}

	tm, err := New(store, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if slices.ContainsFunc(tm.keys.Keys, func(k *tokenKey) bool { return k.ID == oldID }) {
		t.Error("old P-384 key wasn't removed")
	}
	if !slices.ContainsFunc(tm.keys.Keys, isP384Key) {
		t.Fatal("no P-384 key")
	}
	if _, err := tm.CreateToken(jwt.MapClaims{"sub": "test"}, "ES384"); err != nil {
		t.Errorf("CreateToken(ES384): %v", err)
	}
}

func TestTokenManagerP384Failure(t *testing.T) {
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(t.TempDir(), mk)
	tm, err := New(store, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tm.createP384Key = func() (*tokenKey, error) {
		return nil, errors.New("no P-384")
	}

	// ageKeys makes all the keys 25 hours old, so that the next rotation
	// creates new keys. With dropP384, it also removes the P-384 keys.
	ageKeys := func(dropP384 bool) {
		t.Helper()
		var keys tokenKeys
		commit, err := store.OpenForUpdate(tokenKeyFile, &keys)
		if err != nil {
			t.Fatalf("OpenForUpdate: %v", err)
		}
		keys.Keys = slices.DeleteFunc(keys.Keys, func(k *tokenKey) bool {
			k.CreationTime = time.Now().UTC().Add(-25 * time.Hour)
			if !dropP384 {
				return false
			}
			pk, err := x509.ParsePKCS8PrivateKey(k.Key)
			if err != nil {
				t.Fatalf("ParsePKCS8PrivateKey: %v", err)
			}
			k.privKey = pk.(privateKey)
			return isP384Key(k)
		})
		if err := commit(true, nil); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}
	numKeys := func() int {
		tm.mu.Lock()
		defer tm.mu.Unlock()
		return len(tm.keys.Keys)
	}

	// With a P-384 key, the other keys rotate.
	ageKeys(false)
	n := numKeys()
	if err := tm.rotateKeys(false); err != nil {
		t.Fatalf("rotateKeys: %v", err)
	}
	if got, want := numKeys(), n+3; got != want {
		t.Errorf("%d keys, want %d", got, want)
	}

	// Without a P-384 key, the other keys still rotate during routine
	// rotation, but EnableES384 fails.
	ageKeys(true)
	n = numKeys() - 1
	if err := tm.rotateKeys(false); err != nil {
		t.Fatalf("rotateKeys: %v", err)
	}
	if got, want := numKeys(), n+3; got != want {
		t.Errorf("%d keys, want %d", got, want)
	}
	tm.mu.Lock()
	tm.es384 = false
	tm.mu.Unlock()
	if err := tm.EnableES384(); err == nil {
		t.Error("EnableES384 succeeded")
	}
	tm.mu.Lock()
	es384 := tm.es384
	tm.mu.Unlock()
	if es384 {
		t.Error("ES384 is enabled after EnableES384 failed")
	}
}
