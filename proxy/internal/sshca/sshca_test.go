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

package sshca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/storage/crypto"
	"github.com/c2FmZQ/tpm"
	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/go-tpm-tools/simulator"
	"golang.org/x/crypto/ssh"

	"github.com/c2FmZQ/tlsproxy/proxy/internal/fromctx"
)

func newCA(t *testing.T, tpm *tpm.TPM) *SSHCA {
	dir := t.TempDir()
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	opts := Options{
		Name:                "sshca-test",
		PublicKeyEndpoint:   "https://ssh.example.com/ca",
		CertificateEndpoint: "https://ssh.example.com/cert",
		Store:               storage.New(dir, mk),
		TPM:                 tpm,
	}
	ca, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return ca
}

func TestNewSSHCA(t *testing.T) {
	ca := newCA(t, nil)
	if ca.db == nil {
		t.Fatal("ssh.example.com doesn't exist")
	}
	if ca.db.PrivateKey == nil {
		t.Fatal("ca key is not set")
	}
}

func TestCertificate(t *testing.T) {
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
			m := newCA(t, tc.tpm)
			mux := http.NewServeMux()
			mux.HandleFunc("/ca", m.ServePublicKey)
			mux.HandleFunc("/cert", func(w http.ResponseWriter, req *http.Request) {
				req = req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{
					"email": "alice@example.com",
				}))
				m.ServeCertificate(w, req)
			})
			server := httptest.NewServer(mux)
			defer server.Close()
			resp, err := http.Get(server.URL + "/ca")
			if err != nil {
				t.Fatalf("Get(/ca): %v", err)
			}
			defer resp.Body.Close()
			caKeyBytes, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("key body: %v", err)
			}
			caKey, _, _, _, err := ssh.ParseAuthorizedKey(caKeyBytes)
			if err != nil {
				t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
			}

			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("ed25519.GenerateKey: %v", err)
			}
			sshPub, err := ssh.NewPublicKey(pub)
			if err != nil {
				t.Fatalf("ssh.NewPublicKey: %v", err)
			}

			t.Run("text/plain", func(t *testing.T) {
				req, err := http.NewRequest("POST", server.URL+"/cert", bytes.NewReader(ssh.MarshalAuthorizedKey(sshPub)))
				if err != nil {
					t.Fatalf("http.NewRequest: %v", err)
				}
				req.Header.Set("content-type", "text/plain")
				if resp, err = http.DefaultClient.Do(req); err != nil {
					t.Fatalf("Post(/cert): %v", err)
				}
				defer resp.Body.Close()
				certBytes, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("cert body: %v", err)
				}

				c, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
				if err != nil {
					t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
				}
				cert, ok := c.(*ssh.Certificate)
				if !ok {
					t.Fatalf("Parsed cert is %T", c)
				}

				if got, want := cert.SignatureKey.Marshal(), caKey.Marshal(); !bytes.Equal(got, want) {
					t.Fatalf("cert.SignatureKey doesn't match caKey")
				}
				if got, want := cert.Key.Marshal(), sshPub.Marshal(); !bytes.Equal(got, want) {
					t.Fatalf("cert.Key doesn't match sshKey")
				}
				if got, want := cert.KeyId, "alice@example.com"; got != want {
					t.Fatalf("cert.KeyId = %q, want %q", got, want)
				}
				if len(cert.ValidPrincipals) != 1 {
					t.Fatalf("cert.Principals = %v", cert.ValidPrincipals)
				}
				if got, want := cert.ValidPrincipals[0], "alice@example.com"; got != want {
					t.Fatalf("cert.ValidPrincipals[0] = %q, want %q", got, want)
				}
				if got, want := cert.ValidBefore-cert.ValidAfter, uint64(300+600); got != want {
					t.Fatalf("cert validity = %d, want %d", got, want)
				}
			})
			t.Run("application/x-www-form-urlencoded", func(t *testing.T) {
				values := url.Values{}
				values.Set("key", string(ssh.MarshalAuthorizedKey(sshPub)))
				values.Set("ttl", "180")
				resp, err := http.PostForm(server.URL+"/cert", values)
				if err != nil {
					t.Fatalf("Post(/cert): %v", err)
				}
				defer resp.Body.Close()
				certBytes, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("cert body: %v", err)
				}

				c, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
				if err != nil {
					t.Fatalf("ssh.ParseAuthorizedKey: %v", err)
				}
				cert, ok := c.(*ssh.Certificate)
				if !ok {
					t.Fatalf("Parsed cert is %T", c)
				}

				if got, want := cert.SignatureKey.Marshal(), caKey.Marshal(); !bytes.Equal(got, want) {
					t.Fatalf("cert.SignatureKey doesn't match caKey")
				}
				if got, want := cert.Key.Marshal(), sshPub.Marshal(); !bytes.Equal(got, want) {
					t.Fatalf("cert.Key doesn't match sshKey")
				}
				if got, want := cert.KeyId, "alice@example.com"; got != want {
					t.Fatalf("cert.KeyId = %q, want %q", got, want)
				}
				if len(cert.ValidPrincipals) != 1 {
					t.Fatalf("cert.Principals = %v", cert.ValidPrincipals)
				}
				if got, want := cert.ValidPrincipals[0], "alice@example.com"; got != want {
					t.Fatalf("cert.ValidPrincipals[0] = %q, want %q", got, want)
				}
				if got, want := cert.ValidBefore-cert.ValidAfter, uint64(300+180); got != want {
					t.Fatalf("cert validity = %d, want %d", got, want)
				}
			})
			t.Run("invalid ttl", func(t *testing.T) {
				for _, ttl := range []string{"0", "-1", "-2000000000", "foo"} {
					values := url.Values{}
					values.Set("key", string(ssh.MarshalAuthorizedKey(sshPub)))
					values.Set("ttl", ttl)
					resp, err := http.PostForm(server.URL+"/cert", values)
					if err != nil {
						t.Fatalf("Post(/cert): %v", err)
					}
					resp.Body.Close()
					if got, want := resp.StatusCode, http.StatusBadRequest; got != want {
						t.Errorf("ttl=%s: status = %d, want %d", ttl, got, want)
					}
				}
			})
			t.Run("large ttl", func(t *testing.T) {
				for _, ttl := range []string{"864000", "9223372037", "9223372036854775807"} {
					values := url.Values{}
					values.Set("key", string(ssh.MarshalAuthorizedKey(sshPub)))
					values.Set("ttl", ttl)
					resp, err := http.PostForm(server.URL+"/cert", values)
					if err != nil {
						t.Fatalf("Post(/cert): %v", err)
					}
					certBytes, err := io.ReadAll(resp.Body)
					resp.Body.Close()
					if err != nil {
						t.Fatalf("cert body: %v", err)
					}
					c, _, _, _, err := ssh.ParseAuthorizedKey(certBytes)
					if err != nil {
						t.Fatalf("ttl=%s: ssh.ParseAuthorizedKey: %v", ttl, err)
					}
					cert := c.(*ssh.Certificate)
					if got, want := cert.ValidBefore-cert.ValidAfter, uint64(300+7*86400); got != want {
						t.Errorf("ttl=%s: cert validity = %d, want %d", ttl, got, want)
					}
				}
			})
		})
	}
}

func TestCertificateSlowRequest(t *testing.T) {
	m := newCA(t, nil)
	withClaims := func(req *http.Request) *http.Request {
		req.Header.Set("content-type", "text/plain")
		return req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{
			"email": "alice@example.com",
		}))
	}

	// A request whose body never finishes.
	pr, pw := io.Pipe()
	defer pw.Close()
	go m.ServeCertificate(httptest.NewRecorder(), withClaims(httptest.NewRequest("POST", "https://example.com/cert", pr)))

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	done := make(chan int)
	go func() {
		w := httptest.NewRecorder()
		m.ServeCertificate(w, withClaims(httptest.NewRequest("POST", "https://example.com/cert", bytes.NewReader(ssh.MarshalAuthorizedKey(sshPub)))))
		done <- w.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Errorf("ServeCertificate = %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeCertificate is blocked by another request")
	}
}

func TestGroupPrincipals(t *testing.T) {
	dir := t.TempDir()
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	groups := map[string][]string{
		"alice@example.com": {"admins", "other", "ssh-users"},
		"bob@example.com":   {"other"},
	}
	opts := Options{
		Name:                "sshca-test",
		CertificateEndpoint: "https://ssh.example.com/cert",
		Store:               storage.New(dir, mk),
		GroupPrincipals:     []string{"ssh-users", "admins"},
		GroupsForEmail:      func(email string) []string { return groups[email] },
	}
	if _, err := New(Options{Name: "x", Store: opts.Store, GroupPrincipals: opts.GroupPrincipals}); err == nil {
		t.Error("New() without GroupsForEmail succeeded unexpectedly")
	}
	m, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}

	for _, tc := range []struct {
		email          string
		wantCode       int
		wantPrincipals []string
	}{
		{"alice@example.com", http.StatusOK, []string{"alice@example.com", "group:admins", "group:ssh-users"}},
		{"bob@example.com", http.StatusOK, []string{"bob@example.com"}},
		{"carol@example.com", http.StatusOK, []string{"carol@example.com"}},
		{"ssh-users", http.StatusOK, []string{"ssh-users"}},
		{"group:ssh-users", http.StatusForbidden, nil},
		{"group:", http.StatusForbidden, nil},
	} {
		req := httptest.NewRequest("POST", "https://example.com/cert", bytes.NewReader(ssh.MarshalAuthorizedKey(sshPub)))
		req.Header.Set("content-type", "text/plain")
		req = req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{"email": tc.email}))
		w := httptest.NewRecorder()
		m.ServeCertificate(w, req)
		if got, want := w.Code, tc.wantCode; got != want {
			t.Errorf("%s: POST ServeCertificate = %d, want %d", tc.email, got, want)
			continue
		}

		// The GET page shows the same principals.
		getReq := httptest.NewRequest("GET", "https://example.com/cert", nil)
		getReq = getReq.WithContext(fromctx.WithClaims(getReq.Context(), jwt.MapClaims{"email": tc.email}))
		getW := httptest.NewRecorder()
		m.ServeCertificate(getW, getReq)
		if got, want := getW.Code, tc.wantCode; got != want {
			t.Errorf("%s: GET ServeCertificate = %d, want %d", tc.email, got, want)
		}
		if tc.wantCode != http.StatusOK {
			continue
		}
		var parts []string
		for _, p := range tc.wantPrincipals {
			parts = append(parts, "<b>"+p+"</b>")
		}
		if want := "[" + strings.Join(parts, ", ") + "]"; !strings.Contains(getW.Body.String(), want) {
			t.Errorf("%s: GET body doesn't contain %q", tc.email, want)
		}

		c, _, _, _, err := ssh.ParseAuthorizedKey(w.Body.Bytes())
		if err != nil {
			t.Fatalf("%s: ssh.ParseAuthorizedKey: %v", tc.email, err)
		}
		cert := c.(*ssh.Certificate)
		if got, want := cert.KeyId, tc.email; got != want {
			t.Errorf("%s: cert.KeyId = %q, want %q", tc.email, got, want)
		}
		if got, want := cert.ValidPrincipals, tc.wantPrincipals; !slices.Equal(got, want) {
			t.Errorf("%s: cert.ValidPrincipals = %q, want %q", tc.email, got, want)
		}
	}
}

func TestGroupPrefixEmailWithoutGroupPrincipals(t *testing.T) {
	m := newCA(t, nil)
	for _, method := range []string{"GET", "POST"} {
		req := httptest.NewRequest(method, "https://example.com/cert", nil)
		req = req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{"email": "group:ssh-users"}))
		w := httptest.NewRecorder()
		m.ServeCertificate(w, req)
		if got, want := w.Code, http.StatusForbidden; got != want {
			t.Errorf("%s ServeCertificate = %d, want %d", method, got, want)
		}
	}
}

func TestSSHCASecurityChecks(t *testing.T) {
	m := newCA(t, nil)

	// 1. PrivateKey in memory must be wiped after initCA().
	var nonZero bool
	for _, b := range m.db.PrivateKey {
		if b != 0 {
			nonZero = true
			break
		}
	}
	if nonZero {
		t.Errorf("ca.db.PrivateKey was not wiped in memory after initCA()")
	}

	withClaims := func(req *http.Request) *http.Request {
		req.Header.Set("content-type", "text/plain")
		return req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{
			"email": "alice@example.com",
		}))
	}

	// 2. Weak 1024-bit RSA key must be rejected.
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024): %v", err)
	}
	weakSSHPub, err := ssh.NewPublicKey(&weakRSA.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey(weakRSA): %v", err)
	}
	w := httptest.NewRecorder()
	m.ServeCertificate(w, withClaims(httptest.NewRequest("POST", "https://example.com/cert", bytes.NewReader(ssh.MarshalAuthorizedKey(weakSSHPub)))))
	if got, want := w.Code, http.StatusBadRequest; got != want {
		t.Errorf("ServeCertificate(1024-bit RSA) = %d, want %d", got, want)
	}

	// 3. Submitting the CA's own public key must be rejected.
	caPubBytes := ssh.MarshalAuthorizedKey(m.signer.PublicKey())
	w2 := httptest.NewRecorder()
	m.ServeCertificate(w2, withClaims(httptest.NewRequest("POST", "https://example.com/cert", bytes.NewReader(caPubBytes))))
	if got, want := w2.Code, http.StatusBadRequest; got != want {
		t.Errorf("ServeCertificate(CA own key) = %d, want %d", got, want)
	}
}

func TestDefaultKeyType(t *testing.T) {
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
	for _, tc := range []struct {
		name string
		tpm  *tpm.TPM
		want string
	}{
		{"Without TPM", nil, ssh.KeyAlgoECDSA384},
		{"With TPM", tpmSim, ssh.KeyAlgoECDSA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := newCA(t, tc.tpm)
			if got := ca.signer.PublicKey().Type(); got != tc.want {
				t.Errorf("key type = %q, want %q", got, tc.want)
			}
		})
	}
}
