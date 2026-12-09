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
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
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
			t.Run("multiple keys", func(t *testing.T) {
				pub2, _, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatalf("ed25519.GenerateKey: %v", err)
				}
				sshPub2, err := ssh.NewPublicKey(pub2)
				if err != nil {
					t.Fatalf("ssh.NewPublicKey: %v", err)
				}
				pub3, _, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatalf("ed25519.GenerateKey: %v", err)
				}
				sshPub3, err := ssh.NewPublicKey(pub3)
				if err != nil {
					t.Fatalf("ssh.NewPublicKey: %v", err)
				}
				wantKeys := []ssh.PublicKey{sshPub, sshPub2, sshPub3}

				verifyCerts := func(t *testing.T, certBytes []byte, wantValidity uint64) {
					t.Helper()
					checker := &ssh.CertChecker{
						IsUserAuthority: func(auth ssh.PublicKey) bool {
							return bytes.Equal(auth.Marshal(), caKey.Marshal())
						},
					}
					var certs []*ssh.Certificate
					for rest := certBytes; len(rest) > 0; {
						c, _, _, next, err := ssh.ParseAuthorizedKey(rest)
						if err != nil {
							t.Fatalf("ssh.ParseAuthorizedKey(cert %d): %v", len(certs), err)
						}
						cert, ok := c.(*ssh.Certificate)
						if !ok {
							t.Fatalf("Parsed cert %d is %T", len(certs), c)
						}
						certs = append(certs, cert)
						rest = next
					}
					if got, want := len(certs), len(wantKeys); got != want {
						t.Fatalf("got %d certs, want %d", got, want)
					}
					serials := make(map[uint64]bool, len(certs))
					for i, cert := range certs {
						if err := checker.CheckCert("alice@example.com", cert); err != nil {
							t.Errorf("cert[%d]: CheckCert: %v", i, err)
						}
						if got, want := cert.SignatureKey.Marshal(), caKey.Marshal(); !bytes.Equal(got, want) {
							t.Errorf("cert[%d].SignatureKey doesn't match caKey", i)
						}
						if got, want := cert.Key.Marshal(), wantKeys[i].Marshal(); !bytes.Equal(got, want) {
							t.Errorf("cert[%d].Key doesn't match wantKeys[%d]", i, i)
						}
						if got, want := cert.KeyId, "alice@example.com"; got != want {
							t.Errorf("cert[%d].KeyId = %q, want %q", i, got, want)
						}
						if got, want := cert.ValidPrincipals, []string{"alice@example.com"}; !slices.Equal(got, want) {
							t.Errorf("cert[%d].ValidPrincipals = %v, want %v", i, got, want)
						}
						if got := cert.ValidBefore - cert.ValidAfter; got != wantValidity {
							t.Errorf("cert[%d] validity = %d, want %d", i, got, wantValidity)
						}
						if cert.ValidAfter != certs[0].ValidAfter || cert.ValidBefore != certs[0].ValidBefore {
							t.Errorf("cert[%d] validity window [%d, %d] != cert[0] [%d, %d]", i, cert.ValidAfter, cert.ValidBefore, certs[0].ValidAfter, certs[0].ValidBefore)
						}
						if serials[cert.Serial] {
							t.Errorf("cert[%d] has duplicate serial %d", i, cert.Serial)
						}
						serials[cert.Serial] = true
					}
				}

				t.Run("text/plain", func(t *testing.T) {
					var body bytes.Buffer
					body.WriteString("# comment line\n\n")
					body.Write(ssh.MarshalAuthorizedKey(wantKeys[0]))
					body.WriteString("\r\n")
					body.Write(ssh.MarshalAuthorizedKey(wantKeys[1]))
					body.WriteString("# another comment\n")
					body.Write(ssh.MarshalAuthorizedKey(wantKeys[2]))

					req, err := http.NewRequest(http.MethodPost, server.URL+"/cert", &body)
					if err != nil {
						t.Fatalf("http.NewRequest: %v", err)
					}
					req.Header.Set("content-type", "text/plain")
					resp, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Fatalf("Post(/cert): %v", err)
					}
					defer resp.Body.Close()
					if got, want := resp.StatusCode, http.StatusOK; got != want {
						t.Fatalf("status = %d, want %d", got, want)
					}
					certBytes, err := io.ReadAll(resp.Body)
					if err != nil {
						t.Fatalf("cert body: %v", err)
					}
					verifyCerts(t, certBytes, 300+600)
				})

				t.Run("application/x-www-form-urlencoded", func(t *testing.T) {
					values := url.Values{}
					for _, k := range wantKeys {
						values.Add("key", string(ssh.MarshalAuthorizedKey(k)))
					}
					values.Set("ttl", "180")
					resp, err := http.PostForm(server.URL+"/cert", values)
					if err != nil {
						t.Fatalf("Post(/cert): %v", err)
					}
					defer resp.Body.Close()
					if got, want := resp.StatusCode, http.StatusOK; got != want {
						t.Fatalf("status = %d, want %d", got, want)
					}
					certBytes, err := io.ReadAll(resp.Body)
					if err != nil {
						t.Fatalf("cert body: %v", err)
					}
					verifyCerts(t, certBytes, 300+180)
				})

				t.Run("application/x-www-form-urlencoded multiline", func(t *testing.T) {
					var combined strings.Builder
					for _, k := range wantKeys {
						combined.Write(ssh.MarshalAuthorizedKey(k))
					}
					values := url.Values{}
					values.Set("key", combined.String())
					values.Set("ttl", "180")
					resp, err := http.PostForm(server.URL+"/cert", values)
					if err != nil {
						t.Fatalf("Post(/cert): %v", err)
					}
					defer resp.Body.Close()
					if got, want := resp.StatusCode, http.StatusOK; got != want {
						t.Fatalf("status = %d, want %d", got, want)
					}
					certBytes, err := io.ReadAll(resp.Body)
					if err != nil {
						t.Fatalf("cert body: %v", err)
					}
					verifyCerts(t, certBytes, 300+180)
				})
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

type testEventRecorder struct {
	events []string
}

func (r *testEventRecorder) Record(e string) {
	r.events = append(r.events, e)
}

func TestCertificateMultipleKeysValidation(t *testing.T) {
	dir := t.TempDir()
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	rec := &testEventRecorder{}
	ca, err := New(Options{
		Name:                "sshca-test",
		PublicKeyEndpoint:   "https://ssh.example.com/ca",
		CertificateEndpoint: "https://ssh.example.com/cert",
		Store:               storage.New(dir, mk),
		EventRecorder:       rec,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	newKey := func() string {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		sshPub, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatalf("ssh.NewPublicKey: %v", err)
		}
		return string(ssh.MarshalAuthorizedKey(sshPub))
	}
	validKey := newKey()
	validKey2 := newKey()
	caKey := string(ssh.MarshalAuthorizedKey(ca.signer.PublicKey()))

	distinctKeys := func(n int) []string {
		t.Helper()
		keys := make([]string, n)
		for i := range keys {
			keys[i] = newKey()
		}
		return keys
	}
	// certKeys returns the authorized_keys encoding of the key in each
	// certificate in body.
	certKeys := func(t *testing.T, body []byte) []string {
		t.Helper()
		var out []string
		for rest := body; len(rest) > 0; {
			c, _, _, next, err := ssh.ParseAuthorizedKey(rest)
			if err != nil {
				t.Fatalf("ssh.ParseAuthorizedKey(cert %d): %v", len(out), err)
			}
			cert, ok := c.(*ssh.Certificate)
			if !ok {
				t.Fatalf("Parsed cert %d is %T", len(out), c)
			}
			out = append(out, string(ssh.MarshalAuthorizedKey(cert.Key)))
			rest = next
		}
		return out
	}

	postFormBody := func(target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req = req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{
			"email": "alice@example.com",
		}))
		w := httptest.NewRecorder()
		ca.ServeCertificate(w, req)
		return w
	}
	postForm := func(values url.Values) *httptest.ResponseRecorder {
		return postFormBody("https://ssh.example.com/cert", values.Encode())
	}

	postPlain := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://ssh.example.com/cert", strings.NewReader(body))
		req.Header.Set("content-type", "text/plain")
		req = req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{
			"email": "alice@example.com",
		}))
		w := httptest.NewRecorder()
		ca.ServeCertificate(w, req)
		return w
	}

	t.Run("missing key", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Set("ttl", "180")
		w := postForm(values)
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("valid key followed by invalid key", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Add("key", validKey)
		values.Add("key", "not a valid key")
		w := postForm(values)
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("valid key followed by CA public key", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Add("key", validKey)
		values.Add("key", caKey)
		w := postForm(values)
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if got, want := w.Body.String(), "key #2: invalid key\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("duplicate key", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Add("key", validKey)
		values.Add("key", validKey2)
		values.Add("key", validKey)
		w := postForm(values)
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if got, want := w.Body.String(), "key #3: duplicate key\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("error identifies the bad key", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Add("key", validKey)
		values.Add("key", "not a valid key")
		w := postForm(values)
		if got, want := w.Body.String(), "key #2: invalid key\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
	})

	t.Run("error for a single key has no number", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Add("key", "not a valid key")
		w := postForm(values)
		if got, want := w.Body.String(), "invalid key\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
	})

	t.Run("key too large", func(t *testing.T) {
		rec.events = nil
		w := postPlain(validKey + "ssh-ed25519 " + strings.Repeat("A", maxKeySize) + "\n")
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if got, want := w.Body.String(), "key #2: key too large\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("form body too large", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Set("key", strings.Repeat("a", maxRequestBodySize))
		w := postForm(values)
		if got, want := w.Code, http.StatusRequestEntityTooLarge; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("too many keys", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		for _, k := range distinctKeys(maxKeysPerRequest + 1) {
			values.Add("key", k)
		}
		w := postForm(values)
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if got, want := w.Body.String(), "too many keys\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("maximum number of keys", func(t *testing.T) {
		rec.events = nil
		keys := distinctKeys(maxKeysPerRequest)
		values := url.Values{}
		for _, k := range keys {
			values.Add("key", k)
		}
		w := postForm(values)
		if got, want := w.Code, http.StatusOK; got != want {
			t.Fatalf("status = %d, want %d: %s", got, want, w.Body)
		}
		if got, want := certKeys(t, w.Body.Bytes()), keys; !slices.Equal(got, want) {
			t.Errorf("cert keys = %v, want %v", got, want)
		}
		if got, want := len(rec.events), maxKeysPerRequest; got != want {
			t.Errorf("len(events) = %d, want %d", got, want)
		}
	})

	t.Run("repeated and multiline keys keep their order", func(t *testing.T) {
		keys := distinctKeys(4)
		values := url.Values{}
		values.Add("key", keys[0]+"# comment\n"+keys[1])
		values.Add("key", keys[2])
		values.Add("key", "\n"+keys[3])
		w := postForm(values)
		if got, want := w.Code, http.StatusOK; got != want {
			t.Fatalf("status = %d, want %d: %s", got, want, w.Body)
		}
		if got, want := certKeys(t, w.Body.Bytes()), keys; !slices.Equal(got, want) {
			t.Errorf("cert keys = %v, want %v", got, want)
		}
	})

	t.Run("key and its own certificate", func(t *testing.T) {
		key := newKey()
		w := postPlain(key)
		if got, want := w.Code, http.StatusOK; got != want {
			t.Fatalf("status = %d, want %d: %s", got, want, w.Body)
		}
		cert := w.Body.String()
		rec.events = nil
		w = postPlain(key + cert)
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if got, want := w.Body.String(), "key #2: duplicate key\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("malformed form body", func(t *testing.T) {
		rec.events = nil
		w := postFormBody("https://ssh.example.com/cert", "key=%zz")
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("query string is ignored", func(t *testing.T) {
		values := url.Values{}
		values.Set("key", validKey)
		w := postFormBody("https://ssh.example.com/cert?a=1;b=2&key=foo", values.Encode())
		if got, want := w.Code, http.StatusOK; got != want {
			t.Fatalf("status = %d, want %d: %s", got, want, w.Body)
		}
		if got, want := certKeys(t, w.Body.Bytes()), []string{validKey}; !slices.Equal(got, want) {
			t.Errorf("cert keys = %v, want %v", got, want)
		}
	})

	t.Run("records one event per issued cert", func(t *testing.T) {
		rec.events = nil
		values := url.Values{}
		values.Add("key", validKey)
		values.Add("key", validKey2)
		w := postForm(values)
		if got, want := w.Code, http.StatusOK; got != want {
			t.Fatalf("status = %d, want %d", got, want)
		}
		if got, want := len(rec.events), 2; got != want {
			t.Errorf("len(events) = %d (%v), want %d", got, rec.events, want)
		}
	})

	t.Run("text/plain empty or comments only", func(t *testing.T) {
		for _, body := range []string{"", "   \n\r\n", "# only a comment\n"} {
			rec.events = nil
			w := postPlain(body)
			if got, want := w.Code, http.StatusBadRequest; got != want {
				t.Errorf("body=%q: status = %d, want %d", body, got, want)
			}
			if len(rec.events) != 0 {
				t.Errorf("body=%q: events = %v, want none", body, rec.events)
			}
		}
	})

	t.Run("text/plain valid key followed by invalid line", func(t *testing.T) {
		rec.events = nil
		w := postPlain(validKey + "not a valid key\n")
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("text/plain too many keys", func(t *testing.T) {
		rec.events = nil
		w := postPlain(strings.Join(distinctKeys(maxKeysPerRequest+1), ""))
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if got, want := w.Body.String(), "too many keys\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("text/plain maximum number of keys", func(t *testing.T) {
		keys := distinctKeys(maxKeysPerRequest)
		w := postPlain(strings.Join(keys, ""))
		if got, want := w.Code, http.StatusOK; got != want {
			t.Fatalf("status = %d, want %d: %s", got, want, w.Body)
		}
		if got, want := certKeys(t, w.Body.Bytes()), keys; !slices.Equal(got, want) {
			t.Errorf("cert keys = %v, want %v", got, want)
		}
	})

	t.Run("form fits the largest keys", func(t *testing.T) {
		// Base64 keys of maxKeySize bytes. They aren't valid keys, but
		// they must be rejected as such, not as a body that is too large.
		var keys []string
		for range maxKeysPerRequest {
			b := make([]byte, maxKeySize)
			if _, err := rand.Read(b); err != nil {
				t.Fatalf("rand.Read: %v", err)
			}
			prefix := "ssh-ed25519 "
			k := prefix + base64.StdEncoding.EncodeToString(b)
			keys = append(keys, k[:maxKeySize]+"\n")
		}
		values := url.Values{}
		values.Set("key", strings.Join(keys, ""))
		values.Set("ttl", "180")
		if got, max := len(values.Encode()), maxRequestBodySize; got > max {
			t.Fatalf("form body is %d bytes, max %d", got, max)
		}
		w := postForm(values)
		if got, want := w.Code, http.StatusBadRequest; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if got, want := w.Body.String(), "key #1: invalid key\n"; got != want {
			t.Errorf("body = %q, want %q", got, want)
		}
	})

	t.Run("text/plain body too large", func(t *testing.T) {
		rec.events = nil
		w := postPlain(strings.Repeat("a", maxRequestBodySize+1))
		if got, want := w.Code, http.StatusRequestEntityTooLarge; got != want {
			t.Errorf("status = %d, want %d", got, want)
		}
		if len(rec.events) != 0 {
			t.Errorf("events = %v, want none", rec.events)
		}
	})

	t.Run("text/plain records one event per issued cert", func(t *testing.T) {
		rec.events = nil
		w := postPlain(validKey + validKey2)
		if got, want := w.Code, http.StatusOK; got != want {
			t.Fatalf("status = %d, want %d", got, want)
		}
		if got, want := len(rec.events), 2; got != want {
			t.Errorf("len(events) = %d (%v), want %d", got, rec.events, want)
		}
	})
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

func TestMLDSAAndCompositeKeys(t *testing.T) {
	m44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(44): %v", err)
	}
	m65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(65): %v", err)
	}
	m87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(87): %v", err)
	}
	comp, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("ssh.GenerateCompositeKey: %v", err)
	}

	var clientKeys []ssh.PublicKey
	for _, k := range []any{m44.PublicKey(), m65.PublicKey(), m87.PublicKey(), comp.Public()} {
		pub, err := ssh.NewPublicKey(k)
		if err != nil {
			t.Fatalf("ssh.NewPublicKey(%T): %v", k, err)
		}
		clientKeys = append(clientKeys, pub)
	}

	for _, tc := range []struct {
		caKeyType string
		wantAlgo  string
	}{
		{"mldsa44-ed25519", ssh.KeyAlgoMLDSA44Ed25519},
		{ssh.KeyAlgoMLDSA44Ed25519, ssh.KeyAlgoMLDSA44Ed25519},
	} {
		t.Run("CA_"+tc.caKeyType, func(t *testing.T) {
			dir := t.TempDir()
			mk, err := crypto.CreateAESMasterKeyForTest()
			if err != nil {
				t.Fatalf("CreateAESMasterKeyForTest: %v", err)
			}
			store := storage.New(dir, mk)
			opts := Options{
				Name:                "sshca-mldsa",
				KeyType:             tc.caKeyType,
				PublicKeyEndpoint:   "https://ssh.example.com/ca",
				CertificateEndpoint: "https://ssh.example.com/cert",
				Store:               store,
			}
			ca, err := New(opts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if got := ca.signer.PublicKey().Type(); got != tc.wantAlgo {
				t.Fatalf("CA key type = %q, want %q", got, tc.wantAlgo)
			}
			// Reloading from storage must preserve the same CA key.
			ca2, err := New(opts)
			if err != nil {
				t.Fatalf("reload New: %v", err)
			}
			if !bytes.Equal(ca.signer.PublicKey().Marshal(), ca2.signer.PublicKey().Marshal()) {
				t.Fatal("reloaded CA public key differs")
			}

			checker := &ssh.CertChecker{
				IsUserAuthority: func(auth ssh.PublicKey) bool {
					return bytes.Equal(auth.Marshal(), ca2.signer.PublicKey().Marshal())
				},
			}
			for _, clientPub := range clientKeys {
				req := httptest.NewRequest(http.MethodPost, "https://ssh.example.com/cert", bytes.NewReader(ssh.MarshalAuthorizedKey(clientPub)))
				req.Header.Set("content-type", "text/plain")
				req = req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{
					"email": "alice@example.com",
				}))
				w := httptest.NewRecorder()
				ca2.ServeCertificate(w, req)
				if w.Code != http.StatusOK {
					t.Fatalf("ServeCertificate(%s) = %d: %s", clientPub.Type(), w.Code, w.Body.String())
				}
				parsed, _, _, _, err := ssh.ParseAuthorizedKey(w.Body.Bytes())
				if err != nil {
					t.Fatalf("ParseAuthorizedKey(%s): %v", clientPub.Type(), err)
				}
				cert, ok := parsed.(*ssh.Certificate)
				if !ok {
					t.Fatalf("expected *ssh.Certificate, got %T", parsed)
				}
				if err := checker.CheckCert("alice@example.com", cert); err != nil {
					t.Errorf("CheckCert(%s signed by %s): %v", clientPub.Type(), tc.caKeyType, err)
				}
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
	for _, kt := range []string{"mldsa-44", "mldsa-65", "mldsa-87", "mldsa44-ed25519", ssh.KeyAlgoMLDSA44Ed25519} {
		mk, err := crypto.CreateAESMasterKeyForTest()
		if err != nil {
			t.Fatalf("crypto.CreateMasterKey: %v", err)
		}
		_, err = New(Options{
			Name:                "sshca-test",
			KeyType:             kt,
			PublicKeyEndpoint:   "https://ssh.example.com/ca",
			CertificateEndpoint: "https://ssh.example.com/cert",
			Store:               storage.New(t.TempDir(), mk),
			TPM:                 tpmSim,
		})
		if err == nil || !strings.Contains(err.Error(), "unexpected key type") {
			t.Errorf("New(%q) with TPM: err = %v, want unexpected key type", kt, err)
		}
	}
}

func TestPureMLDSACAKeyTypes(t *testing.T) {
	// The pure ML-DSA algorithms can't be used for the CA's key.
	for _, kt := range []string{"mldsa-44", "mldsa-65", "MLDSA-87"} {
		mk, err := crypto.CreateAESMasterKeyForTest()
		if err != nil {
			t.Fatalf("crypto.CreateMasterKey: %v", err)
		}
		_, err = New(Options{
			Name:                "sshca-test",
			KeyType:             kt,
			PublicKeyEndpoint:   "https://ssh.example.com/ca",
			CertificateEndpoint: "https://ssh.example.com/cert",
			Store:               storage.New(t.TempDir(), mk),
		})
		if err == nil || !strings.Contains(err.Error(), "unexpected key type") {
			t.Errorf("New(%q): err = %v, want unexpected key type", kt, err)
		}
	}
}
