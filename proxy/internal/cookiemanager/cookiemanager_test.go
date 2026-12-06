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

package cookiemanager

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/storage/crypto"
	jwt "github.com/golang-jwt/jwt/v5"

	"github.com/c2FmZQ/tlsproxy/proxy/internal/tokenmanager"
)

func TestCookies(t *testing.T) {
	dir := t.TempDir()
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(dir, mk)
	tm, err := tokenmanager.New(store, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cm := New(tm, "idp", "example.com", "https://idp.example.com", 0, nil)

	recorder := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "http://example.com", nil)

	if err := cm.SetAuthTokenCookie(recorder, req, "test@example.com", "test@example.com", "session123", "example.com", nil); err != nil {
		t.Fatalf("SetAuthTokenCookie: %v", err)
	}

	cookies := func() {
		for _, c := range recorder.Header()["Set-Cookie"] {
			cookie, err := http.ParseSetCookie(c)
			if err != nil {
				t.Fatalf("http.ParseSetCookie: %v", err)
			}
			req.AddCookie(cookie)
		}
	}
	cookies()

	tok, _, err := cm.ValidateAuthTokenCookie(req)
	if err != nil {
		t.Fatalf("ValidateAuthTokenCookie: %v", err)
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatal("not jwt.MapClaims")
	}
	if got, want := claims["sub"], "test@example.com"; got != want {
		t.Errorf("sub = %q, want %q", got, want)
	}
	if got, want := claims["sid"], "session123"; got != want {
		t.Errorf("sid = %q, want %q", got, want)
	}

	recorder = httptest.NewRecorder()
	if err := cm.SetIDTokenCookie(recorder, req, claims, nil, ""); err != nil {
		t.Fatalf("cookie not set: %v", err)
	}
	cookies()
	if err := cm.ValidateIDTokenCookie(req, tok, ""); err != nil {
		t.Fatalf("ValidateIDTokenCookie: %v", err)
	}
	if err := cm.ValidateIDTokenCookie(req, tok, "ES256"); err != nil {
		t.Fatalf("ValidateIDTokenCookie(ES256): %v", err)
	}
	// When the algorithm changes, the cookie is no longer valid, and it
	// gets replaced.
	if err := cm.ValidateIDTokenCookie(req, tok, "ES384"); err == nil {
		t.Fatal("ValidateIDTokenCookie(ES384) succeeded with an ES256 token, want error")
	}
	recorder = httptest.NewRecorder()
	if err := cm.SetIDTokenCookie(recorder, req, claims, nil, "ES384"); err != nil {
		t.Fatalf("cookie not set: %v", err)
	}
	req.Header.Del("Cookie")
	cookies()
	if err := cm.ValidateIDTokenCookie(req, tok, "ES384"); err != nil {
		t.Fatalf("ValidateIDTokenCookie(ES384): %v", err)
	}
}

func TestSetAuthTokenCookieReservedClaims(t *testing.T) {
	dir := t.TempDir()
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateMasterKey: %v", err)
	}
	store := storage.New(dir, mk)
	tm, err := tokenmanager.New(store, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cm := New(tm, "idp", "example.com", "https://idp.example.com", 0, nil)

	recorder := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "http://example.com", nil)

	extra := map[string]any{
		"scope":     []string{"admin"},
		"client_id": "evil-client",
		"depth":     "2",
		"th":        []string{"fake-th"},
		"groups":    []string{"admins"},
		"nbf":       9999999999,
		"jti":       "forged-jti",
		"name":      "Alice",
	}
	if err := cm.SetAuthTokenCookie(recorder, req, "alice@example.com", "alice@example.com", "session123", "example.com", extra); err != nil {
		t.Fatalf("SetAuthTokenCookie: %v", err)
	}
	for _, c := range recorder.Header()["Set-Cookie"] {
		cookie, err := http.ParseSetCookie(c)
		if err != nil {
			t.Fatalf("http.ParseSetCookie: %v", err)
		}
		req.AddCookie(cookie)
	}
	tok, _, err := cm.ValidateAuthTokenCookie(req)
	if err != nil {
		t.Fatalf("ValidateAuthTokenCookie: %v", err)
	}
	claims := tok.Claims.(jwt.MapClaims)
	for _, reserved := range []string{"scope", "client_id", "depth", "th", "groups", "nbf", "jti"} {
		if v, exists := claims[reserved]; exists {
			t.Errorf("reserved claim %q was set from extraClaims: %v", reserved, v)
		}
	}
	if got, want := claims["name"], "Alice"; got != want {
		t.Errorf("name = %v, want %v", got, want)
	}
}
