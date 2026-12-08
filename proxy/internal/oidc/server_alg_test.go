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

package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/storage/crypto"
	jwt "github.com/golang-jwt/jwt/v5"

	"github.com/c2FmZQ/tlsproxy/proxy/internal/cookiemanager"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/fromctx"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/tokenmanager"
)

func TestTokenAlgorithms(t *testing.T) {
	mk, err := crypto.CreateAESMasterKeyForTest()
	if err != nil {
		t.Fatalf("crypto.CreateAESMasterKeyForTest: %v", err)
	}
	tm, err := tokenmanager.New(storage.New(t.TempDir(), mk), nil, nil)
	if err != nil {
		t.Fatalf("tokenmanager.New: %v", err)
	}
	redirect := "https://app.example.com/callback"

	for _, tc := range []struct {
		idAlg, accessAlg         string
		wantIDAlg, wantAccessAlg string
		wantSupported            []string
	}{
		{"", "", "RS256", "ES256", []string{"RS256", "ES256"}},
		{"ES384", "ES384", "ES384", "ES384", []string{"RS256", "ES256", "ES384"}},
		{"EdDSA", "RS256", "EdDSA", "RS256", []string{"RS256", "ES256", "EdDSA"}},
	} {
		s := NewServer(ServerOptions{
			CookieManager:        cookiemanager.New(tm, "idp", "example.com", "https://idp.example.com", 0, nil),
			Clients:              []Client{{ID: "client", Secret: "secret", RedirectURI: []string{redirect}}},
			Scopes:               []string{"openid"},
			ACLMatcher:           func([]string, string) bool { return true },
			GroupsForEmail:       func(string) []string { return nil },
			EventRecorder:        nopRecorder{},
			Logger:               nopLogger{},
			IDTokenAlgorithm:     tc.idAlg,
			AccessTokenAlgorithm: tc.accessAlg,
		})
		withUser := func(req *http.Request) *http.Request {
			return req.WithContext(fromctx.WithClaims(req.Context(), jwt.MapClaims{"email": "alice@example.com", "sub": "alice"}))
		}

		w := httptest.NewRecorder()
		s.ServeConfig(w, httptest.NewRequest(http.MethodGet, "https://idp.example.com/.well-known/openid-configuration", nil))
		var cfg openIDConfiguration
		if err := json.NewDecoder(w.Body).Decode(&cfg); err != nil {
			t.Fatalf("json.Decode: %v", err)
		}
		if !slices.Equal(cfg.IDTokenSigningAlgValuesSupported, tc.wantSupported) {
			t.Errorf("id_token_signing_alg_values_supported = %v, want %v", cfg.IDTokenSigningAlgValuesSupported, tc.wantSupported)
		}

		args := url.Values{
			"response_type": {"code"},
			"client_id":     {"client"},
			"redirect_uri":  {redirect},
			"scope":         {"openid"},
		}
		w = httptest.NewRecorder()
		s.ServeAuthorization(w, withUser(httptest.NewRequest(http.MethodGet, "https://idp.example.com/authorization?"+args.Encode(), nil)))
		if w.Code != http.StatusOK {
			t.Fatalf("GET: code %d", w.Code)
		}
		var requestID string
		s.mu.Lock()
		for _, v := range s.codes {
			requestID = v.requestID
		}
		s.mu.Unlock()

		form := url.Values{"request_id": {requestID}, "approve": {"true"}}
		req := httptest.NewRequest(http.MethodPost, "https://idp.example.com/authorization", strings.NewReader(form.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		w = httptest.NewRecorder()
		s.ServeAuthorization(w, withUser(req))
		var redir struct {
			Redirect string `json:"redirect"`
		}
		if err := json.NewDecoder(w.Body).Decode(&redir); err != nil {
			t.Fatalf("json.Decode: %v", err)
		}
		u, err := url.Parse(redir.Redirect)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}

		form = url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {u.Query().Get("code")},
			"client_id":     {"client"},
			"client_secret": {"secret"},
			"redirect_uri":  {redirect},
		}
		req = httptest.NewRequest(http.MethodPost, "https://idp.example.com/token", strings.NewReader(form.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		w = httptest.NewRecorder()
		s.ServeToken(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("ServeToken: code %d", w.Code)
		}
		var resp struct {
			AccessToken string `json:"access_token"`
			IDToken     string `json:"id_token"`
		}
		if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
			t.Fatalf("json.Decode: %v", err)
		}
		for _, tok := range []struct {
			name, value, want string
		}{
			{"access_token", resp.AccessToken, tc.wantAccessAlg},
			{"id_token", resp.IDToken, tc.wantIDAlg},
		} {
			parsed, err := tm.ValidateToken(tok.value)
			if err != nil {
				t.Fatalf("ValidateToken(%s): %v", tok.name, err)
			}
			if got := parsed.Method.Alg(); got != tok.want {
				t.Errorf("%s alg = %q, want %q", tok.name, got, tok.want)
			}
		}
	}
}
