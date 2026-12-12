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

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// tokenExpiryMargin is how long a cached token must remain valid to be
// used.
const tokenExpiryMargin = time.Minute

// tokenCache stores access tokens in files, one per server, client ID, and
// set of scopes. A nil *tokenCache stores nothing.
type tokenCache struct {
	dir string
	now func() time.Time
}

func (c *tokenCache) path(baseURL, clientID string, scopes []string) string {
	scopes = slices.Clone(scopes)
	slices.Sort(scopes)
	h := sha256.Sum256([]byte(baseURL + "\n" + clientID + "\n" + strings.Join(scopes, " ")))
	return filepath.Join(c.dir, hex.EncodeToString(h[:16])+".token")
}

// load returns the cached token, or "" if there isn't one that is still
// valid.
func (c *tokenCache) load(baseURL, clientID string, scopes []string) string {
	if c == nil {
		return ""
	}
	b, err := os.ReadFile(c.path(baseURL, clientID, scopes))
	if err != nil {
		return ""
	}
	token := strings.TrimSpace(string(b))
	exp, err := tokenExpiration(token)
	if err != nil || c.now().Add(tokenExpiryMargin).After(exp) {
		return ""
	}
	return token
}

// save stores token in the cache, readable only by the user.
func (c *tokenCache) save(baseURL, clientID string, scopes []string, token string) error {
	if c == nil {
		return nil
	}
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(c.dir, ".token-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(token); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), c.path(baseURL, clientID, scopes))
}

// remove deletes the cached token, e.g. after the server rejected it.
func (c *tokenCache) remove(baseURL, clientID string, scopes []string) {
	if c == nil {
		return
	}
	os.Remove(c.path(baseURL, clientID, scopes))
}

// tokenExpiration returns the "exp" claim of a JWT, without verifying the
// token. The server verifies it.
func tokenExpiration(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, err
	}
	var claims struct {
		Exp *float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, err
	}
	if claims.Exp == nil {
		return time.Time{}, errors.New("token has no expiration")
	}
	return time.Unix(int64(*claims.Exp), 0), nil
}
