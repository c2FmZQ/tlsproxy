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
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type keyEntry struct {
	pubPath  string
	certPath string
	pubLine  string
	pubKey   ssh.PublicKey
}

// certPathForKey returns the OpenSSH certificate path corresponding to a
// public key file (e.g. id_ed25519.pub -> id_ed25519-cert.pub).
func certPathForKey(pubPath string) string {
	if strings.HasSuffix(pubPath, ".pub") {
		return strings.TrimSuffix(pubPath, ".pub") + "-cert.pub"
	}
	return pubPath + "-cert.pub"
}

// loadPublicKey reads pubPath and ensures it contains exactly one valid SSH
// public key (ignoring blank lines and '#' comments).
func loadPublicKey(pubPath string) (*keyEntry, error) {
	data, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, err
	}
	var lines [][]byte
	for line := range bytes.Lines(data) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) != 1 {
		return nil, fmt.Errorf("%s should contain exactly one public key (found %d)", pubPath, len(lines))
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(lines[0])
	if err != nil {
		return nil, fmt.Errorf("parse public key %s: %w", pubPath, err)
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return nil, fmt.Errorf("%s contains a certificate, expected a public key", pubPath)
	}
	return &keyEntry{
		pubPath:  pubPath,
		certPath: certPathForKey(pubPath),
		pubLine:  string(lines[0]),
		pubKey:   pub,
	}, nil
}

// isCertCurrent reports whether certPath exists, contains a valid SSH
// certificate matching pubKey, and remains valid for at least margin after now.
func isCertCurrent(certPath string, pubKey ssh.PublicKey, now time.Time, margin time.Duration) bool {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return false
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok || cert.Key == nil {
		return false
	}
	if !bytes.Equal(cert.Key.Marshal(), pubKey.Marshal()) {
		return false
	}
	nowUnix := now.Unix()
	if nowUnix < 0 {
		return false
	}
	if uint64(nowUnix) < cert.ValidAfter {
		return false
	}
	if cert.ValidBefore == ssh.CertTimeInfinity {
		return true
	}
	if cert.ValidBefore > math.MaxInt64 {
		return true
	}
	validBefore := time.Unix(int64(cert.ValidBefore), 0)
	return !now.Add(margin).After(validBefore)
}

// atomicWriteFile writes data to a temporary file in the same directory as
// path and atomically renames it into place.
func atomicWriteFile(path string, data []byte, perm os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".ssh-cert-*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	defer func() {
		if retErr != nil {
			os.Remove(tmpName)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}

type issuedCert struct {
	raw  []byte
	cert *ssh.Certificate
}

// parseCertificates parses newline-delimited SSH certificates returned by the
// SSH CA and verifies that each certificate corresponds to the matching entry.
func parseCertificates(body []byte, entries []*keyEntry) ([]issuedCert, error) {
	var certLines [][]byte
	for line := range bytes.Lines(body) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		certLines = append(certLines, line)
	}
	if len(certLines) != len(entries) {
		return nil, fmt.Errorf("expected %d certificates, got %d", len(entries), len(certLines))
	}
	out := make([]issuedCert, len(entries))
	for i, line := range certLines {
		parsed, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			return nil, fmt.Errorf("parse certificate #%d: %w", i+1, err)
		}
		cert, ok := parsed.(*ssh.Certificate)
		if !ok {
			return nil, fmt.Errorf("certificate #%d is not an SSH certificate", i+1)
		}
		if cert.Key == nil || !bytes.Equal(cert.Key.Marshal(), entries[i].pubKey.Marshal()) {
			return nil, errors.New("returned certificate public key does not match requested key")
		}
		out[i] = issuedCert{
			raw:  append(bytes.Clone(line), '\n'),
			cert: cert,
		}
	}
	return out, nil
}
