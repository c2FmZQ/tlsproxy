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
	"fmt"
	"strings"
)

// defaultProtocols is the default value of -protocols. HTTP/3 is opt-in:
// when UDP is blocked, trying it first would delay every connection until
// the QUIC handshake times out.
const defaultProtocols = "h2,http/1.1"

// protocols are the HTTP protocols that wssclient may use for the WebSocket
// connection. The order of preference is h3, h2, then http/1.1.
type protocols struct {
	h3, h2, http1 bool
}

// parseProtocols parses a comma-separated list of ALPN protocol IDs.
func parseProtocols(s string) (protocols, error) {
	var p protocols
	list := splitCommaList(s)
	if len(list) == 0 {
		return p, fmt.Errorf("-protocols: at least one of h3, h2, or http/1.1 is required")
	}
	for _, v := range list {
		switch strings.ToLower(v) {
		case "h3":
			p.h3 = true
		case "h2":
			p.h2 = true
		case "http/1.1":
			p.http1 = true
		default:
			return p, fmt.Errorf("-protocols: unknown protocol %q, want h3, h2, or http/1.1", v)
		}
	}
	return p, nil
}
