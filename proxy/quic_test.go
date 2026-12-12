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

//go:build !noquic

package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c2FmZQ/http3-go"
	quicapi "github.com/c2FmZQ/quic-api"
	"github.com/c2FmZQ/websocket"
	"github.com/quic-go/quic-go"
	"golang.org/x/time/rate"

	"github.com/c2FmZQ/tlsproxy/certmanager"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/netw"
)

func TestQUICConnections(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	intCA, err := certmanager.New("internal-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	be1 := newTCPServer(t, ctx, "TCP Backend", nil)
	be2 := newQUICServer(t, ctx, "QUIC Backend", []string{"h3", "imap"}, intCA)
	be3 := newHTTPServer(t, ctx, "HTTPS Backend", intCA)
	be4 := newHTTPServer(t, ctx, "HTTP Backend", nil)

	h2Value := "h2"

	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(1000),
		Backends: []*Backend{
			// TCP backend
			{
				ServerNames: Strings{
					"tcp.example.com",
				},
				Mode: "TCP",
				Addresses: Strings{
					be1.listener.Addr().String(),
				},
				ALPNProtos: &Strings{
					"h2",
					"http/1.1",
				},
				ForwardRateLimit: 1000,
			},
			// QUIC backend
			{
				ServerNames: Strings{
					"quic.example.com",
				},
				Mode: "QUIC",
				Addresses: Strings{
					be2.listener.Addr().String(),
				},
				ALPNProtos: &Strings{
					"h3",
					"imap",
				},
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "quic-internal.example.com",
				ForwardRateLimit:  1000,
			},
			// HTTPS backend
			{
				ServerNames: Strings{
					"https.example.com",
				},
				Addresses: Strings{
					be3.String(),
				},
				Mode:              "HTTPS",
				BackendProto:      &h2Value,
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "https-internal.example.com",
			},
			// HTTP backend
			{
				ServerNames: Strings{
					"http.example.com",
				},
				Addresses: Strings{
					be4.String(),
				},
				Mode:         "HTTP",
				BackendProto: &h2Value,
			},
			// Local backend
			{
				ServerNames: Strings{
					"local.example.com",
				},
				Mode: "LOCAL",
				ALPNProtos: &Strings{
					"h3",
				},
				DocumentRoot: ".",
			},
		},
	}
	proxy := newTestProxy(cfg, extCA)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	for _, tc := range []struct {
		desc, host, want string
		protos           []string
		expError         bool
		quic             bool
		datagram         bool
		http             bool
	}{
		{desc: "Hit TCP backend with TLS", host: "tcp.example.com", want: "Hello from TCP Backend\n", protos: []string{"http/1.1"}},
		{desc: "Hit TCP backend with QUIC", host: "tcp.example.com", want: "Hello from TCP Backend\n", protos: []string{"http/1.1"}, quic: true},
		{desc: "Hit TCP backend with TLS", host: "tcp.example.com", want: "Hello from TCP Backend\n", protos: []string{"h2"}},
		{desc: "Hit TCP backend with QUIC", host: "tcp.example.com", want: "Hello from TCP Backend\n", protos: []string{"h2"}, quic: true},
		{desc: "Hit HTTPS backend with QUIC", host: "https.example.com", want: "HTTP/3.0 200 OK\n[HTTPS Backend] /proxy.go\n", http: true},
		{desc: "Hit HTTP (H2C) backend with QUIC", host: "http.example.com", want: "HTTP/3.0 200 OK\n[HTTP Backend] /proxy.go\n", http: true},
		{desc: "Hit QUIC backend with TLS h3", host: "quic.example.com", want: "Hello from QUIC Backend\n", protos: []string{"h3"}, expError: true},
		{desc: "Hit QUIC backend with TLS imap", host: "quic.example.com", want: "Hello from QUIC Backend\n", protos: []string{"imap"}},
		{desc: "Hit QUIC backend with QUIC h3", host: "quic.example.com", want: "Hello from QUIC Backend\n", protos: []string{"h3"}, quic: true},
		{desc: "Hit QUIC backend with QUIC imap", host: "quic.example.com", want: "Hello from QUIC Backend\n", protos: []string{"imap"}, quic: true},
		{desc: "Hit QUIC backend with QUIC datagram", host: "quic.example.com", want: "Received 7-byte datagram", protos: []string{"h3"}, datagram: true},
		{desc: "Hit LOCAL backend with QUIC h3", host: "local.example.com", want: "HTTP/3.0 200 OK", protos: []string{"h3"}, http: true},
	} {
		var got string
		var err error
		if tc.datagram {
			got, err = quicDatagram(tc.host, proxy.quicTransport.(*netw.QUICTransport).Addr().String(), "Hello!\n", extCA, tc.protos)
		} else if tc.http {
			got, err = h3Get(tc.host, proxy.quicTransport.(*netw.QUICTransport).Addr().String(), "/proxy.go", extCA)
		} else if tc.quic {
			got, err = quicGet(tc.host, proxy.quicTransport.(*netw.QUICTransport).Addr().String(), "Hello!\n", extCA, tc.protos)
		} else {
			got, _, err = tlsGet(tc.host, proxy.listener.Addr().String(), "Hello!\n", extCA, nil, tc.protos)
		}
		if tc.expError != (err != nil) {
			t.Errorf("%s: Got error %v, want %v", tc.desc, (err != nil), tc.expError)
			t.Logf("Body: %q err: %v", got, err)
			continue
		}
		if err != nil {
			continue
		}
		if tc.http {
			if !strings.HasPrefix(got, tc.want) {
				t.Errorf("%s: Got %q, want %q", tc.desc, got, tc.want)
			}
		} else if got != tc.want {
			t.Errorf("%s: Got %q, want %q", tc.desc, got, tc.want)
		}
	}
}

func TestReverseProxyGetPost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	intCA, err := certmanager.New("internal-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	// Backends for HTTP and HTTPS.
	be1 := newHTTPServer(t, ctx, "http", nil)
	be2 := newHTTPServer(t, ctx, "https", intCA)

	h2Value := "h2"

	cfg := &Config{
		MaxOpen: newPtr(100),
		Backends: []*Backend{
			// HTTP
			{
				ServerNames: Strings{
					"http.example.com",
				},
				Addresses: Strings{
					be1.String(),
				},
				Mode: "HTTP",
			},
			// HTTP H2C
			{
				ServerNames: Strings{
					"h2c.example.com",
				},
				Addresses: Strings{
					be1.String(),
				},
				Mode:         "HTTP",
				BackendProto: &h2Value,
			},
			// HTTPS
			{
				ServerNames: Strings{
					"https.example.com",
				},
				Addresses: Strings{
					be2.String(),
				},
				Mode:              "HTTPS",
				ForwardRootCAs:    Strings{intCA.RootCAPEM()},
				ForwardServerName: "https-internal.example.com",
			},
		},
	}
	if err := proxy.Reconfigure(cfg); err != nil {
		t.Fatalf("proxy.Reconfigure: %v", err)
	}

	dir := t.TempDir()
	filename := filepath.Join(dir, "postdata")
	if err := os.WriteFile(filename, []byte("foo bar 1 2 3"), 0o644); err != nil {
		t.Fatalf("os.Writefile: %v", err)
	}

	openOrDie := func(name string) *os.File {
		f, err := os.Open(name)
		if err != nil {
			t.Fatalf("os.Open(%q): %v", name, err)
		}
		return f
	}

	doReq := func(method, host, path string, body io.ReadCloser, http3 bool) (string, error) {
		if !http3 {
			body, _, err := httpOp(host, proxy.listener.Addr().String(), path, method, body, extCA, nil)
			return body, err
		}
		qt, ok := proxy.quicTransport.(*netw.QUICTransport)
		if !ok {
			t.Fatalf("proxy.quicTransport is %T", proxy.quicTransport)
		}
		return h3Op(host, qt.Addr().String(), path, method, body, extCA)
	}

	for _, tc := range []struct {
		desc, host, method, path string
		http3                    bool
		body                     io.ReadCloser
		want                     string
	}{
		{
			desc:   "HTTP GET /",
			host:   "http.example.com",
			method: "GET",
			path:   "/",
			want:   "HTTP/2.0 200 OK\n[http] /\n",
		},
		{
			desc:   "H2C HTTP GET /",
			host:   "h2c.example.com",
			method: "GET",
			path:   "/",
			want:   "HTTP/2.0 200 OK\n[http] /\n",
		},
		{
			desc:   "H3 HTTP GET /",
			host:   "http.example.com",
			method: "GET",
			path:   "/",
			http3:  true,
			want:   "HTTP/3.0 200 OK\n[http] /\n",
		},
		{
			desc:   "HTTP POST /",
			host:   "http.example.com",
			method: "POST",
			path:   "/",
			body:   io.NopCloser(bytes.NewReader([]byte("foo"))),
			want:   "HTTP/2.0 200 OK\n[http] POST / foo\n",
		},
		{
			desc:   "H2C HTTP POST /",
			host:   "h2c.example.com",
			method: "POST",
			path:   "/",
			body:   io.NopCloser(bytes.NewReader([]byte("foo"))),
			want:   "HTTP/2.0 200 OK\n[http] POST / foo\n",
		},
		{
			desc:   "H3 HTTP POST /",
			host:   "http.example.com",
			method: "POST",
			path:   "/",
			body:   io.NopCloser(bytes.NewReader([]byte("bar"))),
			http3:  true,
			want:   "HTTP/3.0 200 OK\n[http] POST / bar\n",
		},
		{
			desc:   "HTTP POST /",
			host:   "http.example.com",
			method: "POST",
			path:   "/",
			body:   openOrDie(filename),
			want:   "HTTP/2.0 200 OK\n[http] POST / foo bar 1 2 3\n",
		},
		{
			desc:   "H3 HTTP POST /",
			host:   "http.example.com",
			method: "POST",
			path:   "/",
			body:   openOrDie(filename),
			http3:  true,
			want:   "HTTP/3.0 200 OK\n[http] POST / foo bar 1 2 3\n",
		},
		{
			desc:   "HTTPS POST /",
			host:   "https.example.com",
			method: "POST",
			path:   "/",
			body:   openOrDie(filename),
			want:   "HTTP/2.0 200 OK\n[https] POST / foo bar 1 2 3\n",
		},
		{
			desc:   "H3 HTTPS POST /",
			host:   "https.example.com",
			method: "POST",
			path:   "/",
			body:   openOrDie(filename),
			http3:  true,
			want:   "HTTP/3.0 200 OK\n[https] POST / foo bar 1 2 3\n",
		},
	} {
		got, err := doReq(tc.method, tc.host, tc.path, tc.body, tc.http3)
		if err != nil {
			t.Fatalf("%s: doReq() = %q, %v", tc.desc, got, err)
			continue
		}
		if want := tc.want; got != want {
			t.Errorf("%s: Got %q, want %q", tc.desc, got, want)
		}
	}
}
func TestQUICMultiStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ca, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	for _, testCase := range []struct {
		name            string
		partialDelivery bool
	}{
		{"WithoutPartialDelivery", false},
		{"WithPartialDelivery", true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server := &quicNode{t: t, name: "SERVER", useCancelWrite: testCase.partialDelivery}
			client := &quicNode{t: t, name: "CLIENT", useCancelWrite: testCase.partialDelivery}

			tc := ca.TLSConfig()
			tc.NextProtos = []string{"foo"}

			ln, err := quicapi.ListenAddr("localhost:0", tc, &quic.Config{EnableStreamResetPartialDelivery: testCase.partialDelivery})
			if err != nil {
				t.Fatalf("ListenAddr: %v", err)
			}
			t.Logf("QUIC LISTENER: %s", ln.Addr())

			// The accept loop logs with t, so it must end before the
			// test does.
			ch := make(chan struct{})
			stop := make(chan struct{})
			acceptDone := make(chan struct{})
			defer func() {
				close(stop)
				ln.Close()
				<-acceptDone
			}()
			go func() {
				defer close(acceptDone)
				for {
					conn, err := ln.Accept(ctx)
					if err != nil {
						t.Logf("Accept: %v", err)
						return
					}
					t.Logf("Accepted connection")
					server.run(conn)
					select {
					case ch <- struct{}{}:
					case <-stop:
						return
					}
				}
			}()

			cfg := &Config{
				HTTPAddr: newPtr("localhost:0"),
				TLSAddr:  newPtr("localhost:0"),
				CacheDir: newPtr(t.TempDir()),
				MaxOpen:  newPtr(1000),
				Backends: []*Backend{
					{
						ServerNames: Strings{
							"quic.example.com",
						},
						Mode: "QUIC",
						Addresses: Strings{
							ln.Addr().String(),
						},
						ALPNProtos: &Strings{
							"foo",
						},
						ForwardRootCAs:    Strings{ca.RootCAPEM()},
						ForwardServerName: "quic-internal.example.com",
						ForwardRateLimit:  1000,
					},
				},
			}
			proxy := newTestProxy(cfg, ca)
			if err := proxy.Start(ctx); err != nil {
				t.Fatalf("proxy.Start: %v", err)
			}

			clientTC := &tls.Config{
				ServerName: "quic.example.com",
				RootCAs:    ca.RootCACertPool(),
				NextProtos: []string{"foo"},
			}

			dests := []struct {
				name string
				addr string
			}{
				{"direct", ln.Addr().String()},
				{"proxy", proxy.quicTransport.(*netw.QUICTransport).Addr().String()},
			}

			for _, dest := range dests {
				t.Run(dest.name, func(t *testing.T) {
					conn, err := quicapi.DialAddr(ctx, dest.addr, clientTC, &quic.Config{EnableStreamResetPartialDelivery: testCase.partialDelivery})
					if err != nil {
						t.Fatalf("Dial: %v", err)
					}
					t.Logf("Dialed connection to %s (%s)", dest.name, dest.addr)
					client.run(conn)
					<-ch
					conn.CloseWithError(0, "done")

					if got, want := client.received, server.sent; !reflect.DeepEqual(got, want) {
						t.Errorf("Client received = %#v, want %#v", got, want)
					}
					if got, want := server.received, client.sent; !reflect.DeepEqual(got, want) {
						t.Errorf("Server received = %#v, want %#v", got, want)
					}
					if testCase.partialDelivery && (client.numCancel == 0 || server.numCancel == 0) {
						t.Error("Unexpected number of canceled streams")
					}

					client.reset()
					server.reset()
				})
			}
		})
	}
}

func isCancel999(err error) bool {
	if e, ok := err.(*quic.StreamError); ok && e.ErrorCode == 999 {
		return true
	}
	return false
}

func quicGet(name, addr, msg string, rootCA *certmanager.CertManager, protos []string) (string, error) {
	return quicGetWithClientCerts(name, addr, msg, rootCA, nil, protos)
}

func quicGetWithClientCerts(name, addr, msg string, rootCA *certmanager.CertManager, clientCerts []tls.Certificate, protos []string) (string, error) {
	ctx := context.Background()
	tc := &tls.Config{
		ServerName:   name,
		RootCAs:      rootCA.RootCACertPool(),
		Certificates: clientCerts,
		NextProtos:   protos,
	}

	conn, err := quicapi.DialAddr(ctx, addr, tc, &quic.Config{})
	if err != nil {
		return "", err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return "", err
	}
	defer stream.Close()
	defer stream.CancelRead(0)
	if _, err := stream.Write([]byte(msg)); err != nil {
		return "", err
	}
	b, err := io.ReadAll(stream)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func h3Get(name, addr, path string, rootCA *certmanager.CertManager) (string, error) {
	return h3Op(name, addr, path, "GET", nil, rootCA)
}

func h3Op(name, addr, path, method string, body io.ReadCloser, rootCA *certmanager.CertManager) (string, error) {
	name = idnaToASCII(name)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return "", err
	}
	tr := quicapi.WrapTransport(&quic.Transport{Conn: conn})
	roundTripper := &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         name,
			InsecureSkipVerify: name == "",
			RootCAs:            rootCA.RootCACertPool(),
			NextProtos:         []string{"h3"},
		},
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (quicapi.Conn, error) {
			a, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				return nil, err
			}
			c, err := tr.DialEarly(ctx, a, tc, qc)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
	}
	defer roundTripper.Close()
	client := &http.Client{Transport: roundTripper}
	host := name
	if host == "" {
		host = addr
	}
	req, err := http.NewRequest(method, "https://"+host+path, body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Host", host)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return resp.Proto + " " + resp.Status + "\n" + string(b), nil
}

func quicDatagram(name, addr, msg string, rootCA *certmanager.CertManager, protos []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tc := &tls.Config{
		ServerName: name,
		RootCAs:    rootCA.RootCACertPool(),
		NextProtos: protos,
	}

	conn, err := quicapi.DialAddr(ctx, addr, tc, &quic.Config{EnableDatagrams: true})
	if err != nil {
		return "", err
	}
	go func() {
		for {
			conn.SendDatagram([]byte(msg))
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	b, err := conn.ReceiveDatagram(ctx)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

type quicServer struct {
	t        *testing.T
	listener quicapi.Listener
}

func newQUICServer(t *testing.T, ctx context.Context, name string, protos []string, ca tcProvider) *quicServer {
	tc := ca.TLSConfig()
	tc.NextProtos = protos
	ln, err := quicapi.ListenAddr("localhost:0", tc, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("[%s] ListenAddr: %v", name, err)
	}
	go func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				if errors.Is(err, quic.ErrServerClosed) || errors.Is(err, context.Canceled) {
					break
				}
				t.Logf("[%s] Accept: %v", name, err)
				continue
			}
			t.Logf("[%s] Received connection from %s", name, conn.RemoteAddr())
			go func() {
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						conn.CloseWithError(0x11, err.Error())
						break
					}
					go func(s quicapi.Stream) {
						fmt.Fprintf(s, "Hello from %s\n", name)
						s.CancelRead(0)
						s.Close()
					}(stream)
				}
			}()
			go func() {
				for {
					stream, err := conn.AcceptUniStream(ctx)
					if err != nil {
						conn.CloseWithError(0x11, err.Error())
						break
					}
					go func(s quicapi.ReceiveStream) {
						if _, err := io.ReadAll(s); err != nil {
							t.Logf("[%s] ReadAll: %v", name, err)
						}
						s.CancelRead(0)
					}(stream)
				}
			}()
			go func() {
				for {
					b, err := conn.ReceiveDatagram(ctx)
					if err != nil {
						conn.CloseWithError(0x11, err.Error())
						break
					}
					if err := conn.SendDatagram([]byte(fmt.Sprintf("Received %d-byte datagram", len(b)))); err != nil {
						t.Logf("[%s] SendDatagram: %v", name, err)
					}
				}
			}()
		}
	}()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	return &quicServer{
		t:        t,
		listener: ln,
	}
}

type quicNode struct {
	t              *testing.T
	name           string
	useCancelWrite bool
	mu             sync.Mutex
	sent           []string
	received       []string
	numCancel      int
}

func (n *quicNode) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = nil
	n.received = nil
	n.numCancel = 0
}

func (n *quicNode) send(stream io.WriteCloser, format string, args ...any) error {
	m := fmt.Sprintf(format, args...)
	if _, err := stream.Write([]byte(m)); err != nil {
		n.t.Errorf("[%s] Write: %v", n.name, err)
		return err
	}
	if ss, ok := stream.(quicapi.SendStream); ok && n.useCancelWrite {
		ss.SetReliableBoundary()
		ss.CancelWrite(999)
	} else if err := stream.Close(); err != nil {
		n.t.Errorf("[%s] Close: %v", n.name, err)
		return err
	}
	n.mu.Lock()
	n.sent = append(n.sent, m)
	n.mu.Unlock()
	return nil
}

func (n *quicNode) recv(stream quicapi.ReceiveStream) error {
	b, err := io.ReadAll(stream)
	isCancel := isCancel999(err)
	if err != nil && !isCancel {
		n.t.Errorf("[%s] ReadAll: %v", n.name, err)
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.received = append(n.received, string(b))
	if isCancel {
		n.numCancel++
	}
	return nil
}

func (n *quicNode) run(conn quicapi.Conn) {
	n.t.Logf("MultiStreamNode[%s]", n.name)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			stream, err := conn.AcceptStream(conn.Context())
			if err != nil {
				n.t.Logf("[%s] AcceptStream: %v", n.name, err)
				break
			}
			ch := make(chan error)
			go func() {
				ch <- n.recv(stream)
			}()
			n.send(stream, "Hello accept bidi stream %02d from %s", i+1, n.name)
			<-ch
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			stream, err := conn.AcceptUniStream(conn.Context())
			if err != nil {
				n.t.Logf("[%s] AcceptUniStream: %v", n.name, err)
				break
			}
			n.recv(stream)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			stream, err := conn.OpenStreamSync(conn.Context())
			if err != nil {
				n.t.Errorf("[%s] OpenStream: %v", n.name, err)
				break
			}
			ch := make(chan error)
			go func() {
				ch <- n.recv(stream)
			}()
			n.send(stream, "Hello open bidi stream %02d from %s", i+1, n.name)
			<-ch
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			stream, err := conn.OpenUniStreamSync(conn.Context())
			if err != nil {
				n.t.Errorf("[%s] OpenUniStream: %v", n.name, err)
				break
			}
			n.send(stream, "Hello open uni stream %02d from %s", i+1, n.name)
		}
	}()
	wg.Wait()

	n.mu.Lock()
	defer n.mu.Unlock()
	sort.Strings(n.sent)
	sort.Strings(n.received)
	for _, e := range n.received {
		n.t.Logf("[%s] received: %s", n.name, e)
	}
}

func TestH3Backend(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	intCA, err := certmanager.New("internal-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	tc := intCA.TLSConfig()
	tc.NextProtos = []string{"h3"}
	ln, err := quicapi.ListenAddr("localhost:0", tc, &quic.Config{})
	if err != nil {
		t.Fatalf("ListenAddr: %v", err)
	}
	h3srv := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "[h3 backend] %s %s\n", r.Proto, r.RequestURI)
		}),
	}
	go h3srv.ServeListener(ln)
	defer h3srv.Close()

	h3Value := "h3"
	proxy := newTestProxy(
		&Config{
			HTTPAddr: newPtr("localhost:0"),
			TLSAddr:  newPtr("localhost:0"),
			CacheDir: newPtr(t.TempDir()),
			MaxOpen:  newPtr(100),
			Backends: []*Backend{
				{
					ServerNames: Strings{
						"https.example.com",
					},
					Addresses: Strings{
						ln.Addr().String(),
					},
					Mode:              "HTTPS",
					BackendProto:      &h3Value,
					ForwardRootCAs:    Strings{intCA.RootCAPEM()},
					ForwardServerName: "h3-internal.example.com",
				},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer proxy.Stop()

	got, _, err := httpOp("https.example.com", proxy.listener.Addr().String(), "/foo", "GET", nil, extCA, nil)
	if err != nil {
		t.Fatalf("httpOp: %v", err)
	}
	if want := "HTTP/2.0 200 OK\n[h3 backend] HTTP/3.0 /foo\n"; got != want {
		t.Errorf("Got %q, want %q", got, want)
	}
}

func TestQUICStreamRateLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	be := newTCPServer(t, ctx, "TCP Backend", nil)

	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(1000),
		Backends: []*Backend{
			{
				ServerNames: Strings{"tcp.example.com"},
				Mode:        "TCP",
				Addresses:   Strings{be.listener.Addr().String()},
				ALPNProtos:  &Strings{"http/1.1"},
			},
		},
	}
	proxy := newTestProxy(cfg, extCA)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer proxy.Stop()

	// One token every 100 seconds. The first stream must get it, i.e. the
	// QUIC connection itself must not use it.
	proxy.mu.Lock()
	for _, b := range proxy.backends {
		b.connLimit = rate.NewLimiter(rate.Every(100*time.Second), 1)
	}
	proxy.mu.Unlock()

	addr := proxy.quicTransport.(*netw.QUICTransport).Addr().String()
	want := "Hello from TCP Backend\n"
	if got, err := quicGet("tcp.example.com", addr, "Hello!\n", extCA, []string{"http/1.1"}); err != nil || got != want {
		t.Fatalf("quicGet #1 = %q, %v, want %q", got, err, want)
	}
	if got, err := quicGet("tcp.example.com", addr, "Hello!\n", extCA, []string{"http/1.1"}); err == nil && got == want {
		t.Fatalf("quicGet #2 = %q, %v, want rate limit error", got, err)
	}
}

type migratableTestConn struct {
	net.Conn
	local      net.Addr
	remote     net.Addr
	annotation map[string]any
}

func (c *migratableTestConn) LocalAddr() net.Addr            { return c.local }
func (c *migratableTestConn) RemoteAddr() net.Addr           { return c.remote }
func (c *migratableTestConn) Annotation(k string, d any) any { return d }
func (c *migratableTestConn) SetAnnotation(k string, v any)  {}
func (c *migratableTestConn) BytesSent() int64               { return 0 }
func (c *migratableTestConn) BytesReceived() int64           { return 0 }
func (c *migratableTestConn) ByteRateSent() float64          { return 0 }
func (c *migratableTestConn) ByteRateReceived() float64      { return 0 }

func TestConnTrackerQUICCollisionAndMigration(t *testing.T) {
	tr := newConnTracker()
	local := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}
	remote1 := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 50000}
	remote2 := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 60000}

	// Two distinct QUIC connections from the same UDP 4-tuple.
	c1 := &migratableTestConn{local: local, remote: remote1}
	c2 := &migratableTestConn{local: local, remote: remote1}

	if n := tr.add(c1); n != 1 {
		t.Fatalf("tr.add(c1) = %d, want 1", n)
	}
	if n := tr.add(c2); n != 2 {
		t.Fatalf("tr.add(c2) with same 4-tuple = %d, want 2", n)
	}
	if n := tr.remove(c2); n != 1 {
		t.Fatalf("tr.remove(c2) = %d, want 1 (c1 should still be tracked)", n)
	}

	// Simulate QUIC connection migration on c1 before removal.
	c1.remote = remote2
	if n := tr.remove(c1); n != 0 {
		t.Fatalf("tr.remove(c1) after address migration = %d, want 0", n)
	}
}

func TestQUICStreamPanicAndShutdownRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(1000),
		Backends: []*Backend{
			{
				ServerNames: Strings{"local.example.com"},
				Mode:        "LOCAL",
			},
		},
	}
	p := newTestProxy(cfg, extCA)
	if err := p.Start(ctx); err != nil {
		t.Fatalf("p.Start: %v", err)
	}
	defer p.Stop()

	be := p.cfg.Backends[0]

	// 1. A panic inside handleQUICTCPStream must be recovered instead of crashing.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("handleQUICTCPStream did not recover panic: %v", r)
			}
		}()
		p.handleQUICTCPStream(ctx, be, &netw.Conn{})
	}()

	// 2. While a connection/stream is in-flight (incInFlight(1)), calling be.close(nil)
	// must not close be.httpConnChan until incInFlight(-1) drops inFlight to 0.
	if be.incInFlight(1) <= 0 {
		t.Fatalf("be.incInFlight(1) failed before shutdown")
	}
	be.close(nil)

	// New connections must be rejected once shutdown has started.
	if be.incInFlight(1) > 0 {
		t.Fatalf("be.incInFlight(1) succeeded after be.close")
	}

	// The in-flight stream sending to be.httpConnChan before incInFlight(-1) must not panic.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("sending to httpConnChan while inFlight > 0 panicked: %v", r)
			}
		}()
		be.httpConnChan <- c1
	}()
	be.incInFlight(-1)
}

func TestQUICUniStreamCleanupAndDialQUICStreamClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ca, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	var key quic.StatelessResetKey
	qt, err := netw.NewQUIC("localhost:0", key)
	if err != nil {
		t.Fatalf("netw.NewQUIC: %v", err)
	}
	defer qt.Close()

	tc := ca.TLSConfig()
	tc.NextProtos = []string{"h3"}
	ln, err := qt.Listen(tc)
	if err != nil {
		t.Fatalf("qt.Listen: %v", err)
	}
	defer ln.Close()

	serverConnCh := make(chan *netw.QUICConn, 2)
	go func() {
		for {
			sConn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			serverConnCh <- sConn
		}
	}()

	clientTC := &tls.Config{
		ServerName: "quic.example.com",
		RootCAs:    ca.RootCACertPool(),
		NextProtos: []string{"h3"},
	}
	cConn, err := qt.Dial(ctx, ln.Addr(), clientTC)
	if err != nil {
		t.Fatalf("qt.Dial: %v", err)
	}
	defer cConn.Close()
	sConn := <-serverConnCh
	defer sConn.Close()

	// 1. Open and close a unidirectional stream; verify both client and server remove it from Streams().
	sendStream, err := cConn.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenUniStreamSync: %v", err)
	}
	wrappedSend := cConn.WrapConn(sendStream)
	if _, err := wrappedSend.Write([]byte("hello uni")); err != nil {
		t.Fatalf("wrappedSend.Write: %v", err)
	}
	if err := wrappedSend.Close(); err != nil {
		t.Fatalf("wrappedSend.Close: %v", err)
	}
	if got := wrappedSend.BytesSent(); got != 9 {
		t.Errorf("wrappedSend.BytesSent() = %d, want 9", got)
	}

	recvStream, err := sConn.AcceptUniStream(ctx)
	if err != nil {
		t.Fatalf("AcceptUniStream: %v", err)
	}
	b, err := io.ReadAll(recvStream)
	if err != nil || string(b) != "hello uni" {
		t.Fatalf("io.ReadAll(recvStream) = %q, %v", string(b), err)
	}

	if got := len(cConn.Streams()); got != 0 {
		t.Errorf("len(cConn.Streams()) = %d after uni stream closed, want 0", got)
	}
	if got := len(sConn.Streams()); got != 0 {
		t.Errorf("len(sConn.Streams()) = %d after uni stream EOF, want 0", got)
	}

	// 2. Verify dialQUICStream closes the underlying QUIC connection when the returned net.Conn is closed.
	be := &Backend{
		quicTransport: qt,
	}
	streamConn, err := be.dialQUICStream(ctx, ln.Addr().String(), clientTC)
	if err != nil {
		t.Fatalf("dialQUICStream: %v", err)
	}
	if _, err := streamConn.Write([]byte("hi")); err != nil {
		t.Fatalf("streamConn.Write: %v", err)
	}
	sc2 := <-serverConnCh
	defer sc2.Close()
	if err := streamConn.Close(); err != nil {
		t.Fatalf("streamConn.Close: %v", err)
	}
	select {
	case <-sc2.Context().Done():
	case <-time.After(500 * time.Millisecond):
		t.Errorf("dialQUICStream connection was not closed when streamConn.Close() was called")
	}
}

func TestQUICPreHandshakeCheckIPAndALPN(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	be := newHTTPServer(t, ctx, "HTTP Backend", nil)
	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(100),
		Backends: []*Backend{
			{
				ServerNames: Strings{"denied.example.com"},
				Mode:        "HTTP",
				Addresses:   Strings{be.String()},
				DenyIPs:     &Strings{"127.0.0.1/32", "::1/128"},
			},
			{
				ServerNames: Strings{"http.example.com"},
				Mode:        "HTTP",
				Addresses:   Strings{be.String()},
			},
		},
	}
	p := newTestProxy(cfg, extCA)
	if err := p.Start(ctx); err != nil {
		t.Fatalf("p.Start: %v", err)
	}
	defer p.Stop()

	// 1. QUIC connection from denied IP should fail during TLS handshake (before handleQUICConnection).
	addr := p.quicTransport.(*netw.QUICTransport).Addr().String()
	_, err = quicapi.DialAddr(ctx, addr, &tls.Config{
		ServerName: "denied.example.com",
		RootCAs:    extCA.RootCACertPool(),
		NextProtos: []string{"h3"},
	}, &quic.Config{})
	if err == nil {
		t.Errorf("quicapi.DialAddr to denied IP succeeded, want TLS handshake failure")
	}

	// 2. For ModeHTTP on QUIC, be.tlsConfig(true) should not offer "h2".
	tc := p.cfg.Backends[1].tlsConfig(true)
	for _, proto := range tc.NextProtos {
		if proto == "h2" {
			t.Errorf("be.tlsConfig(true) for ModeHTTP offered ALPN %q, want it excluded", proto)
		}
	}
}

// TestQUICStreamHTTPClientCertHeader verifies that X-Forwarded-Client-Cert is
// populated when HTTP is served over a raw QUIC stream (ALPN other than h3),
// where req.TLS is nil and the TLS state comes from the QUIC connection.
func TestQUICStreamHTTPClientCertHeader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	clientCA, err := certmanager.New("client-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	be := newHTTPServer(t, ctx, "HTTP Backend", nil)

	cfg := &Config{
		HTTPAddr: newPtr("localhost:0"),
		TLSAddr:  newPtr("localhost:0"),
		CacheDir: newPtr(t.TempDir()),
		MaxOpen:  newPtr(100),
		Backends: []*Backend{{
			ServerNames: Strings{"http.example.com"},
			Mode:        "HTTP",
			Addresses:   Strings{be.String()},
			ALPNProtos:  &Strings{"http/1.1"},
			ClientAuth: &ClientAuth{
				RootCAs:             Strings{clientCA.RootCAPEM()},
				AddClientCertHeader: Strings{"subject", "hash"},
			},
		}},
	}
	proxy := newTestProxy(cfg, extCA)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer proxy.Stop()

	clientCert, err := clientCA.GetCert("client.example.com")
	if err != nil {
		t.Fatalf("clientCA.GetCert: %v", err)
	}
	msg := "GET /?header=x-forwarded-client-cert HTTP/1.1\r\nHost: http.example.com\r\nConnection: close\r\n\r\n"
	got, err := quicGetWithClientCerts("http.example.com", proxy.quicTransport.(*netw.QUICTransport).Addr().String(), msg, extCA, []tls.Certificate{*clientCert}, []string{"http/1.1"})
	if err != nil {
		t.Fatalf("quicGetWithClientCerts: %v", err)
	}
	if !strings.HasPrefix(got, "HTTP/1.1 200") {
		t.Fatalf("unexpected response: %q", got)
	}
	for _, want := range []string{"x-forwarded-client-cert=", "Hash=", "Subject=", "client.example.com"} {
		if !strings.Contains(got, want) {
			t.Errorf("response does not contain %q:\n%s", want, got)
		}
	}
}

func TestQUICStreamCloseCancelsReadAndProxyHeaderV1(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ca, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	tc := ca.TLSConfig()
	tc.NextProtos = []string{"foo"}

	var statelessKey quic.StatelessResetKey
	qt, err := netw.NewQUIC("localhost:0", statelessKey)
	if err != nil {
		t.Fatalf("netw.NewQUIC: %v", err)
	}
	defer qt.Close()

	ln, err := qt.Listen(tc)
	if err != nil {
		t.Fatalf("qt.Listen: %v", err)
	}
	defer ln.Close()

	serverStreamCh := make(chan *netw.Conn, 1)
	serverQCCh := make(chan *netw.QUICConn, 1)
	go func() {
		qconn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		serverQCCh <- qconn
		s, err := qconn.AcceptStream(ctx)
		if err != nil {
			return
		}
		serverStreamCh <- qconn.WrapConn(s)
	}()

	clientTC := &tls.Config{
		ServerName: "quic.example.com",
		RootCAs:    ca.RootCACertPool(),
		NextProtos: []string{"foo"},
	}
	cConn, err := quicapi.DialAddr(ctx, qt.Addr().String(), clientTC, &quic.Config{})
	if err != nil {
		t.Fatalf("DialAddr: %v", err)
	}
	defer cConn.CloseWithError(0, "done")

	cStream, err := cConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	if _, err := cStream.Write([]byte("hello")); err != nil {
		t.Fatalf("cStream.Write: %v", err)
	}

	serverQC := <-serverQCCh
	defer serverQC.Close()
	wrapped := <-serverStreamCh

	if got := len(serverQC.Streams()); got != 1 {
		t.Fatalf("len(serverQC.Streams()) before Close = %d, want 1", got)
	}

	// Verify writeProxyHeader v1 works with a QUIC stream (*net.UDPAddr endpoints).
	var buf bytes.Buffer
	if err := writeProxyHeader(1, &buf, wrapped); err != nil {
		t.Errorf("writeProxyHeader(1) on QUIC stream failed: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "PROXY TCP") {
		t.Errorf("writeProxyHeader(1) output = %q, want prefix %q", buf.String(), "PROXY TCP")
	}

	// Closing wrapped *netw.Conn without reading to EOF must cancel read and remove the stream.
	if err := wrapped.Close(); err != nil {
		t.Fatalf("wrapped.Close: %v", err)
	}
	if got := len(serverQC.Streams()); got != 0 {
		t.Errorf("len(serverQC.Streams()) after Close = %d, want 0", got)
	}
}

func TestHTTP3ExtendedConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extCA, err := certmanager.New("root-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}
	intCA, err := certmanager.New("internal-ca.example.com", t.Logf)
	if err != nil {
		t.Fatalf("certmanager.New: %v", err)
	}

	// TCP echo server for local WebSocket endpoints.
	tcpListener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer tcpListener.Close()
	go func() {
		for {
			c, err := tcpListener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()

	// HTTP/3 backend server that echoes Extended CONNECT streams.
	tc := intCA.TLSConfig()
	tc.NextProtos = []string{"h3"}
	ln, err := quicapi.ListenAddr("localhost:0", tc, &quic.Config{})
	if err != nil {
		t.Fatalf("ListenAddr: %v", err)
	}
	h3srv := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto == "" || strings.HasPrefix(r.Proto, "HTTP/") {
				http.Error(w, "not extended connect", http.StatusBadRequest)
				return
			}
			w.Header().Set("X-Backend-Protocol", r.Proto)
			w.Header().Set("X-Got-Via", r.Header.Get("Via"))
			w.WriteHeader(http.StatusOK)
			http.NewResponseController(w).Flush()
			io.Copy(w, r.Body)
		}),
	}
	go h3srv.ServeListener(ln)
	defer h3srv.Close()

	// HTTP/2 backend server that echoes Extended CONNECT streams (for H3 -> H2 cross-protocol test).
	h2BackendLn, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer h2BackendLn.Close()
	h2Protocols := new(http.Protocols)
	h2Protocols.SetUnencryptedHTTP2(true)
	h2Srv := &http.Server{
		Protocols: h2Protocols,
		// Go 1.28+: HTTP2: &http.HTTP2Config{EnableConnectProtocol: true},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodConnect || req.Header.Get(":protocol") == "" {
				http.Error(w, "not extended connect", http.StatusBadRequest)
				return
			}
			w.Header().Set("X-Backend-Protocol", req.Header.Get(":protocol"))
			w.Header().Set("X-Got-Via", req.Header.Get("Via"))
			w.WriteHeader(http.StatusOK)
			http.NewResponseController(w).Flush()
			io.Copy(w, req.Body)
		}),
	}
	go h2Srv.Serve(h2BackendLn)
	defer h2Srv.Close()

	// HTTP/1.1 WebSocket backend server (for H3 -> H1 WebSocket dynamic conversion).
	h1WSLn, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer h1WSLn.Close()
	wsUp := &websocket.Upgrader{
		CheckOrigin: func(*http.Request) bool { return true },
	}
	h1WSSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_ = wsUp.Serve(w, req, nil, func(c *websocket.Conn) {
				for {
					mt, msg, err := c.ReadMessage()
					if err != nil {
						return
					}
					if err := c.WriteMessage(mt, msg); err != nil {
						return
					}
				}
			})
		}),
	}
	go h1WSSrv.Serve(h1WSLn)
	defer h1WSSrv.Close()

	h3Value := "h3"
	h2Value := "h2"
	h1Value := "http/1.1"
	proxy := newTestProxy(
		&Config{
			HTTPAddr:   newPtr("localhost:0"),
			TLSAddr:    newPtr("localhost:0"),
			EnableQUIC: newPtr(true),
			CacheDir:   newPtr(t.TempDir()),
			MaxOpen:    newPtr(100),
			WebSockets: []*WebSocketConfig{
				{
					Endpoint: "https://h3-enabled.example.com/ws",
					Address:  tcpListener.Addr().String(),
				},
			},
			Backends: []*Backend{
				{
					ServerNames:       Strings{"h3-enabled.example.com"},
					Addresses:         Strings{ln.Addr().String()},
					Mode:              "HTTPS",
					BackendProto:      &h3Value,
					ForwardRootCAs:    Strings{intCA.RootCAPEM()},
					ForwardServerName: "h3-internal.example.com",
				},
				{
					ServerNames:  Strings{"h3-to-h2.example.com"},
					Addresses:    Strings{h2BackendLn.Addr().String()},
					Mode:         "HTTP",
					BackendProto: &h2Value,
				},
				{
					ServerNames:  Strings{"h3-to-h1ws.example.com"},
					Addresses:    Strings{h1WSLn.Addr().String()},
					Mode:         "HTTP",
					BackendProto: &h1Value,
				},
			},
		},
		extCA,
	)
	if err := proxy.Start(ctx); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer proxy.Stop()

	h3Addr := proxy.quicTransport.(*netw.QUICTransport).Addr().String()
	newH3Transport := func(serverName string) *http3.Transport {
		return &http3.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: serverName,
				RootCAs:    extCA.RootCACertPool(),
				NextProtos: []string{"h3"},
			},
		}
	}
	h2ClientSupportsExt := h2TransportSupportsExtendedConnect()

	// 1. HTTP/3 -> HTTP/3 and HTTP/3 -> HTTP/2 Extended CONNECT forwarding (with Via: HTTP/3.0).
	for _, host := range []string{"h3-enabled.example.com", "h3-to-h2.example.com"} {
		tr := newH3Transport(host)
		defer tr.Close()
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+h3Addr+"/ext", pr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = host
		req.Proto = "custom-h3"
		go func() {
			_, _ = pw.Write([]byte("hello-" + host))
			pw.Close()
		}()
		resp, err := tr.RoundTrip(req)
		if err != nil {
			pr.Close()
			t.Fatalf("%s RoundTrip: %v", host, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		pr.Close()
		if host == "h3-to-h2.example.com" && !h2ClientSupportsExt {
			if resp.StatusCode != http.StatusNotImplemented {
				t.Errorf("%s status on Go 1.27 = %d, want 501", host, resp.StatusCode)
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s status = %d, want 200", host, resp.StatusCode)
		}
		if got := resp.Header.Get("X-Backend-Protocol"); got != "custom-h3" {
			t.Errorf("%s X-Backend-Protocol = %q, want custom-h3", host, got)
		}
		if got := resp.Header.Get("X-Got-Via"); !strings.HasPrefix(got, "HTTP/3.0 ") {
			t.Errorf("%s X-Got-Via = %q, want prefix 'HTTP/3.0 '", host, got)
		}
		if string(body) != "hello-"+host {
			t.Errorf("%s body = %q, want %q", host, body, "hello-"+host)
		}
	}

	// 2. Cross-protocol HTTP/2 client -> HTTP/3 backend Extended CONNECT forwarding.
	{
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write([]byte("cross-proto-payload"))
			pw.Close()
		}()
		resp, err := doH2Connect(t, proxy.listener.Addr().String(), extCA, "h3-enabled.example.com", "/ext", "h2-to-h3", nil, pr)
		if err != nil {
			pr.Close()
			t.Fatalf("h2->h3 doH2Connect: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		pr.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("h2->h3 status = %d, want 200", resp.StatusCode)
		}
		if got := resp.Header.Get("X-Backend-Protocol"); got != "h2-to-h3" {
			t.Errorf("h2->h3 X-Backend-Protocol = %q, want h2-to-h3", got)
		}
		if string(body) != "cross-proto-payload" {
			t.Errorf("h2->h3 body = %q, want cross-proto-payload", body)
		}
	}

	// 3. HTTP/3 Extended CONNECT to local WebSocket endpoint with >100 KB payload.
	{
		host := "h3-enabled.example.com"
		tr := newH3Transport(host)
		defer tr.Close()
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+h3Addr+"/ws", pr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = host
		req.Proto = "websocket"
		req.Header.Set("Sec-Websocket-Version", "13")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			pr.Close()
			pw.Close()
			t.Fatalf("%s h3 ws RoundTrip: %v", host, err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			pr.Close()
			pw.Close()
			t.Fatalf("%s h3 ws status = %d, want 200", host, resp.StatusCode)
		}
		largePayload := bytes.Repeat([]byte("Q"), 150*1024)
		go func() {
			_, _ = pw.Write(buildMaskedWSFrame(websocket.BinaryMessage, largePayload))
		}()
		echoed, err := readWSDataBytes(resp.Body, len(largePayload))
		if err != nil {
			t.Fatalf("%s readWSDataBytes (>100KB H3 WS): %v", host, err)
		}
		if !bytes.Equal(echoed, largePayload) {
			t.Errorf("%s echoed len = %d, want %d", host, len(echoed), len(largePayload))
		}
		pw.Close()
		resp.Body.Close()
		pr.Close()
	}

	// 4. HTTP/3 Extended CONNECT :protocol=websocket dynamically converted to HTTP/1.1 WebSocket
	// on an http/1.1 backend.
	{
		tr := newH3Transport("h3-to-h1ws.example.com")
		defer tr.Close()
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+h3Addr+"/chat", pr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = "h3-to-h1ws.example.com"
		req.Proto = "websocket"
		req.Header.Set("Sec-Websocket-Version", "13")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			pr.Close()
			pw.Close()
			t.Fatalf("h3->h1ws RoundTrip: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			pr.Close()
			pw.Close()
			t.Fatalf("h3->h1ws status = %d, want 200", resp.StatusCode)
		}
		payload := bytes.Repeat([]byte("H"), 120*1024)
		go func() {
			_, _ = pw.Write(buildMaskedWSFrame(websocket.BinaryMessage, payload))
		}()
		op, gotPayload, err := readUnmaskedWSFrame(resp.Body)
		if err != nil {
			t.Fatalf("h3->h1ws readUnmaskedWSFrame: %v", err)
		}
		if op != websocket.BinaryMessage || !bytes.Equal(gotPayload, payload) {
			t.Errorf("h3->h1ws echoed op=%d len=%d, want BinaryMessage len=%d", op, len(gotPayload), len(payload))
		}
		pw.Close()
		resp.Body.Close()
		pr.Close()
	}

	// 5. Negative HTTP/3 cases: non-websocket Extended CONNECT to http/1.1 backend (501) and regular CONNECT (405).
	{
		trH1 := newH3Transport("h3-to-h1ws.example.com")
		defer trH1.Close()
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+h3Addr+"/ext", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = "h3-to-h1ws.example.com"
		req.Proto = "custom-h3"
		resp, err := trH1.RoundTrip(req)
		if err != nil {
			t.Fatalf("h3->h1 non-ws RoundTrip: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented {
			t.Errorf("h3->h1 non-websocket extended CONNECT status = %d, want 501", resp.StatusCode)
		}

		trEn := newH3Transport("h3-enabled.example.com")
		defer trEn.Close()
		regReq, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+h3Addr, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		regReq.Host = "h3-enabled.example.com"
		regResp, err := trEn.RoundTrip(regReq)
		if err != nil {
			t.Fatalf("h3 regular CONNECT RoundTrip: %v", err)
		}
		regResp.Body.Close()
		if regResp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("h3 regular CONNECT status = %d, want 405", regResp.StatusCode)
		}
	}
}
