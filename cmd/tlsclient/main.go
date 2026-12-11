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

// Command tlsproxy establishes a TLS connection with a TLS server and redirects
// the stream to its stdin and stdout.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime"

	"github.com/c2FmZQ/ech"
	"github.com/c2FmZQ/ech/quic"

	"github.com/c2FmZQ/tlsproxy/cmd/internal/clienttls"
)

// Version is set with -ldflags="-X main.Version=${VERSION}"
var Version = "dev"

func main() {
	versionFlag := flag.Bool("v", false, "Show the version.")
	key := flag.String("key", "", "A file that contains the TLS key to use.")
	cert := flag.String("cert", "", "A file that contains the TLS certificate to use.")
	alpn := flag.String("alpn", "", "The ALPN proto to request.")
	echFlag := flag.String("ech", "", "Use this ECH ConfigList.")
	echPublicName := flag.String("publicname", "", "Use this ECH Public Name to retrieve the ECH ConfigList.")
	useQUIC := flag.Bool("quic", false, "Use QUIC.")
	verifyOCSP := flag.Bool("ocsp", false, "Require stapled OCSP response.")
	insecureDNS := flag.Bool("insecuredns", false, "Use insecure DNS.")
	serverName := flag.String("servername", "", "The expected server name.")
	flag.Parse()

	if *versionFlag {
		os.Stdout.WriteString(Version + " " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + "\n")
		return
	}
	if flag.NArg() != 1 || (*key == "") != (*cert == "") {
		os.Stderr.WriteString("Usage: tlsclient [-key=<keyfile> -cert=<certfile>] [-alpn=<proto>] [-ech=<configlist>] [-publicname=<ECH publicname>] [-quic] host:port\n")
		os.Exit(1)
	}
	addr := flag.Arg(0)

	opts := clienttls.Options{
		CertFile:      *cert,
		KeyFile:       *key,
		ECH:           *echFlag,
		ECHPublicName: *echPublicName,
		InsecureDNS:   *insecureDNS,
	}
	tc, err := opts.TLSConfig()
	if err != nil {
		log.Fatalf("ERR: %v", err)
	}
	if *alpn != "" {
		tc.NextProtos = []string{*alpn}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "443"
	}
	target := net.JoinHostPort(host, port)

	if *serverName == "" {
		*serverName = host
	}
	tc.ServerName = *serverName
	if *verifyOCSP {
		tc.VerifyConnection = clienttls.VerifyOCSP
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *useQUIC {
		dialer := quic.NewDialer(nil)
		clienttls.ConfigureDialer(opts, dialer)
		conn, err := dialer.Dial(ctx, "udp", target, tc)
		if err != nil {
			log.Fatalf("ERR Dial: %v", err)
		}
		fmt.Fprintf(os.Stderr, "Connected to %s\n", target)
		stream, err := conn.OpenStream()
		if err != nil {
			log.Fatalf("ERR: %v", err)
		}
		go func() {
			if _, err := io.Copy(stream, os.Stdin); err != nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("ERR: %v", err)
			}
			stream.Close()
		}()
		if _, err := io.Copy(os.Stdout, stream); err != nil {
			stream.CancelRead(0)
			log.Printf("ERR: %v", err)
		}
		return
	}

	dialer := ech.NewDialer()
	clienttls.ConfigureDialer(opts, dialer)
	conn, err := dialer.Dial(ctx, "tcp", target, tc)
	if err != nil {
		log.Fatalf("ERR Dial: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(os.Stderr, "Connected to %s\n", target)
	go func() {
		if _, err := io.Copy(conn, os.Stdin); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("ERR Stdin: %v", err)
		}
		conn.CloseWrite()
	}()
	if _, err := io.Copy(os.Stdout, conn); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("ERR Conn: %v", err)
	}
}
