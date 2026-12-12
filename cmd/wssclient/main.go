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

// Command wssclient connects to a WebSocket endpoint, e.g. a tlsproxy
// webSockets endpoint, and tunnels its stdin and stdout through the
// connection using binary messages. It can get an access token for the
// endpoint with OAuth 2.0 Device Authorization.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/c2FmZQ/ech"

	"github.com/c2FmZQ/tlsproxy/cmd/internal/clienttls"
	"github.com/c2FmZQ/tlsproxy/cmd/internal/deviceauth"
)

// Version is set with -ldflags="-X main.Version=${VERSION}"
var Version = "dev"

type app struct {
	stdin       io.Reader
	stdout      io.Writer
	stderr      io.Writer
	now         func() time.Time
	getenv      func(string) string
	cacheDir    func() (string, error)
	proxy       func(*http.Request) (*url.URL, error)
	openBrowser func(browser, verifyURL string) error
	// For tests: changes the TLS configs, e.g. to trust a test CA.
	rootCAs func(*tls.Config)
}

func defaultApp() *app {
	return &app{
		stdin:       os.Stdin,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
		now:         time.Now,
		getenv:      os.Getenv,
		cacheDir:    os.UserCacheDir,
		proxy:       http.ProxyFromEnvironment,
		openBrowser: deviceauth.LaunchBrowser,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if err := defaultApp().run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
}

func (a *app) run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("wssclient", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	versionFlag := fs.Bool("v", false, "Show the version.")
	key := fs.String("key", "", "A file that contains the TLS key to use.")
	cert := fs.String("cert", "", "A file that contains the TLS certificate to use.")
	echFlag := fs.String("ech", "", "Use this ECH ConfigList.")
	echPublicName := fs.String("publicname", "", "Use this ECH Public Name to retrieve the ECH ConfigList.")
	insecureDNS := fs.Bool("insecuredns", false, "Use insecure DNS.")
	protocolsFlag := fs.String("protocols", defaultProtocols, "Comma-separated HTTP protocols to use for the WebSocket connection: h3 (HTTP/3), h2 (HTTP/2), and http/1.1. h3 is tried first, then h2 or http/1.1, as the server supports.")
	clientID := fs.String("client-id", "", "The OAuth2 client ID. When set, an access token is obtained with Device Authorization.")
	scopes := fs.String("scopes", "", "Comma-separated OAuth2 scopes to request. They must include one of the endpoint's scopes.")
	cacheToken := fs.Bool("cache-token", false, "Cache the access token on disk until it expires, so that later connections don't need a browser. Anyone who can read the file can use the token.")
	oidcURL := fs.String("oidc-url", "", "The base URL of the OIDC server, when it isn't the root of the WebSocket URL's host, e.g. with a local OIDC server's pathPrefix. It must be on the same host.")
	showQR := fs.Bool("qr", true, "Show a QR code of the verification URL.")
	browserFlag := fs.String("browser", "", "Command to open the verification URL (default $BROWSER; use \"none\" to disable).")
	fs.Usage = func() {
		fmt.Fprintf(a.stderr, "Usage: wssclient [flags] wss://<host>/<path>\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *versionFlag {
		fmt.Fprintf(a.stdout, "%s %s %s/%s\n", Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return nil
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("exactly one WebSocket URL is required")
	}
	wsURL, baseURL, err := parseWebSocketURL(fs.Arg(0))
	if err != nil {
		return err
	}
	protos, err := parseProtocols(*protocolsFlag)
	if err != nil {
		return err
	}
	if wsURL.Scheme == "ws" && !protos.http1 {
		return errors.New("-protocols: ws:// URLs require http/1.1")
	}
	if *clientID == "" {
		for _, f := range []struct {
			name string
			set  bool
		}{{"scopes", *scopes != ""}, {"cache-token", *cacheToken}, {"oidc-url", *oidcURL != ""}} {
			if f.set {
				return fmt.Errorf("-%s requires -client-id", f.name)
			}
		}
	}
	authURL := baseURL.String()
	if *oidcURL != "" {
		if authURL, err = parseOIDCURL(*oidcURL, baseURL); err != nil {
			return err
		}
	}

	opts := clienttls.Options{
		CertFile:      *cert,
		KeyFile:       *key,
		ECH:           *echFlag,
		ECHPublicName: *echPublicName,
		InsecureDNS:   *insecureDNS,
	}
	if err := opts.Validate(); err != nil {
		return err
	}
	proxyURL, err := a.proxy(&http.Request{Method: http.MethodGet, URL: baseURL, Host: baseURL.Host})
	if err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	// Fail before device authorization.
	if proxyURL != nil && !protos.h2 && !protos.http1 {
		return errH3WithProxy
	}
	d := &dialer{opts: opts, protocols: protos, proxy: proxyURL, rootCAs: a.rootCAs}
	defer d.close()

	if *clientID == "" {
		conn, err := d.dial(ctx, wsURL, "")
		if err != nil {
			var he *handshakeError
			if errors.As(err, &he) && he.isAuthFailure() {
				return fmt.Errorf("%w (the endpoint may require authentication: use -client-id)", err)
			}
			return err
		}
		return tunnel(ctx, conn, a.stdin, a.stdout)
	}

	var cache *tokenCache
	if *cacheToken {
		dir, err := a.cacheDir()
		if err != nil {
			return fmt.Errorf("token cache: %w (run without -cache-token to not cache the token)", err)
		}
		cache = &tokenCache{dir: filepath.Join(dir, "wssclient"), now: a.now}
	}
	// sshScope is the scope that tlsproxy's SSH CA requires to issue
	// certificates.
	const sshScope = "ssh"
	if slices.Contains(splitCommaList(*scopes), sshScope) {
		var where string
		if cache != nil {
			where = " It is stored on disk with -cache-token."
		}
		fmt.Fprintf(a.stderr, "Warning: -scopes includes %q, which tlsproxy's SSH CA accepts to issue SSH certificates. Anyone who gets a copy of the access token could use it to get SSH certificates. tlsproxy forwards it to the WebSocket endpoint's backend, if any.%s Use a scope that only the WebSocket endpoint accepts.\n", sshScope, where)
	}
	auth := &authenticator{
		app:      a,
		opts:     opts,
		baseURL:  authURL,
		clientID: *clientID,
		scopes:   splitCommaList(*scopes),
		showQR:   *showQR,
		browser:  a.browserCommand(fs, *browserFlag),
		cache:    cache,
	}

	token, fromCache, err := auth.token(ctx)
	if err != nil {
		return err
	}
	conn, err := d.dial(ctx, wsURL, token)
	var he *handshakeError
	if errors.As(err, &he) && he.isAuthFailure() && fromCache {
		// The server rejected the cached token, e.g. because it was
		// revoked. Try again once with a new token.
		cache.remove(auth.baseURL, auth.clientID, auth.scopes)
		if token, _, err = auth.token(ctx); err != nil {
			return err
		}
		conn, err = d.dial(ctx, wsURL, token)
	}
	if errors.As(err, &he) && he.isAuthFailure() {
		cache.remove(auth.baseURL, auth.clientID, auth.scopes)
		return fmt.Errorf("%w (check that -scopes includes one of the endpoint's scopes, and that the endpoint is on the same host as the OIDC server)", err)
	}
	if err != nil {
		return err
	}
	return tunnel(ctx, conn, a.stdin, a.stdout)
}

// browserCommand returns the command to open the verification URL with, or
// "".
func (a *app) browserCommand(fs *flag.FlagSet, flagValue string) string {
	spec := a.getenv("BROWSER")
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "browser" {
			spec = flagValue
		}
	})
	if deviceauth.BrowserDisabled(spec) {
		return ""
	}
	return strings.TrimSpace(spec)
}

// parseWebSocketURL checks the WebSocket URL and returns it, along with the
// base URL of the server, where the OIDC discovery document is.
func parseWebSocketURL(raw string) (wsURL, baseURL *url.URL, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	var scheme string
	switch u.Scheme {
	case "wss":
		scheme = "https"
	case "ws":
		scheme = "http"
	default:
		return nil, nil, fmt.Errorf("invalid URL %q: scheme must be wss", raw)
	}
	if u.User != nil {
		return nil, nil, fmt.Errorf("invalid URL %q: user info isn't allowed", raw)
	}
	if u.Hostname() == "" {
		return nil, nil, fmt.Errorf("invalid URL %q: missing host", raw)
	}
	base := &url.URL{Scheme: scheme, Host: u.Host}
	// Plain ws:// is only allowed on loopback addresses, like http://
	// for the device authorization endpoints.
	if err := deviceauth.ValidateURL(base.String()); err != nil {
		return nil, nil, fmt.Errorf("invalid URL %q: wss is required (ws is only allowed for localhost)", raw)
	}
	return u, base, nil
}

// parseOIDCURL checks the -oidc-url value. It must be on the same host as
// the WebSocket endpoint, which receives the access token.
func parseOIDCURL(raw string, wsBaseURL *url.URL) (string, error) {
	if err := deviceauth.ValidateURL(raw); err != nil {
		return "", fmt.Errorf("-oidc-url: %w", err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("-oidc-url: %w", err)
	}
	if u.Scheme != wsBaseURL.Scheme || hostPort(u) != hostPort(wsBaseURL) {
		return "", fmt.Errorf("-oidc-url %q must be on the same host as the WebSocket URL (%s)", raw, wsBaseURL)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("-oidc-url %q must not have user info, a query, or a fragment", raw)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// hostPort returns u's host and port, in lowercase and with the scheme's
// default port when u has none.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func splitCommaList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// authenticator gets access tokens, from the cache or with Device
// Authorization.
type authenticator struct {
	*app
	opts     clienttls.Options
	baseURL  string
	clientID string
	scopes   []string
	showQR   bool
	browser  string
	cache    *tokenCache
}

// token returns an access token, and whether it came from the cache.
func (a *authenticator) token(ctx context.Context) (string, bool, error) {
	if token := a.cache.load(a.baseURL, a.clientID, a.scopes); token != "" {
		return token, true, nil
	}

	var client *http.Client
	var err error
	// Like the WebSocket connection, the OIDC requests use the proxy,
	// if any, that the environment selects for each URL. Without a
	// proxy, they can use ECH.
	baseURL, err := url.Parse(a.baseURL)
	if err != nil {
		return "", false, err
	}
	proxyURL, err := a.proxy(&http.Request{Method: http.MethodGet, URL: baseURL, Host: baseURL.Host})
	if err != nil {
		return "", false, fmt.Errorf("proxy: %w", err)
	}
	if proxyURL != nil {
		client, err = a.opts.ProxyHTTPClient(a.proxy)
	} else {
		client, err = a.opts.HTTPClient()
	}
	if err != nil {
		return "", false, err
	}
	if a.rootCAs != nil {
		switch t := client.Transport.(type) {
		case *ech.Transport:
			a.rootCAs(t.TLSConfig)
		case *http.Transport:
			a.rootCAs(t.TLSClientConfig)
		}
	}

	discoverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	doc, err := deviceauth.Discover(discoverCtx, client, a.baseURL)
	cancel()
	if err != nil {
		return "", false, err
	}
	flow := &deviceauth.Flow{
		Client:             client,
		DeviceAuthEndpoint: doc.DeviceAuthorizationEndpoint,
		TokenEndpoint:      doc.TokenEndpoint,
		ClientID:           a.clientID,
		Scopes:             a.scopes,
		// stdout is the tunnel.
		Out:         a.stderr,
		Err:         a.stderr,
		ShowQR:      a.showQR,
		Browser:     a.browser,
		OpenBrowser: a.openBrowser,
	}
	token, err := flow.Token(ctx)
	if err != nil {
		return "", false, err
	}
	if err := a.cache.save(a.baseURL, a.clientID, a.scopes, token); err != nil {
		fmt.Fprintf(a.stderr, "Warning: could not cache the access token: %v\n", err)
	}
	return token, false, nil
}
