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

// Command ssh-cert obtains and refreshes SSH user certificates from a tlsproxy
// SSH Certificate Authority using OAuth 2.0 Device Authorization.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/c2FmZQ/tlsproxy/cmd/internal/deviceauth"
)

// Version is set with -ldflags="-X main.Version=${VERSION}"
var Version = "dev"

type app struct {
	stdin       io.Reader
	stdout      io.Writer
	stderr      io.Writer
	now         func() time.Time
	newClient   func(*Config) (*http.Client, error)
	openBrowser func(browser, verifyURL string) error
	getenv      func(string) string
}

// optionalBool is a boolean flag that distinguishes unset from false and
// omits a misleading default value from help output.
type optionalBool struct {
	set bool
	val bool
}

func (b *optionalBool) String() string {
	if !b.set {
		return ""
	}
	return strconv.FormatBool(b.val)
}

func (b *optionalBool) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	b.val = v
	b.set = true
	return nil
}

func (b *optionalBool) IsBoolFlag() bool { return true }

func defaultApp() *app {
	return &app{
		stdin:       os.Stdin,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
		now:         time.Now,
		newClient:   newHTTPClient,
		openBrowser: deviceauth.LaunchBrowser,
		getenv:      os.Getenv,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	// Restore the default signal behavior after the first signal, so that a
	// second one stops the program even if something is slow to notice ctx.
	context.AfterFunc(ctx, stop)

	a := defaultApp()
	if err := a.run(ctx, os.Args[1:]); err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			// The terminal's cursor is usually in the middle of a line, e.g.
			// after a prompt or the echo of ^C.
			fmt.Fprintf(os.Stderr, "\nInterrupted\n")
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
}

func (a *app) run(ctx context.Context, args []string) error {
	defCfgPath, err := defaultConfigPath()
	if err != nil {
		defCfgPath = ""
	}

	fs := flag.NewFlagSet("ssh-cert", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	versionFlag := fs.Bool("v", false, "Show the version.")
	configFlag := fs.String("config", defCfgPath, "Path to the configuration file.")
	forceFlag := fs.Bool("force", false, "Refresh all certificates even if they are still valid.")
	ttlFlag := fs.Duration("ttl", 0, "Override the requested certificate lifetime (e.g. 8h).")
	var qrFlag optionalBool
	fs.Var(&qrFlag, "qr", "Override whether to show a QR code of the verification URL (defaults to config setting).")
	browserFlag := fs.String("browser", "", "Command to open the verification URL (use \"\" or \"none\" to disable $BROWSER).")
	quietFlag := fs.Bool("quiet", false, "Suppress informational output.")
	fs.Usage = func() {
		fmt.Fprintf(a.stderr, "Usage:\n")
		fmt.Fprintf(a.stderr, "  ssh-cert [flags]\n")
		fmt.Fprintf(a.stderr, "  ssh-cert config [flags] [key.pub ...]\n\n")
		fmt.Fprintf(a.stderr, "Flags:\n")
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

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if fs.NArg() > 0 {
		if fs.Arg(0) == "config" {
			for name := range visited {
				if name != "config" {
					return fmt.Errorf("flag -%s is not valid before 'config'; place flags after 'config'", name)
				}
			}
			return a.runConfig(ctx, *configFlag, fs.Args()[1:])
		}
		fs.Usage()
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	if *configFlag == "" {
		return errors.New("could not determine config file path; specify -config")
	}

	cfg, err := loadConfig(*configFlag)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("config file %s not found; run 'ssh-cert config' to configure", *configFlag)
		}
		return err
	}
	if err := cfg.validate(); err != nil {
		return fmt.Errorf("invalid config %s: %w", *configFlag, err)
	}

	ttl := cfg.TTL
	if visited["ttl"] {
		if *ttlFlag < 0 {
			return errors.New("-ttl must not be negative")
		}
		ttl = *ttlFlag
	}
	showQR := cfg.showQR()
	if qrFlag.set {
		showQR = qrFlag.val
	}
	var browser string
	switch {
	case visited["browser"]:
		if !deviceauth.BrowserDisabled(*browserFlag) {
			browser = strings.TrimSpace(*browserFlag)
		}
	case cfg.Browser != nil:
		if !deviceauth.BrowserDisabled(*cfg.Browser) {
			browser = strings.TrimSpace(*cfg.Browser)
		}
	default:
		if env := a.getenv("BROWSER"); !deviceauth.BrowserDisabled(env) {
			browser = strings.TrimSpace(env)
		}
	}

	return a.refreshCerts(ctx, cfg, refreshOptions{
		force:   *forceFlag,
		ttl:     ttl,
		showQR:  showQR,
		browser: browser,
		quiet:   *quietFlag,
	})
}

type refreshOptions struct {
	force   bool
	ttl     time.Duration
	showQR  bool
	browser string
	quiet   bool
}

func (a *app) refreshCerts(ctx context.Context, cfg *Config, opts refreshOptions) error {
	now := a.now()
	margin := cfg.refreshMargin()

	var toRefresh []*keyEntry
	seenKeys := make(map[string]string, len(cfg.Keys))
	for _, keyPath := range cfg.Keys {
		entry, err := loadPublicKey(keyPath)
		if err != nil {
			return err
		}
		keyID := string(entry.pubKey.Marshal())
		if prev, dup := seenKeys[keyID]; dup {
			return fmt.Errorf("duplicate public key in %s and %s", prev, keyPath)
		}
		seenKeys[keyID] = keyPath

		if !opts.force && isCertCurrent(entry.certPath, entry.pubKey, now, margin) {
			if !opts.quiet {
				fmt.Fprintf(a.stdout, "Certificate %s is current\n", entry.certPath)
			}
			continue
		}
		toRefresh = append(toRefresh, entry)
	}

	if len(toRefresh) == 0 {
		return nil
	}

	client, err := a.newClient(cfg)
	if err != nil {
		return err
	}

	flow := &deviceauth.Flow{
		Client:             client,
		DeviceAuthEndpoint: cfg.DeviceAuthEndpoint,
		TokenEndpoint:      cfg.TokenEndpoint,
		ClientID:           cfg.ClientID,
		Scopes:             cfg.scopes(),
		Out:                a.stdout,
		Err:                a.stderr,
		ShowQR:             opts.showQR,
		Browser:            opts.browser,
		OpenBrowser:        a.openBrowser,
	}
	token, err := flow.Token(ctx)
	if err != nil {
		return err
	}

	for start := 0; start < len(toRefresh); start += maxKeysPerRequest {
		end := min(start+maxKeysPerRequest, len(toRefresh))
		batch := toRefresh[start:end]

		fetchCtx, fetchCancel := context.WithTimeout(ctx, time.Minute)
		certs, err := fetchCertificateBatch(fetchCtx, client, cfg.certEndpoint(), token, batch, opts.ttl)
		fetchCancel()
		if err != nil {
			return err
		}

		for i, entry := range batch {
			if err := atomicWriteFile(entry.certPath, certs[i].raw, 0o644); err != nil {
				return fmt.Errorf("write certificate %s: %w", entry.certPath, err)
			}
			if !opts.quiet {
				fmt.Fprintf(a.stdout, "SSH certificate saved in %s\n", entry.certPath)
			}
			if vb := certs[i].cert.ValidBefore; vb != ssh.CertTimeInfinity && vb <= math.MaxInt64 {
				remaining := time.Unix(int64(vb), 0).Sub(a.now())
				if remaining <= margin {
					fmt.Fprintf(a.stderr, "Warning: certificate %s expires in %s, which is within refreshMargin (%s); future runs will immediately re-authenticate unless refreshMargin is lowered or the server's maximumCertificateLifetime is increased\n",
						entry.certPath, remaining.Round(time.Second), margin)
				}
			}
		}
	}
	return nil
}

func (a *app) runConfig(ctx context.Context, defaultPath string, args []string) error {
	fs := flag.NewFlagSet("ssh-cert config", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configFlag := fs.String("config", defaultPath, "Path to the configuration file.")
	showFlag := fs.Bool("show", false, "Display the current configuration and exit.")

	baseURLFlag := fs.String("base-url", "", "Base URL of the tlsproxy service (e.g. https://ssh.example.com).")
	certEndpointFlag := fs.String("cert-endpoint", "", "Override the SSH certificate endpoint URL (defaults to <base-url>/cert).")
	clientIDFlag := fs.String("client-id", "", "OAuth2 client ID for device authorization.")
	scopesFlag := fs.String("scopes", "", "Comma-separated OAuth2 scopes (defaults to ssh).")
	ttlFlag := fs.Duration("ttl", 0, "Requested certificate lifetime (e.g. 8h; 0 uses server default).")
	refreshMarginFlag := fs.Duration("refresh-margin", 0, "Refresh certificates when less than this duration remains (defaults to 1m).")
	qrFlag := fs.Bool("qr", true, "Show a QR code of the verification URL.")
	browserFlag := fs.String("browser", "", "Command to open the verification URL (use \"\" or \"none\" to disable $BROWSER).")

	tlsKeyFlag := fs.String("key", "", "TLS client private key file for mTLS.")
	tlsCertFlag := fs.String("cert", "", "TLS client certificate file for mTLS.")
	echFlag := fs.String("ech", "", "Base64-encoded ECH ConfigList.")
	publicNameFlag := fs.String("publicname", "", "ECH Public Name used to retrieve the ECH ConfigList.")
	insecureDNSFlag := fs.Bool("insecuredns", false, "Use the default Go DNS resolver instead of DNS-over-HTTPS.")

	fs.Usage = func() {
		fmt.Fprintf(a.stderr, "Usage: ssh-cert config [flags] [key.pub ...]\n\n")
		fmt.Fprintf(a.stderr, "Configure ssh-cert and save settings to the config file.\n")
		fmt.Fprintf(a.stderr, "Run without flags to configure interactively.\n")
		fmt.Fprintf(a.stderr, "Note: flags must precede key.pub arguments.\n\n")
		fmt.Fprintf(a.stderr, "Flags:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cfgPath := *configFlag
	if cfgPath == "" {
		return errors.New("could not determine config file path; specify -config")
	}

	if *showFlag {
		cfg, err := loadConfig(cfgPath)
		if err != nil {
			return err
		}
		out, err := yaml.Marshal(cfg)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "# %s\n", cfgPath)
		_, err = a.stdout.Write(out)
		return err
	}

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		cfg = &Config{}
	}

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	nonMetaFlags := 0
	for name := range visited {
		if name != "config" {
			nonMetaFlags++
		}
	}

	if nonMetaFlags == 0 && fs.NArg() == 0 {
		if err := a.promptConfig(ctx, cfg); err != nil {
			return err
		}
	} else {
		if visited["base-url"] {
			cfg.BaseURL = strings.TrimRight(strings.TrimSpace(*baseURLFlag), "/")
		}
		if visited["cert-endpoint"] {
			cfg.CertEndpoint = strings.TrimSpace(*certEndpointFlag)
		}
		if visited["client-id"] {
			cfg.ClientID = strings.TrimSpace(*clientIDFlag)
		}
		if visited["scopes"] {
			cfg.Scopes = splitCommaList(*scopesFlag)
		}
		if visited["ttl"] {
			cfg.TTL = *ttlFlag
		}
		if visited["refresh-margin"] {
			cfg.RefreshMargin = *refreshMarginFlag
		}
		if visited["qr"] {
			cfg.QR = boolPtr(*qrFlag)
		}
		if visited["browser"] {
			cfg.Browser = stringPtr(strings.TrimSpace(*browserFlag))
		}
		if visited["key"] {
			cfg.TLSKey = strings.TrimSpace(*tlsKeyFlag)
		}
		if visited["cert"] {
			cfg.TLSCert = strings.TrimSpace(*tlsCertFlag)
		}
		if visited["ech"] {
			cfg.ECH = strings.TrimSpace(*echFlag)
		}
		if visited["publicname"] {
			cfg.ECHPublicName = strings.TrimSpace(*publicNameFlag)
		}
		if visited["insecuredns"] {
			cfg.InsecureDNS = *insecureDNSFlag
		}
		if fs.NArg() > 0 {
			cfg.Keys = fs.Args()
		}
	}

	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.BaseURL == "" {
		return errors.New("base URL is required (use -base-url)")
	}
	if err := deviceauth.ValidateURL(cfg.BaseURL); err != nil {
		return fmt.Errorf("base URL: %w", err)
	}
	if cfg.CertEndpoint != "" {
		if err := deviceauth.ValidateURL(cfg.CertEndpoint); err != nil {
			return fmt.Errorf("cert endpoint: %w", err)
		}
	}
	if cfg.ClientID == "" {
		return errors.New("client ID is required (use -client-id)")
	}
	if len(cfg.Keys) == 0 {
		return errors.New("at least one SSH public key file is required")
	}
	if cfg.TTL < 0 {
		return errors.New("ttl must not be negative")
	}
	if cfg.RefreshMargin < 0 {
		return errors.New("refresh-margin must not be negative")
	}
	if cfg.QR == nil {
		cfg.QR = boolPtr(true)
	}

	// Expand and validate TLS key/cert paths before making discovery request.
	if cfg.TLSKey != "" {
		p, err := expandPath(cfg.TLSKey)
		if err != nil {
			return fmt.Errorf("expand TLS key path: %w", err)
		}
		cfg.TLSKey = p
	}
	if cfg.TLSCert != "" {
		p, err := expandPath(cfg.TLSCert)
		if err != nil {
			return fmt.Errorf("expand TLS cert path: %w", err)
		}
		cfg.TLSCert = p
	}
	if err := cfg.validateTLSFiles(); err != nil {
		return err
	}

	// Expand and validate SSH public keys.
	resolvedKeys := make([]string, 0, len(cfg.Keys))
	seenKeys := make(map[string]string, len(cfg.Keys))
	for _, k := range cfg.Keys {
		p, err := expandPath(k)
		if err != nil {
			return fmt.Errorf("expand key path %q: %w", k, err)
		}
		entry, err := loadPublicKey(p)
		if err != nil {
			if strings.HasPrefix(k, "-") && errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w (note: flags must be placed before key files)", err)
			}
			return err
		}
		keyID := string(entry.pubKey.Marshal())
		if prev, dup := seenKeys[keyID]; dup {
			return fmt.Errorf("duplicate public key in %s and %s", prev, p)
		}
		seenKeys[keyID] = p
		resolvedKeys = append(resolvedKeys, p)
	}
	cfg.Keys = resolvedKeys

	// Fetch OIDC discovery document using the configured mTLS/ECH settings.
	client, err := a.newClient(cfg)
	if err != nil {
		return err
	}
	discoverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	doc, err := deviceauth.Discover(discoverCtx, client, cfg.BaseURL)
	if err != nil {
		return err
	}
	cfg.DeviceAuthEndpoint = doc.DeviceAuthorizationEndpoint
	cfg.TokenEndpoint = doc.TokenEndpoint

	if len(doc.ScopesSupported) > 0 {
		for _, s := range cfg.scopes() {
			if !slices.Contains(doc.ScopesSupported, s) {
				fmt.Fprintf(a.stderr, "Warning: scope %q is not listed in server scopes_supported (%s)\n", s, strings.Join(doc.ScopesSupported, ", "))
			}
		}
	}

	if err := saveConfig(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Configuration saved to %s\n", cfgPath)
	fmt.Fprintf(a.stdout, "  Cert endpoint:        %s\n", cfg.certEndpoint())
	fmt.Fprintf(a.stdout, "  Device auth endpoint: %s\n", cfg.DeviceAuthEndpoint)
	fmt.Fprintf(a.stdout, "  Token endpoint:       %s\n", cfg.TokenEndpoint)
	fmt.Fprintf(a.stdout, "  Keys:                 %s\n", strings.Join(cfg.Keys, ", "))
	return nil
}

// readLine reads one line from r. It returns early with ctx's error when ctx
// is cancelled. The read itself can't be interrupted, so it is then left
// behind and r must not be used again.
func readLine(ctx context.Context, r *bufio.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := r.ReadString('\n')
		ch <- result{line, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		return res.line, res.err
	}
}

func (a *app) promptConfig(ctx context.Context, cfg *Config) error {
	r := bufio.NewReader(a.stdin)
	prompt := func(label, def string) (string, error) {
		if def != "" {
			fmt.Fprintf(a.stdout, "%s [%s]: ", label, def)
		} else {
			fmt.Fprintf(a.stdout, "%s: ", label)
		}
		line, err := readLine(ctx, r)
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return def, nil
		}
		return line, nil
	}

	var err error
	if cfg.BaseURL, err = prompt("Base URL (e.g. https://ssh.example.com)", cfg.BaseURL); err != nil {
		return err
	}
	if cfg.ClientID, err = prompt("Client ID", cfg.ClientID); err != nil {
		return err
	}
	keysStr, err := prompt("SSH public key files (comma-separated)", strings.Join(cfg.Keys, ", "))
	if err != nil {
		return err
	}
	cfg.Keys = splitCommaList(keysStr)

	certDef := cfg.CertEndpoint
	if certDef == "" && cfg.BaseURL != "" {
		certDef = strings.TrimRight(cfg.BaseURL, "/") + "/cert"
	}
	certInput, err := prompt("Certificate endpoint", certDef)
	if err != nil {
		return err
	}
	if certInput == strings.TrimRight(cfg.BaseURL, "/")+"/cert" {
		cfg.CertEndpoint = ""
	} else {
		cfg.CertEndpoint = certInput
	}

	scopesStr, err := prompt("OAuth2 scopes (comma-separated)", strings.Join(cfg.scopes(), ", "))
	if err != nil {
		return err
	}
	cfg.Scopes = splitCommaList(scopesStr)

	ttlDef := ""
	if cfg.TTL > 0 {
		ttlDef = cfg.TTL.String()
	}
	ttlStr, err := prompt("Certificate TTL (e.g. 8h, empty for server default)", ttlDef)
	if err != nil {
		return err
	}
	if ttlStr != "" {
		d, err := time.ParseDuration(ttlStr)
		if err != nil {
			return fmt.Errorf("invalid TTL %q: %w", ttlStr, err)
		}
		cfg.TTL = d
	} else {
		cfg.TTL = 0
	}

	marginStr, err := prompt("Refresh margin", cfg.refreshMargin().String())
	if err != nil {
		return err
	}
	if marginStr != "" {
		d, err := time.ParseDuration(marginStr)
		if err != nil {
			return fmt.Errorf("invalid refresh margin %q: %w", marginStr, err)
		}
		cfg.RefreshMargin = d
	}

	qrDef := "y"
	if !cfg.showQR() {
		qrDef = "n"
	}
	qrStr, err := prompt("Show QR code (y/n)", qrDef)
	if err != nil {
		return err
	}
	cfg.QR = boolPtr(parseYesNo(qrStr, true))

	browserInput, err := prompt("Browser command (optional, 'none' to disable $BROWSER)", cfg.browserValue())
	if err != nil {
		return err
	}
	if browserInput != "" {
		cfg.Browser = stringPtr(browserInput)
	}

	hasTLS := cfg.TLSCert != "" || cfg.TLSKey != "" || cfg.ECH != "" || cfg.ECHPublicName != "" || cfg.InsecureDNS
	tlsDef := "n"
	if hasTLS {
		tlsDef = "y"
	}
	advStr, err := prompt("Configure mTLS / ECH options? (y/n)", tlsDef)
	if err != nil {
		return err
	}
	if parseYesNo(advStr, hasTLS) {
		if cfg.TLSCert, err = prompt("TLS client cert file (mTLS, optional)", cfg.TLSCert); err != nil {
			return err
		}
		if cfg.TLSKey, err = prompt("TLS client key file (mTLS, optional)", cfg.TLSKey); err != nil {
			return err
		}
		if cfg.ECH, err = prompt("ECH ConfigList (base64, optional)", cfg.ECH); err != nil {
			return err
		}
		if cfg.ECHPublicName, err = prompt("ECH Public Name (optional)", cfg.ECHPublicName); err != nil {
			return err
		}
		insDef := "n"
		if cfg.InsecureDNS {
			insDef = "y"
		}
		insStr, err := prompt("Use insecure Go DNS resolver instead of DoH? (y/n)", insDef)
		if err != nil {
			return err
		}
		cfg.InsecureDNS = parseYesNo(insStr, cfg.InsecureDNS)
	}
	return nil
}

func splitCommaList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseYesNo(s string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "y", "yes", "true", "1":
		return true
	case "n", "no", "false", "0":
		return false
	default:
		return def
	}
}
