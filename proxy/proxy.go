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

// Package proxy implements a simple lightweight TLS termination proxy that uses
// Let's Encrypt to provide TLS encryption for any number of TCP and HTTP
// servers and server names concurrently on the same port.
//
// It can also act as a reverse HTTP proxy with optional user authentication
// with SAML, OpenID Connect, and/or passkeys.
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/c2FmZQ/ech"
	"github.com/c2FmZQ/ech/publish"
	"github.com/c2FmZQ/storage"
	"github.com/c2FmZQ/storage/autocertcache"
	"github.com/c2FmZQ/storage/crypto"
	"github.com/c2FmZQ/tpm"
	"github.com/c2FmZQ/websocket"
	"github.com/pires/go-proxyproto"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/time/rate"

	"github.com/c2FmZQ/tlsproxy/certmanager"
	"github.com/c2FmZQ/tlsproxy/jwks"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/cookiemanager"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/counter"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/fromctx"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/idp"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/netw"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/ocspcache"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/oidc"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/passkeys"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/pki"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/saml"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/sshca"
	"github.com/c2FmZQ/tlsproxy/proxy/internal/tokenmanager"
)

const (
	startTimeKey     = "s"
	handshakeDoneKey = "h"
	dialDoneKey      = "d"
	serverNameKey    = "sn"
	protoKey         = "p"
	echAcceptedKey   = "ea"
	clientCertKey    = "c"
	internalConnKey  = "ic"
	reportEndKey     = "re"
	backendKey       = "be"
	modeKey          = "m"
	requestFlagKey   = "rf"
	proxyProtoKey    = "pp"
	httpUpgradeKey   = "hu"

	tlsBadCertificate      = tls.AlertError(0x2a)
	tlsCertificateRevoked  = tls.AlertError(0x2c)
	tlsAccessDenied        = tls.AlertError(0x31)
	tlsUnrecognizedName    = tls.AlertError(0x70)
	tlsCertificateRequired = tls.AlertError(0x74)

	scopeMetrics  = "metrics"
	scopeOIDCAuth = "oidcauth"
	scopePasskeys = "passkeys"
	scopePKI      = "pki"
	scopeSSH      = "ssh"
	scopeSSO      = "sso"
	scopeOpenID   = "openid"
)

var (
	errAccessDenied = errors.New("access denied")
)

// Proxy receives TLS connections and forwards them to the configured
// backends.
type Proxy struct {
	certManager interface {
		HTTPHandler(fallback http.Handler) http.Handler
		TLSConfig() *tls.Config
		GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	}
	cfg           *Config
	ctx           context.Context
	cancel        func()
	listener      net.Listener
	quicTransport io.Closer
	quicListener  io.Closer
	tpm           *tpm.TPM
	mk            crypto.MasterKey
	store         *storage.Storage
	tokenManager  *tokenmanager.TokenManager
	wsUpgrader    *websocket.Upgrader

	mu            sync.RWMutex
	connClosed    *sync.Cond
	defServerName string
	backends      map[beKey]*Backend
	pkis          map[string]*pki.PKIManager
	ocspCache     *ocspcache.OCSPCache
	bwLimits      map[string]*bwLimit
	inConns       *connTracker
	ipConns       ipCounter
	outConns      *connTracker

	metrics   map[string]*backendMetrics
	startTime time.Time

	eventsmu sync.Mutex
	events   map[string]int64

	echKeys       []tls.EncryptedClientHelloKey
	echLastUpdate time.Time
	echPublishers map[string]publish.ECHPublisher
}

type beKey struct {
	serverName string
	proto      string
}

type bwLimit struct {
	ingress *rate.Limiter
	egress  *rate.Limiter
}

type backendMetrics struct {
	numConnections   *counter.Counter
	numBytesSent     *counter.Counter
	numBytesReceived *counter.Counter
}

type eventRecorder struct {
	record func(string)
}

func (er eventRecorder) Record(s string) {
	er.record(s)
}

type identityProvider interface {
	RequestLogin(w http.ResponseWriter, req *http.Request, origURL string, opts ...idp.Option)
	HandleCallback(w http.ResponseWriter, req *http.Request)
}

// New returns a new initialized Proxy.
func New(cfg *Config, passphrase []byte) (*Proxy, error) {
	p := &Proxy{}
	opts := []crypto.Option{
		crypto.WithLogger(p.extLogger()),
	}
	var pTPM *tpm.TPM
	if cfg.HWBacked != nil && *cfg.HWBacked {
		t, err := tpm.New(tpm.WithObjectAuth(passphrase))
		if err != nil {
			return nil, err
		}
		opts = append(opts, crypto.WithTPM(t))
		pTPM = t
	} else {
		opts = append(opts, crypto.WithAlgo(crypto.PickFastest))
	}
	mkFile := filepath.Join(*cfg.CacheDir, "masterkey")
	mk, err := crypto.ReadMasterKey(passphrase, mkFile, opts...)
	if errors.Is(err, os.ErrNotExist) {
		if mk, err = crypto.CreateMasterKey(opts...); err != nil {
			return nil, errors.New("failed to create master key")
		}
		err = mk.Save(passphrase, mkFile)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", mkFile, err)
	}
	store := storage.New(*cfg.CacheDir, mk)
	tm, err := tokenmanager.New(store, pTPM, p.extLogger())
	if err != nil {
		return nil, err
	}

	var email string
	if cfg.Email != nil {
		email = *cfg.Email
	}
	p.certManager = &autocert.Manager{
		Prompt: func(string) bool {
			p.logError("AcceptTOS must be set in the config")
			return false
		},
		Cache: autocertcache.New("autocert", store),
		Email: email,
	}
	if cfg.AcceptTOS != nil && *cfg.AcceptTOS {
		p.certManager.(*autocert.Manager).Prompt = autocert.AcceptTOS
	}
	p.tpm = pTPM
	p.mk = mk
	p.store = store
	p.tokenManager = tm
	p.pkis = make(map[string]*pki.PKIManager)
	p.ocspCache = ocspcache.New(store, p.extLogger())
	p.bwLimits = make(map[string]*bwLimit)
	p.inConns = newConnTracker()
	p.outConns = newConnTracker()

	if err := p.Reconfigure(cfg); err != nil {
		return nil, err
	}
	return p, nil
}

// NewTestProxy returns a test Proxy that uses an internal certificate manager
// instead of letsencrypt.
func NewTestProxy(cfg *Config) (*Proxy, error) {
	p := &Proxy{}
	cm, err := certmanager.New("root-ca.example.com", func(fmt string, args ...interface{}) {
		p.logErrorF("DBG CertManager: "+fmt, args...)
	})
	if err != nil {
		return nil, err
	}
	passphrase := []byte("test")
	opts := []crypto.Option{
		crypto.WithAlgo(crypto.PickFastest),
		crypto.WithLogger(p.extLogger()),
	}
	mkFile := filepath.Join(*cfg.CacheDir, "test", "masterkey")
	mk, err := crypto.ReadMasterKey(passphrase, mkFile, opts...)
	if errors.Is(err, os.ErrNotExist) {
		if mk, err = crypto.CreateMasterKey(opts...); err != nil {
			return nil, errors.New("failed to create master key")
		}
		err = mk.Save(passphrase, mkFile)
	}
	if err != nil {
		return nil, fmt.Errorf("masterkey: %w", err)
	}
	store := storage.New(filepath.Join(*cfg.CacheDir, "test"), mk)
	tm, err := tokenmanager.New(store, nil, p.extLogger())
	if err != nil {
		return nil, err
	}

	p.certManager = cm
	p.mk = mk
	p.store = store
	p.tokenManager = tm
	p.pkis = make(map[string]*pki.PKIManager)
	p.ocspCache = ocspcache.New(store, p.extLogger())
	p.bwLimits = make(map[string]*bwLimit)
	p.inConns = newConnTracker()
	p.outConns = newConnTracker()

	if err := p.Reconfigure(cfg); err != nil {
		return nil, err
	}
	return p, nil
}

func extractTrustedIssuers(issuers []*TrustedIssuer, all *[]jwks.Issuer) []string {
	var out []string
	for _, ti := range issuers {
		out = append(out, ti.Issuer)
		*all = append(*all, jwks.Issuer{Issuer: ti.Issuer, JWKSURI: ti.JWKSURI})
	}
	return out
}

// Reconfigure updates the proxy's configuration. Some parameters cannot be
// changed after Start has been called, e.g. HTTPAddr, TLSAddr, CacheDir.
func (p *Proxy) Reconfigure(cfg *Config) error {
	p.mu.RLock()
	curCfg := p.cfg
	p.mu.RUnlock()
	if cfg.equal(curCfg) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg = cfg.clone()
	if err := cfg.Check(); err != nil {
		return err
	}
	if cfg.usesTokenAlgorithm("ES384") {
		if err := p.tokenManager.EnableES384(); err != nil {
			return fmt.Errorf("ES384: %w", err)
		}
	}
	if p.cfg != nil {
		log.Printf("INF Configuration changed")
		p.recordEvent("config change")
	}

	type idp struct {
		name             string
		identityProvider identityProvider
		callback         string
		domain           string
		cm               *cookiemanager.CookieManager
		actualIDP        string
	}
	er := eventRecorder{record: p.recordEvent}
	identityProviders := make(map[string]idp)
	var allTrustedIssuers []jwks.Issuer

	for _, pp := range cfg.OIDCProviders {
		_, host, _, _ := hostAndPath(pp.RedirectURL)
		issuer := "https://" + host + "/"
		trustedIssuers := extractTrustedIssuers(pp.TrustedIssuers, &allTrustedIssuers)
		cm := cookiemanager.New(p.tokenManager, pp.Name, pp.Domain, issuer, pp.TokenLifetime, trustedIssuers)
		oidcCfg := oidc.Config{
			DiscoveryURL:     pp.DiscoveryURL,
			AuthEndpoint:     pp.AuthEndpoint,
			Scopes:           pp.Scopes,
			TokenEndpoint:    pp.TokenEndpoint,
			UserinfoEndpoint: pp.UserinfoEndpoint,
			RedirectURL:      pp.RedirectURL,
			ClientID:         pp.ClientID,
			ClientSecret:     pp.ClientSecret,
			HostedDomain:     pp.HostedDomain,
		}
		provider, err := oidc.New(oidcCfg, er, cm)
		if err != nil {
			return err
		}
		identityProviders[pp.Name] = idp{
			name:             pp.Name,
			identityProvider: provider,
			callback:         pp.RedirectURL,
			domain:           pp.Domain,
			cm:               cm,
			actualIDP:        guessIDP(pp.AuthEndpoint),
		}
	}
	for _, pp := range cfg.SAMLProviders {
		_, host, _, _ := hostAndPath(pp.ACSURL)
		issuer := "https://" + host + "/"
		trustedIssuers := extractTrustedIssuers(pp.TrustedIssuers, &allTrustedIssuers)
		cm := cookiemanager.New(p.tokenManager, pp.Name, pp.Domain, issuer, pp.TokenLifetime, trustedIssuers)
		samlCfg := saml.Config{
			SSOURL:   pp.SSOURL,
			EntityID: pp.EntityID,
			Certs:    pp.Certs,
			ACSURL:   pp.ACSURL,
		}
		provider, err := saml.New(samlCfg, er, cm)
		if err != nil {
			return err
		}
		identityProviders[pp.Name] = idp{
			name:             pp.Name,
			identityProvider: provider,
			callback:         pp.ACSURL,
			domain:           pp.Domain,
			cm:               cm,
			actualIDP:        guessIDP(pp.SSOURL),
		}
	}

	aclMatcher := &aclMatcher{groups: cfg.Groups}

	for _, pp := range cfg.PasskeyProviders {
		other, ok := identityProviders[pp.IdentityProvider]
		if !ok {
			return fmt.Errorf("invalid identityProvider %q", pp.IdentityProvider)
		}
		_, host, _, _ := hostAndPath(pp.Endpoint)
		issuer := "https://" + host + "/"
		trustedIssuers := extractTrustedIssuers(pp.TrustedIssuers, &allTrustedIssuers)
		cm := cookiemanager.New(p.tokenManager, pp.Name, pp.Domain, issuer, pp.TokenLifetime, trustedIssuers)
		cfg := passkeys.Config{
			Store:              p.store,
			Other:              other.identityProvider,
			RefreshInterval:    pp.RefreshInterval,
			Endpoint:           pp.Endpoint,
			EventRecorder:      er,
			CookieManager:      cm,
			OtherCookieManager: other.cm,
			TokenManager:       p.tokenManager,
			ACLMatcher:         aclMatcher.emailMatches,
		}
		provider, err := passkeys.NewManager(cfg)
		if err != nil {
			return err
		}
		identityProviders[pp.Name] = idp{
			name:             pp.Name,
			identityProvider: provider,
			callback:         pp.Endpoint,
			domain:           pp.Domain,
			cm:               cm,
		}
	}

	pkis := make(map[string]*pki.PKIManager)
	for _, pp := range cfg.PKI {
		var serverCerts []pki.ServerCertificatePolicy
		for _, sc := range pp.ServerCertificates {
			policy := pki.ServerCertificatePolicy{DNSNames: sc.DNSNames}
			if sc.ACL != nil {
				acl := []string(*sc.ACL)
				policy.ACL = &acl
			}
			serverCerts = append(serverCerts, policy)
		}
		opts := pki.Options{
			Name:                  pp.Name,
			KeyType:               pp.KeyType,
			Endpoint:              pp.Endpoint,
			IssuingCertificateURL: pp.IssuingCertificateURLs,
			CRLDistributionPoints: pp.CRLDistributionPoints,
			OCSPServer:            pp.OCSPServer,
			Admins:                pp.Admins,
			TPM:                   p.tpm,
			Store:                 p.store,
			EventRecorder:         er,
			AdminMatcher:          aclMatcher.emailMatches,
			ServerCertificates:    serverCerts,
			// Close connections that use revoked certificates.
			OnRevoke: p.reAuthorize,
		}
		m, err := pki.New(opts)
		if err != nil {
			return err
		}
		pkis[pp.Name] = m
	}

	for _, bwl := range cfg.BWLimits {
		const minBurst = 1 << 17 // 128 KB
		name := strings.ToLower(bwl.Name)
		l, ok := p.bwLimits[name]
		if !ok {
			l = &bwLimit{}
			p.bwLimits[name] = l
		}
		if bwl.Ingress > 0 {
			if l.ingress == nil {
				l.ingress = rate.NewLimiter(rate.Limit(bwl.Ingress), int(max(bwl.Ingress, minBurst)))
			} else {
				l.ingress.SetLimit(rate.Limit(bwl.Ingress))
				l.ingress.SetBurst(int(max(bwl.Ingress, minBurst)))
			}
		} else {
			l.ingress = nil
		}
		if bwl.Egress > 0 {
			if l.egress == nil {
				l.egress = rate.NewLimiter(rate.Limit(bwl.Egress), int(max(bwl.Egress, minBurst)))
			} else {
				l.egress.SetLimit(rate.Limit(bwl.Egress))
				l.egress.SetBurst(int(max(bwl.Egress, minBurst)))
			}
		} else {
			l.egress = nil
		}
	}

	backends := make(map[beKey]*Backend, len(cfg.Backends))
	var reconfigSuccess bool
	defer func() {
		if !reconfigSuccess {
			for _, be := range cfg.Backends {
				be.close(nil)
			}
		}
	}()
	for _, be := range cfg.Backends {
		be.aclMatcher = aclMatcher
		be.recordEvent = p.recordEvent
		be.tm = p.tokenManager
		be.quicTransport = p.quicTransport
		be.ocspCache = p.ocspCache
		be.defaultLogFilter = cfg.LogFilter
		if be.DocumentRoot != "" {
			r, err := os.OpenRoot(be.DocumentRoot)
			if err != nil {
				return err
			}
			be.documentRoot = r
		}
		for _, sn := range be.ServerNames {
			key := beKey{serverName: sn}
			if backends[key] == nil {
				backends[key] = be
			}
			for _, proto := range *be.ALPNProtos {
				backends[beKey{serverName: sn, proto: proto}] = be
			}
		}
		if l, ok := p.bwLimits[strings.ToLower(be.BWLimit)]; ok {
			be.bwLimit = l
		}
		be.localHandlers = append(be.localHandlers,
			localHandler{
				desc:      "SSO identity",
				path:      "/.sso/",
				handler:   logHandler(http.HandlerFunc(be.serveSSOStatus)),
				ssoBypass: true,
			},
			localHandler{
				desc:      "ID Check Icon",
				path:      "/.sso/ISO_7001_PI_TF_019.svg",
				handler:   logHandler(http.HandlerFunc(be.serveSSOIDCheckIcon)),
				ssoBypass: true,
			},
			localHandler{
				desc:      "Style Sheet",
				path:      "/.sso/style.css",
				handler:   logHandler(http.HandlerFunc(be.serveSSOStyle)),
				ssoBypass: true,
			},
			localHandler{
				desc:      "Javascript Module",
				path:      "/.sso/proxy.mjs",
				handler:   logHandler(http.HandlerFunc(be.serveSSOProxyMJS)),
				ssoBypass: true,
			},
			localHandler{
				desc:      "Language Translations",
				path:      "/.sso/languages.json",
				handler:   logHandler(http.HandlerFunc(serveLanguagesJSON)),
				ssoBypass: true,
			},
			localHandler{
				desc:      "Icon",
				path:      "/.sso/favicon.ico",
				handler:   logHandler(http.HandlerFunc(p.faviconHandler)),
				ssoBypass: true,
			},
		)
		if be.SSO != nil {
			idp, ok := identityProviders[be.SSO.Provider]
			if !ok {
				return fmt.Errorf("unknown identity provider: %q", be.SSO.Provider)
			}
			be.SSO.p = idp.identityProvider
			be.SSO.cm = idp.cm
			be.SSO.actualIDP = idp.actualIDP
			be.localHandlers = append(be.localHandlers,
				localHandler{
					desc:      "SSO Login",
					path:      "/.sso/login",
					handler:   logHandler(http.HandlerFunc(be.serveLogin)),
					ssoBypass: true,
				},
				localHandler{
					desc:      "SSO Logout",
					path:      "/.sso/logout",
					handler:   logHandler(http.HandlerFunc(be.serveLogout)),
					ssoBypass: true,
				},
			)
			if m, ok := be.SSO.p.(*passkeys.Manager); ok {
				for _, r := range be.SSO.Rules {
					m.SetACL((*[]string)(r.ACL))
				}
				be.localHandlers = append(be.localHandlers,
					localHandler{
						desc:    "Manage Passkeys",
						path:    "/.sso/passkeys",
						handler: logHandler(http.HandlerFunc(m.ManageKeys)),
						scopes:  Strings{scopePasskeys},
					},
					localHandler{
						desc:      "List of Passkey Endpoints",
						path:      "/.well-known/passkey-endpoints",
						handler:   logHandler(http.HandlerFunc(m.ServeWellKnown)),
						ssoBypass: true,
					},
				)
			}

			if ls := be.SSO.LocalOIDCServer; ls != nil {
				opts := oidc.ServerOptions{
					CookieManager:        be.SSO.cm,
					PathPrefix:           ls.PathPrefix,
					TokenLifetime:        ls.TokenLifetime,
					ACLMatcher:           aclMatcher.emailMatches,
					GroupsForEmail:       aclMatcher.groupsForEmail,
					Clients:              make([]oidc.Client, 0, len(ls.Clients)),
					Scopes:               ls.Scopes,
					EventRecorder:        er,
					IDTokenAlgorithm:     ls.IDTokenAlgorithm,
					AccessTokenAlgorithm: ls.AccessTokenAlgorithm,
					Logger:               be.extLogger(),
				}
				for _, client := range ls.Clients {
					var acl *[]string
					if client.ACL != nil {
						clone := slices.Clone(*client.ACL)
						acl = (*[]string)(&clone)
					}
					opts.Clients = append(opts.Clients, oidc.Client{
						ID:          client.ID,
						Secret:      client.Secret,
						RedirectURI: client.RedirectURI,
						ACL:         acl,
					})
				}
				for _, rr := range ls.RewriteRules {
					opts.RewriteRules = append(opts.RewriteRules, oidc.RewriteRule{
						InputClaim:  rr.InputClaim,
						OutputClaim: rr.OutputClaim,
						Regex:       rr.Regex,
						Value:       rr.Value,
					})
				}
				be.SSO.oidcServer = oidc.NewServer(opts)
				be.localHandlers = append(be.localHandlers,
					localHandler{
						desc:      "OIDC Server Configuration",
						path:      ls.PathPrefix + "/.well-known/openid-configuration",
						handler:   logHandler(http.HandlerFunc(be.SSO.oidcServer.ServeConfig)),
						ssoBypass: true,
					},
					localHandler{
						desc:    "OIDC Server Authorization Endpoint",
						path:    ls.PathPrefix + "/authorization",
						handler: logHandler(http.HandlerFunc(be.SSO.oidcServer.ServeAuthorization)),
						scopes:  Strings{scopeOIDCAuth},
					},
					localHandler{
						desc:       "OIDC Server Token Endpoint",
						path:       ls.PathPrefix + "/token",
						handler:    logHandler(http.HandlerFunc(be.SSO.oidcServer.ServeToken)),
						ssoBypass:  true,
						csrfBypass: true,
					},
					localHandler{
						desc:       "OIDC Server Userinfo Endpoint",
						path:       ls.PathPrefix + "/userinfo",
						handler:    logHandler(http.HandlerFunc(be.SSO.oidcServer.ServeUserInfo)),
						scopes:     Strings{scopeOpenID},
						csrfBypass: true,
					},
					localHandler{
						desc:      "OIDC Server JWKS Endpoint",
						path:      ls.PathPrefix + "/jwks",
						handler:   logHandler(http.HandlerFunc(p.tokenManager.ServeJWKS)),
						ssoBypass: true,
					},
					localHandler{
						desc:       "OIDC Server Device Authorization Endpoint",
						path:       ls.PathPrefix + "/device/authorization",
						handler:    logHandler(http.HandlerFunc(be.SSO.oidcServer.ServeDeviceAuthorization)),
						ssoBypass:  true,
						csrfBypass: true,
					},
					localHandler{
						desc:    "OIDC Server Device Verification Endpoint",
						path:    ls.PathPrefix + "/device/verification",
						handler: logHandler(http.HandlerFunc(be.SSO.oidcServer.ServeDeviceVerification)),
						scopes:  Strings{scopeOIDCAuth},
					},
				)
			}
		}
		be.pkiMap = make(map[string]*pki.PKIManager)

		if be.ClientAuth != nil {
			for _, n := range be.ClientAuth.RootCAs {
				if be.clientCAs == nil {
					be.clientCAs = x509.NewCertPool()
				}
				if m, ok := pkis[n]; ok {
					cas, err := m.CACerts()
					if err != nil {
						return err
					}
					ids, err := m.KeyIDs()
					if err != nil {
						return err
					}
					for _, id := range ids {
						be.pkiMap[id] = m
					}
					for _, ca := range cas {
						be.clientCAs.AddCert(ca)
					}
					continue
				}
				if err := loadCerts(be.clientCAs, n); err != nil {
					return err
				}
			}
		}
		be.tlsConfig = func(forQUIC bool) *tls.Config {
			p.mu.RLock()
			tc := p.baseTLSConfig()
			p.mu.RUnlock()
			if forQUIC {
				tc.MinVersion = tls.VersionTLS13
			}
			if be.ClientAuth != nil {
				tc.ClientAuth = tls.RequireAndVerifyClientCert
				tc.ClientCAs = be.clientCAs
				tc.VerifyConnection = p.verifyConnection
			}
			tc.NextProtos = slices.Clone(*be.ALPNProtos)
			if !forQUIC || be.Mode == ModeTLS || be.Mode == ModeTCP || be.Mode == ModeTLSPassthrough {
				// http/3 requires QUIC. Offering it on a TCP connection could
				// lead to confusion.
				tc.NextProtos = slices.DeleteFunc(tc.NextProtos, func(p string) bool {
					return quicOnlyProtocols[p]
				})
			} else if be.Mode == ModeConsole || be.Mode == ModeLocal || be.Mode == ModeHTTP || be.Mode == ModeHTTPS {
				// http/2 over a raw QUIC stream is not supported by the internal
				// http.Server.
				tc.NextProtos = slices.DeleteFunc(tc.NextProtos, func(p string) bool {
					return p == "h2"
				})
			}
			return tc
		}

		be.getClientCert = func(ctx context.Context) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			serverName := connServerName(ctx.Value(connCtxKey).(anyConn))
			return func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				// autocert wants a ClientHelloInfo. Create one with reasonable values.
				hello := &tls.ClientHelloInfo{
					ServerName:       serverName,
					SignatureSchemes: cri.SignatureSchemes,
					SupportedCurves: []tls.CurveID{
						tls.CurveP256,
					},
					CipherSuites: []uint16{
						tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
						tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
						tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
					},
				}
				return p.certManager.GetCertificate(hello)
			}
		}

		for _, n := range be.ForwardRootCAs {
			if be.forwardRootCAs == nil {
				be.forwardRootCAs = x509.NewCertPool()
			}
			if m, ok := pkis[n]; ok {
				cas, err := m.CACerts()
				if err != nil {
					return err
				}
				ids, err := m.KeyIDs()
				if err != nil {
					return err
				}
				for _, id := range ids {
					be.pkiMap[id] = m
				}
				for _, ca := range cas {
					be.forwardRootCAs.AddCert(ca)
				}
				continue
			}
			if err := loadCerts(be.forwardRootCAs, n); err != nil {
				return err
			}
		}
		for _, po := range be.PathOverrides {
			if po.DocumentRoot != "" {
				r, err := os.OpenRoot(po.DocumentRoot)
				if err != nil {
					return err
				}
				po.documentRoot = r
			}
			for _, n := range po.ForwardRootCAs {
				if po.forwardRootCAs == nil {
					po.forwardRootCAs = x509.NewCertPool()
				}
				if m, ok := pkis[n]; ok {
					cas, err := m.CACerts()
					if err != nil {
						return err
					}
					ids, err := m.KeyIDs()
					if err != nil {
						return err
					}
					for _, id := range ids {
						be.pkiMap[id] = m
					}
					for _, ca := range cas {
						po.forwardRootCAs.AddCert(ca)
					}
					continue
				}
				if err := loadCerts(po.forwardRootCAs, n); err != nil {
					return err
				}
			}
		}
		if be.ExportJWKS != "" {
			be.localHandlers = append(be.localHandlers, localHandler{
				desc:      "JWKS Endpoint",
				path:      be.ExportJWKS,
				handler:   logHandler(http.HandlerFunc(p.tokenManager.ServeJWKS)),
				ssoBypass: true,
			})
		}
		switch be.Mode {
		case ModeConsole:
			be := be
			be.localHandlers = append(be.localHandlers,
				localHandler{desc: "Metrics", path: "/", handler: logHandler(http.HandlerFunc(p.metricsHandler)), scopes: Strings{scopeMetrics}},
				localHandler{desc: "Icon", path: "/favicon.ico", handler: logHandler(http.HandlerFunc(p.faviconHandler)), ssoBypass: true},
			)
			addPProfHandlers(&be.localHandlers)

			be.httpConnChan = make(chan net.Conn)
			be.httpServer = startInternalHTTPServer(be.localHandler(), be.httpConnChan)
			if *cfg.EnableQUIC && be.ALPNProtos != nil && slices.Contains(*be.ALPNProtos, "h3") {
				be.http3Server = http3Server(be.localHandler())
			}

		case ModeLocal:
			be.httpConnChan = make(chan net.Conn)
			be.httpServer = startInternalHTTPServer(be.localHandler(), be.httpConnChan)
			if *cfg.EnableQUIC && be.ALPNProtos != nil && slices.Contains(*be.ALPNProtos, "h3") {
				be.http3Server = http3Server(be.localHandler())
			}

		case ModeHTTPS, ModeHTTP:
			be.httpConnChan = make(chan net.Conn)
			be.httpServer = startInternalHTTPServer(be.reverseProxy(), be.httpConnChan)
			if *cfg.EnableQUIC && be.ALPNProtos != nil && slices.Contains(*be.ALPNProtos, "h3") {
				be.http3Server = http3Server(be.reverseProxy())
			}
		}
	}

	addLocalHandler := func(h localHandler, urls ...string) {
		for _, v := range urls {
			host, _, path, err := hostAndPath(v)
			if err != nil {
				p.logErrorF("ERR %s: %v", v, err)
				continue
			}
			be, exists := backends[beKey{serverName: host}]
			if !exists {
				p.logErrorF("ERR Backend for %s not found", v)
				continue
			}
			h.host = host
			h.path = path
			be.localHandlers = append(be.localHandlers, h)
		}
	}
	if cfg.ECH != nil {
		if cfg.ECH.Endpoint != "" {
			addLocalHandler(localHandler{
				desc:      "ECH ConfigList",
				handler:   logHandler(http.HandlerFunc(p.serveECHConfigList)),
				ssoBypass: true,
			}, cfg.ECH.Endpoint)
		}
		if len(cfg.ECH.Cloudflare) > 0 {
			p.echPublishers = make(map[string]publish.ECHPublisher)
		}
		for _, cf := range cfg.ECH.Cloudflare {
			pub, exists := p.echPublishers[cf.Token]
			if !exists {
				pub = publish.NewCloudflarePublisher(cf.Token)
				p.echPublishers[cf.Token] = pub
			}
		}
	}
	for _, p := range identityProviders {
		p := p
		addLocalHandler(localHandler{
			desc: fmt.Sprintf("OIDC Client Redirect Endpoint (%s)", p.name),
			handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if be := connBackend(req.Context().Value(connCtxKey).(anyConn)); be != nil {
					be.logRequestF("REQ %s ➔ %s %s (SSO callback) (%q)", formatReqDesc(req), req.Method, req.URL.Path, userAgent(req))
				}
				p.identityProvider.HandleCallback(w, req)
			}),
			ssoBypass:  true,
			csrfBypass: true,
			isCallback: true,
		}, p.callback)
		if m, ok := p.identityProvider.(*passkeys.Manager); ok {
			if host, _, _, err := hostAndPath(p.callback); err == nil {
				if be, exists := backends[beKey{serverName: host}]; exists && (be.SSO == nil || be.SSO.p != m) {
					addLocalHandler(localHandler{
						desc:      "Manage Passkeys",
						handler:   logHandler(http.HandlerFunc(m.ManageKeys)),
						ssoBypass: true,
					}, "https://"+host+"/.sso/passkeys")
					addLocalHandler(localHandler{
						desc:      "List of Passkey Endpoints",
						handler:   logHandler(http.HandlerFunc(m.ServeWellKnown)),
						ssoBypass: true,
					}, "https://"+host+"/.well-known/passkey-endpoints")
				}
			}
		}
	}
	for _, pp := range cfg.PKI {
		addLocalHandler(localHandler{
			desc:      fmt.Sprintf("PKI CA Cert (%s)", pp.Name),
			handler:   logHandler(http.HandlerFunc(pkis[pp.Name].ServeCACert)),
			ssoBypass: true,
		}, pp.IssuingCertificateURLs...)
		addLocalHandler(localHandler{
			desc:      fmt.Sprintf("PKI CRL (%s)", pp.Name),
			handler:   logHandler(http.HandlerFunc(pkis[pp.Name].ServeCRL)),
			ssoBypass: true,
		}, pp.CRLDistributionPoints...)
		addLocalHandler(localHandler{
			desc:        fmt.Sprintf("PKI OCSP (%s)", pp.Name),
			handler:     logHandler(http.HandlerFunc(pkis[pp.Name].ServeOCSP)),
			ssoBypass:   true,
			csrfBypass:  true,
			matchPrefix: true,
		}, pp.OCSPServer...)
		if pp.Endpoint != "" {
			addLocalHandler(localHandler{
				desc:    fmt.Sprintf("PKI Cert Management (%s)", pp.Name),
				handler: logHandler(http.HandlerFunc(pkis[pp.Name].ServeCertificateManagement)),
				scopes:  Strings{scopePKI},
			}, pp.Endpoint)
		}
	}
	for _, pp := range cfg.SSHCertificateAuthorities {
		opts := sshca.Options{
			Name:                       pp.Name,
			KeyType:                    pp.KeyType,
			PublicKeyEndpoint:          pp.PublicKeyEndpoint,
			CertificateEndpoint:        pp.CertificateEndpoint,
			MaximumCertificateLifetime: pp.MaximumCertificateLifetime,
			GroupPrincipals:            pp.GroupPrincipals,
			GroupsForEmail:             aclMatcher.groupsForEmail,
			TPM:                        p.tpm,
			Store:                      p.store,
			EventRecorder:              er,
		}
		ca, err := sshca.New(opts)
		if err != nil {
			return err
		}
		if pp.PublicKeyEndpoint != "" {
			addLocalHandler(localHandler{
				desc:      fmt.Sprintf("SSH CA Public Key (%s)", pp.Name),
				handler:   logHandler(http.HandlerFunc(ca.ServePublicKey)),
				ssoBypass: true,
			}, pp.PublicKeyEndpoint)
		}
		if pp.CertificateEndpoint != "" {
			addLocalHandler(localHandler{
				desc:    fmt.Sprintf("SSH CA Certificate (%s)", pp.Name),
				handler: logHandler(http.HandlerFunc(ca.ServeCertificate)),
				scopes:  Strings{scopeSSH},
			}, pp.CertificateEndpoint)
		}
	}

	if len(cfg.WebSockets) > 0 && p.wsUpgrader == nil {
		p.wsUpgrader = newWebSocketUpgrader()
	}
	for _, ws := range cfg.WebSockets {
		addLocalHandler(localHandler{
			desc:        "WebSocket Endpoint",
			handler:     logHandler(p.webSocketHandler(*ws)),
			noBodyLimit: true,
			scopes:      ws.Scopes,
		}, ws.Endpoint)
	}
	for _, be := range backends {
		sort.Slice(be.localHandlers, func(i, j int) bool {
			a := be.localHandlers[i].host
			b := be.localHandlers[j].host
			if a == b {

				return len(be.localHandlers[i].path) > len(be.localHandlers[j].path)
			}
			if la, lb := len(a), len(b); la != lb {
				return la > lb
			}
			return a < b

		})
		be.outConns = p.outConns
	}
	if p.cfg != nil {
		for _, be := range p.cfg.Backends {
			be.close(p.ctx)
		}
	}
	if cfg.DefaultServerName != nil {
		p.defServerName = *cfg.DefaultServerName
	}
	p.backends = backends
	p.pkis = pkis
	p.cfg = cfg
	reconfigSuccess = true
	if err := p.rotateECH(true); err != nil && err != storage.ErrRolledBack {
		return err
	}

	p.tokenManager.SetTrustedIssuers(allTrustedIssuers)

	go p.reAuthorize()
	return nil
}

func (p *Proxy) reAuthorize() {
	for _, conn := range p.inConns.slice() {
		if !connServerNameIsSet(conn) {
			continue
		}
		serverName := connServerName(conn)
		proto := connProto(conn)
		be, err := p.backend(serverName, proto)
		if err != nil {
			p.recordEvent(err.Error())
			p.logErrorF("BAD [-] ReAuth %s ➔ %q: %v", conn.RemoteAddr(), serverName, err)
			conn.Close()
			continue
		}
		oldBE := connBackend(conn)
		if oldBE == nil {
			continue
		}
		if be.Mode != oldBE.Mode {
			be.logErrorF("INF [-] ReAuth %s ➔  %q backend mode changed %s->%s", conn.RemoteAddr(), idnaToUnicode(serverName), oldBE.Mode, be.Mode)
			conn.Close()
			continue
		}
		if err := be.checkIP(conn.RemoteAddr()); err != nil {
			p.recordEvent(serverName + " CheckIP " + err.Error())
			be.logErrorF("BAD [-] ReAuth %s ➔ %q CheckIP: %v", conn.RemoteAddr(), idnaToUnicode(serverName), err)
			conn.Close()
			continue
		}
		if be.ClientAuth == nil {
			continue
		}
		clientCert := connClientCert(conn)
		if clientCert == nil {
			if _, isTCP := conn.(*netw.Conn); isTCP && oldBE.ClientAuth != nil && conn.Annotation(handshakeDoneKey, nil) == nil {
				continue
			}
			p.recordEvent(fmt.Sprintf("deny no cert to %s", idnaToUnicode(serverName)))
			be.logErrorF("BAD [-] ReAuth %s ➔ %q no client cert", conn.RemoteAddr(), idnaToUnicode(serverName))
			conn.Close()
			continue
		}
		if err := be.authorize(clientCert); err != nil {
			p.recordEvent(err.Error())
			be.logErrorF("BAD [-] ReAuth %s ➔ %q Authorize(%q): %v", conn.RemoteAddr(), idnaToUnicode(serverName), certSummary(clientCert), err)
			conn.Close()
			continue
		}
		if m, ok := be.pkiMap[hex.EncodeToString(clientCert.AuthorityKeyId)]; ok && m.IsRevoked(clientCert.SerialNumber) {
			p.recordEvent(fmt.Sprintf("deny X509 [%s] to %s (revoked)", certSummary(clientCert), idnaToUnicode(serverName)))
			be.logErrorF("BAD [-] ReAuth %s ➔ %q %q is revoked", conn.RemoteAddr(), idnaToUnicode(serverName), certSummary(clientCert))
			conn.Close()
			continue
		}
	}
}

func (p *Proxy) verifyConnection(cs tls.ConnectionState) error {
	be, err := p.backend(cs.ServerName, cs.NegotiatedProtocol)
	if err != nil {
		return tlsUnrecognizedName
	}
	if be.ClientAuth == nil {
		return nil
	}
	if len(cs.PeerCertificates) == 0 || len(cs.VerifiedChains) == 0 {
		p.recordEvent(fmt.Sprintf("deny no cert to %s", idnaToUnicode(cs.ServerName)))
		if cs.Version == tls.VersionTLS12 {
			return tlsBadCertificate
		}
		return tlsCertificateRequired
	}
	cert := cs.PeerCertificates[0]
	sum := certSummary(cert)
	if m, ok := be.pkiMap[hex.EncodeToString(cert.AuthorityKeyId)]; ok {
		if m.IsRevoked(cert.SerialNumber) {
			p.recordEvent(fmt.Sprintf("deny X509 [%s] to %s (revoked)", sum, idnaToUnicode(cs.ServerName)))
			return tlsCertificateRevoked
		}
	} else if len(cert.OCSPServer) > 0 {
		if err := p.ocspCache.VerifyChains(p.ctx, cs.VerifiedChains, cs.OCSPResponse); err != nil {
			p.recordEvent(fmt.Sprintf("deny X509 [%s] to %s (OCSP:%v)", sum, idnaToUnicode(cs.ServerName), err))
			return tlsCertificateRevoked
		}
	}
	if err := be.authorize(cert); err != nil {
		p.recordEvent(fmt.Sprintf("deny X509 [%s] to %s", sum, idnaToUnicode(cs.ServerName)))
		return tlsAccessDenied
	}
	if sum != "" {
		p.recordEvent(fmt.Sprintf("allow X509 [%s] to %s", sum, idnaToUnicode(cs.ServerName)))
	}
	return nil
}

// Start starts a TLS proxy with the given configuration. The proxy runs
// in background until the context is canceled.
func (p *Proxy) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	ech.DefaultResolver.SetCacheSize(512)
	p.startTime = time.Now()
	p.connClosed = sync.NewCond(&p.mu)
	var httpServer *http.Server
	if p.cfg.HTTPAddr != nil && *p.cfg.HTTPAddr != "" {
		httpListener, err := net.Listen("tcp", *p.cfg.HTTPAddr)
		if err != nil {
			return err
		}
		httpServer = startPlainHTTPServer(p.certManager.HTTPHandler(nil), httpListener, *p.cfg.MaxOpen)
	}
	p.ctx, p.cancel = context.WithCancel(ctx)

	if *p.cfg.EnableQUIC {
		if err := p.startQUIC(p.ctx); err != nil {
			return err
		}
	}
	listener, err := netw.Listen("tcp", *p.cfg.TLSAddr)
	if err != nil {
		return err
	}
	p.listener = listener

	go p.revokeUnusedCertificates(p.ctx)
	go p.ctxWait(httpServer)
	go p.tokenManager.KeyRotationLoop(p.ctx)
	go p.ocspCache.FlushLoop(p.ctx)
	go p.acceptLoop()
	return nil
}

func (p *Proxy) ctxWait(s *http.Server) {
	for {
		select {
		case <-p.ctx.Done():
			if s != nil {
				s.Close()
			}
			p.Stop()
			return
		case <-time.After(10 * time.Minute):
			p.mu.RLock()
			needed := p.cfg.ECH != nil && p.cfg.ECH.Interval > 0 && time.Since(p.echLastUpdate) > p.cfg.ECH.Interval
			p.mu.RUnlock()
			if !needed {
				continue
			}
			p.mu.Lock()
			err := p.rotateECH(false)
			p.mu.Unlock()
			if err != nil && err != storage.ErrRolledBack {
				p.logErrorF("ERR ECH: %v", err)
			}
		}
	}
}

func (p *Proxy) acceptLoop() {
	p.logErrorF("INF Accepting TLS connections on %s %s", p.listener.Addr().Network(), p.listener.Addr())
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				p.logErrorF("INF TLS Accept loop terminated")
				break
			}
			p.logErrorF("ERR TLS Accept: %v", err)
			continue
		}
		go p.handleConnection(conn.(*netw.Conn))
	}
}

// Stop closes all connections and stops all goroutines.
func (p *Proxy) Stop() {
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	p.listener.Close()
	if p.quicTransport != nil {
		p.quicTransport.Close()
	}
	if p.mk != nil {
		p.mk.Wipe()
		p.mk = nil
	}
	backends := p.cfg.Backends
	p.cfg.Backends = nil
	conns := p.inConns.slice()
	p.mu.Unlock()

	for _, be := range backends {
		be.close(nil)
	}
	for _, conn := range conns {
		conn.Close()
	}
	if p.tpm != nil {
		p.tpm.Close()
	}
}

// Shutdown gracefully shuts down the proxy, waiting for all existing
// connections to close or ctx to be canceled.
func (p *Proxy) Shutdown(ctx context.Context) {
	p.mu.Lock()
	p.listener.Close()
	if p.quicTransport != nil {
		p.quicTransport.Close()
	}
	for _, be := range p.cfg.Backends {
		be.close(ctx)
	}
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		connLeft := func() bool {
			for _, c := range p.inConns.slice() {
				if mode := connMode(c); mode != ModeTCP && mode != ModeTLS && mode != ModeTLSPassthrough {
					return true
				}
			}
			return false
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		for connLeft() {
			p.connClosed.Wait()
		}
		close(done)
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
	p.Stop()
}

// baseTLSConfig returns a new TLS config. p.mu must be held.
func (p *Proxy) baseTLSConfig() *tls.Config {
	tc := p.certManager.TLSConfig()
	getCert := tc.GetCertificate
	tc.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "" {
			hello.ServerName = p.defaultServerName()
		}
		// Look for a TLS cert from the config.
		if cert, err := p.getCertFromConfig(hello.ServerName); err != nil {
			return nil, err
		} else if cert != nil {
			return cert, nil
		}
		// Get a cert from Let's Encrypt.
		if p.cfg.AcceptTOS == nil || !*p.cfg.AcceptTOS {
			if _, ok := p.certManager.(*autocert.Manager); ok {
				return nil, errors.New("AcceptTOS must be set to true")
			}
		}
		cert, err := getCert(hello)
		if err != nil {
			return nil, err
		}
		if len(cert.Certificate) < 2 {
			return cert, nil
		}
		if cert.Leaf == nil {
			c, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				return nil, err
			}
			cert.Leaf = c
		}
		if len(cert.Leaf.OCSPServer) > 0 {
			issuer, err := x509.ParseCertificate(cert.Certificate[1])
			if err != nil {
				return nil, err
			}
			if ocspResp, err := p.ocspCache.Response(p.ctx, cert.Leaf, issuer, time.Hour); err == nil && ocspResp != nil && ocspResp.Status == ocsp.Good {
				cert.OCSPStaple = ocspResp.Raw
			} else {
				p.recordEvent("ocsp staple error for " + idnaToUnicode(hello.ServerName))
			}
		}
		return cert, nil
	}
	tc.NextProtos = *defaultALPNProtos
	tc.EncryptedClientHelloKeys = p.echKeys
	return tc
}

func (p *Proxy) getCertFromConfig(serverName string) (*tls.Certificate, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, c := range p.cfg.TLSCertificates {
		if slices.IndexFunc(c.ServerNames, func(v string) bool {
			if v == serverName {
				return true
			}
			if matched, err := path.Match(v, serverName); err == nil && matched {
				return true
			}
			return false
		}) < 0 {
			continue
		}
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, err
		}
		return &cert, nil
	}
	return nil, nil
}

func (p *Proxy) acceptProxyHeader(addr net.Addr) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	for _, n := range p.cfg.acceptProxyHeaderFrom {
		if n.Contains(tcpAddr.IP) {
			return true
		}
	}
	return false
}

func (p *Proxy) handleConnection(conn *netw.Conn) {
	p.recordEvent("tcp connection")
	defer func() {
		if r := recover(); r != nil {
			p.recordEvent("panic")
			p.logErrorF("ERR [%s] %s: PANIC: %v\n%s", certSummary(connClientCert(conn)), conn.RemoteAddr(), r, debug.Stack())
			conn.Close()
		}
	}()
	closeConnNeeded := true
	defer func() {
		if closeConnNeeded {
			conn.Close()
		}
	}()
	conn.SetAnnotation(startTimeKey, time.Now())
	numOpen := p.inConns.add(conn)
	var ip string
	conn.OnClose(func() {
		p.inConns.remove(conn)
		if ip != "" {
			p.ipConns.dec(ip)
		}
		if be := connBackend(conn); be != nil {
			if conn.Annotation(reportEndKey, false).(bool) {
				startTime := conn.Annotation(startTimeKey, time.Time{}).(time.Time)
				be.logConnF("END %s; Dur:%s Recv:%d Sent:%d",
					formatConnDesc(conn), time.Since(startTime).Truncate(time.Millisecond),
					conn.BytesReceived(), conn.BytesSent())
			}
		}
		p.connClosed.Broadcast()
	})
	if numOpen >= *p.cfg.MaxOpen {
		p.recordEvent("too many open connections")
		p.logErrorF("ERR [-] %s: too many open connections: %d >= %d", conn.RemoteAddr(), numOpen, *p.cfg.MaxOpen)
		sendCloseNotify(conn)
		return
	}
	if p.acceptProxyHeader(conn.RemoteAddr()) {
		cc := proxyproto.NewConn(conn.Conn, proxyproto.SetReadHeaderTimeout(5*time.Second))
		conn.Conn = cc
	}
	var numOpenIP int
	ip, numOpenIP = p.ipConns.inc(conn.RemoteAddr())
	if max := p.cfg.MaxOpenPerIP; max != nil && *max > 0 && numOpenIP > *max {
		p.recordEvent("too many open connections from IP")
		p.logErrorF("ERR [-] %s: too many open connections from IP: %d > %d", conn.RemoteAddr(), numOpenIP, *max)
		sendCloseNotify(conn)
		return
	}
	setKeepAlive(conn)

	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	p.mu.RLock()
	echKeys := p.echKeys
	p.mu.RUnlock()
	echConn, err := ech.NewConn(ctx, conn.Conn, ech.WithKeys(echKeys))
	if err != nil {
		p.recordEvent("invalid ClientHello")
		p.logErrorF("BAD [-] %s ➔ %q: invalid ClientHello: %v", conn.RemoteAddr(), echConn.ServerName(), err)
		return
	}
	conn.Conn = echConn
	if echConn.ECHAccepted() {
		conn.SetAnnotation(echAcceptedKey, true)
	}
	serverName := echConn.ServerName()
	if serverName == "" {
		p.recordEvent("no SNI")
		serverName = p.defaultServerName()
	}
	alpnProtos := echConn.ALPNProtos()
	conn.SetAnnotation(serverNameKey, serverName)
	be, err := p.backend(serverName, alpnProtos...)
	if err != nil {
		p.recordEvent(err.Error())
		p.logErrorF("BAD [-] %s ➔ %q: %v", conn.RemoteAddr(), serverName, err)
		sendUnrecognizedName(conn)
		return
	}
	// Record ECH events only after the server name is known to be valid.
	// Otherwise, clients could create any number of distinct events.
	if echConn.ECHAccepted() {
		p.recordEvent("encrypted client hello accepted " + idnaToUnicode(serverName))
	} else if echConn.ECHPresented() {
		p.recordEvent("encrypted client hello rejected " + idnaToUnicode(serverName))
	}
	if be.incInFlight(1) <= 0 {
		sendCloseNotify(conn)
		return
	}
	defer be.incInFlight(-1)
	conn.SetAnnotation(backendKey, be)
	p.setCounters(conn, serverName)
	if l := be.bwLimit; l != nil {
		conn.SetLimiters(l.ingress, l.egress)
	}
	switch {
	case be.Mode == ModeTLSPassthrough:
		if err := p.checkIP(conn); err != nil {
			return
		}
		p.handleTLSPassthroughConnection(conn)

	case len(alpnProtos) == 1 && alpnProtos[0] == acme.ALPNProto && echConn.ServerName() != "":
		p.mu.RLock()
		tc := p.baseTLSConfig()
		p.mu.RUnlock()
		tc.NextProtos = []string{acme.ALPNProto}
		p.handleACMEConnection(tls.Server(conn, tc))

	case be.Mode == ModeConsole || be.Mode == ModeLocal || be.Mode == ModeHTTP || be.Mode == ModeHTTPS:
		if err := p.checkIP(conn); err != nil {
			return
		}
		p.handleHTTPConnection(tls.Server(conn, be.tlsConfig(false)))
		closeConnNeeded = false

	case be.Mode == ModeTCP || be.Mode == ModeTLS || be.Mode == ModeQUIC:
		if err := p.checkIP(conn); err != nil {
			return
		}
		p.handleTLSConnection(tls.Server(conn, be.tlsConfig(false)))

	default:
		be.logErrorF("ERR [-] %s: unhandled connection %q", conn.RemoteAddr(), be.Mode)
	}
}

// checkIP is just a wrapper around be.checkIP. It must be called before the TLS
// handshake completes.
func (p *Proxy) checkIP(conn *netw.Conn) error {
	be := connBackend(conn)
	if err := be.checkIP(conn.RemoteAddr()); err != nil {
		serverName := idnaToUnicode(connServerName(conn))
		p.recordEvent(serverName + " CheckIP " + err.Error())
		be.logConnF("BAD [-] %s ➔ %q CheckIP: %v", conn.RemoteAddr(), serverName, err)
		sendUnrecognizedName(conn)
		return err
	}
	return nil
}

func (p *Proxy) handleACMEConnection(conn *tls.Conn) {
	ctx, cancel := context.WithTimeout(p.ctx, tlsHandshakeTimeout)
	defer cancel()
	serverName := idnaToUnicode(connServerName(conn))
	p.logConnF("INF ACME %s ➔  %s", conn.RemoteAddr(), serverName)
	if err := conn.HandshakeContext(ctx); err != nil {
		p.recordEvent("tls handshake failed")
		p.logErrorF("BAD [-] %s ➔ %q Handshake: %v", conn.RemoteAddr(), serverName, unwrapErr(err))
	}
}

func (p *Proxy) authorizeTLSConnection(conn *tls.Conn) bool {
	serverName := connServerName(conn)
	be := connBackend(conn)

	ctx, cancel := context.WithTimeout(p.ctx, tlsHandshakeTimeout)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		switch {
		case err.Error() == "tls: client didn't provide a certificate":
			p.recordEvent(fmt.Sprintf("deny no cert to %s", idnaToUnicode(serverName)))
		case errors.Is(err, tlsAccessDenied):
			p.recordEvent("access denied")
		case errors.Is(err, tlsCertificateRevoked):
			p.recordEvent("cert is revoked")
		default:
			p.recordEvent("tls handshake failed")
		}
		be.logErrorF("BAD [-] %s ➔ %q Handshake: %v", conn.RemoteAddr(), idnaToUnicode(serverName), unwrapErr(err))
		return false
	}
	cs := conn.ConnectionState()
	if (cs.ServerName == "" && serverName != p.defaultServerName()) || (cs.ServerName != "" && cs.ServerName != serverName) {
		p.recordEvent("mismatched server name")
		be.logErrorF("BAD [-] %s ➔ %q Mismatched server name", conn.RemoteAddr(), serverName)
		return false
	}
	proto := cs.NegotiatedProtocol
	var clientCert *x509.Certificate
	if len(cs.PeerCertificates) > 0 {
		clientCert = cs.PeerCertificates[0]
	}
	annotatedConn(conn).SetAnnotation(protoKey, proto)
	annotatedConn(conn).SetAnnotation(clientCertKey, clientCert)
	annotatedConn(conn).SetAnnotation(handshakeDoneKey, time.Now())

	// The check below is also done in VerifyConnection.
	if be.ClientAuth != nil && be.ClientAuth.ACL != nil {
		if err := be.authorize(clientCert); err != nil {
			p.recordEvent(err.Error())
			be.logErrorF("BAD [-] %s ➔ %q Authorize(%q): %v", conn.RemoteAddr(), idnaToUnicode(serverName), certSummary(clientCert), err)
			return false
		}
	}
	return true
}

func (p *Proxy) handleHTTPConnection(conn *tls.Conn) {
	if !p.authorizeTLSConnection(conn) {
		conn.Close()
		return
	}
	serverName := connServerName(conn)
	be := connBackend(conn)
	if err := be.waitConnLimit(p.ctx); err != nil {
		p.recordEvent(err.Error())
		be.logErrorF("ERR [-] %s ➔  %q Wait: %v", conn.RemoteAddr(), idnaToUnicode(serverName), err)
		conn.Close()
		return
	}
	if be.Mode != ModeConsole && be.Mode != ModeLocal && be.Mode != ModeHTTP && be.Mode != ModeHTTPS {
		p.recordEvent("wrong mode")
		be.logErrorF("ERR [-] %s ➔  %q Mode is not [CONSOLE, LOCAL, HTTP, HTTPS]", conn.RemoteAddr(), idnaToUnicode(serverName))
		conn.Close()
		return
	}
	if be.httpConnChan == nil {
		p.recordEvent("conn chan nil")
		be.logErrorF("ERR [-] %s ➔  %q conn channel is nil", conn.RemoteAddr(), idnaToUnicode(serverName))
		conn.Close()
		return
	}
	annotatedConn(conn).SetAnnotation(reportEndKey, true)
	be.logConnF("CON %s", formatConnDesc(conn.NetConn().(*netw.Conn)))
	be.httpConnChan <- conn
}

func (p *Proxy) handleTLSConnection(extConn *tls.Conn) {
	if !p.authorizeTLSConnection(extConn) {
		return
	}
	serverName := connServerName(extConn)
	be := connBackend(extConn)
	if err := be.waitConnLimit(p.ctx); err != nil {
		p.recordEvent(err.Error())
		be.logErrorF("ERR [-] %s ➔  %q Wait: %v", extConn.RemoteAddr(), idnaToUnicode(serverName), err)
		return
	}

	var protos []string
	if proto := connProto(extConn); proto != "" {
		protos = []string{proto}
	}

	intConn, err := be.dial(context.WithValue(p.ctx, connCtxKey, extConn), protos...)
	if err != nil {
		p.recordEvent("dial error")
		be.logErrorF("ERR [-] %s ➔  %q Dial: %v", extConn.RemoteAddr(), idnaToUnicode(serverName), err)
		return
	}
	defer intConn.Close()
	setKeepAlive(intConn)
	annotatedConn(extConn).SetAnnotation(dialDoneKey, time.Now())

	desc := formatConnDesc(annotatedConn(extConn))
	be.logConnF("CON %s", desc)

	if err := be.bridgeConns(extConn, intConn); err != nil {
		be.logErrorF("DBG %s %v", desc, err)
	}

	startTime := annotatedConn(extConn).Annotation(startTimeKey, time.Time{}).(time.Time)
	hsTime := annotatedConn(extConn).Annotation(handshakeDoneKey, time.Time{}).(time.Time)
	dialTime := annotatedConn(extConn).Annotation(dialDoneKey, time.Time{}).(time.Time)
	totalTime := time.Since(startTime).Truncate(time.Millisecond)

	be.logConnF("END %s; HS:%s Dial:%s Dur:%s Recv:%d Sent:%d", desc,
		hsTime.Sub(startTime).Truncate(time.Millisecond),
		dialTime.Sub(hsTime).Truncate(time.Millisecond), totalTime,
		annotatedConn(extConn).BytesReceived(), annotatedConn(extConn).BytesSent())
}

func (p *Proxy) handleTLSPassthroughConnection(extConn net.Conn) {
	serverName := connServerName(extConn)
	be := connBackend(extConn)
	if err := be.waitConnLimit(p.ctx); err != nil {
		p.recordEvent(err.Error())
		be.logErrorF("ERR [-] %s ➔  %q Wait: %v", extConn.RemoteAddr(), idnaToUnicode(serverName), err)
		sendInternalError(extConn)
		return
	}

	intConn, err := be.dial(context.WithValue(p.ctx, connCtxKey, extConn))
	if err != nil {
		p.recordEvent("dial error")
		be.logErrorF("ERR [-] %s ➔  %q Dial: %v", extConn.RemoteAddr(), idnaToUnicode(serverName), err)
		sendInternalError(extConn)
		return
	}
	defer intConn.Close()
	setKeepAlive(intConn)

	annotatedConn(extConn).SetAnnotation(dialDoneKey, time.Now())

	desc := formatConnDesc(annotatedConn(extConn))
	be.logConnF("CON %s", desc)

	if err := be.bridgeConns(extConn, intConn); err != nil {
		be.logErrorF("DBG  %s %v", desc, err)
	}

	startTime := annotatedConn(extConn).Annotation(startTimeKey, time.Time{}).(time.Time)
	dialTime := annotatedConn(extConn).Annotation(dialDoneKey, time.Time{}).(time.Time)
	totalTime := time.Since(startTime).Truncate(time.Millisecond)

	be.logConnF("END %s; Dial:%s Dur:%s Recv:%d Sent:%d", desc,
		dialTime.Sub(startTime).Truncate(time.Millisecond), totalTime,
		annotatedConn(extConn).BytesReceived(), annotatedConn(extConn).BytesSent())
}

func (p *Proxy) defaultServerName() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.defServerName
}

func (p *Proxy) backend(serverName string, protos ...string) (*Backend, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var be *Backend
	var ok bool
	for _, proto := range protos {
		if be, ok = p.backends[beKey{serverName: serverName, proto: proto}]; ok {
			break
		}
	}
	if !ok {
		be, ok = p.backends[beKey{serverName: serverName}]
	}
	if !ok {
		return nil, errors.New("unexpected SNI")
	}
	be.state.mu.Lock()
	defer be.state.mu.Unlock()
	if be.state.shutdown {
		return nil, errors.New("backend shutdown")
	}
	return be, nil
}

func formatReqDesc(req *http.Request) string {
	var ids []string
	if claims := fromctx.Claims(req.Context()); claims != nil {
		email, _ := claims["email"].(string)
		ids = append(ids, email)
	}
	conn, ok := req.Context().Value(connCtxKey).(anyConn)
	if !ok {
		log.Printf("ERR Request without connCtxKey: %v", req.Context())
		return ""
	}
	return formatConnDesc(conn, ids...)
}

func formatConnDesc(c anyConn, ids ...string) string {
	serverName := connServerName(c)
	mode := connMode(c)
	proto := connProto(c)
	ech := connECHAccepted(c)
	clientCert := connClientCert(c)
	intConn := connIntConn(c)

	var identities []string
	if sum := certSummary(clientCert); sum != "" {
		identities = append(identities, sum)
	}
	identities = append(identities, ids...)

	var buf bytes.Buffer
	if len(identities) == 0 {
		buf.WriteString("[-] ")
	} else {
		buf.WriteString("[" + strings.Join(identities, "|") + "] ")
	}
	buf.WriteString(c.RemoteAddr().Network() + ":" + c.RemoteAddr().String())
	if isProxyProtoConn(c) {
		buf.WriteString(" ➔ ")
		buf.WriteString(c.LocalAddr().Network() + ":" + c.LocalAddr().String())
	}
	if serverName != "" {
		buf.WriteString(" ➔ ")
		buf.WriteString(idnaToUnicode(serverName))
		buf.WriteString("|" + mode)
		if proto != "" {
			buf.WriteString(":" + proto)
		}
		if ech {
			buf.WriteString("+ECH")
		}
		if httpUpgrade := connHTTPUpgrade(c); httpUpgrade != "" {
			buf.WriteString("+" + httpUpgrade)
		}
		if intConn != nil {
			buf.WriteString("|" + intConn.LocalAddr().Network() + ":" + intConn.LocalAddr().String())
			buf.WriteString(" ➔ ")
			buf.WriteString(intConn.RemoteAddr().Network() + ":" + intConn.RemoteAddr().String())
		}
	}
	return buf.String()
}

func setKeepAlive(conn net.Conn) {
	switch c := conn.(type) {
	case *tls.Conn:
		setKeepAlive(c.NetConn())
	case *net.TCPConn:
		c.SetKeepAlivePeriod(30 * time.Second)
		c.SetKeepAlive(true)
	case *netw.Conn:
		setKeepAlive(c.Conn)
	default:
	}
}

func loadCerts(p *x509.CertPool, s string) error {
	var b []byte
	if len(s) > 0 && s[0] == '/' {
		var err error
		if b, err = os.ReadFile(s); err != nil {
			return err
		}
	} else {
		b = []byte(s)
	}
	if !p.AppendCertsFromPEM(b) {
		return errors.New("invalid certs")
	}
	return nil
}

func hostFromReq(req *http.Request) string {
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}

// hostAndPath returns asciiHost, unicodeHost, port, err
func hostAndPath(urlString string) (string, string, string, error) {
	url, err := url.Parse(urlString)
	if err != nil {
		return "", "", "", err
	}
	host := url.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ascHost := idnaToASCII(host)
	uniHost := idnaToUnicode(ascHost)

	return ascHost, uniHost, url.Path, nil
}

func certSummary(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	var parts []string
	if sub := c.Subject.String(); sub != "" {
		parts = append(parts, "SUBJECT:"+sub)
	}
	for _, v := range c.DNSNames {
		parts = append(parts, "DNS:"+v)
	}
	for _, v := range c.EmailAddresses {
		parts = append(parts, "EMAIL:"+v)
	}
	for _, v := range c.URIs {
		parts = append(parts, "URI:"+v.String())
	}
	return strings.Join(parts, ";")
}

func guessIDP(url string) string {
	if strings.HasPrefix(url, "https://accounts.google.com/") {
		return "google"
	}
	if strings.HasPrefix(url, "https://facebook.com/") {
		return "facebook"
	}
	if strings.HasPrefix(url, "https://github.com/") {
		return "github"
	}
	return ""
}

func unwrapErr(err error) error {
	if e, ok := err.(*net.OpError); ok {
		return unwrapErr(e.Err)
	}
	return err
}
