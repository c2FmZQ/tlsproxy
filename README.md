[![pr](https://github.com/c2FmZQ/tlsproxy/actions/workflows/pr.yml/badge.svg?branch=main)](https://github.com/c2FmZQ/tlsproxy/actions/workflows/pr.yml)
[![release](https://github.com/c2FmZQ/tlsproxy/actions/workflows/release.yml/badge.svg)](https://github.com/c2FmZQ/tlsproxy/actions/workflows/release.yml)
[![CodeQL](https://github.com/c2FmZQ/tlsproxy/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/c2FmZQ/tlsproxy/actions/workflows/github-code-scanning/codeql)

# TLSPROXY

<details>
<summary>Table of Contents</summary>

- [1. Overview](#1-overview)
- [2. Installation](#2-installation)
  - [From Source](#from-source)
  - [Docker Image](#docker-image)
  - [Precompiled Binaries](#precompiled-binaries)
  - [Verifying Signatures](#verifying-signatures)
- [3. Configuration](#3-configuration)
  - [`config.yaml` Structure](#configyaml-structure)
  - [Backend Configuration (`Backend` Object)](#backend-configuration-backend-object)
    - [SSORule Object](#ssorule-object)
    - [LocalOIDCServer Object](#localoidcserver-object)
      - [LocalOIDCClient Object](#localoidcclient-object)
      - [LocalOIDCRewriteRule Object](#localoidcrewriterule-object)
    - [TrustedIssuer Object](#trustedissuer-object)
  - [Identity Provider Configuration](#identity-provider-configuration)
  - [Group and Member Objects](#group-and-member-objects)
    - [`Group` Object](#group-object)
    - [`Member` Object](#member-object)
  - [PKI Configuration (`ConfigPKI`)](#pki-configuration-configpki)
  - [SSH Certificate Authority Configuration (`ConfigSSHCertificateAuthority`)](#ssh-certificate-authority-configuration-configsshcertificateauthority)
  - [Bandwidth Limit Configuration (`BWLimit`)](#bandwidth-limit-configuration-bwlimit)
  - [WebSocket Configuration (`WebSocketConfig`)](#websocket-configuration-websocketconfig)
  - [ECH Configuration (`ECH` Object)](#ech-configuration-ech-object)
  - [ForwardECH Configuration (`BackendECH` Object)](#forwardech-configuration-backendech-object)
- [4. Usage](#4-usage)
- [5. Common Use Cases](#5-common-use-cases)
  - [5.1. Basic HTTP/HTTPS Proxying](#51-basic-httphttps-proxying)
    - [5.1.1. HTTP Mode (HTTPS to HTTP)](#511-http-mode-https-to-http)
    - [5.1.2. HTTPS Mode (HTTPS to HTTPS)](#512-https-mode-https-to-https)
  - [5.2. TCP Proxying](#52-tcp-proxying)
    - [5.2.1. TCP Mode (TLS to Plain TCP)](#521-tcp-mode-tls-to-plain-tcp)
    - [5.2.2. TLSPASSTHROUGH Mode (TLS Passthrough)](#522-tlspassthrough-mode-tls-passthrough)
  - [5.3. SSH Proxying with `tlsclient`](#53-ssh-proxying-with-tlsclient)
  - [5.4. Setting up an SSH Certificate Authority (CA)](#54-setting-up-an-ssh-certificate-authority-ca)
  - [5.5. Getting SSH Certificates](#55-getting-ssh-certificates)
  - [5.6. Setting up PKI (Public Key Infrastructure)](#56-setting-up-pki-public-key-infrastructure)
  - [5.7. Serving Static Files](#57-serving-static-files)
  - [5.8. QUIC/HTTP3 Proxying](#58-quichttp3-proxying)
- [6. Advanced Topics](#6-advanced-topics)
- [7. Support and Community](#7-support-and-community)

</details>

```mermaid
flowchart LR
  subgraph Incoming TLS Connections
    h1("web.example.com")
    h2("foo.example.com")
    h3("bar.example.com")
    h4(...)
  end
  prx(((TLSPROXY)))
  subgraph Backend Services
    be1(HTTP Server)
    be2(HTTPS Server)
    be3(IMAP, SMTP, SSH)
    be4(Any TCP, TLS, or QUIC Server)
  end
  h1-->prx
  h2-->prx
  h3-->prx
  h4-->prx
  prx-->be1
  prx-->be2
  prx-->be3
  prx-->be4
```

## 1. Overview

TLSPROXY is a versatile [TLS termination proxy](https://en.wikipedia.org/wiki/TLS_termination_proxy) designed to secure various network services. It automatically handles TLS encryption using [Let's Encrypt](https://letsencrypt.org/), allowing multiple services and server names to share the same port. Beyond TLS termination, TLSPROXY can function as a simple [web server](https://en.wikipedia.org/wiki/Web_server), a [reverse proxy](https://en.wikipedia.org/wiki/Reverse_proxy) for HTTP(S) services, and offers robust user authentication and authorization features.

**Key Features:**

*   **Automatic TLS Certificates:** Integrates with Let's Encrypt for automatic certificate acquisition using http-01 and tls-alpn-01 challenges.
*   **Flexible TLS Termination:**
    *   Terminates TLS and forwards data to TCP servers in plain text.
    *   Terminates TLS and forwards data to TLS servers (encrypted in transit, proxy sees plain text).
    *   Passes through raw TLS connections to backend TLS servers (proxy does not see plain text).
*   **QUIC and HTTP/3 Support:** Terminates QUIC connections and forwards data to QUIC or TLS/TCP servers.
*   **Encrypted Client Hello (ECH):** Enhances privacy by encrypting ClientHello messages.
*   **Static File Serving:** Can serve static content directly from the local filesystem.
*   **PROXY Protocol Support:** Integrates with the PROXY protocol for incoming TCP connections (not for QUIC or HTTP/3 backends).
*   **Client Authentication & Authorization:** Supports TLS client authentication and authorization when the proxy terminates TLS connections.
*   **Built-in Certificate Authorities:**
    *   Manages client and backend server TLS certificates.
    *   Issues SSH user certificates based on SSO credentials.
*   **User Authentication:** Supports OpenID Connect, SAML, and Passkeys for HTTP and HTTPS connections. Can optionally issue JSON Web Tokens (JWTs) and run a local OpenID Connect server.
*   **Access Control:** Implements access control based on IP addresses.
*   **Routing & Load Balancing:** Routes requests based on Server Name Indication (SNI) with optional default routes and simple round-robin load balancing.
*   **ALPN Protocol Support:** Supports any ALPN protocol in TLS, TLSPASSTHROUGH, QUIC, or TCP mode.
*   **OCSP Stapling & Verification:** Includes OCSP stapling and certificate verification.
*   **Local TLS Certificates:** Supports using locally stored TLS certificates.
*   **Hardware-backed Cryptographic Keys:** Can use a Trusted Platform Module (TPM) for enhanced security of cryptographic keys.
*   **Port Sharing:** Allows multiple server names to share the same IP address and port.

## 2. Installation

### From Source

To install TLSPROXY from its source code, follow these steps:

```console
git clone https://github.com/c2FmZQ/tlsproxy.git
cd tlsproxy
go generate ./...
go build -o tlsproxy
```

### Docker Image

You can use the official Docker image from [Docker Hub](https://hub.docker.com/r/c2fmzq/tlsproxy). Here's an example command:

```console
docker run \
  --name=tlsproxy \
  --user=1000:1000 \
  --restart=always \
  --volume=${CONFIGDIR}:/config \
  --volume=${CACHEDIR}:/.cache \
  --publish=80:10080 \
  --publish=443:10443 \
  --env=TLSPROXY_PASSPHRASE="<passphrase>" \
  c2fmzq/tlsproxy:latest
```

The proxy reads the configuration from ${CONFIGDIR}/config.yaml.

:warning: The `${TLSPROXY_PASSPHRASE}` environment variable is crucial as it's used to encrypt the TLS secrets.

### Precompiled Binaries

Precompiled binaries for various platforms are available on the [release page](https://github.com/c2FmZQ/tlsproxy/releases).

### Verifying Signatures

It is highly recommended to verify the authenticity of downloaded binaries and container images.

**Container Image:**

To verify the authenticity of a container image, use `cosign`:

```console
cosign verify \
  --certificate-identity-regexp='^https://github[.]com/c2FmZQ/tlsproxy/[.]github/workflows/release[.]yml' \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  c2fmzq/tlsproxy:latest
```

Alternatively, if you have the public key:

```console
cosign verify --key keys/cosign.pub c2fmzq/tlsproxy:latest
```

**Release Binary:**

To verify the authenticity of a release binary, first import the `c2FmZQ-bot.pub` key:

```console
curl https://raw.githubusercontent.com/c2FmZQ/tlsproxy/main/keys/c2FmZQ-bot.pub | gpg --import
```

Then, verify the signature (e.g., for `tlsproxy-linux-amd64`):

```console
gpg --verify tlsproxy-linux-amd64.sig tlsproxy-linux-amd64
```

## 3. Configuration

TLSPROXY is configured using a YAML file, typically named `config.yaml`. This file defines how the proxy behaves, including backend services, authentication methods, and security settings.

The [examples directory](https://github.com/c2FmZQ/tlsproxy/tree/main/examples) contains full configuration files for various use cases.

### `config.yaml` Structure

The main configuration options are:

*   `acceptTOS`: (Required) Boolean. Indicates acceptance of the Let's Encrypt Terms of Service. Must be `true` for Let's Encrypt to function.
*   `email`: (Optional) String. Your email address, used by Let's Encrypt for important notifications.
*   `httpAddr`: (Optional) String. The address where the proxy listens for HTTP connections (e.g., `":80"` or `":10080"`). Essential for Let's Encrypt's http-01 challenge.
*   `tlsAddr`: (Required) String. The address where the proxy listens for TLS connections (e.g., `":443"` or `":10443"`).
*   `enableQUIC`: (Optional) Boolean. Enables QUIC protocol support. Defaults to `true` if compiled with QUIC support.
*   `ech`: (Optional) Object. Configures Encrypted Client Hello (ECH).
*   `acceptProxyHeaderFrom`: (Optional) List of CIDRs. Enables PROXY protocol for connections from specified IP ranges.
*   `hwBacked`: (Optional) Boolean. Enables hardware-backed cryptographic keys (e.g., with a TPM).
*   `cacheDir`: (Optional) String. Directory for storing TLS certificates, OCSP responses, etc. Defaults to a system cache directory.
*   `defaultServerName`: (Optional) String. Server name to use when SNI is not provided by the client.
*   `maxOpen`: (Optional) Integer. Maximum number of open incoming connections. Defaults to half of the open file limit.
*   `maxOpenPerIP`: (Optional) Integer. Maximum number of open incoming connections from a single client IP address. No limit by default. Keep in mind that many clients can share one IP address, e.g. behind NAT.
*   `logFilter`: (Optional) Object. Controls what gets logged (connections, requests, errors).
*   `groups`: (Optional) List of `Group` objects. Defines user groups for access control.
*   `backends`: (Required) List of `Backend` objects. Defines the services TLSPROXY will forward traffic to.
*   `oidc`: (Optional) List of `ConfigOIDC` objects. Defines OpenID Connect identity providers.
*   `saml`: (Optional) List of `ConfigSAML` objects. Defines SAML identity providers.
*   `passkey`: (Optional) List of `ConfigPasskey` objects. Defines Passkey managers.
*   `pki`: (Optional) List of `ConfigPKI` objects. Defines local Certificate Authorities.
*   `sshCertificateAuthorities`: (Optional) List of `ConfigSSHCertificateAuthority` objects. Defines local SSH Certificate Authorities.
*   `tlsCertificates`: (Optional) List of `TLSCertificate` objects. Specifies pre-existing TLS certificates to use.
*   `bwLimits`: (Optional) List of `BWLimit` objects. Defines named bandwidth limit groups.
*   `webSockets`: (Optional) List of `WebSocketConfig` objects. Defines WebSocket endpoints.

See the [GoDoc](https://pkg.go.dev/github.com/c2FmZQ/tlsproxy/proxy#Config) for complete and up-to-date documentation.

### Backend Configuration (`Backend` Object)

Each `Backend` object defines a service and its behavior:

*   `serverNames`: (Required) List of strings. DNS names for this service.
*   `mode`: (Required) String. Controls how the proxy communicates with the backend. Valid values include `TCP`, `TLS`, `TLSPASSTHROUGH`, `QUIC`, `HTTP`, `HTTPS`, `LOCAL`, `CONSOLE`.
*   `addresses`: (Optional) List of strings. Backend server addresses (e.g., `192.168.1.10:80`).
*   `documentRoot`: (Optional) String. Directory for serving static files (only if `addresses` is empty).
*   `clientAuth`: (Optional) Object. Configures TLS client authentication.
    *   `acl`: (Optional) List of strings. Restricts client identities (email, subject, DNS, URI).
    *   `rootCAs`: (Optional) List of strings. CA names or PEM-encoded certificates for client verification.
    *   `addClientCertHeader`: (Optional) List of strings. Specifies which client certificate fields to add to `X-Forwarded-Client-Cert` header.
*   `sso`: (Optional) Object. Configures Single Sign-On for the backend.
    *   `provider`: String. Name of an OIDC or SAML provider.
    *   `rules`: List of `SSORule` objects. Defines path-matching rules for SSO enforcement.
    *   `htmlMessage`: String. HTML message displayed on permission denied screen (not escaped).
    *   `setUserIdHeader`: Boolean. Sets `x-tlsproxy-user-id` header with user's email.
    *   `generateIdTokens`: Boolean. Generates ID tokens for authenticated users.
    *   `idTokenAlgorithm`: (Optional) String. Signing algorithm of the ID tokens generated with `generateIdTokens`: `ES256` (default), `ES384`, `RS256`, or `EdDSA`. `EdDSA` isn't available with `hwBacked`, and `ES384` requires a TPM that supports ECDSA P-384.
    *   `localOIDCServer`: Object. Configures a local OpenID Provider.
*   `exportJwks`: (Optional) String. Path to export the proxy's JSON Web Key Set.
*   `alpnProtos`: (Optional) List of strings. ALPN protocols supported by this backend.
*   `backendProto`: (Optional) String. Protocol for forwarding HTTPS requests to the backend (e.g., `http/1.1`, `h2`, `h3`).
*   `insecureSkipVerify`: (Optional) Boolean. Disables backend server TLS certificate verification (use with caution).
*   `forwardServerName`: (Optional) String. ServerName to send in TLS handshake with backend.
*   `forwardRootCAs`: (Optional) List of strings. CA names or PEM-encoded certificates for backend verification.
*   `forwardTimeout`: (Optional) Duration. Connection timeout to backend servers.
*   `forwardHttpHeaders`: (Optional) Map of strings. HTTP headers to add to forwarded requests. Headers with the same names sent by clients are removed, including variants with `_` instead of `-`. `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` are always set by the proxy, and `Forwarded` is removed. They can be overridden here.
*   `forwardECH`: (Optional) Object. ECH parameters for connecting to the backend.
*   `pathOverrides`: (Optional) List of `PathOverride` objects. Defines different backend parameters for specific path prefixes.
*   `proxyProtocolVersion`: (Optional) String. Enables PROXY protocol on this backend (`v1` or `v2`).
*   `sanitizePath`: (Optional) Boolean. Sanitizes request path before forwarding (defaults to `true`).
*   `serverCloseEndsConnection`: (Optional) Boolean. Closes TCP connection when server closes its end.
*   `clientCloseEndsConnection`: (Optional) Boolean. Closes TCP connection when client closes its end.
*   `halfCloseTimeout`: (Optional) Duration. Timeout for half-closed TCP connections.

#### SSORule Object

The `SSORule` object allows for fine-grained control over SSO enforcement based on request paths. Each rule in the `rules` list is evaluated in order, and the first matching rule is applied.

*   `paths`: (Optional) List of strings. A list of path prefixes to which this rule applies. If empty, the rule matches all paths.
*   `exceptions`: (Optional) List of strings. A list of path prefixes that are exempt from this rule.
*   `forceReAuth`: (Optional) Duration. A time duration after which the user must re-authenticate, even if their session is still valid.
*   `acl`: (Optional) List of strings. A list of email addresses or domains (e.g., `bob@example.com`, `@example.com`) that are allowed access. If not provided, all authenticated users are allowed.
*   `scopes`: (Optional) List of strings. Access tokens, e.g. from the local OIDC server, must have at least one of these scopes. If empty, they must have the `sso` scope. Users authenticated with a browser session have no scopes and aren't restricted. Local endpoints with their own scopes, e.g. the SSH CA's certificate endpoint (`ssh`), use those instead.

**Example:**

```yaml
sso:
  provider: "my-oidc-provider"
  rules:
    - paths:
      - "/admin/"
      forceReAuth: "1h"
      acl:
      - "admin@example.com"
    - paths:
      - "/public/"
      exceptions:
      - "/public/login"
    - acl:
      - "@example.com"
```

In this example:
1.  Access to `/admin/` requires re-authentication every hour and is restricted to `admin@example.com`.
2.  All paths under `/public/` are subject to SSO, except for `/public/login`.
3.  All other paths are accessible to any authenticated user from the `@example.com` domain.

#### LocalOIDCServer Object

The `localOIDCServer` object allows `tlsproxy` to act as an OpenID Connect (OIDC) provider, issuing tokens to authenticated users. This is useful for services that can authenticate using OIDC.

When `localOIDCServer` is configured, `tlsproxy` exposes the following endpoints:
*   `/.well-known/openid-configuration`
*   `/authorization`
*   `/token`
*   `/jwks`
*   `/device/authorization`
*   `/device/verification`

The paths can be prefixed using the `pathPrefix` field.

*   `pathPrefix`: (Optional) String. A prefix for the OIDC endpoints.
*   `tokenLifetime`: (Optional) Duration. The lifetime of the OIDC tokens. Defaults to 10 minutes.
*   `clients`: (Required) List of `LocalOIDCClient` objects. Defines the OIDC clients that are allowed to connect.
*   `rewriteRules`: (Optional) List of `LocalOIDCRewriteRule` objects. Defines rules to rewrite claims in the ID token.
*   `scopes`: (Optional) List of strings. A list of scopes that may be requested by clients.
*   `idTokenAlgorithm`: (Optional) String. Signing algorithm of the ID tokens: `RS256` (default), `ES256`, `ES384`, or `EdDSA`. `EdDSA` isn't available with `hwBacked`, and `ES384` requires a TPM that supports ECDSA P-384.
*   `accessTokenAlgorithm`: (Optional) String. Signing algorithm of the access tokens: `ES256` (default), `ES384`, `RS256`, or `EdDSA`. `EdDSA` isn't available with `hwBacked`, and `ES384` requires a TPM that supports ECDSA P-384.

##### LocalOIDCClient Object

*   `id`: (Required) String. The OIDC client ID.
*   `secret`: (Required) String. The OIDC client secret.
*   `redirectUri`: (Required) List of strings. The OIDC redirect URIs.
*   `acl`: (Optional) List of strings. A list of email addresses or domains (e.g., `bob@example.com`, `@example.com`) that are allowed to use this client.

##### LocalOIDCRewriteRule Object

*   `inputClaim`: (Required) String. The name of the claim to use as input.
*   `outputClaim`: (Required) String. The name of the claim to create or overwrite.
*   `regex`: (Required) String. A regular expression to match against the input claim's value.
*   `value`: (Required) String. The new value for the output claim. Can use capture groups from the regex.

**Example:**

```yaml
sso:
  provider: "my-sso-provider"
  localOIDCServer:
    tokenLifetime: "1h"
    clients:
      - id: "my-app"
        secret: "a-very-secret-string"
        redirectUri:
          - "https://my-app.example.com/oauth2/callback"
        acl:
          - "@example.com"
    rewriteRules:
      - inputClaim: "email"
        outputClaim: "preferred_username"
        regex: "^([^@]+)@.+$"
        value: "$1"
```
In this example:
1.  The local OIDC server will issue tokens with a lifetime of 1 hour.
2.  The client `my-app` is allowed to authenticate, and only users with an email address ending in `@example.com` can use it.
3.  A `preferred_username` claim will be added to the ID token, containing the local part of the user's email address.

#### TrustedIssuer Object

The `TrustedIssuer` object defines an external identity provider whose tokens are accepted by `tlsproxy`. This is useful for distributed authentication where multiple proxies trust each other's user identity tokens.

*   `issuer`: (Required) String. The expected "iss" claim value (e.g., "https://auth.example.com/").
*   `jwksUri`: (Required) String. The `https` URL to fetch the JSON Web Key Set (JWKS).

**Example:**

```yaml
sso:
  provider: "my-oidc-provider"

oidc:
  - name: "my-oidc-provider"
    discoveryUrl: "https://accounts.google.com/.well-known/openid-configuration"
    ...
    trustedIssuers:
      - issuer: "https://other-proxy.example.com/"
        jwksUri: "https://other-proxy.example.com/.sso/jwks"
```


### Identity Provider Configuration

*   **`ConfigOIDC` (OpenID Connect):**
    *   `name`: String. Internal name.
    *   `discoveryUrl`: String. Discovery URL.
    *   `authorizationEndpoint`: String. Authorization endpoint.
    *   `scopes`: List of strings. Scopes to request (e.g., `openid`, `email`, `profile`).
    *   `hostedDomain`: String. Restricts login to a specific domain (Google only).
    *   `tokenEndpoint`: String. Token endpoint.
    *   `userinfoEndpoint`: String. Userinfo endpoint.
    *   `redirectUrl`: String. OAuth2 redirect URL.
    *   `clientId`: String. Client ID.
    *   `clientSecret`: String. Client Secret.
    *   `domain`: String. Domain for user identities.
    *   `trustedIssuers`: List of `TrustedIssuer` objects. Defines external issuers whose tokens are accepted when using this provider.

    **Example (Google OpenID Connect):**

    ```yaml
    oidc:
    - name: "google"
      discoveryUrl: "https://accounts.google.com/.well-known/openid-configuration"
      redirectUrl: "https://login.example.com/oidc/google"
      clientId: "<YOUR CLIENT ID>"
      clientSecret: "<YOUR CLIENT SECRET>"
      hostedDomain: "example.com" # Optional: Restrict to a specific Google Workspace domain
    ```

*   **`ConfigSAML` (SAML):**
    *   `name`: String. Internal name.
    *   `ssoUrl`: String. SSO URL.
    *   `entityId`: String. Entity ID.
    *   `certs`: String. PEM-encoded certificates.
    *   `acsUrl`: String. ACS URL.
    *   `domain`: String. Domain for user identities.
    *   `trustedIssuers`: List of `TrustedIssuer` objects. Defines external issuers whose tokens are accepted when using this provider.

    **Example (Google Workspace SAML):**

    ```yaml
    saml:
    - name: "google-saml"
      ssoUrl: "https://accounts.google.com/o/saml2/idp?idpid=<YOUR APP ID>"
      entityId: "https://login.example.com/"
      certs: |
        -----BEGIN CERTIFICATE-----
        ...
        -----END CERTIFICATE-----
      acsUrl: "https://login.example.com/saml"
    ```

*   **`ConfigPasskey` (Passkey):**
    *   `name`: String. Internal name.
    *   `identityProvider`: String. Name of another identity provider for initial authentication.
    *   `refreshInterval`: Duration. Re-authentication interval.
    *   `endpoint`: String. URL for passkey authentication.
    *   `domain`: String. Domain for user identities.
    *   `trustedIssuers`: List of `TrustedIssuer` objects. Defines external issuers whose tokens are accepted when using this provider.

    **Example (Passkey with Google OpenID Connect for initial authentication):**

    ```yaml
    passkey:
    - name: "passkey"
      identityProvider: "google" # Name of the OIDC provider for initial authentication
      endpoint: "https://login.example.com/passkey"
      domain: "example.com"
    ```

### Group and Member Objects

The `groups` section in the configuration allows for the creation of user groups for access control. These groups can be used in `sso` and `clientAuth` rules.

#### `Group` Object

*   `name`: (Required) String. The name of the group.
*   `members`: (Optional) List of `Member` objects.

#### `Member` Object

A member can be identified in one of three ways:
*   `email`: String. The email address of the user. This is used for SSO authentication.
*   `x509`: String. The X.509 subject of a client certificate. This is used for TLS client authentication.
*   `group`: String. The name of another group. This allows for nested groups.

**Example:**

```yaml
groups:
- name: admins
  members:
  - email: "admin@example.com"
  - x509: "SUBJECT:CN=admin"
- name: users
  members:
  - email: "user1@example.com"
  - x509: "SUBJECT:CN=user1"
  - group: "admins" # All admins are also users.

backends:
- serverNames:
  - "sso.example.com"
  sso:
    provider: "my-sso-provider"
    rules:
    - acl:
      - "users" # Only members of the 'users' group can access.
- serverNames:
  - "client-auth.example.com"
  clientAuth:
    rootCAs:
    - "my-ca"
    acl:
    - "admins" # Only members of the 'admins' group can access.
```


### PKI Configuration (`ConfigPKI`)

Defines a local Certificate Authority:

*   `name`: String. Name of the CA.
*   `keyType`: (Optional) String. Cryptographic key type of the CA key that signs new certificates, e.g. `ecdsa-p384`, `mldsa-65`, or `rsa-2048` (valid values: `ecdsa-p224`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519`, `mldsa-44`, `mldsa-65`, `mldsa-87`, `rsa-2048`, `rsa-3072`, `rsa-4096`). Most web browsers and operating systems don't support ML-DSA certificates yet. New CAs default to `ecdsa-p384`, or `ecdsa-p256` with `hwBacked`. Existing CAs default to the type of their original key. When `keyType` changes, a new CA key and certificate are created for the new type, and the existing keys are kept: certificates they issued remain valid, and can still be revoked and checked with OCSP. Install the new CA certificate where the CA is trusted. Certificates signed by a key other than the CA's first key have `?keyType=<type>` appended to their `issuingCertificateUrls` and `crlDistributionPoints`. Without that parameter, the CA certificate endpoint serves all the CA certificates, and the CRL endpoint serves the CRLs of all the keys in PEM format (URLs ending with `.pem`), or the first key's CRL in DER format, which can only hold one.
*   `issuingCertificateUrls`: List of strings. URLs for CA's X509 certificate.
*   `crlDistributionPoints`: List of strings. URLs for Certificate Revocation List.
*   `ocspServers`: List of strings. URLs for OCSP.
*   `endpoint`: String. URL for certificate management.
*   `admins`: List of strings. Users allowed to perform administrative tasks.
*   `serverCertificates`: (Optional) List of objects. Defines which DNS names users can request in server certificates. Without it, only client certificates can be requested.
    *   `dnsNames`: List of strings. DNS names (e.g. `foo.example.com`) or wildcards (e.g. `*.example.com`). A wildcard matches exactly one label.
    *   `acl`: (Optional) List of strings. Users or groups who can request these names. If not set, all users with access to the `endpoint` can.

### SSH Certificate Authority Configuration (`ConfigSSHCertificateAuthority`)

Defines a local SSH Certificate Authority:

*   `name`: String. Name of the CA.
*   `keyType`: (Optional) String. Cryptographic key type, used when the CA's key is created (valid values: `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `ed25519`, `mldsa44-ed25519`, `ssh-mldsa44-ed25519`, `rsa-2048`, `rsa-3072`, `rsa-4096`). Defaults to `ecdsa-p384`, or `ecdsa-p256` with `hwBacked`. Existing keys are not changed. `mldsa44-ed25519` (or `ssh-mldsa44-ed25519`) is the composite ML-DSA-44 and Ed25519 algorithm of draft-ietf-sshm-composite-sigs: only use it if all the SSH servers that trust the CA support it, e.g. servers based on `golang.org/x/crypto/ssh`.
*   `publicKeyEndpoint`: String. URL where CA's public key is published.
*   `certificateEndpoint`: String. URL where certificates are issued. A `POST` request can contain up to 10 public keys, one per line, as `text/plain` or in `key` parameters of an `application/x-www-form-urlencoded` form, and gets one certificate per key, one per line, in the same order. Certificates for pure ML-DSA user keys (`ssh-mldsa-44`, `ssh-mldsa-65`, `ssh-mldsa-87`) have Go-specific certificate types, e.g. `ssh-mldsa-44-cert-v01@golang.org`, which only SSH implementations based on `golang.org/x/crypto/ssh` support.
*   `maximumCertificateLifetime`: Duration. Maximum certificate lifetime.
*   `groupPrincipals`: (Optional) List of strings. Names of groups (defined in `groups`) that are added as principals, with the `group:` prefix, to the certificates of users who are members of these groups. For example, with `groupPrincipals: [ssh-users]`, a member of `ssh-users` gets `group:ssh-users` as an extra principal. Membership includes nested groups and `@domain` members. Group names can't contain whitespace, control characters, `,` or `@`. Certificates are never issued to users whose email address starts with `group:`.

### Bandwidth Limit Configuration (`BWLimit`)

Defines named bandwidth limits:

*   `name`: String. Name of the group.
*   `ingress`: Float. Ingress limit in bytes per second.
*   `egress`: Float. Egress limit in bytes per second.

### WebSocket Configuration (`WebSocketConfig`)

Defines WebSocket endpoints:

*   `endpoint`: String. WebSocket endpoint URL.
*   `address`: String. Backend address for WebSocket connections.
*   `scopes`: (Optional) List of strings. Replaces the scopes of the backend's SSO rule for this endpoint: access tokens must have at least one of them. When set, users must be authenticated even if no SSO rule applies to the endpoint. Scopes only apply when the backend that serves the endpoint has SSO; without SSO, the endpoint is open to all clients.

The [`wssclient`](./cmd/wssclient#readme) CLI tool tunnels its stdin and stdout through a WebSocket endpoint, e.g. as an
SSH `ProxyCommand`. It can get an access token for the endpoint with OAuth 2.0 Device Authorization.

### ECH Configuration (`ECH` Object)

The `ech` object configures Encrypted Client Hello (ECH). When enabled, `tlsproxy` acts as a Client-Facing Server for all backends.

*   `publicName`: (Required) String. The public name of the ECH configuration.
*   `interval`: (Optional) Duration. The time interval between key/config rotations.
*   `endpoint`: (Optional) String. The local endpoint where `tlsproxy` will publish the current ECH ConfigList.
*   `webhooks`: (Optional) List of strings. A list of webhook URLs to call when the ECH config is updated.
*   `cloudflare`: (Optional) List of `Cloudflare` objects. Configures Cloudflare DNS records to update when the ECH ConfigList changes.

See the [GoDoc](https://pkg.go.dev/github.com/c2FmZQ/tlsproxy/proxy#ECH) for more details.

**Example:**

```yaml
ech:
  publicName: "www.example.com"
  interval: "1h"
  endpoint: "https://www.example.com/.well-known/ech-config"
```

### ForwardECH Configuration (`BackendECH` Object)

The `forwardECH` object configures ECH for connections to backend servers.

*   `echConfigList`: (Optional) String. A static, base64-encoded ECH Config list to use with the backend.
*   `echPublicName`: (Optional) String. The public name of the backend server's ECH config.
*   `requireECH`: (Optional) Boolean. If true, connections to the backend will not be attempted without an ECH Config List.

See the [GoDoc](https://pkg.go.dev/github.com/c2FmZQ/tlsproxy/proxy#BackendECH) for more details.

**Example:**

```yaml
backends:
- serverNames:
  - "frontend.example.com"
  mode: "https"
  addresses:
  - "backend.example.com:443"
  forwardECH:
    echPublicName: "backend.example.com"
    requireECH: true
```

## 4. Usage

To run TLSPROXY, use the `tlsproxy` executable with the `--config` flag pointing to your configuration file:

```console
./tlsproxy --config=config.yaml
```

**Command-line Flags:**

*   `--config <file>`: Specifies the path to the configuration YAML file.
*   `--revoke-all-certificates <reason>`: Revokes all cached certificates. `reason` can be `unspecified`, `keyCompromise`, `superseded`, or `cessationOfOperation`.
*   `--passphrase <passphrase>`: The passphrase to encrypt TLS keys on disk. Prefer the `TLSPROXY_PASSPHRASE` environment variable: command line arguments are visible to other users on the host.
*   `--shutdown-grace-period <duration>`: Graceful shutdown period (e.g., `1m`, `30s`).
*   `--use-ephemeral-certificate-manager`: (For testing) Uses an ephemeral certificate manager.
*   `--stdout`: Logs output to STDOUT.
*   `--quiet`: Suppresses logging after startup.
*   `-v`: Shows the version information.

## 5. Common Use Cases

This section provides practical examples for common TLSPROXY use cases.

### 5.1. Basic HTTP/HTTPS Proxying

#### 5.1.1. HTTP Mode (HTTPS to HTTP)

In this mode, TLSPROXY terminates HTTPS connections and forwards requests to a backend HTTP server. This is useful for adding TLS encryption to existing HTTP services without modifying the backend.

```yaml
backends:
- serverNames:
  - www.example.com
  mode: http
  addresses:
  - 192.168.1.1:80
```

#### 5.1.2. HTTPS Mode (HTTPS to HTTPS)

This mode is used when the backend server already supports HTTPS. TLSPROXY terminates the client-side HTTPS connection and establishes a new HTTPS connection to the backend.

```yaml
backends:
- serverNames:
  - secure.example.com
  mode: https
  addresses:
  - 192.168.1.2:443
  # insecureSkipVerify: true # Use with caution, disables backend cert verification
```

### 5.2. TCP Proxying

#### 5.2.1. TCP Mode (TLS to Plain TCP)

TLSPROXY terminates TLS connections and forwards the decrypted data to a plain TCP backend. This is commonly used for services like IMAP, SMTP, or SSH that don't natively support TLS.

```yaml
backends:
- serverNames:
  - mail.example.com
  mode: tcp
  addresses:
  - 192.168.1.3:143 # IMAP
```

#### 5.2.2. TLSPASSTHROUGH Mode (TLS Passthrough)

In this mode, TLSPROXY acts as a simple TCP proxy, forwarding the raw TLS connection directly to the backend without decrypting it. The backend server must handle its own TLS termination.

```yaml
backends:
- serverNames:
  - passthrough.example.com
  mode: TLSPASSTHROUGH
  addresses:
  - 192.168.1.4:8443
```

### 5.3. SSH Proxying with `tlsclient`

You can use `tlsclient` to proxy SSH connections through TLSPROXY, allowing you to secure SSH traffic with TLS and leverage TLSPROXY's features like client authentication.

**TLSPROXY Configuration (`config.yaml`):**

```yaml
backends:
- serverNames:
  - ssh.example.com
  mode: tcp
  addresses:
  - 192.168.1.5:22
  alpnProtos:
  - ssh
```

**SSH Client Configuration (`~/.ssh/config`):**

```ssh-config
Host ssh.example.com
  ProxyCommand /path/to/tlsclient -alpn=ssh %h:443
```

Then, you can connect using `ssh user@ssh.example.com`.

### 5.4. Setting up an SSH Certificate Authority (CA)

TLSPROXY can act as an SSH Certificate Authority, issuing short-lived SSH user certificates. This is particularly useful in conjunction with SSO for managing access to SSH servers.

```yaml
sshCertificateAuthorities:
- name: "EXAMPLE SSH CA"
  # Optional: Publish the CA's public key.
  publicKeyEndpoint:
  - https://ssh.example.com/ca
  # Users can request their own certificate.
  certificateEndpoint: https://ssh.example.com/cert
```

### 5.5. Getting SSH Certificates

Once an SSH CA is configured in TLSPROXY, users can obtain SSH certificates through a web interface. Navigate to the `certificateEndpoint` (e.g., `https://ssh.example.com/cert`) in your browser. You will be prompted to enter or open one or more SSH public keys (up to 10), and TLSPROXY will issue a signed certificate for each of them if you are authorized.

Alternatively, the [`ssh-cert`](./cmd/ssh-cert#readme) CLI tool can be used to obtain and refresh certificates from the command line using OAuth 2.0 Device Authorization. Configure it once with `ssh-cert config`, and then run `ssh-cert` with no arguments to refresh any missing or expiring certificates next to their public keys (e.g. `~/.ssh/id_ed25519-cert.pub` for `~/.ssh/id_ed25519.pub`).

### 5.6. Setting up PKI (Public Key Infrastructure)

TLSPROXY can also function as a general-purpose PKI, issuing X.509 certificates for clients and backend services.

```yaml
pki:
- name: "EXAMPLE CA"
  # Optional: Publish the CA's certificate(s).
  issuingCertificateUrls:
  - https://pki.example.com/ca.pem
  # Optional: Publish the CA's Revocation List.
  crlDistributionPoints:
  - https://pki.example.com/crl.pem
  # Optional: Enable OCSP (Online Certificate Status Protocol).
  ocspServers:
  - https://pki.example.com/ocsp
  # Users can manage their own certificates with this endpoint.
  endpoint: https://pki-internal.example.com/certs
  # Optional: Admins can revoke anybody's certificates.
  admins:
  - bob@example.com
  # Optional: Allow server certificates for some DNS names.
  serverCertificates:
  - dnsNames:
    - "*.internal.example.com"
    acl:
    - bob@example.com
```

This example configures a local Certificate Authority (CA) named "EXAMPLE CA". This CA can be used to issue X.509 certificates for client and backend authentication within your environment.

Here is a breakdown of the configuration:
*   `issuingCertificateUrls`: Specifies the URL where the CA's public certificate is published. Relying parties can use this to verify certificates issued by this CA.
*   `crlDistributionPoints`: Defines the URL for the Certificate Revocation List (CRL), allowing clients to check for revoked certificates.
*   `ocspServers`: Provides the endpoint for the Online Certificate Status Protocol (OCSP), offering a real-time method for checking certificate validity.
*   `endpoint`: Sets up a web interface at `https://pki-internal.example.com/certs` where authenticated users can request and manage their own certificates.
*   `admins`: Grants administrative privileges to `bob@example.com`, allowing this user to perform actions like revoking any user's certificate.
*   `serverCertificates`: Allows `bob@example.com` to request server certificates for names like `foo.internal.example.com`. Without this, users can only request client certificates.

You can then use this CA to enforce client certificate-based authorization for a backend. In the following example, only clients presenting a valid certificate issued by "EXAMPLE CA" for the identity `user@example.com` are allowed access.

```yaml
backends:
- serverNames:
  - "client-auth.example.com"
  mode: "https"
  addresses:
  - "192.168.1.10:443"
  clientAuth:
    rootCAs:
    - "EXAMPLE CA"
    acl:
    - "EMAIL:user@example.com"
```

### 5.7. Serving Static Files

TLSPROXY can serve static files directly from a local directory, acting as a simple web server.

```yaml
backends:
- serverNames:
  - static.example.com
  mode: local
  documentRoot: /var/www/htdocs
```

### 5.8. QUIC/HTTP3 Proxying

TLSPROXY supports proxying QUIC and HTTP/3 traffic. Ensure `enableQUIC` is set to `true` in your top-level configuration.

```yaml
backends:
- serverNames:
  - quic.example.com
  mode: QUIC
  addresses:
  - 192.168.1.6:4443
```

## 6. Advanced Topics

For more detailed information on specific features and advanced configurations, refer to the following documentation:

*   [Hardware-backed keys (TPM)](https://github.com/c2FmZQ/tlsproxy/blob/main/docs/TPM.md)
*   [QUIC/HTTP3](https://github.com/c2FmZQ/tlsproxy/blob/main/docs/QUIC.md)
*   [Authentication Flows (OIDC, SAML, Passkeys)](https://github.com/c2FmZQ/tlsproxy/blob/main/docs/authentication.md)
*   [PROXY Protocol](https://github.com/haproxy/haproxy/blob/master/doc/proxy-protocol.txt)
*   [GoDoc for proxy package](https://pkg.go.dev/github.com/c2FmZQ/tlsproxy/proxy#section-documentation)


## 7. Support and Community

*   **Report an issue:** If you find a bug or have a feature request, please open an issue on [GitHub Issues](https://github.com/c2FmZQ/tlsproxy/issues).
*   **Ask a question:** For general questions and discussions, please use [GitHub Discussions](https://github.com/c2FmZQ/tlsproxy/discussions).
*   **Report a security vulnerability:** If you discover a security vulnerability, please report it privately by following the instructions in [SECURITY.md](./SECURITY.md).
