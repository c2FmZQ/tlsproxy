# wssclient

`wssclient` connects to a `tlsproxy` WebSocket endpoint and tunnels its stdin
and stdout through the connection, using binary messages. Authentication is
optional: it can authenticate with a TLS client certificate (mTLS), with an
access token that it gets with OAuth 2.0 Device Authorization, with both, or
with neither.

It is similar to [`tlsclient`](../tlsclient#readme), but it uses ordinary
HTTPS, so it works through HTTP proxies and networks that only allow web
traffic, and it can authenticate users with SSO instead of only mTLS. It is
particularly useful as a proxy command for `ssh`.

It also supports Encrypted Client Hello (ECH), matching `tlsclient`.

## Installation

```console
go install github.com/c2FmZQ/tlsproxy/cmd/wssclient@latest
```

Or download a prebuilt binary from the GitHub Releases page.

## Server Configuration

The WebSocket endpoint can be open to everyone, or require mTLS, SSO, or both.
`wssclient` works with any of these configurations.

### Without authentication

```yaml
webSockets:
- endpoint: https://ssh.example.com/ws
  address: 192.168.1.10:22

backends:
- serverNames:
  - ssh.example.com
  mode: local
```

Anyone who can reach `tlsproxy` can then connect to the service, so the
service must authenticate its users itself, e.g. an SSH server, or the
built-in SSH jump host of
[`sshterm-server`](https://github.com/c2FmZQ/sshterm#readme). Run `wssclient`
without `-client-id`:

```console
wssclient wss://ssh.example.com/ws
```

If the same host has an SSH CA, its certificate endpoint must still be
protected by SSO. Keep SSO on the backend, and exempt only the WebSocket
endpoint with an SSO rule's `exceptions`. Exceptions are path prefixes:
`/ws` also exempts e.g. `/ws2`.

### With mTLS

Add `clientAuth` to the backend:

```yaml
backends:
- serverNames:
  - ssh.example.com
  mode: local
  clientAuth:
    rootCAs:
    - my-ca # definition omitted for this example
```

Run `wssclient` with `-cert` and `-key`, without `-client-id`:

```console
wssclient -cert=client.pem -key=client.key wss://ssh.example.com/ws
```

### With SSO

Add SSO and a local OIDC server to the backend. `wssclient` gets an access
token from the local OIDC server:

```yaml
webSockets:
- endpoint: https://ssh.example.com/ws
  address: 192.168.1.10:22
  scopes:
  - ssh-tunnel

backends:
- serverNames:
  - ssh.example.com
  mode: local
  sso:
    provider: sso-provider # definition omitted for this example
    localOIDCServer:
      scopes:
      - ssh-tunnel
      clients:
      - id: wssclient
```

Run `wssclient` with `-client-id`, see [Usage](#usage). It can be combined
with mTLS.

The access token is only valid on the host where it was issued, so the
WebSocket endpoint must be on the same host as the local OIDC server. If the
local OIDC server has a `pathPrefix`, use `-oidc-url`. Use a
scope that is only for this endpoint: see [Choosing scopes](#choosing-scopes).

To connect to the built-in SSH jump host of
[`sshterm-server`](https://github.com/c2FmZQ/sshterm#readme), see the
[SSH example](../../examples/ssh#5-command-line-ssh-through-the-jump-host-wssclient).

## Choosing scopes

This section only applies when the endpoint requires SSO.

The access token is a bearer token: anyone who gets a copy can use it, until
it expires, for everything that its scopes allow on that host. With
`-cache-token`, it is stored in a file. When the WebSocket endpoint is a
backend that `tlsproxy` forwards requests to, e.g. `sshterm-server`, the
backend also receives the token.

So request a scope that only the WebSocket endpoint accepts, e.g.
`ssh-tunnel`:

* **Never request the `ssh` scope.** The SSH CA's certificate endpoint
  accepts tokens with the `ssh` scope, so a stolen copy of the token could be
  used to get new SSH certificates. When those certificates are also what
  authenticates the SSH connections through the tunnel, the token alone would
  give SSH access. Unlike `ssh-cert`'s token, `wssclient`'s token is sent to
  the WebSocket endpoint, tlsproxy forwards it to the endpoint's backend, if
  any, and it is stored on disk with `-cache-token`. `wssclient` shows a warning when `-scopes`
  includes `ssh`.
* **Avoid the `sso` scope.** It is what SSO rules without `scopes` require
  from access tokens, so it is accepted on every path that such a rule
  covers, not only on the WebSocket endpoint. When `sso` isn't in the local
  OIDC server's `scopes`, access tokens can't be used on those paths at all.
* Use a different client ID than `ssh-cert`. Removing a client from the
  local OIDC server's `clients` revokes all the tokens issued to it.

A token only gets the requested scopes that are in the local OIDC server's
`scopes`. Requests authenticated with a browser session have no scopes, so
the endpoint's `scopes` don't affect web apps that use the same endpoint.

### Token lifetime and caching

By default, `wssclient` doesn't store the access token, and each connection
needs a browser authorization. That is fine for a single interactive
connection. `-cache-token` trades some security for convenience: the token is
stored on disk and reused by later connections until it expires.

The local OIDC server's `tokenLifetime` (1 hour by default) limits how long a
stolen token can be used. `wssclient` only reuses a cached token while more
than a minute is left, so with a short lifetime, e.g. `5m`, new connections
need a new browser authorization every few minutes. Connections that are
already open aren't affected when the token expires: the token is only checked
when the connection is established.

## Usage

```console
wssclient -client-id=wssclient -scopes=ssh-tunnel wss://ssh.example.com/ws
```

`wssclient` shows a URL and a code to authorize access in a browser. With
`-cache-token`, it also stores the access token in `<UserCacheDir>/wssclient/`
until the token expires, so that later connections don't need a browser. If
the server rejects a cached token, e.g. because it was revoked, `wssclient`
gets a new one. See [Token lifetime and caching](#token-lifetime-and-caching).

To use it with `ssh`, add this to `.ssh/config`:

```
Host ssh.example.com
  ProxyCommand /path/to/wssclient -client-id=wssclient -scopes=ssh-tunnel wss://%h/ws
```

Then run:

```console
ssh user@ssh.example.com
```

`wssclient` writes all its messages to stderr. Its stdout only receives the
data from the server.

Without `-client-id`, `wssclient` connects without an access token, to an
endpoint that doesn't require SSO. See
[Server Configuration](#server-configuration).

Flags:

* `-client-id=<id>`: The OAuth2 client ID. When set, an access token is obtained with Device Authorization. Without it, `wssclient` connects without an access token.
* `-scopes=<list>`: Comma-separated OAuth2 scopes to request. They must include one of the endpoint's `scopes`. See [Choosing scopes](#choosing-scopes).
* `-oidc-url=<url>`: The base URL of the OIDC server, when it isn't the root of the WebSocket URL's host, e.g. `https://ssh.example.com/oidc` for a local OIDC server with `pathPrefix: /oidc`. It must be on the same host as the WebSocket URL.
* `-cache-token`: Cache the access token on disk until it expires, so that later connections don't need a browser (defaults to `false`). See [Token lifetime and caching](#token-lifetime-and-caching).
* `-qr=true|false`: Display a QR code of the verification URL (defaults to `true`).
* `-browser=<cmd>`: Command to open the verification URL (defaults to `$BROWSER`; supports whitespace-separated arguments, `%s` URL substitution, and path-list-separated fallbacks; set to `""` or `none` to disable).
* `-cert=<file>` / `-key=<file>`: TLS client certificate and key for mTLS.
* `-ech=<configlist>`: Base64-encoded ECH ConfigList.
* `-publicname=<name>`: ECH Public Name used to retrieve the ECH ConfigList.
* `-insecuredns`: Use the default Go DNS resolver instead of DNS-over-HTTPS.
* `-protocols=<list>`: Comma-separated HTTP protocols to use for the WebSocket connection: `h3` (HTTP/3, RFC 9220), `h2` (HTTP/2, RFC 8441), and `http/1.1` (defaults to `h2,http/1.1`). See [HTTP protocols](#http-protocols).
* `-v`: Show version information.

## Notes

* `wssclient` uses the HTTP proxy from the `HTTPS_PROXY` and `NO_PROXY`
  environment variables. ECH can't be used through a proxy. With an
  `https://` proxy that asks for a client certificate, the `-cert`
  certificate is also sent to the proxy.
* A WebSocket connection can't be half-closed. When stdin reaches EOF,
  `wssclient` stops sending but keeps writing the server's data to stdout until
  the server closes the connection.

## HTTP protocols

`wssclient` can open the WebSocket connection over HTTP/1.1, HTTP/2, or
HTTP/3. `-protocols` lists the protocols that it may use, in any order. It
tries them in this order:

1. `h3`: HTTP/3, over QUIC. When the HTTP/3 connection fails, or the server
   rejects WebSockets over HTTP/3, `wssclient` tries the next protocols.
2. `h2` and `http/1.1`: over TCP. The server chooses one of them during the
   TLS handshake. When the server chooses HTTP/2 but doesn't accept WebSockets
   over HTTP/2, `wssclient` tries again with HTTP/1.1, if it is in the list.

By default, `wssclient` uses `h2,http/1.1`. HTTP/3 is opt-in, e.g.
`-protocols=h3,h2,http/1.1`: when a network blocks UDP, trying HTTP/3 first
would delay each connection until the QUIC handshake times out. With a
single protocol, e.g. `-protocols=h3`, `wssclient` doesn't fall back to
another one.

`tlsproxy` accepts all three protocols on its `webSockets` endpoints and on
the WebSocket endpoints of its backends.

* `h3` can't be used through an HTTP proxy. With a proxy, `wssclient` skips
  it, or fails if it is the only protocol in the list.
* Before Go 1.28, HTTP/2 needs a binary built with `-tags http2legacy`
  ([go.dev/issue/53208](https://go.dev/issue/53208)). Go 1.28+ supports
  WebSockets over HTTP/2 natively. Without it, `wssclient` uses HTTP/1.1
  instead, or fails with `-protocols=h2`.
