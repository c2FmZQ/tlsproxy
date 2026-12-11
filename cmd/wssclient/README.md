# wssclient

`wssclient` connects to a `tlsproxy` WebSocket endpoint and tunnels its stdin
and stdout through the connection, using binary messages. It can get an access
token for the endpoint with OAuth 2.0 Device Authorization.

It is similar to [`tlsclient`](../tlsclient#readme), but it uses ordinary
HTTPS, so it works through HTTP proxies and networks that only allow web
traffic, and it can authenticate users with SSO instead of only mTLS. It is
particularly useful as a proxy command for `ssh`.

It supports mTLS client authentication and Encrypted Client Hello (ECH),
matching `tlsclient`.

## Installation

```console
go install github.com/c2FmZQ/tlsproxy/cmd/wssclient@latest
```

Or download a prebuilt binary from the GitHub Releases page.

## Server Configuration

Configure a WebSocket endpoint, and a local OIDC server on the same host:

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
      - id: myclientid123
```

The access token is only valid on the host where it was issued, so the
WebSocket endpoint must be on the same host as the local OIDC server.

## Usage

```console
wssclient -client-id=myclientid123 -scopes=ssh-tunnel wss://ssh.example.com/ws
```

The first time, `wssclient` shows a URL and a code to authorize access in a
browser. Then it caches the access token in `<UserCacheDir>/wssclient/` until
the token expires, so that later connections don't need a browser. If the
server rejects a cached token, e.g. because it was revoked, `wssclient` gets a
new one.

To use it with `ssh`, add this to `.ssh/config`:

```
Host ssh.example.com
  ProxyCommand /path/to/wssclient -client-id=myclientid123 -scopes=ssh-tunnel wss://%h/ws
```

Then run:

```console
ssh user@ssh.example.com
```

`wssclient` writes all its messages to stderr. Its stdout only receives the
data from the server.

Without `-client-id`, `wssclient` connects without an access token, e.g. to an
endpoint that only requires mTLS.

Flags:

* `-client-id=<id>`: The OAuth2 client ID. When set, an access token is obtained with Device Authorization.
* `-scopes=<list>`: Comma-separated OAuth2 scopes to request. They must include one of the endpoint's `scopes`.
* `-cache-token=true|false`: Cache the access token until it expires (defaults to `true`).
* `-qr=true|false`: Display a QR code of the verification URL (defaults to `true`).
* `-browser=<cmd>`: Command to open the verification URL (defaults to `$BROWSER`; supports whitespace-separated arguments, `%s` URL substitution, and path-list-separated fallbacks; set to `""` or `none` to disable).
* `-cert=<file>` / `-key=<file>`: TLS client certificate and key for mTLS.
* `-ech=<configlist>`: Base64-encoded ECH ConfigList.
* `-publicname=<name>`: ECH Public Name used to retrieve the ECH ConfigList.
* `-insecuredns`: Use the default Go DNS resolver instead of DNS-over-HTTPS.
* `-v`: Show version information.

## Notes

* `wssclient` uses the HTTP proxy from the `HTTPS_PROXY` and `NO_PROXY`
  environment variables. ECH can't be used through a proxy.
* A WebSocket connection can't be half-closed. When stdin reaches EOF,
  `wssclient` stops sending but keeps writing the server's data to stdout until
  the server closes the connection.
* `wssclient` connects with HTTP/1.1. HTTP/2 and HTTP/3 aren't supported.
