# ssh-cert

`ssh-cert` is a CLI tool to obtain and refresh SSH user certificates from a
`tlsproxy` SSH Certificate Authority using OAuth 2.0 Device Authorization.

It supports mTLS client authentication and Encrypted Client Hello (ECH),
matching `tlsclient`.

## Installation

```console
go install github.com/c2FmZQ/tlsproxy/cmd/ssh-cert@latest
```

Or download a prebuilt binary from the GitHub Releases page.

## Server Configuration

Configure an SSH Certificate Authority and a local OIDC server with the `ssh`
scope in `tlsproxy`:

```yaml
sshCertificateAuthorities:
- name: "EXAMPLE SSH CA"
  certificateEndpoint: https://ssh.example.com/cert
  maximumCertificateLifetime: 24h

backends:
- serverNames:
  - ssh.example.com
  mode: local
  sso:
    provider: sso-provider # definition omitted for this example
    localOIDCServer:
      scopes:
      - ssh
      clients:
      - id: myclientid123
```

## Client Configuration

Run `ssh-cert config` once to save your configuration to
`<UserConfigDir>/ssh-cert/config.yaml` (override the location with `-config`).
It automatically fetches `<base-url>/.well-known/openid-configuration` to
discover the device authorization and token endpoints.

Using flags:

```console
ssh-cert config \
  -base-url=https://ssh.example.com \
  -client-id=myclientid123 \
  ~/.ssh/id_ed25519.pub
```

Or run `ssh-cert config` with no arguments for an interactive prompt.

Optional flags for `ssh-cert config`:

* `-cert-endpoint=<url>`: Override the certificate endpoint (defaults to `<base-url>/cert`).
* `-scopes=<list>`: Comma-separated OAuth2 scopes (defaults to `ssh`).
* `-ttl=<duration>`: Requested certificate lifetime (e.g. `8h`; `0` uses the server default).
* `-refresh-margin=<duration>`: Refresh certificates when less than this duration remains (defaults to `1m`).
* `-qr=true|false`: Display a QR code of the verification URL (defaults to `true`).
* `-browser=<cmd>`: Command to open the verification URL (supports whitespace-separated arguments, `%s` URL substitution, and `$BROWSER` path-list-separated fallbacks; set to `""` or `none` to disable `$BROWSER`). Note: browsers are started in the background without stdin/stdout, so set `-browser=none` if `$BROWSER` is a text-mode browser such as `lynx` or `w3m`.
* `-cert=<file>` / `-key=<file>`: TLS client certificate and key for mTLS.
* `-ech=<configlist>`: Base64-encoded ECH ConfigList.
* `-publicname=<name>`: ECH Public Name used to retrieve the ECH ConfigList.
* `-insecuredns`: Use the default Go DNS resolver instead of DNS-over-HTTPS.
* `-show`: Print the current configuration and exit.

## Usage

Once configured, run `ssh-cert` with no arguments:

```console
ssh-cert
```

`ssh-cert` inspects each configured public key and its corresponding
`*-cert.pub` file. If all certificates match their public key and are not close
to expiring, it exits immediately without contacting the server. Otherwise, it
runs device authorization once and refreshes all missing or expiring
certificates.

Note that `ssh-cert` does not check which CA key signed an existing
certificate; after a CA key rotation, run `ssh-cert -force` to re-issue
certificates immediately.

Flags:

* `-config=<path>`: Path to an alternate configuration file.
* `-force`: Refresh all certificates even if they are still valid.
* `-ttl=<duration>`: Override the requested certificate lifetime for this run.
* `-qr=true|false`: Override QR code display for this run.
* `-browser=<cmd>`: Override browser command for this run (supports whitespace-separated arguments, `%s` substitution, and path-list-separated fallbacks; use `-browser=""` or `-browser=none` to disable `$BROWSER`).
* `-quiet`: Suppress informational output.
* `-v`: Show version information.
