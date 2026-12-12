# SSH, SSH CA, sshterm, SSH Proxying

TLSPROXY can facilitate remote access with SSH in a variety of ways.

* It can proxy SSH connections over TLS. See [tlsclient](https://github.com/c2FmZQ/tlsproxy/tree/main/cmd/tlsclient#readme).
* It can proxy the [sshterm](https://github.com/c2FmZQ/sshterm#readme) web application and built-in jump host via `sshterm-server`.
* It can issue SSH Certificates with SSO credentials, via the web UI or the [ssh-cert](https://github.com/c2FmZQ/tlsproxy/tree/main/cmd/ssh-cert#readme) CLI tool.
* It can proxy SSH connections over WebSockets, with SSO authentication. See [wssclient](https://github.com/c2FmZQ/tlsproxy/tree/main/cmd/wssclient#readme).

## SSH Certificate Authority

```yaml
sshCertificateAuthorities:
- name: "EXAMPLE SSH CA"
  keyType: ed25519
  # Optional: Publish the CA's public key.
  publicKeyEndpoint: https://ssh.example.com/ca
  # Users can request their own certificate.
  certificateEndpoint: https://ssh.example.com/cert
  maximumCertificateLifetime: 24h

backends:
- serverNames:
  - ssh.example.com
  mode: local

  # SSO must be enabled to use the SSH CA.
  sso:
    provider: sso-provider # definition omitted for this example
    rules:
    - acl:
      - alice@example.com
      - bob@example.com
```

### Group principals

By default, a certificate has one principal: the user's email address. With `groupPrincipals`, users who are members of
the listed groups also get the group names, with the `group:` prefix, as principals. This lets SSH servers grant access
to a whole group instead of listing every user.

Membership includes nested groups and `@domain` members. A group with an `@example.com` member gives its principal to
every user with an `example.com` email address.

The `group:` prefix ensures that a group principal can't match a local account name, since a colon can't appear in a
unix username. Certificates are never issued to users whose email address starts with `group:`.

```yaml
groups:
- name: ssh-users
  members:
  - email: alice@example.com
  - email: bob@example.com

sshCertificateAuthorities:
- name: "EXAMPLE SSH CA"
  keyType: ed25519
  publicKeyEndpoint: https://ssh.example.com/ca
  certificateEndpoint: https://ssh.example.com/cert
  maximumCertificateLifetime: 24h
  groupPrincipals:
  - ssh-users
```

Alice's certificate has the principals `alice@example.com` and `group:ssh-users`. On the SSH server, use
`AuthorizedPrincipalsFile` to accept the group principal for a local account:

```text
# /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
```

```text
# /etc/ssh/auth_principals/deploy
group:ssh-users
```

Or, in `~/.ssh/authorized_keys`:

```text
cert-authority,principals="group:ssh-users" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... EXAMPLE SSH CA
```

Group membership is checked when the certificate is issued. A user who is removed from a group keeps the group principal
until their certificate expires. Use `maximumCertificateLifetime` to limit how long that can be.

## SSHTERM (`sshterm-server`)

The SSH CA and [`sshterm-server`](https://github.com/c2FmZQ/sshterm#readme) can be served on the same hostname (`ssh.example.com`). `tlsproxy` handles TLS, SSO authentication, and the `/ca` and `/cert` SSH CA endpoints locally, while forwarding the web app and WebSocket connections to `sshterm-server`.

### 1. `tlsproxy` Configuration (`data/tlsproxy/config/config.yaml`)

```yaml
httpAddr: ":10080"
tlsAddr: ":10443"

sshCertificateAuthorities:
- name: "EXAMPLE SSH CA"
  keyType: ed25519
  publicKeyEndpoint: https://ssh.example.com/ca
  certificateEndpoint: https://ssh.example.com/cert
  maximumCertificateLifetime: 24h

backends:
- serverNames:
  - ssh.example.com
  mode: http
  addresses:
  - sshterm-server:8080
  sso:
    provider: sso-provider # definition omitted for this example
    rules:
    - exceptions:
      - /ssh.webmanifest
      - /ssh.png
      acl:
      - alice@example.com
      - bob@example.com
```

### 2. `sshterm-server` Configuration (`data/sshterm/config.json`)

Configure `sshterm` to automatically generate an SSH key in the browser and obtain a signed user certificate from `tlsproxy`'s `/cert` endpoint:

```json
{
  "theme": "dark",
  "generateKeys": [
    {
      "name": "default",
      "type": "ed25519",
      "identityProvider": "./cert",
      "addToAgent": true
    }
  ]
}
```

### 3. Jump Host `authorized_keys` (`data/sshterm/authorized_keys`)

Download the SSH CA public key from `https://ssh.example.com/ca` and authorize principals and target hosts in `data/sshterm/authorized_keys` (and on the target SSH servers via `TrustedUserCAKeys`):

```text
cert-authority,principals="alice@example.com,bob@example.com",permitopen="host1.example.com:22,host2.example.com:22" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... EXAMPLE SSH CA
```

### 4. `docker-compose.yaml`

The `sshterm-server` container can use `extra_hosts` to map the SSH servers' hostnames to their IP addresses:

```yaml
services:
  tlsproxy:
    container_name: tlsproxy
    image: c2fmzq/tlsproxy:latest
    user: 1000:1000
    environment:
      - TLSPROXY_PASSPHRASE=<secret passphrase>
    volumes:
      - ./data/tlsproxy/cache:/.cache
      - ./data/tlsproxy/config:/config:ro
    ports:
      - 80:10080
      - 443:10443
      - 443:10443/udp

  sshterm-server:
    container_name: sshterm-server
    image: c2fmzq/sshterm-server:latest
    user: 1000:1000
    command:
      - --config=/config/config.json
      - --authorized-keys=/config/authorized_keys
      - --host-key=/config/host_key
    volumes:
      - ./data/sshterm:/config:ro
    extra_hosts:
      - "host1.example.com:192.168.1.10"
      - "host2.example.com:192.168.1.11"
```

Generate a persistent jump host key before starting the containers:

```console
ssh-keygen -t ed25519 -N "" -f data/sshterm/host_key
```

Once running, open `https://ssh.example.com/` in your browser and connect directly to any permitted host (e.g. `ssh user@host1.example.com`); `sshterm` will automatically tunnel through the built-in `ssh.example.com-wss` jump host using the certificate issued by `tlsproxy`.

### 5. Command-line `ssh` through the jump host (`wssclient`)

With [`wssclient`](https://github.com/c2FmZQ/tlsproxy/tree/main/cmd/wssclient#readme), the regular `ssh` command can
also use the built-in jump host, through its WebSocket endpoint `/_ws/sshterm-server`. In the configuration below,
`wssclient` gets an access token for the WebSocket endpoint, and
[`ssh-cert`](https://github.com/c2FmZQ/tlsproxy/tree/main/cmd/ssh-cert#readme) gets the SSH certificate that
authenticates the user with the jump host and the target hosts. SSO on the WebSocket endpoint is optional: see
[Without SSO on the WebSocket endpoint](#without-sso-on-the-websocket-endpoint).

`tlsproxy` forwards `wssclient`'s access token to `sshterm-server`, and with `-cache-token`, `wssclient` stores it on
disk. The token must not have the `ssh` scope, which the `/cert` endpoint accepts: a stolen token would then be enough
to get new SSH certificates, i.e. SSH access. Give the WebSocket endpoint
its own scope instead, and use separate clients for `ssh-cert` and `wssclient`:

```yaml
backends:
- serverNames:
  - ssh.example.com
  mode: http
  addresses:
  - sshterm-server:8080
  sso:
    provider: sso-provider # definition omitted for this example
    rules:
    # Access tokens need the sshterm-wss scope for the WebSocket endpoints.
    # Browser sessions have no scopes, so the web app isn't affected.
    - paths:
      - /_ws/
      scopes:
      - sshterm-wss
      acl:
      - alice@example.com
      - bob@example.com
    - exceptions:
      - /ssh.webmanifest
      - /ssh.png
      acl:
      - alice@example.com
      - bob@example.com
    localOIDCServer:
      # Limits how long a stolen access token can be used.
      tokenLifetime: 5m
      scopes:
      - ssh         # Only for ssh-cert.
      - sshterm-wss # Only for wssclient.
      clients:
      - id: ssh-cert
      - id: wssclient
```

The `/cert` endpoint only accepts access tokens with the `ssh` scope, and the WebSocket endpoints only accept access
tokens with the `sshterm-wss` scope, so neither token can be used in place of the other. The other rule has no
`scopes`, so access tokens would need the `sso` scope there. `sso` isn't in the local OIDC server's `scopes`, so no
access token can be used on the rest of the backend: it is only available to browser sessions.

By default, `wssclient` doesn't store the access token, and each connection needs a browser authorization, which is
fine for a single interactive session. If you add `-cache-token` to the `ProxyCommand` below, later connections reuse
the token until it expires; with `tokenLifetime: 5m`, that is only a few minutes. Connections that are already open stay
open.

Get a certificate with `ssh-cert config -base-url=https://ssh.example.com -client-id=ssh-cert ~/.ssh/id_ed25519.pub`
and `ssh-cert`, then add this to `.ssh/config`:

```
Host ssh.example.com-wss
  HostName ssh.example.com
  HostKeyAlias ssh.example.com-wss
  ProxyCommand /path/to/wssclient -client-id=wssclient -scopes=sshterm-wss wss://ssh.example.com/_ws/sshterm-server

Host host1.example.com host2.example.com
  ProxyJump ssh.example.com-wss
```

`HostKeyAlias` keeps the jump host's key (`data/sshterm/host_key.pub`) separate from any other SSH server reachable as
`ssh.example.com`. Then run:

```console
ssh user@host1.example.com
```

#### Without SSO on the WebSocket endpoint

The jump host authenticates users with their SSH keys or certificates (see `data/sshterm/authorized_keys`), so its
WebSocket endpoint doesn't need SSO: it can be open to everyone, like an SSH server on the internet. `wssclient` then
doesn't need an access token, so there is no token to store, forward, or steal. Exempt the endpoint from the SSO rule,
and remove the `/_ws/` rule, the `sshterm-wss` scope, and the `wssclient` client:

```yaml
    rules:
    - exceptions:
      - /ssh.webmanifest
      - /ssh.png
      - /_ws/sshterm-server
      acl:
      - alice@example.com
      - bob@example.com
    localOIDCServer:
      scopes:
      - ssh
      clients:
      - id: ssh-cert
```

Then run `wssclient` without `-client-id` and `-scopes`:

```
Host ssh.example.com-wss
  HostName ssh.example.com
  HostKeyAlias ssh.example.com-wss
  ProxyCommand /path/to/wssclient wss://ssh.example.com/_ws/sshterm-server
```

Exceptions are path prefixes, so `/_ws/sshterm-server` also exempts any other path that starts with it, e.g.
`/_ws/sshterm-server2`: don't give other `sshterm-server` endpoints names that start with `sshterm-server`. The web app
and the other WebSocket endpoints under `/_ws/` still require SSO.
The `/cert` endpoint must stay behind SSO, since the SSH CA uses SSO to identify the user who gets the certificate.
`ssh-cert` gets an access token with the `ssh` scope as before.

`wssclient` can also authenticate with a TLS client certificate (`-cert` and `-key`) when the backend has
`clientAuth`, with or without SSO. `clientAuth` applies to the whole backend, including the web app.
