#!/bin/bash -e
#
# This script demonstrates how to get SSH certificates from TLSPROXY using
# device authorization from a shell.
#
# The script assumes that the certificate and device authorization endpoints
# are configure like this:
#   - <base URL>/cert
#   - <base URL>/device/authorization
#   - <base URL>/token
#
# The tlsproxy config would look like this:
#
#   sshCertificateAuthority:
#   - name: "EXAMPLE SSH CA"
#     certificateEndpoint: https://ssh.example.com/cert
#
#   backends:
#   - serverNames:
#     - ssh.example.com
#     mode: local
#     sso:
#       provider: sso-provider # definition omitted for this example
#       localOIDCServer:
#         scopes:
#         - ssh
#         clients:
#         - id: myclientid123

if [[ $# -lt 3 ]]; then
  echo "usage: $(basename $0) <clientID> <base URL> <ssh-key.pub> [<ssh-key.pub>...]"
  exit 1
fi

CLIENTID="$1"
BASEURL="$(echo $2 | sed -re 's:/+$::')" # remove trailing /
shift 2

is_current() {
  if [[ ! -e "$1" ]]; then
    return 1
  fi
  local exp_str exp now
  exp_str="$(ssh-keygen -L -f "$1" 2>/dev/null | awk '/Valid:/ {print $5}')"
  if [[ -z "${exp_str}" ]]; then
    return 1
  fi
  exp="$(date -d "${exp_str}" +%s)" || return 1
  now="$(date +%s)"
  (( now + 60 <= exp ))
}

WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"' EXIT
KEYSFILE="${WORKDIR}/keys"
CERTSFILE="${WORKDIR}/certs"
: > "${KEYSFILE}"

# The certificates are returned one per line, in the same order as the keys.
CERTFILES=()
for PUBKEY in "$@"; do
  # Use absolute paths because the current directory changes below.
  PUBKEY="$(realpath -- "${PUBKEY}")"
  CERTFILE="${PUBKEY%.pub}-cert.pub"
  if is_current "${CERTFILE}"; then
    echo "Certificate ${CERTFILE} is current"
    continue
  fi
  KEY="$(grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "${PUBKEY}")" || true
  if [[ -z "${KEY}" || "$(wc -l <<< "${KEY}")" != 1 ]]; then
    echo "${PUBKEY} should contain exactly one public key"
    exit 1
  fi
  echo "${KEY}" >> "${KEYSFILE}"
  CERTFILES+=("${CERTFILE}")
done

if [[ ${#CERTFILES[@]} == 0 ]]; then
  exit 0
fi

export BASEURL KEYSFILE CERTSFILE

CURLCMD="$(cat <<"eof"
  if ! curl -s --fail-with-body                 \
      --data-binary "@${KEYSFILE}"              \
      -o "${CERTSFILE}"                         \
      -H "Content-Type: text/plain"             \
      -H "Authorization: Bearer ${TOKEN}"       \
      "${BASEURL}/cert"; then
    echo "Error fetching ${BASEURL}/cert"
    cat "${CERTSFILE}"
    exit 1
  fi
eof
)"

cd "$(dirname $0)/../deviceauth"
go run github.com/c2FmZQ/tlsproxy/examples/deviceauth \
  --qr                                                \
  --client-id="${CLIENTID}"                           \
  --scopes=ssh                                        \
  --auth-endpoint="${BASEURL}/device/authorization"   \
  --token-endpoint="${BASEURL}/token"                 \
  --run="${CURLCMD}"

mapfile -t CERTS < "${CERTSFILE}"
if [[ ${#CERTS[@]} != ${#CERTFILES[@]} ]]; then
  echo "Expected ${#CERTFILES[@]} certificates, got ${#CERTS[@]}"
  exit 1
fi
for i in "${!CERTFILES[@]}"; do
  echo "${CERTS[$i]}" > "${CERTFILES[$i]}"
  echo "SSH Certificate saved in ${CERTFILES[$i]}"
done
