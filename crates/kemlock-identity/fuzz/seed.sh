#!/usr/bin/env bash
# Seeds each target's corpus, then run e.g.:
#   cargo +nightly fuzz run registration -- -max_total_time=60
# A pull request runs every target briefly and a nightly run goes longer, both from these seeds
# (.github/workflows/fuzz.yml). The seeds are a right answer of each shape, made here from nothing
# but the relying party id: the public key is all zeros, which a registration with no attestation
# takes.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
seed() { mkdir -p "$here/corpus/$1"; cat >"$here/corpus/$1/$2"; }
zeros() { head -c "$1" /dev/zero | xxd -p | tr -d '\n'; }

rp_hash=$(printf '%s' kemlock.test | sha256sum | cut -d' ' -f1)
id=$(printf '11%.0s' $(seq 32))

# Flags UP|UV|AT, counter 0, aaguid, the id and its length, the COSE key {1: 7, 3: -48, -1: 1312}.
auth_data="${rp_hash}4500000000$(zeros 16)0020${id}a3010703382f20590520$(zeros 1312)"
# {"fmt": "none", "attStmt": {}, "authData": 1409 bytes}
object="a363666d74646e6f6e656761747453746d74a0686175746844617461590581${auth_data}"
printf '%s%s' "$id" "$object" | xxd -r -p | seed registration mldsa44

# The length of the authenticator data, the data (UP|UV, counter 1), and a signature of zeros.
printf '0025%s0500000001%s' "$rp_hash" "$(zeros 2420)" | xxd -r -p | seed sign_in mldsa44

printf '{"kind":"mldsa","version":1,"cred_id":"ERER","alg":-48,"public_key":"AA","counter":0,"backup_eligible":false,"backup_state":false,"user_verified":true,"uv_required":true}' |
  seed stored credential
printf '{"kind":"mldsa","ceremony":"authentication","purpose":"passkey","library":{},"challenge":"AAAA","uv_required":true,"allowed":null}' |
  seed stored state
