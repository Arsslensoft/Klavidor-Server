#!/usr/bin/env bash
# Makes the ML-DSA passkey keys the tests read, with OpenSSL 3.5 or later: PKCS#8 as RFC 9881
# writes it, in DER, in each of its three private key forms. Every level uses the same seed, the
# bytes 00 to 1f, so a new run writes the same files.
#
#   mldsa<level>-seed.der       the seed alone (54 bytes): what Klavidor keeps
#   mldsa<level>-both.der       the seed and the expanded key
#   mldsa<level>-expanded.der   the expanded key alone
#
# Made with OpenSSL 4.0.4.
set -euo pipefail
cd "$(dirname "$0")"
seed=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
for level in 44 65 87; do
  for form in seed:seed-only both:seed-priv expanded:priv-only; do
    openssl genpkey -provparam "ml-dsa.output_formats=${form#*:}" -algorithm "ML-DSA-$level" \
      -pkeyopt "hexseed:$seed" -outform DER -out "mldsa$level-${form%:*}.der"
  done
done
