#!/usr/bin/env bash
# Builds certs/db-ca.pem: the trust bundle the application uses to verify Azure Database for
# PostgreSQL (sslmode=verify-full, sslrootcert=/certs/db-ca.pem). It contains exactly the two root CAs
# Microsoft documents for the service and refuses to write anything whose SHA-256 fingerprint differs
# from the pinned value, so a tampered download cannot become the trust anchor.
#
# Microsoft's list: https://learn.microsoft.com/azure/postgresql/security/security-tls
# (DigiCert Global Root G2 and Microsoft RSA Root CA 2017; intermediates and server certificates must
# NOT be put in a trust store). Re-run when Microsoft announces a root change and compare the
# fingerprints with https://learn.microsoft.com/azure/security/fundamentals/azure-ca-details
#
# Note: when a bundle is given, the driver trusts ONLY these roots for the database connection.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# The operator creates secret files under umask 077. This bundle is PUBLIC material that the container
# user (uid 10001) must read, so it must not inherit that umask: modes are set explicitly below and
# verified at the end.
umask 022

readonly G2_URL="https://cacerts.digicert.com/DigiCertGlobalRootG2.crt.pem"
readonly G2_SHA256="CB:3C:CB:B7:60:31:E5:E0:13:8F:8D:D3:9A:23:F9:DE:47:FF:C3:5E:43:C1:14:4C:EA:27:D4:6A:5A:B1:CB:5F"
readonly MS_URL="https://www.microsoft.com/pkiops/certs/Microsoft%20RSA%20Root%20Certificate%20Authority%202017.crt"
readonly MS_SHA256="C7:41:F7:0F:4B:2A:8D:88:BF:2E:71:C1:41:22:EF:53:EF:10:EB:A0:CF:A5:E6:4C:FA:20:F4:18:85:30:73:E0"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fingerprint() { openssl x509 -noout -fingerprint -sha256 "${@}" | cut -d= -f2; }

curl -fsSL --proto '=https' --max-time 30 -o "$work/g2.pem" "$G2_URL"
curl -fsSL --proto '=https' --max-time 30 -o "$work/ms.crt" "$MS_URL"
openssl x509 -inform DER -in "$work/ms.crt" -out "$work/ms.pem" 2>/dev/null || cp "$work/ms.crt" "$work/ms.pem" # DER or PEM

[ "$(fingerprint -in "$work/g2.pem")" = "$G2_SHA256" ] || { echo "error: DigiCert Global Root G2 fingerprint mismatch; not writing the bundle" >&2; exit 1; }
[ "$(fingerprint -in "$work/ms.pem")" = "$MS_SHA256" ] || { echo "error: Microsoft RSA Root CA 2017 fingerprint mismatch; not writing the bundle" >&2; exit 1; }

mkdir -p certs
chmod 755 certs # public directory: traversable by every user, including the container's uid 10001
cat "$work/g2.pem" "$work/ms.pem" > certs/db-ca.pem.new
chmod 644 certs/db-ca.pem.new
mv certs/db-ca.pem.new certs/db-ca.pem

# Verify what was published: modes, and that the bundle really holds the two roots and no key.
[ "$(stat -c '%a' certs)" = "755" ] && [ "$(stat -c '%a' certs/db-ca.pem)" = "644" ] \
  || { echo "error: certs/ must be 0755 and certs/db-ca.pem 0644 (the container runs as uid 10001)" >&2; exit 1; }
[ "$(grep -c 'BEGIN CERTIFICATE' certs/db-ca.pem)" = "2" ] && ! grep -q 'PRIVATE KEY' certs/db-ca.pem \
  || { echo "error: certs/db-ca.pem must contain exactly the two root certificates" >&2; exit 1; }
echo "wrote certs/db-ca.pem (2 roots, fingerprints verified, mode 0644 in a 0755 directory)"
