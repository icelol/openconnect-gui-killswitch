#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Makes the key and the certificate of the log server: logs.key and logs.crt.
# Works with OpenSSL and LibreSSL. Files that exist already are never touched.
#
#   sh make-key.sh [DIRECTORY]                  default: the folder you are in
#   OPENSSL=/path/to/openssl sh make-key.sh     another openssl program
#
# Prints the value for "keys" of "logs" in office.json: the SHA-256 of the
# certificate's SubjectPublicKeyInfo in hexadecimal, the same that
# log_server.py prints when it starts. With it the laptops look at the key
# alone; name and dates of the certificate mean nothing to them.
set -eu
umask 077 # what is made here is readable by its owner only
LC_ALL=C
export LC_ALL

openssl=${OPENSSL:-openssl}
directory=${1:-.}

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

command -v "$openssl" >/dev/null 2>&1 || fail "The program openssl was not found. Nothing was made."
for file in "$directory/logs.key" "$directory/logs.crt"; do
    if [ -e "$file" ] || [ -L "$file" ]; then fail "$file exists already. Nothing was made."; fi
done

mkdir -p "$directory"
# Everything is made aside and moved to its place at the end: an error half-way
# leaves no key without its certificate.
work=$(mktemp -d "$directory/.making.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# Settings of our own: the system's openssl.cnf differs from one computer to
# the next, may be missing, and often makes such a certificate a CA.
cat > "$work/cnf" <<SETTINGS
[req]
prompt = no
distinguished_name = name
x509_extensions = extensions
[name]
CN = vpn-logs
[extensions]
basicConstraints = critical, CA:FALSE
SETTINGS
"$openssl" ecparam -name prime256v1 -genkey -noout -out "$work/key"
"$openssl" req -new -x509 -sha256 -days 7300 -config "$work/cnf" -key "$work/key" -out "$work/crt"
# One step after the other, not a pipe: a pipe hides a failure in its middle,
# and the hash of nothing looks like any other.
"$openssl" x509 -in "$work/crt" -noout -pubkey > "$work/pem"
"$openssl" pkey -pubin -in "$work/pem" -outform DER -out "$work/der"
"$openssl" dgst -sha256 -binary -out "$work/sha" "$work/der"
value=$(od -An -v -tx1 "$work/sha" | tr -d ' \n')
[ ${#value} -eq 64 ] || fail "The hash of the key could not be made. Nothing was made."

chmod 644 "$work/crt" # public by nature
mv "$work/key" "$directory/logs.key"
mv "$work/crt" "$directory/logs.crt"

printf 'Made logs.key and logs.crt in %s. logs.key is secret: it belongs on the log server and nowhere else.\n\nFor office.json:\n  "keys": ["%s"]\n' \
    "$directory" "$value"
