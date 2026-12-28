#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Makes the keys of the office check servers: "a" and the reserve "b", or the
# names given. Works with OpenSSL and LibreSSL. Files that exist already are
# never touched.
#
#   sh make-keys.sh [DIRECTORY [NAME...]]        default: office-keys a b
#   OPENSSL=/path/to/openssl sh make-keys.sh     another openssl program
#
# Prints the value of every key for "keys" in office.json: the SHA-256 of the
# certificate's SubjectPublicKeyInfo in base64. The laptops look at the key
# alone; name and dates of the certificate mean nothing to them.
set -eu
umask 077 # what is made here is readable by its owner only
LC_ALL=C
export LC_ALL

openssl=${OPENSSL:-openssl}
directory=${1:-office-keys}
if [ $# -gt 0 ]; then shift; fi
if [ $# -eq 0 ]; then set -- a b; fi

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

command -v "$openssl" >/dev/null 2>&1 || fail "The program openssl was not found. Nothing was made."
for name in "$@"; do
    case "$name" in
        '' | *[!a-z0-9-]*) fail "A key name is made of lower-case letters, digits and hyphens: \"$name\". Nothing was made." ;;
    esac
    for file in "$directory/office-$name.key" "$directory/office-$name.crt"; do
        if [ -e "$file" ] || [ -L "$file" ]; then fail "$file exists already. Nothing was made."; fi
    done
done

mkdir -p "$directory"
# Everything is made aside and moved to its place at the end: an error half-way
# leaves no key without its certificate.
work=$(mktemp -d "$directory/.making.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

table=
list=
for name in "$@"; do
    # Settings of our own: the system's openssl.cnf differs from one computer
    # to the next, may be missing, and often makes such a certificate a CA.
    cat > "$work/$name.cnf" <<EOF
[req]
prompt = no
distinguished_name = name
x509_extensions = extensions
[name]
CN = office-check-$name
[extensions]
basicConstraints = critical, CA:FALSE
EOF
    "$openssl" ecparam -name prime256v1 -genkey -noout -out "$work/$name.key"
    "$openssl" req -new -x509 -sha256 -days 7300 -config "$work/$name.cnf" -key "$work/$name.key" -out "$work/$name.crt"
    # One step after the other, not a pipe: a pipe hides a failure in its
    # middle, and the hash of nothing looks like any other.
    "$openssl" x509 -in "$work/$name.crt" -noout -pubkey > "$work/$name.pem"
    "$openssl" pkey -pubin -in "$work/$name.pem" -outform DER -out "$work/$name.der"
    "$openssl" dgst -sha256 -binary -out "$work/$name.sha" "$work/$name.der"
    pin=$("$openssl" base64 -in "$work/$name.sha")
    [ ${#pin} -eq 44 ] || fail "The hash of the key could not be made. Nothing was made."
    table="$table  office-$name.crt  sha256/$pin
"
    list="$list${list:+, }\"sha256/$pin\""
done

for name in "$@"; do
    chmod 644 "$work/$name.crt" # public by nature
    mv "$work/$name.key" "$directory/office-$name.key"
    mv "$work/$name.crt" "$directory/office-$name.crt"
done

printf 'Made in %s. The .key files are secret: they belong on the check servers and nowhere else.\n\n%s\nFor office.json:\n  "keys": [%s]\n' \
    "$directory" "$table" "$list"
