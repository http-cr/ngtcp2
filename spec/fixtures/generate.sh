#!/usr/bin/env bash
# Regenerates the certificates used by the specs. The keys are test data only.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$1"; }
issue() { # name subject-alternative-name
  key "$1.key"
  openssl req -new -key "$1.key" -subj "/CN=$1.example" -out "$tmp/$1.csr"
  printf 'subjectAltName=%s\n' "$2" > "$tmp/$1.ext"
  openssl x509 -req -in "$tmp/$1.csr" -CA ca.crt -CAkey "$tmp/ca.key" -set_serial "0x$(openssl rand -hex 8)" \
    -days 36500 -extfile "$tmp/$1.ext" -out "$1.crt"
}

key "$tmp/ca.key"
openssl req -x509 -key "$tmp/ca.key" -subj "/CN=ngtcp2 spec CA" -days 36500 -out ca.crt
issue server "DNS:server.example,DNS:*.wild.example,DNS:www*.partial.example,DNS:xn--bcher-kva.example,IP:127.0.0.1,IP:::1"
# Has so many names that a session ticket with it does not fit into a packet.
issue client "DNS:client.example$(printf ',DNS:client-%02d.example' $(seq 60))"
