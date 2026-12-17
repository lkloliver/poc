#!/bin/bash
# The certificate and key of the TLS server side of the reproducer (openssl).  Output: certs/
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$HERE/certs"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$HERE/certs/srv.key" -out "$HERE/certs/srv.crt" \
    -days 3650 -subj "/CN=poc.invalid" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyCertSign" 2> /dev/null
openssl x509 -in "$HERE/certs/srv.crt" -outform DER -out "$HERE/certs/srv.der"
openssl pkcs8 -topk8 -nocrypt -in "$HERE/certs/srv.key" -outform DER -out "$HERE/certs/srv.key.der"
ls -l "$HERE/certs"
