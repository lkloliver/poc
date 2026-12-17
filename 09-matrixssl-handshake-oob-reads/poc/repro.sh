#!/bin/bash
# Out-of-bounds reads in the TLS 1.2 client's parsing of handshake messages
#   MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./repro.sh
#   WORK=<dir>   optional build directory (default /tmp/mx-poc-09)
#
# A scriptable TLS 1.2 server (fake_server.py) listens on 127.0.0.1 and the example client of the
# MatrixSSL distribution connects to it over a real TCP connection.  The client speaks TLS 1.2 only;
# a run that passes $CAOPT loads the CA of certs/ first, a run that passes $STAPOPT asks the server
# for OCSP stapling.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
: "${MATRIXSSL_SRC:?set MATRIXSSL_SRC to the MatrixSSL 4.7.0-open source tree}"
WORK=${WORK:-/tmp/mx-poc-09}
"$HERE/build.sh" "$MATRIXSSL_SRC" "$WORK" > /dev/null || { echo "build failed, see $WORK/build.log"; exit 1; }
show() { # the sanitizer report in $1, reduced to stable lines: error, access, location, first frames
        grep -E 'ERROR: AddressSanitizer|^(READ|WRITE) of size|is located|is a wild pointer|The signal is caused by|^    #[0-9]+ 0x[0-9a-f]+ in ' "$1" \
           | sed "s/^==[0-9]*==//; s/ on address 0x[0-9a-f]* at pc .*//; s/ on unknown address 0x[0-9a-f]* (pc .*//; s/ at 0x[0-9a-f]* thread T0//; s/^0x[0-9a-f]* is located/is located/; s/^Address 0x[0-9a-f]* is located/is located/; s/ \[0x[0-9a-f]*,0x[0-9a-f]*)//; s/^Address 0x[0-9a-f]* is a wild pointer inside of access range of size 0x[0-9a-f]*\./Address is a wild pointer/; s#$WORK/src/##g; s# ($WORK/# (#g; s#/tmp/mx-poc-09/##g; s/ (BuildId: [0-9a-f]*)//; s#+0x[0-9a-f]*##; s/^    \(#[0-9]*\) 0x[0-9a-f]* in /    \1 /" \
           | awk '/is located|wild pointer/ { done = 1 } /^    #[0-9]+ / { if (done || $2 == "main" || $2 ~ /^__/ || /asan_interceptors/) next; if (++n > 3) next; sub(/#[0-9]+/, "#" n - 1) } !seen[$0]++'; }
CAOPT="-C $HERE/certs/ca.pem"
STAPOPT="--req-ocsp-stapling"

run() { # label, options of the fake server, options of the client
    local port=$((20000 + RANDOM % 20000))
    echo "== $1"
    timeout 60 python3 -I "$HERE/fake_server.py" --port $port --leaf "$HERE/certs/leaf.pem" --key "$HERE/certs/leaf.key" $2 \
        > "$WORK/server.log" 2>&1 &
    local spid=$!
    sleep 1
    ASAN_OPTIONS=detect_leaks=0 timeout 25 "$WORK/client" $3 -s 127.0.0.1 -p $port -V 3 -n 1 -r 0 \
        > "$WORK/client.log" 2>&1
    echo "client exit status $?"
    wait $spid
    if grep -q 'ERROR: AddressSanitizer' "$WORK/client.log"; then
        show "$WORK/client.log"
    else
        grep -E '^(SUCCESS: Validated|FAIL:|handshake|.*bytes received)' "$WORK/client.log" | grep -v ' usec' | head -1 \
            || tail -3 "$WORK/client.log" | cut -c1-200
    fi
    echo
}
run "control: the handshake continues" "--sig-algs 32" "$CAOPT"
run "control: a well-formed stapled OCSP response is parsed" "--cert-status $HERE/ocsp_ok.der --split status:100" "$CAOPT $STAPOPT"
run "control: a certificate that ends after its public key, sent in one record, is rejected" "--leaf-der $HERE/cert_spki_end.der" ""
run "CertificateRequest: the CA name list declares the length of its only entry" "--ca-wrap 1000 --split cr:1000" "$CAOPT"
run "ServerHello: an empty ec_point_formats extension at the end" "--sh-tail-ecpf --split sh:20" "$CAOPT"
run "Certificate: the list declares three bytes more than it holds" "--cert-tail3 --split cert:100" "$CAOPT"
run "Certificate: a certificate that ends after its public key" "--leaf-der $HERE/cert_spki_end.der --split cert:100" ""
run "CertificateStatus: the signature BIT STRING is empty" "--cert-status $HERE/ocsp_empty_signature.der --split status:100" "$CAOPT $STAPOPT"
run "CertificateStatus: the signature BIT STRING is missing" "--cert-status $HERE/ocsp_no_signature.der --split status:100" "$CAOPT $STAPOPT"
run "CertificateStatus: the BIT STRING is 03 00 00" "--cert-status $HERE/ocsp_empty_signature_00.der --split status:100" "$CAOPT $STAPOPT"
run "CertificateStatus: the response has no response OCTET STRING" "--cert-status $HERE/ocsp_no_response_octets.der --split status:10" "$CAOPT $STAPOPT"
run "CertificateStatus: the responseStatus is an empty ENUMERATED" "--cert-status $HERE/ocsp_empty_status.der --split status:4" "$CAOPT $STAPOPT"

