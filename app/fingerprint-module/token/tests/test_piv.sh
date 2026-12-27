#!/usr/bin/env bash
# PIV applet test against OpenSC through pcscd + vpcd (vsmartcard).
# Needs: pcscd (started with --disable-polkit in containers), vsmartcard-vpcd,
# opensc, openssl. Run from token/host after `make`.
set -euo pipefail
P11=${P11:-/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so}
W=$(mktemp -d)
export TOK_STORE=$W/store
"${CARD_BIN:-build-mbedtls/vpcd_card}" >"$W/card.out" 2>"$W/card.log" &
CARD=$!
trap 'kill $CARD 2>/dev/null; rm -rf "$W"' EXIT
for i in $(seq 50); do opensc-tool -l 2>/dev/null | grep -q "Yes" && break; sleep 0.2; done
fail() { echo "FAIL: $*"; tail -20 "$W/card.log"; exit 1; }
p11() { pkcs11-tool --module "$P11" "$@"; }

# SELECT answer must be well-formed TLV (macOS pivtoken gives up silently otherwise)
python3.12 -I - <<'PY' || fail "FCI is not strict TLV"
from smartcard.System import readers
r = [x for x in readers() if "00 00" in str(x)][0].createConnection(); r.connect()
data, sw1, sw2 = r.transmit([0x00,0xA4,0x04,0x00,0x0B,0xA0,0,0,3,8,0,0,0x10,0,1,0,0])
assert (sw1, sw2) == (0x90, 0), f"SW {sw1:02x}{sw2:02x}"
b = bytes(data)
def parse(buf):
    i = 0
    while i < len(buf):
        tag = buf[i]; n = buf[i+1]; i += 2
        if n == 0x81: n = buf[i]; i += 1
        if i + n > len(buf): raise SystemExit(f"tag {tag:02x}: length {n} overruns")
        if tag in (0x61, 0x79, 0xAC): parse(buf[i:i+n])
        i += n
parse(b)
assert b[0] == 0x61 and 2 + b[1] == len(b), f"outer length {b[1]} vs {len(b)-2}: {b.hex()}"
print("SELECT FCI: strict TLV (ok)")
PY
p11 --read-object --type cert --id 01 -o "$W/c9a.der" >/dev/null 2>&1 || fail "read 9a cert"
p11 --read-object --type cert --id 03 -o "$W/c9d.der" >/dev/null 2>&1 || fail "read 9d cert"
openssl x509 -inform der -in "$W/c9a.der" -pubkey -noout >"$W/c9a.pub"
openssl x509 -inform der -in "$W/c9d.der" -pubkey -noout >"$W/c9d.pub"
echo "certificates: ok ($(openssl x509 -inform der -in "$W/c9a.der" -noout -subject))"

echo hello >"$W/msg"; openssl dgst -sha256 -binary "$W/msg" >"$W/msg.h"
if p11 --login --pin 123456 --sign --id 01 -m ECDSA --input-file "$W/msg.h" -o "$W/s0" >/dev/null 2>&1; then
  fail "9a signed without a fingerprint"
fi
echo "9a without fingerprint: refused (ok)"
kill -USR1 $CARD; sleep 0.2   # a match; the keyboard "typed" 123456
if p11 --login --pin 654321 --sign --id 01 -m ECDSA --input-file "$W/msg.h" -o "$W/s0" >/dev/null 2>&1; then
  fail "other digits accepted after a match"
fi
echo "other digits after a match: refused (ok)"
# One match: VERIFY -> 9A sign -> VERIFY -> ECDH -> VERIFY -> ECDH (macOS 26.2 pattern)
p11 --login --pin 123456 --sign --id 01 -m ECDSA --signature-format openssl \
  --input-file "$W/msg.h" -o "$W/s1" >/dev/null 2>&1 || fail "9a sign with the match's code"
openssl dgst -sha256 -verify "$W/c9a.pub" -signature "$W/s1" "$W/msg" >/dev/null || fail "signature"
echo "VERIFY(code) + 9a sign: signature verifies (ok)"
openssl ecparam -name prime256v1 -genkey -noout -out "$W/peer.key"
openssl ec -in "$W/peer.key" -pubout -outform der -out "$W/peer.der" 2>/dev/null
openssl pkeyutl -derive -inkey "$W/peer.key" -peerkey "$W/c9d.pub" -out "$W/z.want"
for i in 1 2; do
  p11 --login --pin 123456 --derive -m ECDH1-DERIVE --id 03 --input-file "$W/peer.der" \
    -o "$W/z.got" >/dev/null 2>&1 || fail "VERIFY(code) + 9d ECDH #$i in the session"
  cmp -s "$W/z.want" "$W/z.got" || fail "ECDH secret differs"
done
echo "VERIFY(code) + 9d ECDH twice in the same session: secrets match openssl (ok)"
if p11 --login --pin 654321 --derive -m ECDH1-DERIVE --id 03 --input-file "$W/peer.der" \
  -o "$W/z.2" >/dev/null 2>&1; then
  fail "9d with other digits during the session"
fi
echo "other digits during the session: refused (ok)"
p11 --login --pin 123456 --derive -m ECDH1-DERIVE --id 03 --input-file "$W/peer.der" \
  -o "$W/z.got" >/dev/null 2>&1 || fail "session closed by a wrong VERIFY"
echo "session still open after the wrong digits (ok)"
if p11 --login --pin 123456 --sign --id 01 -m ECDSA --input-file "$W/msg.h" -o "$W/s2" >/dev/null 2>&1; then
  fail "one fingerprint gave two 9a signatures"
fi
echo "second 9a signature on the same match: refused (ok)"
sleep 16
if p11 --login --pin 123456 --derive -m ECDH1-DERIVE --id 03 --input-file "$W/peer.der" \
  -o "$W/z.3" >/dev/null 2>&1; then
  fail "code still accepted after the session ended"
fi
echo "same code after the 15 s session: refused (ok)"
echo "PIV: all passed"
