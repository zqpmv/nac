#!/bin/bash
# client tls <адрес> <секрет> <каталог> <имя>   вход по сертификату, ответ: номер VLAN, reject или timeout
# client mab <адрес> <секрет> <имя> <MAC>       вход по MAC
# client raw <адрес> <секрет> <MAC>             вход по MAC без Message-Authenticator
# client acct <адрес> <секрет> <статус> <сеанс> <MAC>   данные учёта, ответ: ok или timeout
set -euo pipefail
mode=$1 server=$2 secret=$3
out=$(mktemp)
case $mode in
tls)
  conf=$(mktemp)
  cat > "$conf" <<C
network={
  key_mgmt=IEEE8021X
  eap=TLS
  identity="$5"
  ca_cert="$4/ca.crt"
  domain_suffix_match="nac-radius"
  private_key="$4/$5.p12"
  private_key_passwd="$(cat "$4/$5.pass")"
}
C
  if eapol_test -c "$conf" -a "$server" -p 1812 -s "$secret" -M 02:00:00:00:00:01 -t 6 > "$out" 2>&1; then
    grep -A1 'Attribute 81 (Tunnel-Private-Group-Id)' "$out" | sed -n 's/.*Value: //p' | sed "s/^'//; s/'$//" | python3 -c '
import sys
v = sys.stdin.read().strip()
print(bytes.fromhex(v).lstrip(b"\x00\x01").decode() if len(v) >= 4 else v)'
  elif grep -q 'code=3 (Access-Reject)' "$out"; then echo reject
  else echo timeout; fi
  ;;
mab)
  printf 'User-Name=%s\nUser-Password=%s\nCalling-Station-Id=%s\nService-Type=Call-Check\nNAS-Port-Id=port-1\n' "$4" "$4" "$5" |
    radclient -x -r 1 -t 4 "$server:1812" auth "$secret" > "$out" 2>&1 || true
  if grep -q 'Received Access-Accept' "$out"; then sed -n 's/.*Tunnel-Private-Group-Id.* = "\(.*\)"/\1/p' "$out"
  elif grep -q 'Received Access-Reject' "$out"; then echo reject
  else echo timeout; fi
  ;;
acct)
  printf 'Acct-Status-Type=%s\nAcct-Session-Id=%s\nCalling-Station-Id=%s\nNAS-Port-Id=port-1\nFramed-IP-Address=10.0.0.7\nAcct-Session-Time=60\nAcct-Input-Octets=1000\nAcct-Output-Octets=5\nAcct-Output-Gigawords=1\n' "$4" "$5" "$6" |
    radclient -x -r 1 -t 4 "$server:1813" acct "$secret" > "$out" 2>&1 || true
  if grep -q 'Received Accounting-Response' "$out"; then echo ok; else echo timeout; fi
  ;;
raw)
  python3 - "$server" "$secret" "$4" <<'P'
import hashlib, os, socket, struct, sys
server, secret, mac = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
auth = os.urandom(16)
password = bytes(a ^ b for a, b in zip(mac.ljust(16, b"\0"), hashlib.md5(secret + auth).digest()))
attrs = b"".join(bytes([t, len(v) + 2]) + v for t, v in ((1, mac), (2, password), (31, mac)))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(4)
s.sendto(struct.pack("!BBH", 1, 7, 20 + len(attrs)) + auth + attrs, (server, 1812))
try:
    print({2: "accept", 3: "reject"}[s.recv(4096)[0]])
except TimeoutError:
    print("timeout")
P
  ;;
esac
