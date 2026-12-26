#!/bin/sh
# {{t "enroll.linux.run"}}
#   sudo sh enroll-linux.sh enp3s0
set -eu
IF="${1:?{{t "enroll.linux.interface"}}}"
cd "$(dirname "$0")"
printf '%s: ' '{{t "enroll.password"}}'
trap 'stty echo' EXIT
stty -echo; IFS= read -r PW; stty echo; echo
install -d -m 700 /etc/nac
install -m 600 '{{.Name}}.p12' /etc/nac/client.p12
install -m 644 ca.crt /etc/nac/ca.crt
nmcli -g NAME connection show | grep -qx nac && nmcli connection delete nac
nmcli connection add type ethernet ifname "$IF" con-name nac \
  connection.autoconnect-priority 10 \
  802-1x.eap tls 802-1x.identity '{{.Name}}' \
  802-1x.ca-cert /etc/nac/ca.crt 802-1x.domain-suffix-match '{{.Server}}' \
  802-1x.client-cert /etc/nac/client.p12 802-1x.private-key /etc/nac/client.p12 \
  802-1x.private-key-password "$PW"
echo '{{t "enroll.done"}} {{t "enroll.linux.now"}}: nmcli connection up nac'
