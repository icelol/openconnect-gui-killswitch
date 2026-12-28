#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# A test gateway on a disposable Linux: strongSwan and ocserv at one address with
# one certificate and one list of users, and behind them a few networks that
# exist only here. Documentation addresses throughout.
#   gateway.sh install | start <folder with user and password> | <swanctl arguments>
set -eu
outer=192.0.2.10
state=/run/ikev2-test
case "$1" in
install)
    export DEBIAN_FRONTEND=noninteractive
    network='-o Acquire::Retries=3 -o Acquire::http::Timeout=20'
    timeout 90 apt-get -qq $network update
    timeout 200 apt-get -qq $network install -y --no-install-recommends charon-systemd strongswan-swanctl strongswan-pki \
        libcharon-extra-plugins libcharon-extauth-plugins libstrongswan-standard-plugins libstrongswan-extra-plugins \
        ocserv iproute2 iptables python3 openssl >/dev/null
    ;;
start)
    folder=$2
    mkdir -p "$state" /etc/swanctl/conf.d /etc/swanctl/x509 /etc/swanctl/private /etc/swanctl/x509ca
    # The gateway's own address lies inside a network it hands out, as it does in
    # many offices. The path to it must not go into the tunnel.
    for address in $outer 192.0.2.53 192.0.2.77 198.51.100.1 198.51.100.200 203.0.113.1; do
        ip address replace "$address/32" dev lo
    done
    cd "$state"
    for key in ca server; do pki --gen --type rsa --size 2048 --outform pem > $key.key; done
    pki --self --ca --in ca.key --type rsa --dn "CN=IKEv2 test authority" --lifetime 3 --outform pem > ca.pem
    pki --pub --in server.key --type rsa | pki --issue --cacert ca.pem --cakey ca.key --lifetime 2 --outform pem \
        --dn "CN=vpn.example.com" --san vpn.example.com --san full.example.com --san $outer \
        --flag serverAuth --flag ikeIntermediate > server.pem
    cp server.pem /etc/swanctl/x509/; cp server.key /etc/swanctl/private/; cp ca.pem /etc/swanctl/x509ca/
    cp ca.pem "$folder/ca.pem"
    user=$(cat "$folder/user"); password=$(cat "$folder/password")
    connection() { # name, server name, networks
        cat <<CONF
  $1 {
    version = 2
    local_addrs = $outer
    pools = clients
    proposals = aes256gcm16-prfsha384-ecp384,aes256-sha256-ecp256,aes256-sha256-modp2048
    fragmentation = yes
    mobike = yes
    unique = replace
    local { auth = pubkey
      certs = server.pem
      id = $2 }
    remote { auth = eap-mschapv2
      eap_id = %any }
    children {
      net { local_ts = $3
        esp_proposals = aes256gcm16-ecp384,aes256gcm16,aes256-sha256 }
      extra { local_ts = 203.0.113.0/24
        esp_proposals = aes256gcm16-ecp384,aes256gcm16,aes256-sha256 }
    }
  }
CONF
    }
    {
        echo "connections {"
        connection split vpn.example.com "192.0.2.0/24,198.51.100.1-198.51.100.9"
        connection full full.example.com "0.0.0.0/0"
        echo "}"
        echo "pools { clients { addrs = 10.77.0.0/24"
        echo "  dns = 192.0.2.53"
        echo "  25 = corp.example.com } }"
        echo "secrets { eap-user { id = $user"
        echo "  secret = \"$password\" } }"
    } > /etc/swanctl/conf.d/test.conf
    chmod 600 /etc/swanctl/conf.d/test.conf
    cat > /etc/strongswan.d/test.conf <<CONF
charon-systemd { filelog { log { path = $state/charon.log
  default = 1
  ike = 2
  cfg = 2
  flush_line = yes } } }
CONF
    systemctl stop strongswan ocserv 2>/dev/null || true
    # OpenConnect, for the same people.
    printf '%s\n%s\n' "$password" "$password" | ocpasswd -c "$state/ocpasswd" "$user" >/dev/null
    cat > "$state/ocserv.conf" <<CONF
auth = "plain[passwd=$state/ocpasswd]"
listen-host = $outer
tcp-port = 443
udp-port = 443
run-as-user = nobody
run-as-group = daemon
socket-file = /run/ocserv-test.socket
server-cert = $state/server.pem
server-key = $state/server.key
max-clients = 8
max-same-clients = 8
keepalive = 60
dpd = 20
try-mtu-discovery = false
tls-priorities = "NORMAL:%SERVER_PRECEDENCE"
auth-timeout = 60
device = vpns
default-domain = corp.example.com
ipv4-network = 10.78.0.0
ipv4-netmask = 255.255.255.0
dns = 192.0.2.53
route = 192.0.2.0/255.255.255.0
route = 198.51.100.0/255.255.255.0
route = 203.0.113.0/255.255.255.0
cisco-client-compat = true
CONF
    sysctl -qw net.ipv4.ip_forward=1
    nohup /usr/sbin/charon-systemd > "$state/stdout.log" 2>&1 &
    nohup ocserv -f -d 2 -c "$state/ocserv.conf" > "$state/ocserv.log" 2>&1 &
    nohup python3 "$(dirname "$0")/gateway_services.py" > "$state/services.log" 2>&1 &
    for i in 1 2 3 4 5 6 7 8 9 10; do swanctl --stats >/dev/null 2>&1 && break; sleep 1; done
    swanctl --load-all | tail -6
    hostname -I | awk '{ print $1 }' > "$folder/address"
    # Keeps this Linux running: it ends with its last process started from Windows.
    exec sleep 3000
    ;;
block) iptables -I INPUT -p udp -m multiport --dports 500,4500 -j DROP ;;
unblock) iptables -D INPUT -p udp -m multiport --dports 500,4500 -j DROP ;;
# IKE has four zero bytes in front on this port, the data has not: a network
# that lets only the first of them through.
drop-data) iptables -I INPUT -p udp --dport 4500 -m u32 ! --u32 "0>>22&0x3C@8=0" -j DROP ;;
let-data) iptables -D INPUT -p udp --dport 4500 -m u32 ! --u32 "0>>22&0x3C@8=0" -j DROP ;;
log) tail -"${2:-60}" "$state/charon.log"; tail -"${2:-60}" "$state/ocserv.log"; cat "$state/services.log" "$state/stdout.log" | tail -20 ;;
*) swanctl "$@" ;;
esac
