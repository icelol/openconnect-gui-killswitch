#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# With the VPN up on a Mac: does what is bound to the network of the computer
# itself still get out? That is the way of the VPN to its own server, of the look
# at the server's other door after a loss, and of the check for the office. A
# route of the tunnel that begins at the address zero takes the place of the
# default route of macOS for all of them, and they get "No route to host".
#
# Only asks, and opens one TCP connection; changes nothing and needs no rights.
#   mac-way-check.sh <address of the VPN server> [port, 443] [interface of the computer]
address=$1
port=${2:-443}
[ -n "$address" ] && [ "$(uname)" = Darwin ] || { sed -n '3,10p' "$0"; exit 2; }
table=$(netstat -rn -f inet)
# The default route for everybody comes before those of single interfaces.
own=${3:-$(printf '%s\n' "$table" | awk '$1 == "default" && $4 !~ /^(utun|ipsec|ppp)/ { print $4; exit }')}
[ -n "$own" ] || { echo "this computer has no default route of its own"; echo FAIL; exit 1; }
tunnels=$(printf '%s\n' "$table" | awk '$4 ~ /^utun/ { print $4 }' | sort -u | tr '\n' ' ')
zero=$(printf '%s\n' "$table" | awk '$4 ~ /^utun/ && ($1 == "default" || $1 ~ /^0(\.0)*\/[0-9]+$/) { printf "%s (%s) ", $1, $4 }')
# What the system itself has for a socket that is bound to that interface.
route=$(route -n get -ifscope "$own" "$address" 2>/dev/null | awk '$1 == "interface:" { print $2 }')
if refused=$(nc -v -z -G 5 -b "$own" "$address" "$port" 2>&1 >/dev/null); then gets=yes; else gets="no, $(printf '%s' "$refused" | tail -1)"; fi
echo "the network of the computer: $own; tunnels with routes: ${tunnels:-none}"
echo "routes of a tunnel that begin at the address zero: ${zero:-none}"
echo "the route of the system for a socket bound to $own: ${route:-none}"
echo "a socket bound to $own gets to port $port: $gets"
if [ -z "$zero" ] && [ "$route" = "$own" ] && [ "$gets" = yes ]; then echo ok; exit 0; fi
echo FAIL
exit 1
