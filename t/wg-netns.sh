#!/bin/bash
# NetMgr::Wg system test, as root: a hub and a member in two network
# namespaces joined by a veth pair (the member reaches the hub over IPv4 only,
# as a NATed WSL VM would). Keys, interfaces, peers and routes come from
# NetMgr::Wg::apply; then IPv6 must flow over the tunnel.
#   sudo t/wg-netns.sh
set -u
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
command -v wg >/dev/null || { echo "needs wireguard-tools"; exit 2; }
LIB=$(cd "$(dirname "$0")/../lib" && pwd)
H=wgt-hub; M=wgt-mem; K=$(mktemp -d)
fail=0
ok()  { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }
cleanup() { ip netns del $H 2>/dev/null; ip netns del $M 2>/dev/null; rm -rf "$K"; }
trap cleanup EXIT
cleanup; K=$(mktemp -d)

ip netns add $H; ip netns add $M
ip link add wgt-a type veth peer name wgt-b
ip link set wgt-a netns $H; ip link set wgt-b netns $M
ip -n $H addr add 10.77.0.1/24 dev wgt-a; ip -n $H link set wgt-a up; ip -n $H link set lo up
ip -n $M addr add 10.77.0.2/24 dev wgt-b; ip -n $M link set wgt-b up; ip -n $M link set lo up

# perl snippet run inside a namespace: prints the public key, or applies.
wg_do() { # ns keydir perl-code
  ip netns exec "$1" perl -I"$LIB" -MNetMgr::Wg -e "\$NetMgr::Wg::KEYDIR='$2'; $3"
}
mkdir -p "$K/hub" "$K/mem"
HPUB=$(wg_do $H "$K/hub" 'my ($p,$e)=NetMgr::Wg::keypair("podnet"); print $p // die $e')
MPUB=$(wg_do $M "$K/mem" 'my ($p,$e)=NetMgr::Wg::keypair("podnet"); print $p // die $e')
NetMgr_ok() { perl -I"$LIB" -MNetMgr::Wg -e "exit !NetMgr::Wg::valid_pub('$1')"; }
NetMgr_ok "$HPUB" && NetMgr_ok "$MPUB" && ok "keys generated" || bad "keys: [$HPUB] [$MPUB]"
[ "$(stat -c %a "$K/hub/wg-podnet.key")" = 600 ] && ok "private key file is 0600" || bad "key mode"
H2=$(wg_do $H "$K/hub" 'my ($p)=NetMgr::Wg::keypair("podnet"); print $p')
[ "$H2" = "$HPUB" ] && ok "key reused on the next call" || bad "key changed"

P=fd62:7b17:c4a8::/64
HA=$(perl -I"$LIB" -MNetMgr::Wg -e "print NetMgr::Wg::hub_addr('$P')")
MA=$(perl -I"$LIB" -MNetMgr::Wg -e "print NetMgr::Wg::member_addr('$P','p620a')")

hub_apply() {
  wg_do $H "$K/hub" "print join(qq(\n), NetMgr::Wg::apply(if=>'wg-podnet', key_path=>'$K/hub/wg-podnet.key',
    addr=>'$HA/64', listen_port=>51820,
    peers=>[{pub=>'$MPUB', allowed=>['$MA/128']}])), qq(\n)"
}
mem_apply() {
  wg_do $M "$K/mem" "print join(qq(\n), NetMgr::Wg::apply(if=>'wg-podnet', key_path=>'$K/mem/wg-podnet.key',
    addr=>'$MA/128', peers=>[{pub=>'$HPUB', allowed=>['$P'], endpoint=>'10.77.0.1:51820', keepalive=>25}],
    routes=>['$P'])), qq(\n)"
}
echo "-- hub apply";    hub_apply | sed 's/^/   /'
echo "-- member apply"; mem_apply | sed 's/^/   /'

if ip netns exec $M ping -6 -c 2 -W 2 "$HA" >/dev/null; then ok "member reaches hub $HA over the tunnel"; else bad "ping hub"; fi
if ip netns exec $H ping -6 -c 2 -W 2 "$MA" >/dev/null; then ok "hub reaches member $MA"; else bad "ping member"; fi

# TCP over the VLAN (a stand-in for IMAP on the member)
ip netns exec $M python3 -c "
import socket; s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('$MA',1143)); s.listen(1); c,_=s.accept(); c.sendall(b'* OK hello\r\n'); c.close()" &
sleep 0.5
got=$(ip netns exec $H python3 -c "
import socket; s=socket.create_connection(('$MA',1143),timeout=3); print(s.recv(64).decode().strip())")
[ "$got" = "* OK hello" ] && ok "TCP service on the member reachable from the hub" || bad "tcp: [$got]"

again=$(hub_apply 2>&1 && mem_apply 2>&1) && rc=0 || rc=$?
[ $rc = 0 ] && [ -z "$(echo "$again" | tr -d '\n ')" ] && ok "second apply changes nothing" || bad "not idempotent (rc=$rc): $again"

# a member that leaves: the hub drops its peer
out=$(wg_do $H "$K/hub" "print join(',', NetMgr::Wg::apply(if=>'wg-podnet', key_path=>'$K/hub/wg-podnet.key',
    addr=>'$HA/64', listen_port=>51820, peers=>[]))")
echo "$out" | grep -q "removed peer" && [ -z "$(ip netns exec $H wg show wg-podnet peers)" ] \
  && ok "peer removed when no longer listed" || bad "remove: $out"
if [ $fail = 0 ]; then   # only meaningful if it was reachable before
  ip netns exec $M ping -6 -c 1 -W 1 "$HA" >/dev/null 2>&1 && bad "still reachable after removal" || ok "removed member is cut off"
fi

[ $fail = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $fail
