#!/usr/bin/perl
# Tests NetMgr::LocalNet — this host's networks, routes and ping, portably.
#
# The parsers are pure, so these run from captured output: `ip` and `ifconfig`
# from a Linux VM (spectre-vbox, behind VirtualBox NAT, plus four OpenVPN
# tunnels), the old net-tools and macOS ifconfig formats, and Windows ipconfig
# the way Cygwin hands it over (CRLF, "(Preferred)", a disconnected adapter, a
# gateway on a continuation line). The Windows case is the one this module
# exists for: on lenny there is no `ip`, so every net-lookup ranked as if the
# laptop had no network at all.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use NetMgr::LocalNet qw(parse_ip_addr parse_ip_route_default parse_ifconfig
                        parse_netstat_default parse_ipconfig in_local_net
                        route_src route_known ping_cmd parse_ping_ms);

sub cidrs { join ' ', map { $_->{cidr} } @_ }
sub by_if { my %h = map { ($_->{ifname} // '?') => $_ } @_; \%h }

# ---- ip -o -4 addr (spectre-vbox) ------------------------------------------
my $IP_ADDR = <<'EOF';
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
2: enp0s3    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic noprefixroute enp0s3\       valid_lft 33412sec preferred_lft 33412sec
11: as0t0    inet 172.27.224.1/22 brd 172.27.227.255 scope global as0t0\       valid_lft forever preferred_lft forever
12: as0t1    inet 172.27.228.1/22 brd 172.27.231.255 scope global as0t1\       valid_lft forever preferred_lft forever
7: tun0    inet 10.8.0.6 peer 10.8.0.5/32 scope global tun0\       valid_lft forever preferred_lft forever
5: eth0@if6    inet 192.168.15.104/24 brd 192.168.15.255 scope global eth0\       valid_lft forever preferred_lft forever
EOF
my $IP_ROUTE = "default via 10.0.2.2 dev enp0s3 proto dhcp metric 100 \n";
{
    my @n = parse_ip_addr($IP_ADDR, $IP_ROUTE);
    is(cidrs(@n), '10.0.2.0/24 192.168.15.0/24 172.27.224.0/22 172.27.228.0/22 10.8.0.6/32',
       'ip: loopback dropped, gateway net first, tunnels last, peer form is a /32');
    my $i = by_if(@n);
    is($i->{enp0s3}{addr}, '10.0.2.15', 'ip: our own address kept');
    is($i->{enp0s3}{has_gw}, 1,         'ip: the default-route interface has_gw');
    is($i->{as0t0}{has_gw}, 0,          'ip: others do not');
    is($i->{as0t0}{virtual}, 1,         'ip: OpenVPN tunnel is virtual');
    is($i->{tun0}{virtual}, 1,          'ip: tun0 is virtual');
    is($i->{eth0}{virtual}, 0,          'ip: eth0@if6 (container veth peer) keeps its name, not virtual');
    is($i->{eth0}{prefix}, 24,          'ip: prefix length recorded');
    my @nogw = parse_ip_addr($IP_ADDR);
    ok(!exists $nogw[0]{has_gw},        'ip: without route text has_gw is unknown, not 0');
    is_deeply(parse_ip_route_default("default dev wg0 scope link\ndefault via 1.2.3.4 dev eth1\n"),
              { wg0 => 1, eth1 => 1 },  'ip route: both default forms');
}

# ---- ifconfig: new net-tools (spectre-vbox), old net-tools, macOS ---------
my $IFCONFIG_NEW = <<'EOF';
as0t0: flags=4305<UP,POINTOPOINT,RUNNING,NOARP,MULTICAST>  mtu 1420
        inet 172.27.224.1  netmask 255.255.252.0  destination 172.27.224.1
        inet6 fe80::ae4:5b25:c659:1e08  prefixlen 64  scopeid 0x20<link>
        unspec 00-00-00-00-00-00-00-00-00-00-00-00-00-00-00-00  txqueuelen 200  (UNSPEC)

enp0s3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255
        inet6 fe80::7de:6836:1fac:8e3e  prefixlen 64  scopeid 0x20<link>
        inet6 fd17:625c:f037:2:77f6:3824:933e:e6d8  prefixlen 64  scopeid 0x0<global>

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
EOF
my $NETSTAT_LINUX = <<'EOF';
Kernel IP routing table
Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface
0.0.0.0         10.0.2.2        0.0.0.0         UG        0 0          0 enp0s3
10.0.2.0        0.0.0.0         255.255.255.0   U         0 0          0 enp0s3
172.27.224.0    0.0.0.0         255.255.252.0   U         0 0          0 as0t0
EOF
{
    my @n = parse_ifconfig($IFCONFIG_NEW, $NETSTAT_LINUX);
    is(cidrs(@n), '10.0.2.0/24 172.27.224.0/22', 'ifconfig (new): gateway first, lo dropped');
    my $i = by_if(@n);
    is($i->{enp0s3}{has_gw}, 1,  'ifconfig (new): has_gw from netstat -rn');
    is($i->{as0t0}{virtual}, 1,  'ifconfig (new): POINTOPOINT is virtual');
}
{
    my $old = <<'EOF';
eth0      Link encap:Ethernet  HWaddr 08:00:27:aa:bb:cc
          inet addr:192.168.223.117  Bcast:192.168.223.255  Mask:255.255.255.0
          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1

lo        Link encap:Local Loopback
          inet addr:127.0.0.1  Mask:255.0.0.0
EOF
    is(cidrs(parse_ifconfig($old)), '192.168.223.0/24', 'ifconfig (old net-tools): inet addr: / Mask:');
}
{
    my $mac = <<'EOF';
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	inet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether b0:3c:dc:3e:f0:99
	inet6 fe80::1c2d:3e4f:5a6b:7c8d%en0 prefixlen 64 secured scopeid 0x4
	inet 192.168.15.237 netmask 0xffffff00 broadcast 192.168.15.255
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet 192.168.64.1 netmask 0xffffff00 broadcast 192.168.64.255
EOF
    my $ns = <<'EOF';
Routing tables

Internet:
Destination        Gateway            Flags        Netif Expire
default            192.168.15.19      UGScg          en0
127                127.0.0.1          UCS            lo0
EOF
    my @n = parse_ifconfig($mac, $ns);
    is(cidrs(@n), '192.168.15.0/24 192.168.64.0/24', 'ifconfig (macOS): hex netmask');
    is($n[0]{has_gw}, 1, 'ifconfig (macOS): default route from netstat -rn');
    is_deeply(parse_netstat_default($ns), { en0 => 1 }, 'netstat -rn (BSD): default iface');
}

# ---- ipconfig, as Cygwin sees it on lenny -----------------------------------
# The investigators' sample (plain `ipconfig`): Wi-Fi with a gateway, and
# VirtualBox's host-only adapter (the VM's 10.0.2.2 lives behind it).
my $IPCONFIG_PLAIN = <<'EOF';
Windows IP Configuration

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : grfx.com
   Link-local IPv6 Address . . . . . : fe80::1c2d:3e4f:5a6b:7c8d%12
   IPv4 Address. . . . . . . . . . . : 192.168.15.237
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.15.19

Ethernet adapter VirtualBox Host-Only Network:

   IPv4 Address. . . . . . . . . . . : 192.168.56.1
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
EOF
{
    my @n = parse_ipconfig($IPCONFIG_PLAIN);
    is(cidrs(@n), '192.168.15.0/24 192.168.56.0/24', 'ipconfig: Wi-Fi and host-only');
    is($n[0]{ifname}, 'Wi-Fi',   'ipconfig: adapter name without "... adapter"');
    is($n[0]{addr}, '192.168.15.237', 'ipconfig: our address');
    is($n[0]{has_gw}, 1,         'ipconfig: Wi-Fi has the default gateway');
    is($n[1]{virtual}, 1,        'ipconfig: VirtualBox Host-Only is virtual');
    is($n[1]{has_gw}, 0,         'ipconfig: host-only has no gateway');
}
# `ipconfig /all` with CRLF line ends. The host-only adapter comes FIRST in
# Windows' own order and must still sort last; the USB dongle is unplugged; the
# Wi-Fi's IPv4 gateway sits on a continuation line under the IPv6 one, and its
# DNS / DHCP server addresses must not be taken for ours.
my $IPCONFIG_ALL = join "\r\n", split /\n/, <<'EOF';

Windows IP Configuration

   Host Name . . . . . . . . . . . . : lenny
   Primary Dns Suffix  . . . . . . . :
   Node Type . . . . . . . . . . . . : Hybrid
   DNS Suffix Search List. . . . . . : grfx.com

Ethernet adapter VirtualBox Host-Only Network:

   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : VirtualBox Host-Only Ethernet Adapter
   Physical Address. . . . . . . . . : 0A-00-27-00-00-0B
   DHCP Enabled. . . . . . . . . . . : No
   Link-local IPv6 Address . . . . . : fe80::d1c2:3b4a:5e6f:7081%11(Preferred)
   IPv4 Address. . . . . . . . . . . : 192.168.56.1(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . :
   NetBIOS over Tcpip. . . . . . . . : Enabled

Ethernet adapter Ethernet 3:

   Media State . . . . . . . . . . . : Media disconnected
   Connection-specific DNS Suffix  . :
   Description . . . . . . . . . . . : Realtek USB GbE Family Controller
   Physical Address. . . . . . . . . : 00-E0-4C-68-00-B4

Ethernet adapter Ethernet 4:

   Description . . . . . . . . . . . : Realtek PCIe GbE Family Controller
   Autoconfiguration IPv4 Address. . : 169.254.12.34(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.0.0
   Default Gateway . . . . . . . . . :

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : grfx.com
   Description . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz
   Physical Address. . . . . . . . . : B0-3C-DC-3E-F0-99
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv6 Address. . . . . . . . . . . : 2607:fb91:1bc6:10dd::1(Preferred)
   Link-local IPv6 Address . . . . . : fe80::1c2d:3e4f:5a6b:7c8d%12(Preferred)
   IPv4 Address. . . . . . . . . . . : 192.168.15.237(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Lease Obtained. . . . . . . . . . : Wednesday, December 23, 2026 9:01:12 AM
   Lease Expires . . . . . . . . . . : Wednesday, December 23, 2026 9:21:12 AM
   Default Gateway . . . . . . . . . : fe80::3e37:86ff:feaf:8616%12
                                       192.168.15.19
   DHCP Server . . . . . . . . . . . : 192.168.15.163
   DNS Servers . . . . . . . . . . . : 192.168.15.252
                                       192.168.15.19
   NetBIOS over Tcpip. . . . . . . . : Enabled

Tunnel adapter Teredo Tunneling Pseudo-Interface:

   Media State . . . . . . . . . . . : Media disconnected
EOF
{
    my @n = parse_ipconfig($IPCONFIG_ALL);
    is(cidrs(@n), '192.168.15.0/24 192.168.56.0/24',
       'ipconfig /all: gateway adapter first, host-only last, disconnected and APIPA skipped');
    is($n[0]{addr}, '192.168.15.237', 'ipconfig /all: "(Preferred)" stripped');
    is($n[0]{has_gw}, 1,  'ipconfig /all: IPv4 gateway found on the continuation line');
    is(scalar(grep { $_->{addr} =~ /^192\.168\.15\.(?:252|19|163)$/ } @n), 0,
       'ipconfig /all: DNS / DHCP server addresses are not ours');
    ok(!grep({ $_->{cidr} =~ /^169\.254/ } @n), 'ipconfig /all: APIPA address dropped');
}
{
    my $de = join "\r\n", split /\n/, <<'EOF';
Windows-IP-Konfiguration

Drahtlos-LAN-Adapter WLAN:

   Verbindungsspezifisches DNS-Suffix: grfx.com
   IPv4-Adresse  . . . . . . . . . . : 192.168.15.237
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
   Standardgateway . . . . . . . . . : 192.168.15.19
EOF
    my @n = parse_ipconfig($de);
    is(cidrs(@n), '192.168.15.0/24', 'ipconfig (German labels)');
    is($n[0]{has_gw}, 1, 'ipconfig (German): Standardgateway');
}

# ---- localised ipconfig, as raw console code-page bytes ----------------------
# Cygwin hands ipconfig's output over undecoded, in the console's OEM code page.
# The "(Preferred)" suffix is localised too — "(préféré)", "(優先)",
# "(Основной)" — and its non-ASCII bytes are not \w, so stripping it as a word
# left it in place and the address was lost; on CJK and Cyrillic Windows the mask
# and gateway labels match nothing either. Built here with Encode, the way each
# Windows locale delivers them.
{
    use utf8;
    require Encode;
    my $fr = join "\r\n",
        'Configuration IP de Windows', '',
        'Carte réseau sans fil Wi-Fi :', '',
        '   Suffixe DNS propre à la connexion. . . : grfx.com',
        '   Description. . . . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz',
        '   Adresse IPv6 de liaison locale. . . . .: fe80::1c2d:3e4f:5a6b:7c8d%12(préféré)',
        '   Adresse IPv4. . . . . . . . . . . . . .: 192.168.15.237(préféré)',
        '   Masque de sous-réseau. . . . . . . . . : 255.255.255.0',
        '   Bail obtenu. . . . . . . . . . . . . . : mercredi 23 décembre 2026 09:01:12',
        '   Passerelle par défaut. . . . . . . . . : 192.168.15.19',
        '   Serveur DHCP . . . . . . . . . . . . . : 192.168.15.163', '';
    # Japanese /all: the IPv4 gateway on a continuation line under the IPv6
    # one, lease dates between the mask and the gateway, DNS servers after.
    my $ja = join "\r\n",
        'Windows IP 構成', '',
        'イーサネット アダプター VirtualBox Host-Only Network:', '',
        '   説明. . . . . . . . . . . . . . . . . : VirtualBox Host-Only Ethernet Adapter',
        '   IPv4 アドレス . . . . . . . . . . . .: 192.168.56.1(優先)',
        '   サブネット マスク . . . . . . . . . .: 255.255.255.0',
        '   デフォルト ゲートウェイ . . . . . . .: ',
        '',
        'Wireless LAN adapter Wi-Fi:', '',
        '   説明. . . . . . . . . . . . . . . . . : Intel(R) Wi-Fi 6 AX201 160MHz',
        '   リンクローカル IPv6 アドレス. . . . .: fe80::1c2d:3e4f:5a6b:7c8d%12(優先)',
        '   IPv4 アドレス . . . . . . . . . . . .: 192.168.15.237(優先)',
        '   サブネット マスク . . . . . . . . . .: 255.255.255.0',
        '   リース取得. . . . . . . . . . . . . .: 2026年12月23日 9:01:12',
        '   リースの有効期限. . . . . . . . . . .: 2026年12月23日 9:21:12',
        '   デフォルト ゲートウェイ . . . . . . .: fe80::3e37:86ff:feaf:8616%12',
        '                                          192.168.15.19',
        '   DHCP サーバー . . . . . . . . . . . .: 192.168.15.163',
        '   DNS サーバー. . . . . . . . . . . . .: 192.168.15.252', '';
    my $ru = join "\r\n",
        'Настройка протокола IP для Windows', '',
        'Адаптер беспроводной локальной сети Беспроводная сеть:', '',
        '   IPv4-адрес. . . . . . . . . . . . : 192.168.15.237(Основной)',
        '   Маска подсети . . . . . . . . . . : 255.255.255.0',
        '   Основной шлюз. . . . . . . . . : 192.168.15.19', '';
    for my $case ([ 'French', 'cp850', $fr ], [ 'French', 'cp1252', $fr ], [ 'French', 'UTF-8', $fr ],
                  [ 'Russian', 'cp866', $ru ], [ 'Russian', 'UTF-8', $ru ]) {
        my ($lang, $enc, $txt) = @$case;
        my @n = parse_ipconfig(Encode::encode($enc, $txt));
        is(join(' ', map { "$_->{cidr}/gw=$_->{has_gw}/$_->{addr}" } @n),
           '192.168.15.0/24/gw=1/192.168.15.237', "ipconfig ($lang, $enc): address, mask and gateway");
    }
    for my $enc (qw(cp932 UTF-8)) {
        my @n = parse_ipconfig(Encode::encode($enc, $ja));
        is(cidrs(@n), '192.168.15.0/24 192.168.56.0/24', "ipconfig (Japanese, $enc): both networks, /24 masks");
        is($n[0]{has_gw}, 1, "ipconfig (Japanese, $enc): Wi-Fi gateway found by position, on its continuation line");
        is($n[1]{has_gw}, 0, "ipconfig (Japanese, $enc): host-only adapter's empty gateway is no gateway");
        is($n[1]{virtual}, 1, "ipconfig (Japanese, $enc): host-only adapter still virtual (by its name)");
        ok(!grep({ $_->{addr} =~ /^192\.168\.15\.(?:163|252|19)$/ } @n),
           "ipconfig (Japanese, $enc): DHCP / DNS / gateway addresses are not ours");
    }
}

# ---- membership --------------------------------------------------------------
{
    my @n = parse_ipconfig($IPCONFIG_PLAIN);
    is(in_local_net('192.168.15.135', \@n)->{ifname}, 'Wi-Fi', 'in_local_net: on the Wi-Fi net');
    ok(!in_local_net('192.168.223.117', \@n), 'in_local_net: other subnet is not local');
    ok(!in_local_net('fe80::1', \@n),          'in_local_net: v6 is never in a v4 net');
    ok(!in_local_net('192.168.15.1', []),      'in_local_net: no nets, no match');
}

# ---- route_src: UDP connect, nothing sent -------------------------------------
SKIP: {
    skip 'no UDP route probing on this host', 3 unless route_known();
    is(route_src('127.0.0.1'), '127.0.0.1', 'route_src: loopback routes from loopback');
    ok(!defined route_src('not-an-ip'),    'route_src: a name is never resolved');
    ok(!defined route_src(''),             'route_src: empty');
}

# ---- ping ------------------------------------------------------------------------
is_deeply([ ping_cmd('192.168.15.104', 'linux') ],
          [ qw(ping -c 1 -W 1 -n 192.168.15.104) ], 'ping_cmd: Linux');
is_deeply([ (ping_cmd('192.168.15.104', 'cygwin'))[1 .. 5] ],
          [ qw(-n 1 -w 1000 192.168.15.104) ],     'ping_cmd: Cygwin uses Windows syntax');
is_deeply([ (ping_cmd('192.168.15.104', 'MSWin32'))[1 .. 5] ],
          [ qw(-n 1 -w 1000 192.168.15.104) ],     'ping_cmd: native Windows');
is_deeply([ ping_cmd('192.168.15.104', 'darwin') ],
          [ qw(ping -c 1 -t 1 -n 192.168.15.104) ], 'ping_cmd: macOS waits with -t');

is(parse_ping_ms("PING 192.168.15.237 (192.168.15.237) 56(84) bytes of data.\n"
               . "64 bytes from 192.168.15.237: icmp_seq=1 ttl=128 time=2.98 ms\n"),
   2.98, 'parse_ping_ms: Linux reply');
is(parse_ping_ms("64 bytes from 192.168.223.103: icmp_seq=0 ttl=255 time=0.000 ms (DUP!)\n"),
   undef, 'parse_ping_ms: VirtualBox NAT 0.000 ms fake is no reply');
is(parse_ping_ms("\r\nPinging 192.168.15.104 with 32 bytes of data:\r\n"
               . "Reply from 192.168.15.104: bytes=32 time=3ms TTL=64\r\n"),
   3, 'parse_ping_ms: Windows reply (CRLF)');
is(parse_ping_ms("Reply from 192.168.15.104: bytes=32 time<1ms TTL=64\r\n"),
   0.5, 'parse_ping_ms: Windows sub-millisecond is a reply');
is(parse_ping_ms("Reply from 192.168.15.237: Destination host unreachable.\r\n"),
   undef, 'parse_ping_ms: Windows "unreachable" reply has no time');
is(parse_ping_ms("Request timed out.\r\n"), undef, 'parse_ping_ms: timeout');
is(parse_ping_ms("Antwort von 192.168.15.104: Bytes=32 Zeit=4ms TTL=64\r\n"),
   4, 'parse_ping_ms: German Windows');

done_testing();
