package NetMgr::LocalNet;
# This host's own view of the network, portably: which IPv4 networks it sits on,
# whether the kernel has a route to an address, and how to send one ping.
#
# Every tool that ranks addresses "from this caller's point of view" needs the
# first two, and until now each one asked `ip` — which Cygwin does not have. On
# lenny (the Windows laptop) that silently turned off the local-subnet bonus and
# made every address look unroutable, and the Linux-only `ping -c 1 -W 1` never
# answered at all, so net-lookup --verify could not keep a single address there.
#
# local_nets() tries `ip -o -4 addr`, then `ifconfig`, then Windows `ipconfig`.
# The parse_* functions are pure (text in, list out), and so are ping_cmd() and
# parse_ping_ms(), so t/localnet.t covers them from fixtures; only local_nets(),
# route_src() and _capture() touch the system. route_src() needs no tool at all: connecting a UDP socket makes
# the kernel pick a route and a source address without sending a packet.

use strict;
use warnings;
use Exporter 'import';
use File::Spec;
use Socket qw(inet_pton AF_INET AF_INET6);

our @EXPORT_OK = qw(local_nets in_local_net route_src route_known
                    parse_ip_addr parse_ip_route_default parse_ifconfig
                    parse_netstat_default parse_ipconfig
                    ping_cmd parse_ping_ms);

# Interface or adapter names that are not a real attachment to a LAN: host-only
# and NAT switches of hypervisors, container bridges, VPN and overlay tunnels.
# They still count as local networks (an address on one IS directly reachable),
# but they sort last, so a consumer that wants "the network this host is really
# on" takes the first entry.
my $VIRTUAL_RX = qr/virtualbox|host-only|vmware|hyper-v|vethernet|\bvirtual\b
                   |\btap\b|tap-|wireguard|loopback|zerotier|tailscale|npcap
                   |bluetooth|\bwsl\b
                   |^(?:docker|br-|virbr|veth|vboxnet|vmnet|tun|tap|wg|zt
                       |tailscale|lxc|lxd|cni|flannel|cali|as0t)/xi;

# ---- pure parsers ---------------------------------------------------------

# Dotted netmask or hex (0xffffff00, BSD ifconfig) -> prefix length, or undef
# when the bits are not contiguous.
sub _mask_len {
    my ($m) = @_;
    return undef unless defined $m;
    my $n;
    if    ($m =~ /^0x([0-9a-f]{8})$/i)            { $n = hex $1 }
    elsif ($m =~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/)  { $n = ($1 << 24) | ($2 << 16) | ($3 << 8) | $4 }
    else                                          { return undef }
    my $len = 0;
    $len++ while $len < 32 && ($n & (1 << (31 - $len)));
    return undef if ($n & ~((0xffffffff << (32 - $len)) & 0xffffffff) & 0xffffffff);
    return $len;
}

sub _ip2int {
    my ($ip) = @_;
    return undef unless defined $ip && $ip =~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/;
    return undef if grep { $_ > 255 } $1, $2, $3, $4;
    return ($1 << 24) | ($2 << 16) | ($3 << 8) | $4;
}

sub _int2ip { my $n = shift; join '.', map { ($n >> $_) & 255 } 24, 16, 8, 0 }

# One network record, or undef for addresses that are not a LAN at all
# (loopback, link-local autoconfiguration). cidr is the network, addr ours.
sub _net {
    my ($addr, $len, %o) = @_;
    my $ai = _ip2int($addr);
    return undef unless defined $ai && defined $len && $len >= 0 && $len <= 32;
    return undef if ($ai >> 24) == 127;                    # loopback
    return undef if ($ai >> 16) == ((169 << 8) | 254);     # 169.254/16 APIPA
    my $mask = $len == 0 ? 0 : ((0xffffffff << (32 - $len)) & 0xffffffff);
    my %n = (cidr => _int2ip($ai & $mask) . "/$len", addr => $addr, prefix => $len);
    $n{ifname}  = $o{ifname} if defined $o{ifname} && length $o{ifname};
    $n{has_gw}  = $o{has_gw} ? 1 : 0 if exists $o{has_gw};
    $n{virtual} = ($o{virtual} || (defined $o{ifname} && $o{ifname} =~ $VIRTUAL_RX)) ? 1 : 0;
    return \%n;
}

# Gateway networks first, virtual ones last, otherwise the order the tool
# printed (which is the order the OS enumerates its adapters in).
sub _order {
    my @n = @_;
    my $i = 0;
    my @k = map { [ $_, ($_->{virtual} ? 2 : $_->{has_gw} ? 0 : 1), $i++ ] } @n;
    return map { $_->[0] } sort { $a->[1] <=> $b->[1] || $a->[2] <=> $b->[2] } @k;
}

# `ip -o -4 route show default` -> { ifname => 1 } of interfaces holding a
# default route ("default via 10.0.2.2 dev enp0s3 ..." or "default dev wg0 ...").
sub parse_ip_route_default {
    my ($text) = @_;
    my %dev;
    for my $line (split /\r?\n/, $text // '') {
        next unless $line =~ /^\s*default\b/;
        $dev{$1} = 1 if $line =~ /\bdev\s+(\S+)/;
    }
    return \%dev;
}

# `ip -o -4 addr show` -> networks. One line per address:
#   2: enp0s3    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic enp0s3\ ...
#   7: tun0    inet 10.8.0.6 peer 10.8.0.5/32 scope global tun0
# $route_text (optional) is `ip -o -4 route show default`, for has_gw.
sub parse_ip_addr {
    my ($text, $route_text) = @_;
    my $gw = defined $route_text ? parse_ip_route_default($route_text) : undef;
    my @n;
    for my $line (split /\r?\n/, $text // '') {
        next unless $line =~ /^\s*\d+:\s+(\S+?)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?/;
        my ($if, $addr, $len) = ($1, $2, $3);
        $len //= 32;
        my $net = _net($addr, $len, ifname => $if,
                       ($gw ? (has_gw => $gw->{$if}) : ())) or next;
        push @n, $net;
    }
    return _order(@n);
}

# `netstat -rn` -> { ifname => 1 } holding the default route. Linux prints
# "0.0.0.0  10.0.2.2  0.0.0.0  UG  0 0 0 enp0s3", the BSDs and macOS
# "default  192.168.1.1  UGScg  en0"; the interface is the last column in both.
sub parse_netstat_default {
    my ($text) = @_;
    my %dev;
    for my $line (split /\r?\n/, $text // '') {
        next unless $line =~ /^\s*(?:default|0\.0\.0\.0)\s/;
        my @f = split ' ', $line;
        $dev{ $f[-1] } = 1 if @f >= 3;
    }
    return \%dev;
}

# `ifconfig` (Linux net-tools old and new, the BSDs, macOS) -> networks.
#   enp0s3: flags=4163<UP,...>  mtu 1500          (new net-tools / BSD header)
#           inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255
#   eth0      Link encap:Ethernet  HWaddr ...     (old net-tools header)
#             inet addr:10.0.2.15  Bcast:10.0.2.255  Mask:255.255.255.0
#   en0: flags=8863<UP,...> mtu 1500
#           inet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255
# $netstat_text (optional) is `netstat -rn`, for has_gw.
sub parse_ifconfig {
    my ($text, $netstat_text) = @_;
    my $gw = defined $netstat_text ? parse_netstat_default($netstat_text) : undef;
    my (@n, $if, $p2p);
    for my $line (split /\r?\n/, $text // '') {
        if ($line =~ /^(\S+?):?\s+(?:flags=\S*<([^>]*)>|Link\s+encap)/) {
            $if  = $1;
            $p2p = ($2 // '') =~ /POINTOPOINT/ ? 1 : 0;
            next;
        }
        next unless defined $if;
        my ($addr, $mask);
        if ($line =~ /\binet\s+addr:(\d+\.\d+\.\d+\.\d+).*?\bMask:(\S+)/) {
            ($addr, $mask) = ($1, $2);
        } elsif ($line =~ /\binet\s+(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?/) {
            $addr = $1;
            if (defined $2)                                   { $mask = $2 }
            elsif ($line =~ /\bnetmask\s+(\S+)/)              { $mask = $1 }
        } else {
            next;
        }
        my $len = (defined $mask && $mask =~ /^\d+$/) ? $mask : _mask_len($mask);
        $len //= 32;
        my $net = _net($addr, $len, ifname => $if, virtual => $p2p,
                       ($gw ? (has_gw => $gw->{$if}) : ())) or next;
        push @n, $net;
    }
    return _order(@n);
}

# Windows `ipconfig` or `ipconfig /all` -> networks, gateway adapters first and
# host-only/virtual ones last. Handles what Cygwin hands us verbatim: CRLF line
# ends, "192.168.15.237(Preferred)" on /all, a "Media disconnected" adapter
# (skipped — it has no address worth having), a Default Gateway whose IPv4
# value sits on the continuation line under an IPv6 one, and DNS Server /
# DHCP Server lines whose addresses must not be mistaken for ours. The labels
# are matched loosely (IPv4 / Mask / Gateway in several spellings) because
# ipconfig localises them — and the text arrives as raw bytes in the console's
# code page (CP850 French, CP932 Japanese, CP866 Russian), so nothing may hinge
# on a non-ASCII byte:
#   - a value is read by its leading dotted quad, so a localised suffix such as
#     "(préféré)" or "(優先)" after the address cannot hide it;
#   - every locale's address label contains "IPv4" (or "IP Ad..." on old
#     Windows), but the mask and gateway labels do not ("サブネット マスク",
#     "Маска подсети", "Основной шлюз"), so an unrecognised label is read by
#     its place: a contiguous netmask (255.x) value right after an address
#     still without one is its mask, and the first field after the mask whose
#     value is empty or an address — the lease lines between them hold dates —
#     is the Default Gateway (with its continuation lines).
sub parse_ipconfig {
    my ($text) = @_;
    my $quad = qr/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/;
    my (@ad, $cur, $key);
    for my $raw (split /\n/, $text // '') {
        (my $line = $raw) =~ s/\r$//;
        next if $line =~ /^\s*$/;
        if ($line =~ /^(\S.*?)\s*:\s*$/) {                 # adapter header
            push @ad, $cur if $cur;
            $cur = { name => $1, addrs => [], gw => 0, gw_next => 0 };
            $key = undef;
            next;
        }
        next unless $cur;
        my ($label, $val);
        if ($line =~ /^\s+(\S.*?)[\s.]*:\s*(.*?)\s*$/) {
            ($label, $val) = ($1, $2);
            $key = $label =~ /IPv4|^IP[- ]?Ad/i                      ? 'addr'
                 : $label =~ /mask|maske|masque|m.{1,2}scara|maschera/i ? 'mask'
                 : $label =~ /gateway|passerelle|puerta/i              ? 'gw'
                 : $label =~ /description|beschreibung/i               ? 'desc'
                 : $label =~ /media|medien|m.{1,2}dia/i                ? 'media'
                 :                                                        'other';
            if ($key eq 'other') {
                my $pending = grep { !defined $_->[1] } @{ $cur->{addrs} };
                my ($q) = $val =~ /^$quad/;
                if ($pending && defined $q && $q =~ /^255\./ && defined _mask_len($q)) {
                    $key = 'mask';                          # an unlabelled netmask
                } elsif ($cur->{gw_next}
                         && ($val eq '' || $val =~ /^$quad/ || $val =~ /^[0-9a-f]*:[0-9a-f:]*[0-9a-f]/i)) {
                    $key = 'gw';                            # the field after the mask
                }
            }
            $cur->{gw_next} = 0 if $key eq 'gw' || $key eq 'addr';
        } elsif ($line =~ /^\s+(\S+)\s*$/) {                # continuation line
            $val = $1;
        } else {
            next;
        }
        next unless defined $key;
        if ($key eq 'addr' && $val =~ /^$quad/) {
            push @{ $cur->{addrs} }, [ $1, undef ];
        } elsif ($key eq 'mask' && $val =~ /^$quad/) {
            my $m = $1;
            my ($last) = grep { !defined $_->[1] } @{ $cur->{addrs} };
            $last->[1] = $m if $last;
            $cur->{gw_next} = 1;
        } elsif ($key eq 'gw' && $val =~ /^$quad/) {
            $cur->{gw} = 1;
        } elsif ($key eq 'desc') {
            $cur->{desc} = $val;
        } elsif ($key eq 'media' && $val =~ /disconnect|getrennt|d.connect/i) {
            $cur->{down} = 1;
        }
    }
    push @ad, $cur if $cur;
    my @n;
    for my $a (@ad) {
        next if $a->{down};
        (my $if = $a->{name}) =~ s/^.*?\badapter\s+//i;     # "Wireless LAN adapter Wi-Fi" -> "Wi-Fi"
        my $virtual = (($a->{name} . ' ' . ($a->{desc} // '')) =~ $VIRTUAL_RX) ? 1 : 0;
        for my $pair (@{ $a->{addrs} }) {
            my $len = _mask_len($pair->[1]) // 32;
            my $net = _net($pair->[0], $len, ifname => $if, has_gw => $a->{gw},
                           virtual => $virtual) or next;
            push @n, $net;
        }
    }
    return _order(@n);
}

# ---- system access ----------------------------------------------------------

# Find a program on PATH, also trying the sbin directories a non-root PATH
# often lacks (Debian puts ip and ifconfig in /sbin and /usr/sbin).
sub _which {
    my ($name) = @_;
    return $name if File::Spec->file_name_is_absolute($name) && -x $name;
    for my $d (File::Spec->path, qw(/sbin /usr/sbin /bin /usr/bin)) {
        next unless defined $d && length $d;
        for my $p ("$d/$name", "$d/$name.exe") {
            return $p if -f $p && -x _;
        }
    }
    return undef;
}

# Run a program (list form, no shell) with stderr silenced; its stdout, or
# undef when it could not be run.
sub _capture {
    my ($prog, @args) = @_;
    my $path = _which($prog) or return undef;
    open(my $saved, '>&', \*STDERR) or return undef;
    open(STDERR, '>', File::Spec->devnull);
    my $ok = open(my $fh, '-|', $path, @args);
    open(STDERR, '>&', $saved);
    return undef unless $ok;
    local $/;
    my $out = <$fh>;
    close $fh;
    return $out;
}

# One of Windows' own tools, for Cygwin: System32 FIRST, because a Cygwin
# package of the same name (Cygwin's ping takes neither -c nor -n) can sit
# ahead of it on PATH; PATH only when %SYSTEMROOT% does not lead anywhere.
sub _windows_tool {
    my ($name) = @_;
    my $root = $ENV{SYSTEMROOT} // $ENV{SystemRoot} // 'C:\\Windows';
    $root = Cygwin::win_to_posix_path($root)
        if $^O eq 'cygwin' && defined &Cygwin::win_to_posix_path;
    for my $p ("$root/System32/$name.exe", "/cygdrive/c/Windows/System32/$name.exe") {
        return $p if -f $p;
    }
    return _which($name);
}

my $_nets_cache;

# This host's IPv4 networks: a list of { cidr, addr, prefix, ifname?, has_gw?,
# virtual }, gateway networks first and virtual ones last. Cached per process
# (pass refresh => 1 to re-read). Empty when no tool answered.
sub local_nets {
    my (%o) = @_;
    return @$_nets_cache if $_nets_cache && !$o{refresh};
    my @n;
    if (defined(my $t = _capture('ip', '-o', '-4', 'addr', 'show'))) {
        @n = parse_ip_addr($t, _capture('ip', '-o', '-4', 'route', 'show', 'default'));
    }
    if (!@n && defined(my $t = _capture('ifconfig', '-a'))) {
        @n = parse_ifconfig($t, _capture('netstat', '-rn'));
    }
    if (!@n && ($^O eq 'cygwin' || $^O eq 'MSWin32' || $^O eq 'msys')) {
        my $ipc = _windows_tool('ipconfig');
        my $t = $ipc ? _capture($ipc, '/all') : undef;
        @n = parse_ipconfig($t) if defined $t;
    }
    $_nets_cache = \@n;
    return @n;
}

# The first of @$nets (default: local_nets()) that contains IPv4 $ip, or undef.
sub in_local_net {
    my ($ip, $nets) = @_;
    my $ii = _ip2int($ip);
    return undef unless defined $ii;
    for my $n ($nets ? @$nets : local_nets()) {
        my ($net, $len) = $n->{cidr} =~ m{^(\d+\.\d+\.\d+\.\d+)/(\d+)$} or next;
        my $ni = _ip2int($net) // next;
        my $m  = $len == 0 ? 0 : ((0xffffffff << (32 - $len)) & 0xffffffff);
        return $n if ($ii & $m) == ($ni & $m);
    }
    return undef;
}

# The source address this host would use to reach $ip (v4 or v6), or undef when
# it has no route. Connecting a UDP socket only asks the kernel to choose a
# route and a source address — nothing goes on the wire — so this replaces
# `ip route get` and works the same on Linux, the BSDs and Cygwin.
sub route_src {
    my ($ip) = @_;
    return undef unless defined $ip && length $ip;
    return undef unless inet_pton(AF_INET, $ip) || inet_pton(AF_INET6, $ip);
    require IO::Socket::IP;
    my $s = IO::Socket::IP->new(PeerHost => $ip, PeerPort => 9, Proto => 'udp')
        or return undef;
    my $src = $s->sockhost;
    close $s;
    return undef unless defined $src && length $src
                     && $src ne '0.0.0.0' && $src ne '::';
    return $src;
}

# Whether route_src() can tell anything on this host at all — a UDP connect to
# loopback must succeed. When it cannot, callers should treat every address as
# routable rather than every address as unroutable.
my $_route_known;
sub route_known {
    $_route_known //= defined(route_src('127.0.0.1')) ? 1 : 0;
    return $_route_known;
}

# ---- ping -------------------------------------------------------------------

# argv for one ~1 s echo request to $ip on $os (default $^O). Windows' ping
# counts with -n and waits -w milliseconds; under Cygwin that is the ping on
# PATH (System32), and Cygwin's own ping, if installed, has neither -c nor -W.
# macOS and the BSDs read -W as milliseconds, so they get -t (seconds) instead.
sub ping_cmd {
    my ($ip, $os) = @_;
    $os //= $^O;
    if ($os eq 'cygwin' || $os eq 'MSWin32' || $os eq 'msys') {
        my $p = ($os eq $^O ? _windows_tool('ping') : undef) // 'ping';
        return ($p, '-n', '1', '-w', '1000', $ip);
    }
    return ('ping', '-c', '1', '-t', '1', '-n', $ip)
        if $os =~ /^(?:darwin|freebsd|netbsd|dragonfly)$/;
    return ('ping', '-c', '1', '-W', '1', '-n', $ip);
}

# Round-trip time in ms from ping output (any of the formats above), or undef
# when there was no reply. "time<1ms" (Windows, sub-millisecond) is 0.5.
# Windows localises the word (Zeit=, temps=, tiempo=) and some locales write a
# decimal comma. A 0.000 ms "reply" to a remote IP is a slirp/NAT local fake
# (VirtualBox NAT answers for addresses it cannot reach: time=0.000, icmp_seq
# stuck at 0, DUP!) and counts as no reply.
sub parse_ping_ms {
    my ($text) = @_;
    for my $line (split /\r?\n/, $text // '') {
        next unless $line =~ /\b(?:time|zeit|temps|tiempo|tempo|tijd|durata)
                              \s*([=<])\s*(\d+(?:[.,]\d+)?)\s*ms/xi;
        my ($op, $v) = ($1, $2);
        $v =~ tr/,/./;
        my $rtt = $op eq '<' ? $v / 2 : $v + 0;
        return $rtt > 0 ? $rtt : undef;
    }
    return undef;
}

1;
