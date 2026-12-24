package NetMgr::Vpn;
# Pure parts of net-vpn: the provider's server bundle, location matching, the
# two renderings of a provider .ovpn (an openvpn-client@ unit config, and the
# file handed to NetworkManager's importer), NM keyfile edits, parsing of
# `ip route get` / `ss` output, a config's server list, the kill switch's
# nftables rules and the watchdog's decisions. No system calls here — bin/net-vpn does those —
# so all of it is exercised by t/vpn.t without root or a network.
#
# NameCheap FastVPN (a WLVPN reseller) is OpenVPN on Linux: one .ovpn per city
# in a zip, each carrying an inline CA and a bare `auth-user-pass`, and the
# login is the "network" username/password from the FastVPN panel — not the
# namecheap.com account login.

use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw(valid_name match_location);

# Providers whose server list net-vpn can fetch by itself. Anything else comes
# in through `net-vpn setup NAME --ovpn FILE`.
our %PROVIDERS = (
    namecheap => {
        label  => 'NameCheap FastVPN',
        bundle => 'https://vpn.ncapi.io/groupedServerList.zip',
        # tcp/NCVPN-US-Seattle-TCP.ovpn, udp/NCVPN-US-Seattle-UDP.ovpn
        member => qr{\A(udp|tcp)/(NCVPN-([^/]+)-(?:UDP|TCP)\.ovpn)\z},
    },
);

# Config names become a file name, an NM connection id and a systemd instance.
sub valid_name {
    my ($n) = @_;
    return defined $n && $n =~ m{\A[A-Za-z0-9][A-Za-z0-9._-]{0,39}\z};
}

sub nm_id   { "net-vpn-$_[0]" }
sub unit_of { "openvpn-client\@net-vpn-$_[0].service" }

# Zip member -> (proto, file, location) for a provider, or () if not a server.
sub bundle_member {
    my ($provider, $member) = @_;
    my $p = $PROVIDERS{$provider} or return;
    my ($proto, $file, $loc) = $member =~ $p->{member} or return;
    return ($proto, $file, $loc);
}

sub _norm { (my $s = lc($_[0] // '')) =~ s/[^a-z0-9]+//g; $s }

# 'US-Seattle', 'AD-Andorra la Vella - Virtual': the city without the country
# prefix or the Virtual suffix, which is what people type.
sub _city {
    (my $c = $_[0]) =~ s/\A[A-Z]{2}-//;
    $c =~ s/\s*-\s*Virtual\z//i;
    return $c;
}

# Every location matching QUERY, best class first: an exact match on the whole
# name ('us-new-york'), else on the city alone ('seattle'), else the country
# code ('us'), else a substring of the city ('york'). The caller wants exactly
# one; more is "be more specific".
sub match_location {
    my ($q, @locs) = @_;
    my $nq = _norm($q);
    return () unless length $nq;
    my @hit = grep { _norm($_) eq $nq } @locs;
    return @hit if @hit;
    @hit = grep { _norm(_city($_)) eq $nq } @locs;
    return @hit if @hit;
    if (length $nq == 2) {
        @hit = grep { /\A([A-Z]{2})-/ && lc($1) eq $nq } @locs;
        return @hit if @hit;
    }
    return grep { index(_norm(_city($_)), $nq) >= 0 } @locs;
}

# Pull the inline <ca> block out so it can live in a root-owned file. NM's
# importer would otherwise write it under the importing user's ~/.cert.
# Returns (ovpn text with `ca PATH` in its place, pem) — pem undef if none.
sub split_ca {
    my ($ovpn, $ca_path) = @_;
    my $pem;
    $ovpn =~ s{^[ \t]*<ca>[ \t]*\r?\n(.*?)^[ \t]*</ca>[ \t]*\r?\n?}{
        $pem = $1; "ca $ca_path\n"
    }mse;
    return ($ovpn, $pem);
}

sub _drop_directives {
    my ($ovpn, @names) = @_;
    my $re = join '|', map { quotemeta } @names;
    $ovpn =~ s{^[ \t]*(?:$re)(?:[ \t].*)?\r?\n}{}mg;
    return $ovpn;
}

# The config for openvpn-client@net-vpn-NAME: credentials from AUTH_FILE, and
# DNS handed to the resolver the host actually uses. DNS is 'resolved'
# (openvpn-systemd-resolved's hook), 'resolvconf' (update-resolv-conf), or
# undef — then the tunnel carries traffic but lookups still go to the old
# resolver, which bin/net-vpn warns about.
sub render_openvpn {
    my ($ovpn, %o) = @_;
    $ovpn =~ s/\r\n/\n/g;
    $ovpn = _drop_directives($ovpn, qw(auth-user-pass script-security up down
                                       down-pre up-restart));
    $ovpn .= "\n" unless $ovpn =~ /\n\z/;
    my $out = "# net-vpn $o{name}: $o{source}\n"
            . "# Written by net-vpn setup; rerun it rather than editing this.\n"
            . $ovpn
            . "\n# --- net-vpn ---\n"
            . "auth-user-pass $o{auth_file}\n";
    my $dns = $o{dns} // '';
    if ($dns eq 'resolved') {
        $out .= "script-security 2\n"
              . "up $o{dns_hook}\nup-restart\ndown $o{dns_hook}\ndown-pre\n"
              . "dhcp-option DOMAIN-ROUTE .\n";      # every lookup, not just the VPN's domain
    } elsif ($dns eq 'resolvconf') {
        $out .= "script-security 2\n"
              . "up $o{dns_hook}\ndown $o{dns_hook}\ndown-pre\n";
    }
    return $out;
}

# The file given to `nmcli connection import type openvpn`. NM owns retries,
# persistence and the tun device itself, so the directives for a standalone
# openvpn are dropped; the CA is referenced by path (see split_ca).
sub render_nm_import {
    my ($ovpn, $ca_path) = @_;
    $ovpn =~ s/\r\n/\n/g;
    my ($t) = split_ca($ovpn, $ca_path);
    return _drop_directives($t, qw(verb persist-key persist-tun persist-remote-ip
                                   resolv-retry nobind));
}

# GKeyFile string escaping, as NM's keyfile plugin reads it.
sub keyfile_escape {
    my ($v) = @_;
    $v =~ s/\\/\\\\/g;
    $v =~ s/\n/\\n/g;
    $v =~ s/\t/\\t/g;
    $v =~ s/\r/\\r/g;
    $v =~ s/\A /\\s/;
    return $v;
}

# Set KEY=VALUE pairs (an array ref, order kept) in [SECTION] of an NM keyfile,
# replacing any existing values for those keys and adding the section if it is
# missing. Values are escaped here.
sub keyfile_set {
    my ($text, $section, $pairs) = @_;
    my @kv;
    for (my $i = 0; $i < @$pairs; $i += 2) {
        push @kv, [ $pairs->[$i], keyfile_escape($pairs->[$i + 1]) ];
    }
    my %set = map { $_->[0] => 1 } @kv;
    my @lines = split /\n/, $text, -1;
    pop @lines if @lines && $lines[-1] eq '';
    my (@out, $in, $done);
    for my $l (@lines) {
        if ($l =~ /\A\[(.+)\]\s*\z/) {
            $in = ($1 eq $section);
            push @out, $l;
            if ($in) { push @out, "$_->[0]=$_->[1]" for @kv; $done = 1 }
            next;
        }
        next if $in && $l =~ /\A([^=\s]+)\s*=/ && $set{$1};
        push @out, $l;
    }
    unless ($done) {
        push @out, '' if @out && $out[-1] ne '';
        push @out, "[$section]", map { "$_->[0]=$_->[1]" } @kv;
    }
    return join("\n", @out) . "\n";
}

# KEY's value in [SECTION] of an NM keyfile, unescaped, or undef.
sub keyfile_get {
    my ($text, $section, $key) = @_;
    my $in;
    for my $l (split /\n/, $text // '') {
        if ($l =~ /\A\[(.+)\]\s*\z/) { $in = ($1 eq $section); next }
        next unless $in && $l =~ /\A\Q$key\E\s*=[ \t]*(.*)\z/;
        (my $v = $1) =~ s/\\(.)/$1 eq 'n' ? "\n" : $1 eq 't' ? "\t" : $1 eq 'r' ? "\r"
                                : $1 eq 's' ? ' ' : $1/ge;
        return $v;
    }
    return undef;
}

# Per-config metadata, /etc/net-mgr/vpn/NAME.conf: flat key=value.
our @META_KEYS = qw(provider location proto source backend secret block_ipv6 kill_switch direct);

sub parse_meta {
    my ($text) = @_;
    my %m;
    for (split /\n/, $text // '') {
        next if /\A\s*(#|\z)/;
        $m{$1} = $2 if /\A\s*([a-z_0-9]+)\s*=\s*(.*?)\s*\z/;
    }
    return \%m;
}

sub format_meta {
    my ($m) = @_;
    my $out = "# net-vpn config — written by net-vpn setup\n";
    for my $k (@META_KEYS) {
        $out .= "$k=$m->{$k}\n" if defined $m->{$k} && length $m->{$k};
    }
    return $out;
}

# Two-line openvpn auth file ("user\npass") -> (user, pass), or () if malformed.
sub parse_auth {
    my ($text) = @_;
    my ($u, $p) = split /\r?\n/, $text // '', 3;
    return unless defined $u && length $u && defined $p && length $p;
    return ($u, $p);
}

# Whether an openvpn/nmcli output LINE says the server refused the login:
# openvpn's AUTH_FAILED and the auth-failure restart it causes, or NM having
# no secrets to send. Not tls-auth/tls-crypt "packet authentication failed",
# which is a key mismatch, not a credentials one.
sub auth_refused {
    my ($line) = @_;
    return ($line // '') =~ /\bAUTH_FAILED\b|\bauth-failure\b|secrets were required/i ? 1 : 0;
}

# `ip -4 route get ADDR` -> { via, dev, src }; via undef when directly connected.
sub parse_route_get {
    my ($out) = @_;
    my %r;
    $r{via} = $1 if $out =~ /\svia\s+(\S+)/;
    $r{dev} = $1 if $out =~ /\sdev\s+(\S+)/;
    $r{src} = $1 if $out =~ /\ssrc\s+(\S+)/;
    return \%r;
}

# IPv4 peers of established sshd connections from `ss -Htnp state established`.
# These are the sessions a full-tunnel VPN would cut: their replies would leave
# through the tunnel with a source address the peer never talked to.
sub sshd_peers {
    my ($out) = @_;
    my %seen;
    my @peers;
    for my $l (split /\n/, $out // '') {
        # 'sshd-session' holds the connection since OpenSSH 9.8 (Debian 13)
        next unless $l =~ /users:\(\("sshd(?:-session)?"/;
        my @f = split ' ', $l;
        # Recv-Q Send-Q Local Peer [Process] — state is omitted with a filter
        my $peer = $f[3] // next;
        $peer =~ s/\A\[(?:::ffff:)?([0-9.]+)\]/$1/;
        next unless $peer =~ /\A(\d+\.\d+\.\d+\.\d+):\d+\z/;
        push @peers, $1 unless $seen{$1}++;
    }
    return @peers;
}

sub valid_cidr4 {
    my ($c) = @_;
    return 0 unless defined $c && $c =~ m{\A(\d+)\.(\d+)\.(\d+)\.(\d+)(?:/(\d+))?\z};
    return 0 if grep { $_ > 255 } $1, $2, $3, $4;
    return 0 if defined $5 && $5 > 32;
    return 1;
}

# ---- the servers a config connects to: ([host, port, proto], ...)

sub _proto { ($_[0] // '') =~ /\Atcp/i ? 'tcp' : 'udp' }    # tcp-client, udp4, ...

# From an OpenVPN config: `remote HOST [PORT] [PROTO]`, with `port` and
# `proto` as the defaults.
sub remotes_from_ovpn {
    my ($text) = @_;
    my $port  = ($text // '') =~ /^[ \t]*port[ \t]+(\d+)/m  ? $1 : 1194;
    my $proto = ($text // '') =~ /^[ \t]*proto[ \t]+(\S+)/m ? _proto($1) : 'udp';
    my @r;
    for my $l (split /\r?\n/, $text // '') {
        next unless $l =~ /\A[ \t]*remote[ \t]+(\S+)(?:[ \t]+(\d+))?(?:[ \t]+(\S+))?/;
        push @r, [ $1, $2 // $port, defined $3 ? _proto($3) : $proto ];
    }
    return @r;
}

# From an NM openvpn keyfile: [vpn] remote=HOST[:PORT[:PROTO]], ... with
# port= and proto-tcp= as the defaults.
sub remotes_from_keyfile {
    my ($kf) = @_;
    my $port  = keyfile_get($kf, 'vpn', 'port') // 1194;
    my $proto = (keyfile_get($kf, 'vpn', 'proto-tcp') // '') eq 'yes' ? 'tcp' : 'udp';
    my @r;
    for my $e (split /[,\s]+/, keyfile_get($kf, 'vpn', 'remote') // '') {
        next unless length $e;
        my ($h, $p, $pr) = split /:/, $e, 3;
        next unless length($h // '');
        push @r, [ $h, (defined $p && $p =~ /\A\d+\z/ ? $p : $port),
                   (defined $pr ? _proto($pr) : $proto) ];
    }
    return @r;
}

# ---- kill switch (nftables)
#
# While VPN mode is on for a config with kill_switch=1, table inet net_vpn
# lets this host's own traffic leave only through the tunnel (tun*), to the
# ranges below and the extra ALLOW4 ones (--direct, pinned ssh peers), or to
# the config's VPN servers on their OpenVPN port and protocol. Everything else
# is refused at once (so programs fail rather than hang), global IPv6 included,
# which the provider does not carry anyway.

our $KS_TABLE = 'net_vpn';
# The LAN however it is numbered, link-local, multicast, the DHCP broadcast.
our @KS_OPEN4 = qw(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16
                   224.0.0.0/4 255.255.255.255/32);
our @KS_OPEN6 = qw(::1/128 fe80::/10 fc00::/7 ff00::/8);

# The nft script that (re)creates the table in one transaction: SERVERS are
# [ip, port, proto] (resolved addresses), ALLOW4 more IPv4 CIDRs.
sub render_killswitch {
    my (%a) = @_;
    my %seen;
    my @open4 = grep { valid_cidr4($_) && !$seen{$_}++ } @KS_OPEN4, @{ $a{allow4} // [] };
    my %srv = (udp => [], tcp => []);
    my %dup;
    for my $s (@{ $a{servers} // [] }) {
        my ($ip, $port, $proto) = @$s;
        next unless valid_cidr4($ip) && $ip !~ m{/} && ($port // '') =~ /\A\d+\z/;
        my $p = _proto($proto);
        push @{ $srv{$p} }, "$ip . $port" unless $dup{"$p $ip $port"}++;
    }
    my $set = sub {
        my ($name, $type, $flags, @e) = @_;
        return "\tset $name {\n\t\ttype $type\n" . ($flags ? "\t\tflags interval\n\t\tauto-merge\n" : '')
             . (@e ? "\t\telements = { " . join(', ', @e) . " }\n" : '') . "\t}\n";
    };
    return "# net-vpn kill switch — written by net-vpn start, removed by net-vpn stop\n"
         . "table inet $KS_TABLE\ndelete table inet $KS_TABLE\n"
         . "table inet $KS_TABLE {\n"
         . $set->('open4', 'ipv4_addr', 1, @open4)
         . $set->('vpn_udp', 'ipv4_addr . inet_service', 0, @{ $srv{udp} })
         . $set->('vpn_tcp', 'ipv4_addr . inet_service', 0, @{ $srv{tcp} })
         . "\tchain output {\n"
         . "\t\ttype filter hook output priority filter; policy accept;\n"
         . "\t\toifname \"lo\" accept\n"
         . "\t\toifname \"tun*\" accept\n"
         . "\t\tip daddr \@open4 accept\n"
         . "\t\tip daddr . udp dport \@vpn_udp accept\n"
         . "\t\tip daddr . tcp dport \@vpn_tcp accept\n"
         . "\t\tip6 daddr { " . join(', ', @KS_OPEN6) . " } accept\n"
         . "\t\tcounter reject with icmpx admin-prohibited\n"
         . "\t}\n}\n";
}

# ---- watchdog
#
# What `net-vpn watch` does next for the config VPN mode is on for, from what
# it sees now and its state from earlier runs (down_since, next_try, gave_up):
#   ACTIVE   NM or systemd has the connection up or coming up
#   SETTLED  ...and says it is fully up (NM 'activated', the unit 'active'),
#            not still connecting
#   ROUTED   ...and the default route goes through a tun device
#   HEALTHY  ...and the tunnel passes packets
#   RESUMED  the machine woke from sleep in the last couple of minutes
# The next step is one of:
#   ok      the tunnel carries the traffic
#   none    it gave up (the server refused the login); only start or stop end that
#   wait    backing off after a failed try, or still within the grace: NM
#           still connecting gets $WATCH_GRACE seconds; a connection that is
#           up by its own account (SETTLED, or ROUTED) but passes nothing gets
#           $WATCH_STALL_GRACE, since openvpn's own reconnect cannot look up its
#           servers while the host's DNS is behind that tunnel, and NM does
#           not always route a tunnel that openvpn reopened by itself
#   up      nothing is active: bring the config up
#   bounce  active but without a working tunnel past the grace, or at once
#           after a wake from sleep (neither NM nor openvpn reliably recover
#           a tunnel that slept): down, then up
our $WATCH_GRACE       = 90;
our $WATCH_STALL_GRACE = 40;

sub watch_decide {
    my (%a) = @_;
    my $s = $a{state} // {};
    return 'ok' if $a{healthy};
    return 'none' if $s->{gave_up};
    return 'wait' if ($s->{next_try} // 0) > $a{now};
    return 'up' unless $a{active};
    return 'bounce' if $a{resumed};
    my $since = $s->{down_since} // $a{now};
    my $grace = $a{routed} || $a{settled} ? $WATCH_STALL_GRACE : $WATCH_GRACE;
    return $a{now} - $since >= $grace ? 'bounce' : 'wait';
}

# Seconds to wait after the Nth failed try in a row: 20, 40, 80, 160, then 300.
sub watch_backoff {
    my ($n) = @_;
    $n = 1 unless ($n // 0) >= 1;
    my $d = 20 * 2 ** ($n - 1);
    return $d > 300 ? 300 : $d;
}

# The VPN-mode state file ($RUN/mode): flat key=value, one line each, read
# back with parse_meta.
sub format_state {
    my ($s) = @_;
    my $out = "# net-vpn: VPN mode state (net-vpn start / stop / watch)\n";
    for my $k (sort keys %$s) {
        next unless $k =~ /\A[a-z_0-9]+\z/ && defined $s->{$k} && length $s->{$k};
        (my $v = $s->{$k}) =~ s/[\r\n]+/ /g;
        $out .= "$k=$v\n";
    }
    return $out;
}

1;
