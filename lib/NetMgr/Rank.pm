package NetMgr::Rank;
# Which of a host's addresses this caller should use, best first — the one
# ranking behind net-lookup (and so net-ssh, net-vnc and the rest of
# net-run-app), kept pure so t/lookup_rank.t can pin it down against real rows.
#
# Inputs are the daemon's own snapshot rows plus two liveness maps the CALLER
# builds from `last_observed > ago(N)` snapshots. Liveness has to come from the
# daemon: it stores local time (NOW()), and reading those strings back on the
# client with timegm made every age 8 h too old on a PST fleet, so nothing was
# ever "fresh". The daemon compares in its own timezone (Manager::_row_for_match)
# and is therefore right by construction. Nothing here reads a clock to judge
# freshness; the only clock use is expires_ceiling()'s year-scale sanity bound.
#
# Per-candidate trust:
#             2  the MAC is RESERVED under a name the query matched (or a leg
#                of it), or the host itself reported this address
#                ("<matched name>:self"), that report is live or recent, and
#                the address is inside a fleet subnet (below)
#             1  a permanent, burned-in MAC
#             0  a randomised, locally-administered MAC
#
# Order, most significant first:
#   machine   identity, decided per MACHINE: the best trust among the machine's
#             IDENTITY candidates, which are those with trust 2 and those on
#             the machine's own NICs by more than correlation — a MAC reserved
#             under the queried name, a leg of it (workhorse-up for workhorse,
#             whether or not --legs was asked) or one of the machine's own
#             names or a leg of one (gateway3-down, on the machine that calls
#             itself gateway3, for a dell57_1 query); a MAC a live or recent
#             report of the machine's own vouches for; or the machine's own
#             report of this very address ("<name>:self" inside a fleet
#             subnet, any age). Its own names: the matched one, its primary
#             name and the hostnames it registered itself. Any other candidate
#             stands on its own trust, machine link or not: a MAC that machine
#             correlation merely put on the record is not the machine's
#             identity (clevo's record also holds an Amazon device's unreserved
#             MAC, clevo-lx's the roaming usb15_1 dongle)
#   fleet     an address inside a fleet subnet — one a DHCP reservation names
#             (subnet_cidr), or one of the caller's own non-virtual networks —
#             before one outside all of them: a container bridge (lxcbr0's
#             10.0.3.1 is on every LXC host), a NAT network, a router's WAN
#             address. From anywhere else those reach some other box, or this
#             one. (v6 counts as inside, bar link-local; with no fleet subnet
#             known at all, everything does.)
#   liveness  live (<= 15 min) > recent (<= 24 h) > stale (<= 7 d) > dead;
#             a lease-only row is recent while the lease runs, stale for a
#             week after it ran out, else (or with no believable expiry) dead
#   evidence  a real address row before a lease-only row (a lease says DHCP
#             handed the address out, not that anything answered on it)
#   path      +4 on one of our local, non-virtual networks, +2 wired
#             (ethernet), +1 routable (neutral when routing cannot be
#             determined), +1 inside an alias's prefer_subnet_cidr
#   name      an exact name before a leg-only one (lenny before lenny-air)
#   recency   newest observation first (a lease: its plausible expiry)
#   rtt       lowest recorded min RTT first, when known
#   address   numeric order, v4 before v6
# The candidate's own trust is no key of its own: below the machine's it would
# only put one identity NIC of the right machine before another by how each
# was identified, and which of them to use is a question of liveness and path.
#
# Machine trust sorts above everything because a fast, fresh path to the wrong
# machine is still the wrong machine. But trust 2 is earned per query: it used
# to be given to ANY reserved MAC, so a roaming USB dongle reserved as
# "usb15_1" outranked clevo-lx's own fresh self-reports when you asked for
# clevo-lx. It is judged per machine, not per NIC, because once the machine is
# right its live NIC is the one to use: workhorse's NIC reserved as "workhorse"
# has been dead since 12-14 while its NIC reserved "workhorse-up" answers
# today. Only identity candidates share it: when every MAC on the record did,
# the unreserved Amazon MAC correlated onto clevo's record won `clevo` on
# liveness, and the usb15_1 dongle, live in another box, beat clevo-lx's own
# recent self-reports. And a NIC's own trust never outranks path: on a
# follower, nas3's NIC reserved "nas3-up" (15.104, a dhcp.master row there) was
# passed over for its self-reported 223.220 even by a caller on
# 192.168.15.0/24, which cannot reach 223.x. Liveness sorts above the
# exact-vs-leg distinction because the exact name is often the dead card:
# "lenny" is a USB dongle last seen in October while the live laptop answers as
# the leg "lenny-air".
#
# Before ranking, an address goes to one MAC: a lease, or a dead/stale address
# row, that another MAC has a strictly newer claim on is dropped, and so is a
# lease with no believable expiry on an address another MAC also claims (see
# candidates()), because probing it reaches whoever holds the address now.
# This host's own addresses are dropped too, unless the query names this host:
# a TCP probe to one of them answers from the local sshd.

use strict;
use warnings;
use Exporter 'import';
use POSIX qw(strftime);
use Socket qw(inet_pton AF_INET AF_INET6);
use NetMgr::Addr qw(addr_in_prefix);
use NetMgr::LocalNet qw(in_local_net);

our @EXPORT_OK = qw(name_matcher mac_is_permanent tier_map plausible_expires
                    expires_ceiling name_hits candidates rank path_score ip_key
                    in_fleet printable tsv_header tsv_row %LIVE_ORDER @TIER_SECONDS);

# Liveness tiers and their windows, newest first. Callers snapshot
# `last_observed > ago(SECONDS)` once per window and hand the rows to tier_map.
our @TIER_SECONDS = ([ live => 900 ], [ recent => 86400 ], [ stale => 604800 ]);
our %LIVE_ORDER   = (live => 3, recent => 2, stale => 1, dead => 0);

# A domain suffix: ".grfx.com", ".local", optionally a trailing root dot.
my $DOMAIN = qr/(?:\.[a-z0-9_-]+)+\.?/i;

# A name predicate for the query: returns 'exact', 'leg' or '' for a name.
#   exact => NAME   literal and case-insensitive; NAME.<domain> also counts as
#                   exact, because DHCP clients register FQDNs (clevo-lx.grfx.com)
#   regex => SRC    the historical form: SRC wrapped as ^(?:SRC)$, case as typed
#   legs  => 1      also NAME-<suffix> (and NAME-<suffix>.<domain>), answered as
#                   'leg'. The hyphen is required — the fleet's convention for a
#                   host's other interfaces (nas3-up, lenny-air, gateway2-down;
#                   Resolver::_live_addresses_for_host) — so lenny-air is a leg
#                   of lenny, while NighthawkX6-1 is NOT a leg of Nighthawk and
#                   wc10 is not a leg of wc1.
# The predicate takes an optional second argument: true asks whether the name
# is a leg by that convention even when legs were not requested (candidates()
# uses it to tell the machine's own NICs, reserved as nas3-up or workhorse-up,
# from MACs correlation merely put on the machine's record).
# Dies on a bad regex.
sub name_matcher {
    my (%o) = @_;
    my $legs = $o{legs};
    if (defined $o{exact}) {
        my $q   = lc $o{exact};
        my $ex  = qr/^\Q$q\E$DOMAIN?$/;
        my $leg = qr/^\Q$q\E-[^.\s]+$DOMAIN?$/;
        return sub {
            my $n = lc($_[0] // '');
            return ''      unless length $n && length $q;
            return 'exact' if $n =~ $ex;
            return 'leg'   if ($legs || $_[1]) && $n =~ $leg;
            return '';
        };
    }
    my $src = $o{regex} // '';
    my $ex  = qr/^(?:$src)$/;
    my $leg = qr/^(?:$src)-[^.\s]+$DOMAIN?$/;
    return sub {
        my $n = $_[0] // '';
        return ''      unless length $n;
        return 'exact' if $n =~ $ex;
        return 'leg'   if ($legs || $_[1]) && $n =~ $leg;
        return '';
    };
}

# A MAC is PERMANENT when it is universally administered — a real OUI-assigned,
# burned-in address. Bit 1 of the first octet (0x02) is the locally-administered
# flag, which every MAC-randomising phone, tablet and hypervisor NIC sets; those
# identify the device only until it decides otherwise.
sub mac_is_permanent {
    my ($mac) = @_;
    return 0 unless defined $mac && $mac =~ /^([0-9a-f]{2}):/i;
    return (hex($1) & 0x02) ? 0 : 1;
}

sub _key { lc($_[0] // '') . '|' . ($_[1] // '') }

# Liveness map from the daemon's windowed snapshots: tier => [rows] (rows of
# `addresses`, or of `dhcp_leases` with field => 'ip'), any of live / recent /
# stale. Returns { "mac|addr" => tier }; a key that is absent is 'dead'. The
# windows nest, so the narrowest one a row appears in wins.
sub tier_map {
    my (%o) = @_;
    my $field = delete $o{field} // 'addr';
    my %t;
    for my $tier (qw(stale recent live)) {
        for my $r (@{ $o{$tier} || [] }) {
            next unless defined $r->{mac} && defined $r->{$field};
            $t{ _key($r->{mac}, $r->{$field}) } = $tier;
        }
    }
    return \%t;
}

# The latest believable lease expiry: about a year from now, as a DB-style
# local-time string. Year-scale, so the timezone does not matter.
sub expires_ceiling {
    my ($now) = @_;
    return strftime('%Y-%m-%d %H:%M:%S', localtime(($now // time) + 366 * 86400));
}

# Whether a lease's expires value means anything: a date after 2001-01-01 and
# before $ceiling. NULL is unknown, and so is the 1970 epoch-ish junk some
# imports leave (15.112 carries "1970-01-21 10:21:23").
sub plausible_expires {
    my ($exp, $ceiling) = @_;
    return 0 unless defined $exp && $exp =~ /^\d{4}-\d\d-\d\d/;
    return 0 if $exp lt '2001-01-01';
    return 0 if defined $ceiling && $exp ge $ceiling;
    return 1;
}

# Path quality of $ip from this host. nets => [local_nets()], route => sub
# returning 1 / 0 (or undef when it cannot tell), prefer => [CIDRs].
sub path_score {
    my ($ip, $kind, %o) = @_;
    my $s = 0;
    # +4: on one of our own networks — direct L2, no router hop. Not a virtual
    # one: an address on this host's container bridge or host-only adapter
    # (lxcbr0, docker0, vboxnet0) is a local VM, a container or this host, not
    # the remote machine that reported the same number from ITS bridge. And not
    # one of our own addresses (any net's addr — a host can hold two on one
    # subnet), which is no path to anybody else.
    if ($ip !~ /:/) {
        my $n = in_local_net($ip, $o{nets} || []);
        $s += 4 if $n && !$n->{virtual}
                 && !grep { ($_->{addr} // '') eq $ip } @{ $o{nets} || [] };
    }
    # +2: wired beats WiFi for throughput and reliability (nas3-up vs nas3-air).
    $s += 2 if lc($kind // '') eq 'ethernet';
    # +1: the kernel has a route. Unknown counts as routable: with no way to
    # tell (no route probe on this platform) every address is equal, not worse.
    my $r = $o{route} ? $o{route}->($ip) : undef;
    $s += 1 if !defined $r || $r;
    # +1: an alias that matched pinned a preferred subnet containing it.
    $s += 1 if grep { addr_in_prefix($ip, $_) } @{ $o{prefer} || [] };
    return $s;
}

# Sort key for an address: v4 before v6, then numerically.
sub ip_key {
    my ($ip) = @_;
    $ip //= '';
    if (my $b = inet_pton(AF_INET, $ip))  { return "4$b" }
    if (my $b = inet_pton(AF_INET6, $ip)) { return "6$b" }
    return "9$ip";
}

# Whether $ip is inside the fleet's address plan: one of @$nets (CIDRs — the
# reservations' subnets plus the caller's own non-virtual networks). Loopback
# and link-local (169.254/16, fe80::/10) never are. IPv6 otherwise always is:
# nothing here describes a v6 plan, so v6 stays neutral. With no nets at all
# every address is (a fleet without reservations ranks as it always did).
sub in_fleet {
    my ($ip, $nets) = @_;
    return 0 unless defined $ip && length $ip;
    if ($ip =~ /:/) {
        return 0 if $ip =~ /^fe[89ab][0-9a-f]:/i || $ip eq '::1';
        return 1;
    }
    return 0 if $ip =~ /^127\./ || $ip =~ /^169\.254\./;
    return 1 unless $nets && @$nets;
    return (grep { addr_in_prefix($ip, $_) } @$nets) ? 1 : 0;
}

# A daemon-supplied string made safe for a terminal: every control character
# becomes a blank. Names reach the daemon from unauthenticated OBSERVE kind=host
# and ride the protocol verbatim, so "Barrel-\e]52;c;...\a" would otherwise set
# the clipboard of whoever lists Barrel's candidates. A character string loses
# its C1 controls too; a byte string (the protocol never decodes, so names
# arrive as bytes) keeps its high bytes, so UTF-8 names survive, but not the
# UTF-8 encoding of a C1 control (\xc2\x80-\xc2\x9f): "\xc2\x9b" is CSI and
# "\xc2\x9d...\xc2\x9c" an OSC to a terminal that reads UTF-8.
sub printable {
    my ($v) = @_;
    return $v unless defined $v;
    if (utf8::is_utf8($v)) { $v =~ s/[\x00-\x1f\x7f-\x9f]+/ /g }
    else                   { $v =~ s/(?:[\x00-\x1f\x7f]|\xc2[\x80-\x9f])+/ /g }
    return $v;
}

# How many names in the index, the reservations and the "<host>:self" address
# sources the query matches — zero means the name is unknown, which a caller
# can tell before fetching anything else.
sub name_hits {
    my ($m, $match) = @_;
    my $n = 0;
    for my $r (@{ $m->{machines} || [] }) {
        $n++ if $match->($r->{primary_name});
    }
    for my $t (qw(friendly_names hostnames aliases dhcp_reservations)) {
        $n += grep { $match->($_->{name}) } @{ $m->{$t} || [] };
    }
    for my $a (@{ $m->{addresses} || [] }) {
        $n++ if ($a->{source} // '') =~ /^([^:\s]+):self$/ && $match->($1);
    }
    return $n;
}

# Every candidate address for the query, unranked. $m holds snapshot rows keyed
# by table name (machines, hostnames, friendly_names, aliases, interfaces,
# addresses, dhcp_reservations, dhcp_leases) plus addr_tier / lease_tier (from
# tier_map). Options:
#   match         => name_matcher(...)             (required)
#   family        => 'v4' (default) | 'v6' | 'any'
#   include_stale => 1    keep address rows never observed (last_observed NULL)
#                         and dead ones another MAC has claimed since
#   path          => sub ($ip, $kind, \@prefer) -> score   (default: 0)
#   expires_max   => expires_ceiling()
#   fleet         => [CIDRs]  more fleet subnets besides the reservations' own
#                             (net-lookup: the caller's non-virtual networks)
#   own           => [IPs]    this host's own addresses (loopback always is)
#   self_name     => NAME     this host's name; its own addresses stay only
#                             for a query that names it exactly
#   own_dropped   => \@ips   gets the addresses left out for being this host's
#                             own (so a caller can say why nothing is left)
# Each candidate: { ip family mac kind mid trust ident live score observed
# source lease exact fleet names when rtt }; ident marks an identity candidate
# of its machine (see the order at the top), the only kind rank() lets share
# the machine's trust.
#
# Where candidates come from:
#   - every MAC of a machine one of whose names matched;
#   - every MAC reserved under a matching name (resolved directly, without
#     machine correlation, so a polluted machine record cannot hide it);
#   - every address the host reported itself under a matching name
#     ("<name>:self"), even on a NIC whose machine link is missing (followers
#     receive self-registration rows with machine_id NULL); a live or recent
#     self-report inside a fleet subnet also brings in the rest of that NIC's
#     addresses (a bridge or WAN address does not: it vouches for nothing);
#   - per MAC, its current DHCP lease, when it is not already an address row.
# Not candidates: this host's own addresses, unless the query names this host
# (an exact match, on this host's machine record or its "<self>:self" rows) —
# a TCP probe to one answers from the local sshd, so `net-ssh nas3` from an LXC
# host would log into itself through its own lxcbr0 10.0.3.1, and bind its own
# host key to "nas3".
sub candidates {
    my ($m, %o) = @_;
    my $match  = $o{match} or die "candidates: match => name_matcher() required\n";
    my $family = $o{family} // 'v4';
    my $path   = $o{path};
    my $atier  = $m->{addr_tier}  || {};
    my $ltier  = $m->{lease_tier} || {};

    # --- fleet subnets: the reservations' plus any the caller adds -------------
    my @fleet = do {
        my %s;
        grep { defined && length && !$s{$_}++ }
            (map { $_->{subnet_cidr} } @{ $m->{dhcp_reservations} || [] }),
            @{ $o{fleet} || [] };
    };
    my %fleet_memo;
    my $fleet_of = sub { $fleet_memo{ $_[0] } //= in_fleet($_[0], \@fleet) };

    # --- names -> machines; alias preference hints ---------------------------
    my (%name2mids, %alias_pref);
    for my $r (@{ $m->{machines} || [] }) {
        push @{ $name2mids{ $r->{primary_name} } }, $r->{id}
            if defined $r->{primary_name} && length $r->{primary_name};
    }
    for my $t (qw(friendly_names hostnames aliases)) {
        for my $r (@{ $m->{$t} || [] }) {
            next unless defined $r->{name} && length $r->{name}
                     && defined $r->{machine_id} && length $r->{machine_id};
            push @{ $name2mids{ $r->{name} } }, $r->{machine_id};
            $alias_pref{ $r->{name} } = $r->{prefer_subnet_cidr}
                if $t eq 'aliases' && $r->{prefer_subnet_cidr};
        }
    }
    my (%mid_names, @prefer);       # mid => [[name, how], ...]
    for my $name (sort keys %name2mids) {
        my $how = $match->($name) or next;
        my %once;
        push @{ $mid_names{$_} }, [ $name, $how ]
            for grep { !$once{$_}++ } @{ $name2mids{$name} };
        push @prefer, $alias_pref{$name} if $alias_pref{$name};
    }

    # --- reservations whose name matched: those MACs are REGISTERED ----------
    my (%resv_names, %resv_all);    # mac => [[name, how], ...]; mac => [name, ...]
    for my $r (@{ $m->{dhcp_reservations} || [] }) {
        next unless $r->{mac} && defined $r->{name} && length $r->{name};
        push @{ $resv_all{ lc $r->{mac} } }, $r->{name};
        my $how = $match->($r->{name}) or next;
        push @{ $resv_names{ lc $r->{mac} } }, [ $r->{name}, $how ];
    }

    # --- interfaces ------------------------------------------------------------
    my (%mid_of, %kind_of, %macs_of);
    for my $i (@{ $m->{interfaces} || [] }) {
        next unless $i->{mac};
        my $mac = lc $i->{mac};
        $kind_of{$mac} = $i->{kind} if defined $i->{kind} && length $i->{kind};
        next unless defined $i->{machine_id} && length $i->{machine_id};
        $mid_of{$mac} = $i->{machine_id};
        push @{ $macs_of{ $i->{machine_id} } }, $mac;
    }

    # --- address rows ------------------------------------------------------------
    my (%rows_of, @self_rows);
    for my $a (@{ $m->{addresses} || [] }) {
        next unless defined $a->{addr} && $a->{mac};
        my $fam = $a->{family} // ($a->{addr} =~ /:/ ? 'v6' : 'v4');
        next unless $family eq 'any' || $fam eq $family;
        next unless defined $a->{last_observed} || $o{include_stale};
        push @{ $rows_of{ lc $a->{mac} } }, $a;
        if (($a->{source} // '') =~ /^([^:\s]+):self$/) {
            my $host = $1;
            my $how  = $match->($host);
            push @self_rows, [ $a, $host, $how ] if $how;
        }
    }

    # --- leases: per MAC the newest plausible one(s) ----------------------------
    # A lease's last_seen is NOT an observation time: bulk imports restamp every
    # row in one pass (107 of nas3's 168 leases read 2026-12-19 23:29:48/49, and
    # replication restamps them again), so ordering by it picked the winner by
    # snapshot order — 223.103, which has no expiry at all, came out "newest" for
    # clevo-lx. expires is the meaningful column when it is plausible. A MAC with
    # no plausible lease keeps its unknown ones, which rank as dead. dhcp_leases
    # is keyed (mac, ip) and keeps every address a MAC ever held; a client holds
    # one lease at a time, so older ones are dropped.
    my %leases_of;                  # mac => [{ ip, when }]
    if ($family eq 'v4' || $family eq 'any') {
        my (%known, %unknown);
        for my $l (@{ $m->{dhcp_leases} || [] }) {
            next unless $l->{mac} && $l->{ip};
            my $mac = lc $l->{mac};
            if (plausible_expires($l->{expires}, $o{expires_max})) {
                push @{ $known{$mac} }, { ip => $l->{ip}, when => $l->{expires} };
            } else {
                push @{ $unknown{$mac} }, { ip => $l->{ip}, when => '' };
            }
        }
        for my $mac (keys %known) {
            my ($top) = sort { $b->{when} cmp $a->{when} } @{ $known{$mac} };
            $leases_of{$mac} = [ grep { $_->{when} eq $top->{when} } @{ $known{$mac} } ];
        }
        $leases_of{$_} //= $unknown{$_} for keys %unknown;
    }

    # --- one MAC per address -------------------------------------------------------
    # An address belongs to one MAC at a time, so a claim that another MAC has
    # strictly newer (an observation, or a plausible lease) supersedes ours. A
    # superseded lease is dropped. So is a superseded address row that is no
    # longer live or recent: probing it would reach whichever device holds the
    # address now — Anne-s-S10's 15.170 from 12-03 is somebody else's lease
    # today, and Patio-PC's only address, 15.179 from June, is u32u's. A live
    # or recent row stays even against a newer-looking lease, because a lease's
    # expiry runs ahead of the moment it was granted; include_stale (asking
    # for everything on file) keeps them all. A tie of real timestamps never
    # disqualifies: these are often identical. A lease with NO believable
    # expiry is not a tie, though, it is no evidence at all: it goes as soon as
    # any other MAC claims the same address, even with an equally unknown
    # lease — otherwise 192.168.15.180, leased with expires NULL to sockit-netan,
    # soil-3928 and two more MACs, resolved for every one of them, and probing
    # it reached whichever device holds .180 today.
    my %claims;                     # ip => [[mac, when]]
    for my $mac (keys %rows_of) {
        push @{ $claims{ $_->{addr} } }, [ $mac, $_->{last_observed} // '' ]
            for @{ $rows_of{$mac} };
    }
    for my $mac (keys %leases_of) {
        push @{ $claims{ $_->{ip} } }, [ $mac, $_->{when} ] for @{ $leases_of{$mac} };
    }
    my $newer_elsewhere = sub {
        my ($mac, $ip, $when) = @_;
        return scalar grep { $_->[0] ne $mac && $_->[1] gt $when } @{ $claims{$ip} || [] };
    };
    my $claimed_elsewhere = sub {
        my ($mac, $ip) = @_;
        return scalar grep { $_->[0] ne $mac } @{ $claims{$ip} || [] };
    };
    for my $mac (keys %leases_of) {
        $leases_of{$mac} = [ grep {
            my ($ip, $when) = ($_->{ip}, $_->{when});
            !$newer_elsewhere->($mac, $ip, $when)
                && !($when eq '' && $claimed_elsewhere->($mac, $ip));
        } @{ $leases_of{$mac} } ];
    }
    for my $mac ($o{include_stale} ? () : keys %rows_of) {
        $rows_of{$mac} = [ grep {
            my $t = $atier->{ _key($mac, $_->{addr}) } // 'dead';
            $t eq 'live' || $t eq 'recent'
                || !$newer_elsewhere->($mac, $_->{addr}, $_->{last_observed} // '');
        } @{ $rows_of{$mac} } ];
    }
    my %kept = map { ($_ => 1) } map { @$_ } values %rows_of;
    @self_rows = grep { $kept{ $_->[0] } } @self_rows;

    # --- assemble ----------------------------------------------------------------
    my (%cand, @order);
    my $add = sub {
        my ($mac, $ip, $row, $names) = @_;
        my $k = _key($mac, $ip);
        my $c = $cand{$k};
        unless ($c) {
            push @order, $k;
            my $lease = $row ? 0 : 1;
            $c = $cand{$k} = {
                ip       => $ip,
                family   => $row ? ($row->{family} // ($ip =~ /:/ ? 'v6' : 'v4')) : 'v4',
                mac      => $mac,
                kind     => $kind_of{$mac} // '-',
                mid      => $mid_of{$mac},
                lease    => $lease,
                source   => $lease ? 'lease' : ($row->{source} // '-'),
                observed => $lease ? '-' : ($row->{last_observed} // '-'),
                live     => ($lease ? $ltier->{$k} : $atier->{$k}) // 'dead',
                rtt      => ($row && defined $row->{min_rtt_ms} && $row->{min_rtt_ms} =~ /^[\d.]+$/)
                            ? $row->{min_rtt_ms} + 0 : undef,
                names    => [],
                how      => {},
            };
            # A lease never proves an answer; at best it is recent.
            $c->{live} = 'recent' if $lease && $c->{live} eq 'live';
        }
        for my $n (@{ $names || [] }) {
            my ($name, $how) = @$n;
            push @{ $c->{names} }, $name unless exists $c->{how}{$name};
            $c->{how}{$name} = $how
                unless ($c->{how}{$name} // '') eq 'exact';
        }
        return $c;
    };
    my %self_ok;                    # mac|ip => 1: a live/recent self-report
    my $add_mac = sub {
        my ($mac, $names) = @_;
        $add->($mac, $_->{addr}, $_, $names) for @{ $rows_of{$mac} || [] };
        my %have = map { ($_->{addr} => 1) } @{ $rows_of{$mac} || [] };
        for my $l (@{ $leases_of{$mac} || [] }) {
            next if $have{ $l->{ip} };
            my $c = $add->($mac, $l->{ip}, undef, $names);
            $c->{when} = $l->{when};
        }
    };
    my %done;
    my @macs = ((sort keys %resv_names),
                map { @{ $macs_of{$_} || [] } } sort keys %mid_names);
    for my $mac (grep { !$done{$_}++ } @macs) {
        my $mid = $mid_of{$mac};
        my @names = (@{ (defined $mid && $mid_names{$mid}) || [] },
                     @{ $resv_names{$mac} || [] });
        $add_mac->($mac, \@names);
    }
    for my $s (@self_rows) {
        my ($row, $host, $how) = @$s;
        my $mac = lc $row->{mac};
        my $k   = _key($mac, $row->{addr});
        my $live = $atier->{$k} // 'dead';
        my $fresh = ($live eq 'live' || $live eq 'recent');
        # A self-report vouches for an address only inside the fleet's plan:
        # nas3 reports its lxcbr0 10.0.3.1 (kind ethernet, a burned-in-looking
        # MAC) and gateway3 its WAN address, and neither is a way to reach them.
        my $vouches = $fresh && $fleet_of->($row->{addr});
        $self_ok{$k} = 1 if $vouches;
        $add->($mac, $row->{addr}, $row, [ [ $host, $how ] ]);
        # A NIC the host says is its own right now: take the rest of it too.
        $add_mac->($mac, [ [ $host, $how ] ]) if $vouches && !$done{$mac}++;
    }

    # This host itself: its machine records (by name, or holding a NIC it
    # reported as "<self>:self") and its own addresses.
    my $self = lc($o{self_name} // '');
    $self =~ s/\..*\z//s;
    my %own = map { ($_ => 1) } @{ $o{own} || [] };
    my %self_mid;
    if (length $self) {
        for my $r (@{ $m->{machines} || [] }) {
            $self_mid{ $r->{id} } = 1
                if defined $r->{id} && lc($r->{primary_name} // '') eq $self;
        }
        for my $r (@{ $m->{hostnames} || [] }) {
            $self_mid{ $r->{machine_id} } = 1
                if defined $r->{machine_id} && lc($r->{name} // '') eq $self
                && ($r->{source} // '') eq 'self';
        }
        for my $a (@{ $m->{addresses} || [] }) {
            next unless lc($a->{source} // '') eq "$self:self" && $a->{mac};
            my $mid = $mid_of{ lc $a->{mac} };
            $self_mid{$mid} = 1 if defined $mid;
        }
    }
    my $is_own = sub {
        my ($ip) = @_;
        return $own{$ip} || $ip =~ /^127\./ || $ip eq '::1';
    };
    my $names_this_host = sub {
        my ($c) = @_;
        return 0 unless length $self && $c->{exact};
        return 1 if defined $c->{mid} && $self_mid{ $c->{mid} };
        return lc($c->{source} // '') eq "$self:self";
    };

    # The machine's own reports: an address row "<h>:self" inside the fleet,
    # where h is the queried name or a name the row's machine goes by itself
    # (its primary name, or a hostname it registered as 'self') — gateway3
    # reports 15.252 as "gateway3:self" on the machine whose reservation is
    # dell57_1. Per MAC, whether such a report is live or recent (a NIC the
    # machine vouches for now).
    my %self_names;                 # mid => { short name => 1 }
    my $short = sub { my $n = lc($_[0] // ''); $n =~ s/\..*\z//s; $n };
    for my $r (@{ $m->{machines} || [] }) {
        $self_names{ $r->{id} }{ $short->($r->{primary_name}) } = 1
            if defined $r->{id} && length($r->{primary_name} // '');
    }
    for my $r (@{ $m->{hostnames} || [] }) {
        $self_names{ $r->{machine_id} }{ $short->($r->{name}) } = 1
            if defined $r->{machine_id} && ($r->{source} // '') eq 'self' && length($r->{name} // '');
    }
    # A NIC reserved under the queried name, a leg of it (even when legs were
    # not asked for: workhorse's live NIC is reserved "workhorse-up"), or one of
    # the machine's own names or a leg of one (gateway3-down, on the machine
    # that calls itself gateway3, for a dell57_1 query) is the machine's own.
    my $resv_ident = sub {
        my ($mac) = @_;
        my $mid = $mid_of{$mac};
        for my $n (@{ $resv_all{$mac} || [] }) {
            return 1 if $match->($n, 1);
            next unless defined $mid && $self_names{$mid};
            my $sn = $short->($n);
            return 1 if grep { $sn eq $_ || index($sn, "$_-") == 0 } keys %{ $self_names{$mid} };
        }
        return 0;
    };
    my $own_report = sub {
        my ($mac, $row) = @_;
        my ($h) = ($row->{source} // '') =~ /^([^:\s]+):self$/ or return 0;
        return 0 unless $fleet_of->($row->{addr});
        return 1 if $match->($h);
        my $mid = $mid_of{$mac};
        return (defined $mid && $self_names{$mid}{ $short->($h) }) ? 1 : 0;
    };
    my %vouched;                    # mac => 1|0
    my $vouched = sub {
        my ($mac) = @_;
        return $vouched{$mac} //= (grep {
            my $t = $atier->{ _key($mac, $_->{addr}) } // 'dead';
            ($t eq 'live' || $t eq 'recent') && $own_report->($mac, $_);
        } @{ $rows_of{$mac} || [] }) ? 1 : 0;
    };

    my @out;
    for my $k (@order) {
        my $c = $cand{$k};
        $c->{when}  //= $c->{lease} ? '' : ($c->{observed} eq '-' ? '' : $c->{observed});
        $c->{exact} = (grep { $_ eq 'exact' } values %{ $c->{how} }) ? 1 : 0;
        if ($is_own->($c->{ip}) && !$names_this_host->($c)) {
            push @{ $o{own_dropped} }, $c->{ip}
                if $o{own_dropped} && !grep { $_ eq $c->{ip} } @{ $o{own_dropped} };
            next;
        }
        $c->{trust} = ($resv_names{ $c->{mac} } || $self_ok{$k}) ? 2
                    : mac_is_permanent($c->{mac})                ? 1
                    :                                              0;
        # The machine's own NIC, by more than correlation: reserved under the
        # name or a leg of it, vouched for by a live or recent report of the
        # machine's own, or reported by the machine itself at this address
        # (inside the fleet, however long ago: clevo-lx asleep for two days is
        # still clevo-lx).
        $c->{ident} = ($c->{trust} == 2 || $resv_ident->($c->{mac}) || $vouched->($c->{mac})
                       || (!$c->{lease} && $own_report->($c->{mac}, { addr => $c->{ip}, source => $c->{source} })))
                    ? 1 : 0;
        $c->{fleet} = $fleet_of->($c->{ip});
        $c->{score} = $path ? ($path->($c->{ip}, $c->{kind}, \@prefer) // 0) : 0;
        push @out, $c;
    }
    return @out;
}

# Candidates best first (see the order at the top), one per IP address. Each
# candidate also gets mtrust: for an identity candidate (ident, or trust 2) on
# a machine, the best trust among that machine's identity candidates; for any
# other, its own trust. A candidate without a fleet flag counts as inside.
sub rank {
    my $is_ident = sub {
        my ($c) = @_;
        return defined $c->{mid} && length $c->{mid} && ($c->{ident} || ($c->{trust} // 0) >= 2);
    };
    my %mt;
    for my $c (grep { $is_ident->($_) } @_) {
        my $t = $c->{trust} // 0;
        $mt{ $c->{mid} } = $t if !defined $mt{ $c->{mid} } || $mt{ $c->{mid} } < $t;
    }
    $_->{mtrust} = $is_ident->($_) ? $mt{ $_->{mid} } : ($_->{trust} // 0) for @_;
    my @c = sort {
           $b->{mtrust} <=> $a->{mtrust}
        || ($b->{fleet} // 1) <=> ($a->{fleet} // 1)
        || $LIVE_ORDER{ $b->{live} } <=> $LIVE_ORDER{ $a->{live} }
        || $a->{lease} <=> $b->{lease}
        || $b->{score} <=> $a->{score}
        || $b->{exact} <=> $a->{exact}
        || ($b->{when} // '') cmp ($a->{when} // '')
        || ($a->{rtt} // 9e9) <=> ($b->{rtt} // 9e9)
        || ip_key($a->{ip}) cmp ip_key($b->{ip})
    } @_;
    my %seen;
    return grep { !$seen{ $_->{ip} }++ } @c;
}

# --tsv, the format net-run-app parses. One header line, then one line per
# candidate in rank order; no field ever holds a tab, a newline or any other
# control character (printable() above: names come from the daemon).
sub tsv_header {
    return join "\t", '#rank', qw(ip family mac kind trust live score observed source names);
}

sub tsv_row {
    my ($rank, $c) = @_;
    return join "\t", map {
        my $v = printable(defined $_ && length $_ ? $_ : '-');
        $v =~ s/^ +| +\z//g;
        length $v ? $v : '-';
    } $rank, $c->{ip}, $c->{family}, (defined $c->{mac} ? lc $c->{mac} : undef),
      $c->{kind}, $c->{trust}, $c->{live}, int($c->{score} // 0), $c->{observed},
      $c->{source}, join(',', @{ $c->{names} || [] });
}

1;
