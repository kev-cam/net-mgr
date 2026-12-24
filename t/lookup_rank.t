#!/usr/bin/perl
# Tests NetMgr::Rank — which of a host's addresses net-lookup (and so net-ssh,
# net-vnc, ...) hands out first.
#
# The model is REAL: the rows below are nas3's own snapshot of 2026-12-23 10:32
# for clevo-lx, lenny, the Nighthawk APs and Anne-s-S10, reduced to the tables
# net-lookup reads. Liveness is what the daemon would answer at that moment for
# `last_observed > ago(N)` (sim_daemon below does the same comparison on the
# same local-time strings). Each case is a way the old ranking went wrong:
#   - clevo-lx came back as its dead onboard card 223.250 (or worse, a roaming
#     USB dongle reserved as "usb15_1"), never its fresh self-reported
#     223.117 / 15.135, because ANY reserved MAC got trust 2;
#   - lenny came back as its dead USB dongle while the laptop answers as the
#     leg lenny-air;
#   - seven bulk-restamped leases of clevo-lx's old card tied on last_seen, and
#     the one with no expiry at all (223.103) won by snapshot order;
#   - the '$host.*' glob turned Nighthawk into NighthawkX6-1.
# A second set of rows (after the '--- nas3' / '--- local' markers below) is the
# real nas3, gateway3/dell57_1, workhorse, spectre-vbox and 192.168.15.180 rows
# from BOTH daemons' snapshots of the same moment — nas3's own (the master) and
# spectre-vbox's follower — for the ways the first version of this ranking went
# wrong in review:
#   - nas3 resolved to its LXC bridge 10.0.3.1, and gateway3 could resolve to
#     its WAN address, because any fresh self-report earned trust 2;
#   - workhorse resolved to its NIC dead since 12-14 and dell57_1.* to an
#     address on a retired subnet, because trust was judged per NIC;
#   - sockit-netan (and three more MACs) all resolved to 192.168.15.180 through
#     leases with no expiry at all;
#   - an LXC caller would rank nas3's 10.0.3.1 first and reach ITSELF, and
#     spectre-vbox resolved "spectre" to its own address;
#   - names went to the terminal with their control characters;
#   - per-machine trust then reached every MAC on the record: clevo resolved to
#     an Amazon device's unreserved MAC correlated onto clevo's machine, and a
#     live usb15_1 dongle would beat clevo-lx's own recent self-reports; and a
#     NIC's own trust outranked path, so plain nas3 on the follower gave
#     223.220 even to a 15.x caller.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use JSON::PP;
use Time::Local qw(timegm);
use NetMgr::Rank qw(name_matcher mac_is_permanent tier_map plausible_expires
                    name_hits candidates rank path_score in_fleet printable
                    tsv_header tsv_row);

my %CHUNK = ('' => '');
{
    my $k = '';
    while (my $line = <DATA>) {
        if ($line =~ /^--- (\w+)$/) { $k = $1; next }
        $CHUNK{$k} .= $line;
    }
}
my $FIX  = decode_json($CHUNK{''});
my %REAL = map { ($_ => decode_json($CHUNK{$_})) } qw(nas3 local);

# The snapshot's moment, and the daemon's view of it. The daemon compares in
# its own timezone; doing the arithmetic on the strings as calendar values here
# gives the same thresholds, whatever timezone the test runs in.
my $NOW = '2026-12-23 10:32:30';
sub minus {
    my ($s, $secs) = @_;
    my @t = $s =~ /^(\d+)-(\d+)-(\d+) (\d+):(\d+):(\d+)/ or die "bad stamp $s";
    my @g = gmtime(timegm($t[5], $t[4], $t[3], $t[2], $t[1] - 1, $t[0]) - $secs);
    return sprintf '%04d-%02d-%02d %02d:%02d:%02d', $g[5] + 1900, $g[4] + 1, @g[3, 2, 1, 0];
}
my $CEILING = '2027-12-24 10:32:30';

# What `SUBSCRIBE ... WHERE last_observed > ago(N)` returns, per window, and
# the two lease windows (running / ran out within a week; NULL never matches).
sub sim_daemon {
    my ($m, $now) = @_;
    my $after = sub { my ($v, $secs) = @_; defined $v && $v gt minus($now, $secs) };
    my %a = map { my $s = $_->[1];
                  ($_->[0] => [ grep { $after->($_->{last_observed}, $s) } @{ $m->{addresses} } ]) }
            [ live => 900 ], [ recent => 86400 ], [ stale => 604800 ];
    my $sane = sub { defined $_[0] && $_[0] lt $CEILING };
    my @running = grep { $sane->($_->{expires}) && $after->($_->{expires}, 0) } @{ $m->{dhcp_leases} };
    my @week    = grep { $sane->($_->{expires}) && $after->($_->{expires}, 604800) } @{ $m->{dhcp_leases} };
    return (tier_map(%a), tier_map(field => 'ip', recent => \@running, stale => \@week));
}

# A fresh deep copy of the fixture, optionally edited, with liveness applied.
# Paper-only rows are left out the way net-lookup's default WHERE leaves them out.
sub model {
    my (%o) = @_;
    my $m = decode_json(encode_json($o{real} ? $REAL{ $o{real} } : $FIX));
    $o{edit}->($m) if $o{edit};
    $m->{addresses} = [ grep { defined $_->{last_observed} } @{ $m->{addresses} } ]
        unless $o{include_stale};
    @$m{qw(addr_tier lease_tier)} = sim_daemon($m, $o{now} // $NOW);
    return $m;
}

# Path score as seen from the VM the bug was found on (no local subnet at all,
# everything routable) unless nets are given — e.g. lenny's own 15.x Wi-Fi.
# The caller's non-virtual nets are fleet subnets too, as net-lookup passes
# them; own (default: the nets' own addresses) / self_name stand for this host.
sub lookup {
    my ($m, %o) = @_;
    my $match = name_matcher(%{ $o{q} });
    my $nets  = $o{nets} || [];
    return rank(candidates($m,
        match       => $match,
        family      => $o{family} // 'v4',
        include_stale => $o{include_stale},
        expires_max => $CEILING,
        fleet       => [ map { $_->{cidr} } grep { !$_->{virtual} } @$nets ],
        own         => $o{own} || [ map { $_->{addr} } grep { $_->{addr} } @$nets ],
        self_name   => $o{self_name},
        path        => sub { path_score($_[0], $_[1], nets => $nets,
                                        route => sub { 1 }, prefer => $_[2]) },
    ));
}
sub ips  { join ' ', map { $_->{ip} } @_ }
sub find { my ($ip, @c) = @_; (grep { $_->{ip} eq $ip } @c)[0] }

# ---- names: --exact and --legs ------------------------------------------------
{
    my $m = name_matcher(exact => 'lenny', legs => 1);
    is($m->('lenny'),              'exact', 'exact: the name itself');
    is($m->('LENNY'),              'exact', 'exact: case-insensitive');
    is($m->('lenny.grfx.com'),     'exact', 'exact: NAME.<domain> is the same name');
    is($m->('lenny-air'),          'leg',   'legs: NAME-<suffix>');
    is($m->('lenny-air.grfx.com'), 'leg',   'legs: NAME-<suffix>.<domain>');
    is($m->('lennyx'),             '',      'legs: no hyphen, no leg');
    is($m->('lenny-'),             '',      'legs: empty suffix is not a leg');
    is($m->('xlenny'),             '',      'exact: anchored at the start');
    my $nl = name_matcher(exact => 'lenny');
    is($nl->('lenny-air'),         '',      'without --legs a leg does not match');
    my $nh = name_matcher(exact => 'Nighthawk', legs => 1);
    is($nh->('NighthawkX6-1'),     '',      'NighthawkX6-1 is not a leg of Nighthawk');
    is($nh->('nighthawk-2'),       'leg',   '...but Nighthawk-2 would be');
    is(name_matcher(exact => 'wc1', legs => 1)->('wc10'), '', 'wc10 is not wc1');
    is(name_matcher(exact => 'clevo.lx')->('clevo-lx'), '',  'exact is literal: a dot is a dot');
    my $rx = name_matcher(regex => 'nas3(|-.*)');
    is(join(',', map { $rx->($_) || 'no' } qw(nas3 nas3-up nas3x Nas3)),
       'exact,exact,no,no', 'regex mode: wrapped ^(?:...)$, case as typed');
}

# ---- clevo-lx: its own fresh self-reports win ------------------------------------
{
    my $m = model();
    my @c = lookup($m, q => { exact => 'clevo-lx', legs => 1 });
    is(ips(@c[0, 1]), '192.168.223.117 192.168.15.135',
       'clevo-lx: the two live clevo-lx:self addresses rank first');
    is_deeply([ map { [ $_->{trust}, $_->{live} ] } @c[0, 1] ], [ [ 2, 'live' ], [ 2, 'live' ] ],
       'clevo-lx: ...as trust 2 (self-reported, live)');
    is(ips(@c), '192.168.223.117 192.168.15.135 192.168.223.250 192.168.223.128 '
              . '192.168.15.230 192.168.223.110 192.168.15.112',
       'clevo-lx: the full order (dead cards after, lease-only last)');
    my $old = find('192.168.223.250', @c);
    is_deeply([ $old->{trust}, $old->{live} ], [ 2, 'dead' ],
       'clevo-lx: the reserved onboard card keeps trust 2 but is dead');

    # From lenny's Wi-Fi (192.168.15.0/24) the same-subnet card comes first.
    my @w = lookup($m, q => { exact => 'clevo-lx', legs => 1 },
                   nets => [ { cidr => '192.168.15.0/24' } ]);
    is(ips(@w[0, 1]), '192.168.15.135 192.168.223.117',
       'clevo-lx from a 15.x host: on-subnet 15.135 first, 223.117 second');
    is($w[0]{score}, 5, 'clevo-lx from a 15.x host: +4 local +1 route (wifi, no +2)');

    # The historical regex form reaches the same answer.
    my @r = lookup($m, q => { regex => 'clevo-lx' });
    is(ips(@r[0, 1]), '192.168.223.117 192.168.15.135', 'regex clevo-lx: same top two');
}

# ---- a reserved dongle is not clevo-lx's identity ---------------------------------
{
    my $m = model();
    ok(grep({ $_->{name} eq 'usb15_1' && $_->{mac} eq '00:e0:4c:68:0a:b8' } @{ $m->{dhcp_reservations} }),
       'fixture: the dongle on clevo-lx IS reserved, as usb15_1');
    my @c = lookup($m, q => { exact => 'clevo-lx', legs => 1 });
    my @dongle = grep { $_->{mac} eq '00:e0:4c:68:0a:b8' } @c;
    is(scalar @dongle, 2, 'usb15_1 dongle: its address and its lease are candidates');
    is_deeply([ map { $_->{trust} } @dongle ], [ 1, 1 ],
       'usb15_1 dongle: trust 1 for a clevo-lx query (was 2 for any reserved MAC)');
    is(find('192.168.223.128', @c)->{source}, 'clevo-lx:self',
       'usb15_1 dongle: a self-report, but dead, so it earns nothing');
    my @u = lookup($m, q => { exact => 'usb15_1' });
    is_deeply([ map { $_->{trust} } @u ], [ 2, 2 ], 'usb15_1 query: now the reservation counts');
}

# ---- lenny: the live leg beats the dead exact name ----------------------------------
{
    my $m = model();
    my @c = lookup($m, q => { exact => 'lenny', legs => 1 });
    is(ips(@c), '192.168.15.237 192.168.223.205',
       'lenny --legs: lenny-air (stale, 12-20) before lenny\'s dongle (dead, 10-11)');
    is_deeply([ map { [ $_->{trust}, $_->{live}, $_->{exact} ] } @c ],
              [ [ 2, 'stale', 0 ], [ 2, 'dead', 1 ] ],
       'lenny --legs: both reserved (trust 2); liveness decides before exact-vs-leg');
    is(join(',', @{ $c[0]{names} }), 'lenny-air,lenny-air.grfx.com', 'lenny --legs: leg names reported');
    is(ips(lookup($m, q => { exact => 'lenny' })), '192.168.223.205',
       'lenny without --legs: only the exact name');

    # Same trust and liveness: the exact name wins even when it is older.
    my $m2 = model(edit => sub {
        $_->{last_observed} = '2026-12-20 09:00:00'
            for grep { $_->{addr} eq '192.168.223.205' } @{ $_[0]{addresses} };
    });
    is(ips(lookup($m2, q => { exact => 'lenny', legs => 1 })), '192.168.223.205 192.168.15.237',
       'lenny --legs, both stale: exact before leg');
}

# ---- Nighthawk ----------------------------------------------------------------------------
{
    my @c = lookup(model(), q => { exact => 'Nighthawk', legs => 1 });
    is(ips(@c), '192.168.15.19', 'Nighthawk --legs: only Nighthawk, not NighthawkX6-1/-2');
}

# ---- leases ---------------------------------------------------------------------------------
{
    ok(!plausible_expires(undef, $CEILING),                 'expires NULL is unknown');
    ok(!plausible_expires('1970-01-21 10:21:23', $CEILING), 'expires 1970 is unknown');
    ok(!plausible_expires('2000-12-31 23:59:59', $CEILING), 'expires before 2001 is unknown');
    ok(!plausible_expires('2099-01-01 00:00:00', $CEILING), 'expires a year out is unknown');
    ok(plausible_expires('2026-12-24 10:27:26', $CEILING),  'a real expiry is plausible');

    my $m = model();
    my @c = lookup($m, q => { exact => 'clevo-lx', legs => 1 });
    my $l = find('192.168.15.112', @c);
    is_deeply([ @$l{qw(source live observed)} ], [ 'lease', 'dead', '-' ],
       '15.112 (expires 1970): lease-only, dead, no observation time');
    my %bulk = map { ($_ => 1) } qw(192.168.223.103 192.168.223.63 192.168.223.64
                                    192.168.223.86 192.168.223.93 192.168.223.95);
    is(scalar(grep { $bulk{ $_->{ip} } } @c), 0,
       'old card\'s bulk-stamped leases: superseded by its newest plausible one (223.250)');
    is(scalar(grep { $_->{ip} eq '192.168.223.250' } @c), 1, '223.250 appears once...');
    is(find('192.168.223.250', @c)->{source}, 'net-import-dnsmasq:wndr6400-down',
       '...as the real address row, not the lease');

    # All seven expiries unknown: every lease ties, and none may outrank the
    # card's real address row; the result must not depend on row order either.
    my $unk = sub {
        my ($m, $rev) = @_;
        delete $_->{expires} for grep { $_->{mac} eq '80:fa:5b:80:dd:79' } @{ $m->{dhcp_leases} };
        @{ $m->{dhcp_leases} } = reverse @{ $m->{dhcp_leases} } if $rev;
    };
    my @u  = lookup(model(edit => sub { $unk->($_[0], 0) }), q => { exact => 'clevo-lx' });
    my @ur = lookup(model(edit => sub { $unk->($_[0], 1) }), q => { exact => 'clevo-lx' });
    my @card = grep { $_->{mac} eq '80:fa:5b:80:dd:79' } @u;
    is($card[0]{ip}, '192.168.223.250', 'unknown expiries: the real row ranks first for that card');
    is_deeply([ map { $_->{source} } @card[1 .. $#card] ], [ ('lease') x $#card ],
       'unknown expiries: every lease-only row ranks below it');
    ok(!grep({ $_->{ip} eq '192.168.223.64' || $_->{ip} eq '192.168.223.93' } @card),
       'unknown expiries: leases on addresses another MAC was seen on later are dropped');
    is(ips(@u), ips(@ur), 'unknown expiries: order does not depend on snapshot order');
}

# ---- a running lease, and an address somebody else now holds ----------------------------
{
    my @c = lookup(model(), q => { exact => 'Anne-s-S10' });
    is(ips(@c), '192.168.15.163 192.168.15.87',
       'Anne-s-S10: running lease 15.163 first; 15.170 (now another MAC\'s lease) dropped');
    is_deeply([ map { [ $_->{trust}, $_->{live}, $_->{source} ] } @c ],
              [ [ 1, 'recent', 'lease' ], [ 0, 'dead', '192.168.15.151:DHCP' ] ],
       'Anne-s-S10: a lease is at best recent; the randomised MAC is trust 0');
    my @k = lookup(model(edit => sub {
        @{ $_[0]{dhcp_leases} } = grep { $_->{mac} ne 'd2:2c:d1:02:60:aa' } @{ $_[0]{dhcp_leases} };
    }), q => { exact => 'Anne-s-S10' });
    is(ips(@k), '192.168.15.163 192.168.15.170 192.168.15.87',
       'Anne-s-S10: without the other lease, 15.170 is back (dead, after the running lease)');
    my @all = lookup(model(include_stale => 1), q => { exact => 'Anne-s-S10' }, include_stale => 1);
    is(ips(@all), '192.168.15.163 192.168.15.170 192.168.223.189 192.168.15.87',
       'Anne-s-S10 --include-stale: the superseded and the paper-only rows are back (trust 1 before 0)');
    # Same liveness: an observation beats a lease.
    my @s = lookup(model(edit => sub {
        $_->{last_observed} = '2026-12-23 09:00:00'
            for grep { $_->{addr} eq '192.168.15.170' } @{ $_[0]{addresses} };
        @{ $_[0]{dhcp_leases} } = grep { $_->{mac} ne 'd2:2c:d1:02:60:aa' } @{ $_[0]{dhcp_leases} };
    }), q => { exact => 'Anne-s-S10' });
    is(ips(@s[0, 1]), '192.168.15.170 192.168.15.163',
       'Anne-s-S10: both recent: the real address row before the lease-only one');
}

# ---- follower view: self-reported NICs that lost their machine link -----------------------
{
    my $m = model(edit => sub {
        for my $i (@{ $_[0]{interfaces} }) {
            $i->{machine_id} = undef if $i->{mac} =~ /^(?:98:bb:1e|d4:d8:53)/;
        }
        for my $a (@{ $_[0]{addresses} }) {
            $a->{last_observed} = '2026-12-22 20:15:13' if ($a->{source} // '') eq 'clevo-lx:self'
                                                        && $a->{addr} =~ /\.(?:117|135)$/;
        }
    });
    my @c = lookup($m, q => { exact => 'clevo-lx', legs => 1 });
    is(ips(@c[0, 1]), '192.168.223.117 192.168.15.135',
       'follower: machine_id NULL, frozen at 20:15 yesterday — still found, still first');
    is_deeply([ map { [ $_->{trust}, $_->{live}, $_->{mid} ] } @c[0, 1] ],
              [ [ 2, 'recent', undef ], [ 2, 'recent', undef ] ],
       'follower: found through the "clevo-lx:self" source, trust 2 while recent');
}

# ---- families -----------------------------------------------------------------------------------
{
    my $m = model();
    my @v6 = lookup($m, q => { exact => 'clevo-lx' }, family => 'v6');
    is(ips(@v6), '2607:fb91:1bc6:10dd:cc5d:4687:15d4:e865', '--family v6: the v6 address only');
    is($v6[0]{family}, 'v6', '--family v6: family column');
    my @any = lookup($m, q => { exact => 'clevo-lx' }, family => 'any');
    is(scalar @any, 8, '--family any: v4 and v6 together');
}

# ---- --tsv ----------------------------------------------------------------------------------------
{
    is(tsv_header(), "#rank\tip\tfamily\tmac\tkind\ttrust\tlive\tscore\tobserved\tsource\tnames",
       'tsv header is exactly the contract');
    my @c = lookup(model(), q => { exact => 'clevo-lx', legs => 1 });
    is(tsv_row(1, $c[0]),
       "1\t192.168.223.117\tv4\t98:bb:1e:1f:7e:55\tethernet\t2\tlive\t3\t2026-12-23 10:31:58\tclevo-lx:self\tclevo-lx",
       'tsv row: a self-reported live address');
    is(tsv_row(7, $c[6]),
       "7\t192.168.15.112\tv4\t00:e0:4c:68:0a:b8\tethernet\t1\tdead\t3\t-\tlease\tclevo-lx",
       'tsv row: a lease-only row');
    my $odd = { ip => '10.0.0.1', family => 'v4', mac => 'AA:BB:CC:DD:EE:FF', kind => '',
                trust => 1, live => 'dead', score => 2.0, observed => undef,
                source => "a\tb", names => [ "x\ny", 'z' ] };
    my @f = split /\t/, tsv_row(3, $odd), -1;
    is(scalar @f, 11, 'tsv row: always 11 fields');
    is_deeply([ @f[3, 4, 8, 9, 10] ], [ 'aa:bb:cc:dd:ee:ff', '-', '-', 'a b', 'x y,z' ],
       'tsv row: mac lowercased, empty -> "-", tabs and newlines -> spaces');
}

# ---- smaller pieces ----------------------------------------------------------------------------------
{
    my $m = model();
    ok(!name_hits($m, name_matcher(exact => 'nosuchhost')), 'name_hits: unknown name');
    ok(name_hits($m, name_matcher(exact => 'clevo-lx')),    'name_hits: known name');

    is(mac_is_permanent('d4:53:83:b2:c9:be'), 1, 'burned-in MAC is permanent');
    is(mac_is_permanent('4a:b5:2c:56:ac:fb'), 0, 'locally-administered MAC is not');

    my $t = tier_map(live => [ { mac => 'AA:00:00:00:00:01', addr => '10.0.0.1' } ],
                     stale => [ { mac => 'aa:00:00:00:00:01', addr => '10.0.0.1' },
                                { mac => 'aa:00:00:00:00:02', addr => '10.0.0.2' } ]);
    is_deeply($t, { 'aa:00:00:00:00:01|10.0.0.1' => 'live', 'aa:00:00:00:00:02|10.0.0.2' => 'stale' },
       'tier_map: narrowest window wins; MACs folded to lower case');

    my @nets = ({ cidr => '192.168.15.0/24' });
    is(path_score('192.168.15.9', 'ethernet', nets => \@nets, route => sub { 1 }), 7,
       'path: local wired routable = 7');
    is(path_score('192.168.15.9', 'wifi', nets => \@nets, route => sub { 1 }), 5,
       'path: local wifi routable = 5');
    is(path_score('192.168.223.9', 'ethernet', nets => \@nets, route => sub { 0 }), 2,
       'path: far wired, no route = 2');
    is(path_score('192.168.223.9', 'unknown', nets => \@nets), 1,
       'path: no route probe at all is neutral (+1), not a penalty');
    is(path_score('192.168.223.9', 'ethernet', nets => [], route => sub { 1 },
                  prefer => [ '192.168.223.0/24' ]), 4,
       'path: prefer_subnet_cidr +1');

    my @d = rank({ ip => '10.0.0.1', mac => 'a', trust => 1, live => 'dead', lease => 0, score => 0, exact => 1 },
                 { ip => '10.0.0.1', mac => 'b', trust => 2, live => 'dead', lease => 0, score => 0, exact => 1 },
                 { ip => '10.0.0.2', mac => 'c', trust => 0, live => 'live', lease => 0, score => 9, exact => 1 });
    is(join(' ', map { "$_->{ip}/$_->{mac}" } @d), '10.0.0.1/b 10.0.0.2/c',
       'rank: one line per IP, the better-ranked one kept; trust before liveness');
    my @r = rank(map { { ip => $_->[0], trust => 1, live => 'stale', lease => 0, score => 3,
                         exact => 1, when => $_->[1], rtt => $_->[2] } }
                 [ '10.0.0.9', '2026-12-20 10:00:00', undef ],
                 [ '10.0.0.3', '2026-12-21 10:00:00', 9 ],
                 [ '10.0.0.4', '2026-12-21 10:00:00', 2 ],
                 [ '10.0.0.10', '2026-12-21 10:00:00', 2 ]);
    is(ips(@r), '10.0.0.4 10.0.0.10 10.0.0.3 10.0.0.9',
       'rank: newest first, then lower RTT, then numeric (not text) address order');
}

# ==== review findings, on the real rows of both daemons ============================

my %DAEMON = (nas3 => 'nas3 daemon (master)', local => 'follower (spectre-vbox)');
sub top { my @c = @_; return @c ? $c[0]{ip} : '(none)' }
sub fleet_first {      # every fleet address before every non-fleet one
    my @c = @_;
    my $seen_out = 0;
    for (@c) { return 0 if $_->{fleet} && $seen_out; $seen_out ||= !$_->{fleet} }
    return 1;
}

# ---- self-reports vouch only inside the fleet's subnets: nas3's lxcbr0 ----------
for my $d (qw(nas3 local)) {
    my $m = model(real => $d);
    for my $q ([ 'nas3', { regex => 'nas3' } ], [ '=nas3', { regex => '.*nas3' } ],
               [ '--exact nas3', { exact => 'nas3' } ], [ '--exact nas3 --legs', { exact => 'nas3', legs => 1 } ]) {
        my ($label, $q) = @$q;
        my @c = lookup($m, q => $q);
        like(top(@c), qr/^192\.168\.(?:15\.104|223\.220)$/, "$DAEMON{$d}: net-lookup $label -> a LAN NIC, not 10.0.3.1");
        my $br = find('10.0.3.1', @c);
        ok($br && $br->{trust} == 1 && !$br->{fleet},
           "$DAEMON{$d}: $label: 10.0.3.1 (lxcbr0, nas3:self) is trust 1 and outside the fleet");
        ok(fleet_first(@c), "$DAEMON{$d}: $label: it ranks after every fleet address");
    }
}
{
    # nas3's 5-minute self-inventory stamps 10.0.3.1 a second after 15.104.
    my $skew = sub {
        for (@{ $_[0]{addresses} }) {
            $_->{last_observed} = '2026-12-23 10:30:59' if $_->{addr} eq '192.168.15.104';
            $_->{last_observed} = '2026-12-23 10:31:00' if $_->{addr} eq '10.0.3.1';
        }
    };
    is(top(lookup(model(real => 'nas3', edit => $skew), q => { regex => 'nas3' })), '192.168.15.104',
       'nas3 daemon, 10.0.3.1 stamped 1 s later: still 15.104');
    my $norrt = sub { $skew->(@_); delete $_->{min_rtt_ms} for @{ $_[0]{addresses} } };
    is(top(lookup(model(real => 'nas3', edit => $norrt), q => { regex => 'nas3' })), '192.168.15.104',
       '... and without its rtt tie-break');
    # Follower, both rows stale (three days on), and after the replication fix
    # (every nas3 row a nas3:self row, no rtt anywhere).
    my @st = lookup(model(real => 'local', now => '2026-12-25 22:00:00'), q => { regex => 'nas3' });
    isnt(top(@st), '10.0.3.1', 'follower, every nas3 row stale: not 10.0.3.1 (it used to win on ip_key)');
    my @fx = lookup(model(real => 'local', edit => sub {
        $_->{source} = 'nas3:self' for grep { ($_->{source} // '') eq 'nas3:dhcp.master' } @{ $_[0]{addresses} };
    }), q => { regex => 'nas3' });
    like(top(@fx), qr/^192\.168\./, 'follower with every row nas3:self: a LAN NIC first');
    is(find('10.0.3.1', @fx)->{trust}, 1, '... and 10.0.3.1 still earns no self-trust');
}

# ---- gateway3: its WAN address never wins ------------------------------------------
for my $d (qw(nas3 local)) {
    # Its self-inventory has just run (it last did on 12-19): every gateway3:self
    # row is live. On the follower 15.252's row is nas3:dhcp.master, so it stays
    # stale while the WAN row is live.
    my $m = model(real => $d, edit => sub {
        $_->{last_observed} = '2026-12-23 10:30:00'
            for grep { ($_->{source} // '') eq 'gateway3:self' && ($_->{last_observed} // '') ge '2026-12-19' }
                @{ $_[0]{addresses} };
    });
    for my $q ([ 'gateway3', { regex => 'gateway3' } ], [ 'gateway3.*', { regex => 'gateway3.*' } ],
               [ '--exact gateway3 --legs', { exact => 'gateway3', legs => 1 } ]) {
        my @c = lookup($m, q => $q->[1]);
        is(top(@c), '192.168.15.252', "$DAEMON{$d}, gateway3 self-report fresh: $q->[0] -> 15.252");
        my $wan = find('24.6.37.247', @c);
        ok($wan && $wan->{trust} == 0 && !$wan->{fleet} && $wan->{live} eq 'live',
           "$DAEMON{$d}: $q->[0]: the live WAN address is trust 0 and outside the fleet");
    }
    is(top(lookup(model(real => $d), q => { regex => 'gateway3' })), '192.168.15.252',
       "$DAEMON{$d}, as snapshotted: gateway3 -> 15.252");
}
{
    # A self-report outside the fleet no longer pulls in the rest of its NIC
    # (on a follower the NIC's machine link may be missing); one inside does.
    my $m = { machines => [], interfaces => [ { mac => '00:16:3e:00:00:00', kind => 'ethernet' },
                                              { mac => '00:aa:00:00:00:01', kind => 'ethernet' } ],
              addresses => [ { mac => '00:16:3e:00:00:00', addr => '10.0.3.1', family => 'v4', source => 'box:self', last_observed => 'x' },
                             { mac => '00:16:3e:00:00:00', addr => '10.0.3.7', family => 'v4', source => 'scan', last_observed => 'x' },
                             { mac => '00:aa:00:00:00:01', addr => '192.168.15.9', family => 'v4', source => 'box:self', last_observed => 'x' },
                             { mac => '00:aa:00:00:00:01', addr => '192.168.15.77', family => 'v4', source => 'scan', last_observed => 'x' } ],
              dhcp_reservations => [ { mac => '00:bb:00:00:00:01', name => 'other', subnet_cidr => '192.168.15.0/24' } ],
              addr_tier => { map { ($_ => 'live') } '00:16:3e:00:00:00|10.0.3.1', '00:aa:00:00:00:01|192.168.15.9' } };
    my @c = rank(candidates($m, match => name_matcher(exact => 'box')));
    is(ips(@c), '192.168.15.9 192.168.15.77 10.0.3.1',
       'self pull-in: the fleet NIC brings its other address, the bridge NIC does not');
    is(join(' ', map { "$_->{trust}$_->{fleet}" } @c), '21 11 10', '... trust/fleet: 2/in, 1/in, 1/out');
    ok(in_fleet('10.0.3.1', []) && !in_fleet('10.0.3.1', [ '192.168.15.0/24' ]),
       'in_fleet: with no fleet subnets everything is inside; with some, only those');
    ok(!in_fleet('169.254.5.79', []) && !in_fleet('127.0.0.1', []) && !in_fleet('fe80::1', [])
       && in_fleet('2607:fb91::1', [ '192.168.15.0/24' ]),
       'in_fleet: link-local and loopback never; other v6 always (no v6 plan to judge it by)');
}

# ---- identity per machine: a machine's live NIC beats its dead reserved one ----
for my $d (qw(nas3 local)) {
    my $m = model(real => $d);
    for my $q ([ 'workhorse', { regex => 'workhorse' } ], [ '=workhorse', { regex => '.*workhorse' } ],
               [ '--exact workhorse', { exact => 'workhorse' } ]) {
        my @c = lookup($m, q => $q->[1]);
        is(top(@c), '192.168.15.22', "$DAEMON{$d}: $q->[0] -> 15.22 (the NIC reserved workhorse-up, seen 12-22/23)");
        my ($live, $dead) = (find('192.168.15.22', @c), find('192.168.223.227', @c));
        is_deeply([ map { [ $_->{mtrust}, $_->{trust}, $_->{live} ] } $live, $dead ],
                  [ [ 2, 1, $d eq 'nas3' ? 'recent' : 'stale' ], [ 2, 2, 'dead' ] ],
                  "$DAEMON{$d}: $q->[0]: both on machine trust 2; 223.227 keeps its own trust 2 but is dead");
    }
    is(top(lookup(model(real => $d, include_stale => 1), q => { regex => 'workhorse' }, include_stale => 1)),
       '192.168.15.22', "$DAEMON{$d}: --include-stale workhorse (net-set) -> 15.22");
    my @g = lookup($m, q => { regex => 'dell57_1.*' });
    is(top(@g), '192.168.15.252', "$DAEMON{$d}: 'dell57_1.*' (net-fw, net-audit) -> 15.252, not 192.168.0.154");
    ok(find('192.168.0.154', @g)->{trust} == 2 && find('192.168.0.154', @g)->{live} eq 'dead',
       "$DAEMON{$d}: ... 0.154 (reserved dell57_1-air) is trust 2 but dead since 09-27");
}
{
    # A wrong machine still never beats the right one, however live it is.
    my @c = rank({ ip => '10.0.0.1', mid => 'A', trust => 2, live => 'dead', lease => 0, score => 0, exact => 1 },
                 { ip => '10.0.0.2', mid => 'A', trust => 1, ident => 1, live => 'recent', lease => 0, score => 0, exact => 1 },
                 { ip => '10.0.0.3', mid => 'B', trust => 1, live => 'live', lease => 0, score => 9, exact => 1 },
                 { ip => '10.0.0.4', trust => 1, live => 'live', lease => 0, score => 9, exact => 1 });
    is(ips(@c), '10.0.0.2 10.0.0.1 10.0.0.3 10.0.0.4',
       'rank: machine A (has a trust-2 NIC) first, its recent identity NIC before its dead one; then the trust-1 rest');
    # Only the machine's identity NICs share its trust: a MAC correlation alone
    # put on the record stands on its own.
    @c = rank({ ip => '10.0.0.1', mid => 'A', trust => 2, live => 'dead', lease => 0, score => 0, exact => 1 },
              { ip => '10.0.0.2', mid => 'A', trust => 1, ident => 0, live => 'live', lease => 0, score => 9, exact => 1 },
              { ip => '10.0.0.3', mid => 'B', trust => 1, live => 'recent', lease => 0, score => 0, exact => 1 });
    is(ips(@c), '10.0.0.1 10.0.0.2 10.0.0.3',
       'rank: a live but merely correlated NIC of machine A does not take A\'s trust: the dead reserved NIC first');
    is_deeply([ map { $_->{mtrust} } @c ], [ 2, 1, 1 ], 'rank: ... mtrust 2 / 1 / 1');
    # Within the machine, path before the NIC's own trust.
    @c = rank({ ip => '10.0.0.9', mid => 'A', trust => 2, live => 'recent', lease => 0, score => 3, exact => 1 },
              { ip => '10.0.0.8', mid => 'A', trust => 1, ident => 1, live => 'recent', lease => 0, score => 7, exact => 1 });
    is(ips(@c), '10.0.0.8 10.0.0.9', 'rank: two identity NICs, equally live: the better path wins, not the higher own trust');
}

# ---- only the machine's own NICs share its trust (clevo, the usb15_1 dongle) ----
{
    # clevo's record (machine 79) holds its reserved NIC (223.224, dead since
    # April) and an Amazon device's unreserved MAC that correlation put there,
    # live on 15.183. Asking for clevo must not give the Amazon device.
    my $m = model();
    # (Not --legs: clevo-lx is a leg of clevo by the hyphen convention.)
    for my $q ([ 'clevo', { regex => 'clevo' } ], [ '=clevo', { regex => '.*clevo' } ],
               [ '--exact clevo', { exact => 'clevo' } ]) {
        my @c = lookup($m, q => $q->[1]);
        is(top(@c), '192.168.223.224', "clevo: $q->[0] -> its reserved 223.224, not the Amazon MAC's live 15.183");
        my $amz = find('192.168.15.183', @c);
        is_deeply([ @$amz{qw(trust ident mtrust live)} ], [ 1, 0, 1, 'live' ],
                  "clevo: $q->[0]: 15.183 (00:bb:3a, unreserved) is no identity NIC of clevo: mtrust 1");
    }
    my @w = lookup($m, q => { regex => 'clevo' }, nets => [ { cidr => '192.168.15.0/24', addr => '192.168.15.50' } ]);
    is(top(@w), '192.168.223.224', 'clevo from a 15.x caller: still the reserved NIC (path never beats identity)');

    # The usb15_1 dongle, linked to clevo-lx's machine, is live in another box
    # at its reserved 15.112, while clevo-lx sleeps (its self-reports 3 h old).
    my $d = model(edit => sub {
        my $mm = shift;
        for (@{ $mm->{addresses} }) {
            $_->{last_observed} = '2026-12-23 07:30:00'
                if ($_->{source} // '') eq 'clevo-lx:self' && $_->{addr} =~ /^192\.168\.(?:223\.117|15\.135)$/;
        }
        push @{ $mm->{addresses} }, { mac => '00:e0:4c:68:0a:b8', addr => '192.168.15.112', family => 'v4',
                                      last_observed => '2026-12-23 10:31:00', source => '192.168.15.252:7533:dnsmasq' };
    });
    for my $nets ([], [ { cidr => '192.168.15.0/24', addr => '192.168.15.50' } ]) {
        my @c = lookup($d, q => { exact => 'clevo-lx', legs => 1 }, nets => $nets);
        my $from = @$nets ? 'from a 15.x caller' : 'from nowhere in particular';
        is(ips(@c[0, 1]), '192.168.223.117 192.168.15.135' =~ s/^(\S+) (\S+)$/@$nets ? "$2 $1" : "$1 $2"/er,
           "dongle live elsewhere, clevo-lx asleep, $from: clevo-lx's own recent self-reports first");
        my $dg = find('192.168.15.112', @c);
        is_deeply([ @$dg{qw(trust ident mtrust live)} ], [ 1, 0, 1, 'live' ],
                  "dongle, $from: 15.112 is live but no identity NIC of clevo-lx (reserved usb15_1): mtrust 1");
        my ($pos) = grep { $c[$_]{ip} eq '192.168.15.112' } 0 .. $#c;
        ok(!grep({ $_->{mtrust} == 2 } @c[$pos + 1 .. $#c]), "dongle, $from: it ranks after every identity candidate of clevo-lx");
        my $old = find('192.168.223.128', @c);
        is_deeply([ @$old{qw(ident live)} ], [ 1, 'dead' ],
                  "dongle, $from: its old clevo-lx:self row (223.128) is clevo-lx's own report, but dead");
    }
    # Two days asleep: the self-reports are stale, no longer trust 2, still identity.
    my $s = model(edit => sub {
        for (@{ $_[0]{addresses} }) {
            $_->{last_observed} = '2026-12-21 08:00:00'
                if ($_->{source} // '') eq 'clevo-lx:self' && $_->{addr} =~ /^192\.168\.(?:223\.117|15\.135)$/;
        }
        push @{ $_[0]{addresses} }, { mac => '00:e0:4c:68:0a:b8', addr => '192.168.15.112', family => 'v4',
                                      last_observed => '2026-12-23 10:31:00', source => '192.168.15.252:7533:dnsmasq' };
    });
    my @c = lookup($s, q => { exact => 'clevo-lx', legs => 1 });
    is(ips(@c[0, 1]), '192.168.223.117 192.168.15.135',
       'clevo-lx two days asleep, dongle live elsewhere: its stale self-reports still first (own reports are identity)');
    is_deeply([ map { [ $_->{trust}, $_->{ident}, $_->{mtrust}, $_->{live} ] } @c[0, 1] ],
              [ [ 1, 1, 2, 'stale' ], [ 1, 1, 2, 'stale' ] ], '... trust 1, identity, machine trust 2 (the reserved card)');
    my $nm = name_matcher(exact => 'workhorse');
    is($nm->('workhorse-up'), '', 'name_matcher: without legs, a leg does not match ...');
    is($nm->('workhorse-up', 1), 'leg', '... unless asked whether it is one');
    is(name_matcher(regex => 'nas3')->('nas3-up', 1), 'leg', '... in regex mode too');
}

# ---- path before a NIC's own trust: plain nas3 on the follower -------------------
for my $d (qw(nas3 local)) {
    my $m = model(real => $d);
    for my $q ([ 'nas3', { regex => 'nas3' } ], [ '=nas3', { regex => '.*nas3' } ]) {
        my @w = lookup($m, q => $q->[1], nets => [ { cidr => '192.168.15.0/24', addr => '192.168.15.50' } ]);
        is(top(@w), '192.168.15.104', "$DAEMON{$d}: $q->[0] from a 15.x caller -> 15.104 (score 7), never 223.220 (score 3)");
        my @e = lookup($m, q => $q->[1], nets => [ { cidr => '192.168.223.0/24', addr => '192.168.223.50' } ]);
        like(top(@e), qr/^192\.168\.223\.22[01]$/, "$DAEMON{$d}: $q->[0] from a 223.x caller -> a 223.x NIC");
    }
    my @c = lookup($m, q => { regex => 'nas3' });
    my $up = find('192.168.15.104', @c);
    is_deeply([ @$up{qw(ident mtrust)} ], [ 1, 2 ], "$DAEMON{$d}: nas3: 15.104 (reserved nas3-up, a leg) is an identity NIC");
}
{
    # gateway3-down's NIC (15.252) is an identity NIC of the machine that calls
    # itself gateway3, though the query is its reservation name dell57_1.
    my @c = lookup(model(real => 'local'), q => { regex => 'dell57_1.*' });
    my $g = find('192.168.15.252', @c);
    is_deeply([ @$g{qw(trust ident mtrust)} ], [ 1, 1, 2 ],
              'follower: dell57_1.*: 15.252, reserved gateway3-down on the machine that registered itself as gateway3: identity');
}

# ---- leases with no expiry on a contested address: nobody's ----------------------
for my $d (qw(nas3 local)) {
    my $m = model(real => $d);
    for my $q ([ 'sockit-netan --legs', { exact => 'sockit-netan', legs => 1 } ],
               [ 'sockit-netan.grfx.com', { regex => 'sockit-netan.grfx.com' } ]) {
        my @c = lookup($m, q => $q->[1]);
        is(scalar @c, 0, "$DAEMON{$d}: $q->[0]: no candidates (its NULL-expiry leases are all contested)");
        ok(name_hits($m, name_matcher(%{ $q->[1] })), "$DAEMON{$d}: $q->[0]: ...but the name is known (exit 3)");
    }
    for my $n (qw(sockit-netan soil-3928 Beds-1)) {
        ok(!find('192.168.15.180', lookup($m, q => { exact => $n, legs => 1 })),
           "$DAEMON{$d}: $n: 192.168.15.180 (leased NULL to five MACs) is not a candidate");
    }
}
{
    my $two = sub {
        my (@macs) = @_;
        return { machines => [ map { { id => $_, primary_name => "h$_" } } 1 .. @macs ],
                 interfaces => [ map { { mac => $macs[$_ - 1], machine_id => $_, kind => 'ethernet' } } 1 .. @macs ],
                 addresses => [], addr_tier => {}, lease_tier => {},
                 dhcp_leases => [ map { { mac => $_, ip => '10.0.0.5' } } @macs ] };
    };
    my $m = $two->('00:11:22:00:00:01', '00:11:22:00:00:02');
    is(scalar(candidates($m, match => name_matcher(exact => $_))), 0,
       "two MACs, both leased 10.0.0.5 with no expiry: $_ gets neither") for qw(h1 h2);
    my $one = $two->('00:11:22:00:00:01');
    is(ips(rank(candidates($one, match => name_matcher(exact => 'h1')))), '10.0.0.5',
       'one MAC alone with an unknown-expiry lease: kept (dead, but nobody else claims it)');
}

# ---- this host's own addresses, and host-private networks --------------------------
{
    my @lan  = ({ cidr => '192.168.223.0/24', addr => '192.168.223.50' });
    my @lxc  = ({ cidr => '10.0.3.0/24', addr => '10.0.3.1', virtual => 1 });
    is(path_score('10.0.3.7', 'ethernet', nets => \@lxc, route => sub { 1 }), 3,
       'path: an address on our own container bridge gets no +4');
    is(path_score('192.168.223.50', 'ethernet', nets => \@lan, route => sub { 1 }), 3,
       'path: our own address gets no +4');
    is(path_score('192.168.223.220', 'ethernet', nets => \@lan, route => sub { 1 }), 7,
       'path: a neighbour on our real LAN still gets +4');
    for my $d (qw(nas3 local)) {
        my $m = model(real => $d);
        for my $nets ([ 'an LXC host on 192.168.223.0/24', [ @lan, @lxc ], '192.168.223.220' ],
                      [ 'an LXC host on 192.168.15.0/24',  [ { cidr => '192.168.15.0/24', addr => '192.168.15.50' }, @lxc ],
                        '192.168.15.104' ],
                      [ 'an LXC host off both LANs',       [ { cidr => '172.20.1.0/24', addr => '172.20.1.5' }, @lxc ], undef ]) {
            my ($label, $n, $want) = @$nets;
            for my $q ({ regex => 'nas3' }, { exact => 'nas3', legs => 1 }) {
                my @c = lookup($m, q => $q, nets => $n, self_name => 'lxchost');
                my $qs = $q->{regex} ? 'nas3' : '--exact nas3 --legs';
                ok(!find('10.0.3.1', @c), "$DAEMON{$d}, from $label: $qs: 10.0.3.1 (our own bridge address) is not a candidate");
                if (defined $want && ($d eq 'nas3' || $q->{exact} || $want ne '192.168.15.104')) {
                    is(top(@c), $want, "$DAEMON{$d}, from $label: $qs -> $want");
                } else {
                    like(top(@c), qr/^192\.168\./, "$DAEMON{$d}, from $label: $qs -> a LAN NIC");
                }
            }
        }
    }
    # On nas3 itself the name is its own: its addresses stay, bridge last.
    my @own = ({ cidr => '192.168.15.0/24', addr => '192.168.15.104' }, { cidr => '192.168.223.0/24', addr => '192.168.223.220' },
               { cidr => '192.168.223.0/24', addr => '192.168.223.221' }, { cidr => '10.0.3.0/24', addr => '10.0.3.1', virtual => 1 });
    my @c = lookup(model(real => 'nas3'), q => { regex => 'nas3' }, nets => \@own, self_name => 'nas3.grfx.com');
    is(top(@c), '192.168.15.104', 'on nas3: nas3 -> its own 15.104 (the query names this host)');
    ok(find('10.0.3.1', @c) && fleet_first(@c), 'on nas3: its own 10.0.3.1 is kept, but after every fleet address');
    is(top(lookup(model(real => 'nas3'), q => { exact => 'nas3-up' }, nets => \@own, self_name => 'nas3')),
       '192.168.15.104', 'on nas3: nas3-up -> 15.104 (another exact name of the same machine)');
    # On spectre-vbox: "spectre" matches only through the leg spectre-vbox,
    # which is this VM — so nothing is left, rather than ssh-ing into itself.
    my @sv = ({ cidr => '10.0.2.0/24', addr => '10.0.2.15', has_gw => 1 });
    my $lm = model(real => 'local');
    is(scalar(lookup($lm, q => { exact => 'spectre', legs => 1 }, nets => \@sv, self_name => 'spectre-vbox')), 0,
       'on spectre-vbox: spectre --legs -> no candidate (its one address is this VM\'s own)');
    {
        my @dropped;
        candidates(model(real => 'local'), match => name_matcher(exact => 'spectre', legs => 1), expires_max => $CEILING,
                   own => [ '10.0.2.15' ], self_name => 'spectre-vbox', own_dropped => \@dropped);
        is_deeply(\@dropped, [ '10.0.2.15' ], 'own_dropped: the caller learns which of its own addresses were left out');
    }
    ok(name_hits($lm, name_matcher(exact => 'spectre', legs => 1)), '... a known name, so exit 3, not DNS');
    is(top(lookup($lm, q => { exact => 'spectre-vbox' }, nets => \@sv, self_name => 'spectre-vbox')), '10.0.2.15',
       'on spectre-vbox: spectre-vbox itself -> 10.0.2.15');
    is(top(lookup($lm, q => { exact => 'spectre', legs => 1 }, nets => [ { cidr => '192.168.15.0/24', addr => '192.168.15.9' } ],
                  self_name => 'otherhost')),
       '10.0.2.15', 'from another host, spectre --legs still finds the leg spectre-vbox');
    # gateway3 asking for its own gateway3-down: exact, and its own machine.
    is(top(lookup(model(real => 'nas3'), q => { exact => 'gateway3-down' },
                  nets => [ { cidr => '192.168.15.0/24', addr => '192.168.15.252' } ], self_name => 'gateway3')),
       '192.168.15.252', 'on gateway3: gateway3-down -> its own 15.252');
    # Loopback is always our own.
    my $lo = { machines => [ { id => 1, primary_name => 'x' } ], interfaces => [ { mac => '00:aa:00:00:00:09', machine_id => 1 } ],
               addresses => [ { mac => '00:aa:00:00:00:09', addr => '127.0.1.1', family => 'v4', last_observed => 'x', source => 'x:self' } ],
               addr_tier => {} };
    is(scalar(candidates($lo, match => name_matcher(exact => 'x'))), 0, 'a loopback address is never a candidate for another host');
    is(scalar(candidates($lo, match => name_matcher(exact => 'x'), self_name => 'x')), 1, '... unless the query names this host');
}

# ---- control characters never leave Rank --------------------------------------------
{
    my $evil = "Barrel-\e]52;c;cHduZWQ=\a\e[2K\e[1A";
    my $m = { machines => [ { id => 1, primary_name => 'Barrel' }, { id => 2, primary_name => $evil } ],
              interfaces => [ { mac => '00:11:22:33:44:55', machine_id => 1, kind => 'ethernet' },
                              { mac => '00:11:22:33:44:66', machine_id => 2, kind => 'ethernet' } ],
              addresses => [ { mac => '00:11:22:33:44:55', addr => '192.0.2.10', family => 'v4', last_observed => 'x', source => 'scan' },
                             { mac => '00:11:22:33:44:66', addr => '192.0.2.11', family => 'v4', last_observed => 'x', source => "a\x07b" } ],
              addr_tier => { '00:11:22:33:44:66|192.0.2.11' => 'live' } };
    my @c = rank(candidates($m, match => name_matcher(exact => 'Barrel', legs => 1)));
    is(scalar @c, 2, 'a planted leg name with escapes still matches as a leg (it is a name)');
    my $tsv = join "\n", map { tsv_row(1, $_) } @c;
    unlike(join('', map { tsv_row(1, $_) } @c), qr/[\x00-\x08\x0a-\x1f\x7f]/, 'tsv: no control character in any row (only the tab separators)');
    like($tsv, qr/\tBarrel- \]52;c;cHduZWQ= \[2K \[1A$/m, 'tsv: each run of control characters is one blank');
    is(printable("caf\xc3\xa9 \xe2\x80\x99"), "caf\xc3\xa9 \xe2\x80\x99", 'printable: UTF-8 bytes (C1-range bytes too) survive');
    my $c1 = "x\x{9b}31my"; utf8::upgrade($c1);
    is(printable($c1), 'x 31my', 'printable: a C1 CSI in a character string is blanked');
    is(printable("x\xc2\x9b31my"), 'x 31my', 'printable: a UTF-8-encoded C1 CSI in a byte string is blanked too');
    is(printable("Barrel-\xc2\x9d52;c;Zm9v\xc2\x9c"), 'Barrel- 52;c;Zm9v ', 'printable: ... and an ESC-free OSC 52 ... ST');
    is(printable("\xc2\xa0caf\xc3\xa9"), "\xc2\xa0caf\xc3\xa9", 'printable: other UTF-8 (NBSP, accents) kept');
    is(printable("a\tb\r\nc\e[0m"), 'a b c [0m', 'printable: C0 controls and DEL blanked');
}

done_testing();

__DATA__
{
 "addresses": [
  {"addr":"192.168.223.224","family":"v4","last_observed":"2026-04-28 23:14:45","mac":"80:fa:fb:80:d0:79","source":"nas3:dhcp.master"},
  {"addr":"169.254.5.79","family":"v4","last_observed":"2026-05-13 23:54:12","last_seen":"2026-12-19 23:29:46","mac":"00:15:5d:0f:65:24","source":"192.168.15.133:arp"},
  {"addr":"192.168.223.64","family":"v4","last_observed":"2026-06-09 18:58:18","last_rtt_ms":"0.908","last_seen":"2026-12-19 23:29:46","mac":"00:15:5d:0f:65:24","min_rtt_ms":"0.908","source":"192.168.223.78:DHCP"},
  {"addr":"192.168.223.99","family":"v4","last_observed":"2026-05-14 01:22:51","last_seen":"2026-12-19 23:29:46","mac":"00:15:5d:0f:65:24","source":"192.168.223.79:arp"},
  {"addr":"192.168.15.183","family":"v4","last_observed":"2026-12-23 10:19:25","last_seen":"2026-12-23 10:19:25","mac":"00:bb:3a:dd:7b:4c","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.223.93","family":"v4","last_observed":"2026-06-08 11:45:55","last_seen":"2026-12-19 23:29:46","mac":"00:bb:3a:dd:7b:4c","source":"192.168.223.79:DHCP"},
  {"addr":"192.168.223.205","family":"v4","last_observed":"2026-10-11 01:17:46","last_rtt_ms":"2.07","last_seen":"2026-12-19 23:29:46","mac":"00:e0:4c:68:00:b4","min_rtt_ms":"2.07","source":"net-import-dnsmasq:wndr6400-down"},
  {"addr":"192.168.223.128","family":"v4","last_observed":"2026-10-09 00:52:30","last_seen":"2026-12-19 23:29:46","mac":"00:e0:4c:68:0a:b8","source":"clevo-lx:self"},
  {"addr":"192.168.15.163","family":"v4","last_observed":"2026-09-22 19:26:18","last_rtt_ms":"0.745","last_seen":"2026-12-19 23:29:46","mac":"30:5a:3a:a4:50:de","min_rtt_ms":"0.745","source":"192.168.15.163:ssh"},
  {"addr":"192.168.15.19","family":"v4","last_observed":"2026-10-08 11:33:49","last_seen":"2026-12-19 23:29:46","mac":"3c:37:86:af:86:16","source":"nas3:nmap"},
  {"addr":"192.168.15.87","family":"v4","last_observed":"2026-05-05 14:09:54","last_rtt_ms":"11.7","last_seen":"2026-12-19 23:29:46","mac":"4a:b5:2c:56:ac:fb","min_rtt_ms":"11.7","source":"192.168.15.151:DHCP"},
  {"addr":"192.168.15.225","family":"v4","last_observed":"2026-11-07 16:22:11","last_seen":"2026-12-19 23:29:46","mac":"7c:f0:e5:50:11:69","source":"192.168.15.163:DHCP"},
  {"addr":"192.168.223.213","family":"v4","last_observed":"2026-05-13 23:04:09","last_seen":"2026-12-19 23:29:46","mac":"7c:f0:e5:50:11:69","source":"nas3:dhcp.master"},
  {"addr":"192.168.223.250","family":"v4","last_observed":"2026-10-11 01:17:46","last_seen":"2026-12-19 23:29:46","mac":"80:fa:5b:80:dd:79","source":"net-import-dnsmasq:wndr6400-down"},
  {"addr":"192.168.223.117","family":"v4","last_observed":"2026-12-23 10:31:58","last_seen":"2026-12-23 10:31:58","mac":"98:bb:1e:1f:7e:55","source":"clevo-lx:self"},
  {"addr":"192.168.15.18","family":"v4","last_observed":"2026-10-08 11:33:49","last_seen":"2026-12-19 23:29:46","mac":"a0:63:91:d5:14:47","source":"nas3:nmap"},
  {"addr":"192.168.15.237","family":"v4","last_observed":"2026-12-20 12:12:57","last_seen":"2026-12-20 12:12:57","mac":"b0:3c:dc:3e:f0:99","source":"192.168.15.163:DHCP"},
  {"addr":"192.168.15.230","family":"v4","last_observed":"2026-11-03 16:51:49","last_seen":"2026-12-19 23:29:46","mac":"c8:58:c0:10:05:d1","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.223.110","family":"v4","last_observed":"2026-07-04 12:18:32","last_seen":"2026-12-19 23:29:46","mac":"c8:58:c0:10:05:d1","source":"192.168.223.251:7533:dnsmasq"},
  {"addr":"2607:fb91:1bc6:10dd:cc5d:4687:15d4:e865","family":"v6","last_observed":"2026-07-31 09:27:44","last_seen":"2026-12-19 23:29:46","mac":"c8:58:c0:10:05:d1","source":"clevo-lx:self"},
  {"addr":"192.168.223.79","family":"v4","last_observed":"2026-10-08 11:34:41","last_rtt_ms":"0.342","last_seen":"2026-12-19 23:29:46","mac":"cc:40:d0:68:35:c8","min_rtt_ms":"0.342","source":"nas3:nmap"},
  {"addr":"192.168.15.79","family":"v4","last_observed":"2026-05-15 08:11:45","last_seen":"2026-12-19 23:29:46","mac":"d2:2c:d1:02:60:aa","source":"192.168.15.163:DHCP"},
  {"addr":"192.168.15.170","family":"v4","last_observed":"2026-12-03 02:09:41","last_seen":"2026-12-19 23:29:46","mac":"d4:53:83:b2:c9:be","source":"192.168.15.231:DHCP"},
  {"addr":"192.168.223.189","family":"v4","last_seen":"2026-12-19 23:29:46","mac":"d4:53:83:b2:c9:be","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.135","family":"v4","last_observed":"2026-12-23 10:31:58","last_seen":"2026-12-23 10:31:58","mac":"d4:d8:53:77:b6:90","source":"clevo-lx:self"}
 ],
 "aliases": [

 ],
 "dhcp_leases": [
  {"expires":"2026-05-13 04:42:02","hostname":"kc-qernel","ip":"192.168.223.104","last_seen":"2026-12-19 23:29:48","mac":"00:15:5d:0f:65:24"},
  {"expires":"2026-12-24 10:19:25","ip":"192.168.15.183","last_seen":"2026-12-23 10:19:25","mac":"00:bb:3a:dd:7b:4c"},
  {"ip":"192.168.223.122","last_seen":"2026-12-19 23:29:48","mac":"00:bb:3a:dd:7b:4c"},
  {"expires":"2026-10-11 18:59:50","hostname":"lenny","ip":"192.168.223.205","last_seen":"2026-12-19 23:29:48","mac":"00:e0:4c:68:00:b4"},
  {"expires":"1970-01-21 10:21:23","hostname":"usb15_1","ip":"192.168.15.112","last_seen":"2026-12-19 23:29:48","mac":"00:e0:4c:68:0a:b8"},
  {"expires":"2026-11-07 16:46:11","hostname":"1plus13.grfx.com","ip":"192.168.15.225","last_seen":"2026-12-19 23:29:48","mac":"7c:f0:e5:50:11:69"},
  {"expires":"2026-04-30 04:40:19","hostname":"OnePlus-13","ip":"192.168.15.77","last_seen":"2026-12-19 23:29:48","mac":"7c:f0:e5:50:11:69"},
  {"expires":"2026-05-11 02:48:12","hostname":"OnePlus-13","ip":"192.168.15.87","last_seen":"2026-12-19 23:29:48","mac":"7c:f0:e5:50:11:69"},
  {"expires":"2026-05-14 23:01:01","hostname":"1plus13","ip":"192.168.223.213","last_seen":"2026-12-19 23:29:48","mac":"7c:f0:e5:50:11:69"},
  {"hostname":"clevo-lx","ip":"192.168.223.103","last_seen":"2026-12-19 23:29:48","mac":"80:fa:5b:80:dd:79"},
  {"expires":"2026-10-11 22:29:48","hostname":"clevo-lx","ip":"192.168.223.250","last_seen":"2026-12-19 23:29:48","mac":"80:fa:5b:80:dd:79"},
  {"expires":"2026-05-06 19:28:02","hostname":"clevo-lx","ip":"192.168.223.63","last_seen":"2026-12-19 23:29:48","mac":"80:fa:5b:80:dd:79"},
  {"expires":"2026-06-23 20:46:58","hostname":"clevo-lx","ip":"192.168.223.64","last_seen":"2026-12-19 23:29:49","mac":"80:fa:5b:80:dd:79"},
  {"expires":"2026-07-08 10:25:39","hostname":"clevo-lx","ip":"192.168.223.86","last_seen":"2026-12-19 23:29:49","mac":"80:fa:5b:80:dd:79"},
  {"expires":"2026-06-23 18:04:00","hostname":"clevo-lx","ip":"192.168.223.93","last_seen":"2026-12-19 23:29:49","mac":"80:fa:5b:80:dd:79"},
  {"expires":"2026-05-27 05:10:27","hostname":"clevo-lx","ip":"192.168.223.95","last_seen":"2026-12-19 23:29:49","mac":"80:fa:5b:80:dd:79"},
  {"expires":"2026-12-20 12:32:13","hostname":"lenny-air","ip":"192.168.15.237","last_seen":"2026-12-20 12:12:57","mac":"b0:3c:dc:3e:f0:99"},
  {"expires":"2026-11-03 17:15:49","hostname":"clevo-air.grfx.com","ip":"192.168.15.230","last_seen":"2026-12-19 23:29:49","mac":"c8:58:c0:10:05:d1"},
  {"ip":"192.168.223.110","last_seen":"2026-12-19 23:29:49","mac":"c8:58:c0:10:05:d1"},
  {"expires":"2026-06-03 18:49:35","hostname":"clevo-lx","ip":"192.168.223.94","last_seen":"2026-12-19 23:29:49","mac":"c8:58:c0:10:05:d1"},
  {"expires":"2026-12-23 13:11:57","ip":"192.168.15.170","last_seen":"2026-12-22 20:10:13","mac":"d2:2c:d1:02:60:aa"},
  {"expires":"2026-12-06 03:57:02","ip":"192.168.15.173","last_seen":"2026-12-19 23:29:49","mac":"d2:2c:d1:02:60:aa"},
  {"hostname":"OnePlus-13","ip":"192.168.15.174","last_seen":"2026-12-19 23:29:49","mac":"d2:2c:d1:02:60:aa"},
  {"expires":"2026-05-16 08:11:17","hostname":"OnePlus-13","ip":"192.168.15.79","last_seen":"2026-12-19 23:29:49","mac":"d2:2c:d1:02:60:aa"},
  {"expires":"2026-12-24 10:27:26","hostname":"Anne-s-S10.grfx.com","ip":"192.168.15.163","last_seen":"2026-12-23 10:27:26","mac":"d4:53:83:b2:c9:be"},
  {"expires":"2026-06-23 21:05:19","hostname":"Anne-s-S10","ip":"192.168.15.85","last_seen":"2026-12-19 23:29:49","mac":"d4:53:83:b2:c9:be"},
  {"expires":"2026-12-23 01:08:22","hostname":"clevo-lx.grfx.com","ip":"192.168.15.135","last_seen":"2026-12-22 01:08:22","mac":"d4:d8:53:77:b6:90"}
 ],
 "dhcp_reservations": [
  {"ip":"192.168.223.224","mac":"80:fa:fb:80:d0:79","name":"clevo","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.15.112","mac":"00:e0:4c:68:0a:b8","name":"usb15_1","subnet_cidr":"192.168.15.0/24","updated_at":"2026-07-21 17:39:04","updated_by":"local"},
  {"ip":"192.168.15.18","mac":"a0:63:91:d5:14:47","name":"wndr8k1","subnet_cidr":"192.168.15.0/24","updated_at":"2026-09-26 11:12:08","updated_by":"local"},
  {"ip":"192.168.15.19","mac":"3c:37:86:af:86:16","name":"wndrhawk","subnet_cidr":"192.168.15.0/24","updated_at":"2026-09-26 11:12:08","updated_by":"local"},
  {"ip":"192.168.15.230","mac":"c8:58:c0:10:05:d1","name":"clevo-air","subnet_cidr":"192.168.15.0/24","updated_at":"2026-07-21 17:39:04","updated_by":"local"},
  {"ip":"192.168.15.237","mac":"b0:3c:dc:3e:f0:99","name":"lenny-air","subnet_cidr":"192.168.15.0/24","updated_at":"2026-07-21 17:39:04","updated_by":"local"},
  {"ip":"192.168.223.189","mac":"d4:53:83:b2:c9:be","name":"sam-s10","subnet_cidr":"192.168.223.0/24","updated_at":"2026-07-21 17:39:04","updated_by":"local"},
  {"ip":"192.168.223.205","mac":"00:e0:4c:68:00:b4","name":"lenny","subnet_cidr":"192.168.223.0/24","updated_at":"2026-07-21 17:39:04","updated_by":"local"},
  {"ip":"192.168.223.250","mac":"80:fa:5b:80:dd:79","name":"clevo-lx","subnet_cidr":"192.168.223.0/24","updated_at":"2026-07-21 17:39:04","updated_by":"dkc@bigsony"},
  {"ip":"192.168.223.79","mac":"cc:40:d0:68:35:c8","name":"wndr8k2-down","subnet_cidr":"192.168.223.0/24","updated_at":"2026-07-21 17:39:04","updated_by":"local"}
 ],
 "friendly_names": [

 ],
 "hostnames": [
  {"machine_id":"79","name":"clevo","source":"dhcp.master"},
  {"machine_id":"79","name":"clevo","source":"reservation"},
  {"machine_id":"79","name":"clevo","source":"ssh-hostkey"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"2","name":"Nighthawk","source":"ap"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"2","name":"wndrhawk","source":"dhcp.master"},
  {"last_seen":"2026-12-20 12:12:42","machine_id":"2","name":"wndrhawk","source":"reservation"},
  {"last_seen":"2026-12-20 12:12:57","machine_id":"23","name":"Anne-s-S10","source":"dhcp"},
  {"last_seen":"2026-12-23 10:27:26","machine_id":"23","name":"Anne-s-S10.grfx.com","source":"dhcp"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"23","name":"sam-s10","source":"dhcp.master"},
  {"last_seen":"2026-12-20 12:12:42","machine_id":"23","name":"sam-s10","source":"reservation"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"29","name":"NighthawkX6-1","source":"ap"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"29","name":"wndr8k1","source":"dhcp.master"},
  {"last_seen":"2026-12-20 12:12:42","machine_id":"29","name":"wndr8k1","source":"reservation"},
  {"last_seen":"2026-12-20 12:12:57","machine_id":"30","name":"lenny-air","source":"dhcp"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"30","name":"lenny-air","source":"dhcp.master"},
  {"last_seen":"2026-12-20 12:12:42","machine_id":"30","name":"lenny-air","source":"reservation"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"30","name":"lenny-air.grfx.com","source":"dhcp"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"47","name":"NighthawkX6-2","source":"ap"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"47","name":"wndr8k2-down","source":"dhcp.master"},
  {"last_seen":"2026-12-20 12:12:42","machine_id":"47","name":"wndr8k2-down","source":"reservation"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"48","name":"lenny","source":"dhcp"},
  {"last_seen":"2026-12-19 23:29:44","machine_id":"48","name":"lenny","source":"dhcp.master"},
  {"last_seen":"2026-12-20 12:12:42","machine_id":"48","name":"lenny","source":"reservation"},
  {"last_seen":"2026-12-19 23:29:45","machine_id":"209","name":"clevo-air.grfx.com","source":"dhcp"},
  {"last_seen":"2026-12-23 10:31:58","machine_id":"209","name":"clevo-lx","source":"self"},
  {"last_seen":"2026-12-22 01:08:22","machine_id":"815","name":"clevo-lx.grfx.com","source":"dhcp"}
 ],
 "interfaces": [
  {"kind":"ethernet","mac":"00:bb:3a:dd:7b:4c","machine_id":"79"},
  {"kind":"ethernet","mac":"80:fa:fb:80:d0:79","machine_id":"79"},
  {"first_seen":"2026-04-26 20:07:09","kind":"ethernet","last_observed":"2026-10-11 01:17:46","last_seen":"2026-12-19 23:29:45","mac":"00:e0:4c:68:00:b4","machine_id":"48","online":"0","vendor":"Realtek"},
  {"first_seen":"2026-04-27 02:30:32","kind":"ethernet","last_observed":"2026-10-09 00:52:30","last_seen":"2026-12-19 23:29:45","mac":"00:e0:4c:68:0a:b8","machine_id":"209","online":"0","vendor":"Realtek"},
  {"first_seen":"2026-10-07 01:11:15","kind":"wifi","last_observed":"2026-10-09 14:37:21","last_seen":"2026-12-19 23:29:45","mac":"0c:9a:3c:e6:17:75","machine_id":"209","online":"0"},
  {"first_seen":"2026-04-26 20:07:01","kind":"ethernet","last_observed":"2026-10-08 11:33:49","last_seen":"2026-12-19 23:29:45","mac":"3c:37:86:af:86:16","machine_id":"2","online":"0","vendor":"Netgear"},
  {"first_seen":"2026-04-27 02:30:32","kind":"ethernet","last_observed":"2026-05-05 14:09:54","last_seen":"2026-12-19 23:29:45","mac":"4a:b5:2c:56:ac:fb","machine_id":"23","online":"0"},
  {"first_seen":"2026-04-27 02:30:32","kind":"ethernet","last_observed":"2026-10-11 01:17:46","last_seen":"2026-12-19 23:29:45","mac":"80:fa:5b:80:dd:79","machine_id":"209","online":"0","vendor":"Clevo"},
  {"first_seen":"2026-11-15 00:32:13","kind":"ethernet","last_observed":"2026-12-23 10:31:58","last_seen":"2026-12-23 10:31:58","mac":"98:bb:1e:1f:7e:55","machine_id":"209","online":"1"},
  {"first_seen":"2026-04-26 20:07:02","kind":"ethernet","last_observed":"2026-10-08 11:33:49","last_seen":"2026-12-19 23:29:45","mac":"a0:63:91:d5:14:47","machine_id":"29","online":"0","vendor":"Netgear"},
  {"first_seen":"2026-04-27 02:30:41","kind":"ethernet","last_observed":"2026-12-20 12:12:57","last_seen":"2026-12-20 12:18:27","mac":"b0:3c:dc:3e:f0:99","machine_id":"30","online":"0","vendor":"Intel"},
  {"first_seen":"2026-04-29 19:24:12","kind":"wifi","last_observed":"2026-11-03 16:51:49","last_seen":"2026-12-19 23:29:45","mac":"c8:58:c0:10:05:d1","machine_id":"209","online":"0","vendor":"Intel"},
  {"first_seen":"2026-04-26 20:07:09","kind":"ethernet","last_observed":"2026-10-08 11:34:41","last_seen":"2026-12-19 23:29:45","mac":"cc:40:d0:68:35:c8","machine_id":"47","online":"0","vendor":"Netgear"},
  {"first_seen":"2026-04-29 19:24:12","kind":"ethernet","last_observed":"2026-12-23 10:27:26","last_seen":"2026-12-23 10:27:26","mac":"d4:53:83:b2:c9:be","machine_id":"23","online":"1","vendor":"Murata"},
  {"first_seen":"2026-11-14 20:03:34","kind":"wifi","last_observed":"2026-12-23 10:31:58","last_seen":"2026-12-23 10:31:58","mac":"d4:d8:53:77:b6:90","machine_id":"209","online":"1"}
 ],
 "machines": [
  {"id":"79","primary_name":"clevo"},
  {"first_seen":"2026-04-27 02:30:41","id":"2","last_seen":"2026-12-20 12:12:42","online":"1","primary_name":"wndrhawk"},
  {"first_seen":"2026-04-27 02:30:42","id":"23","last_seen":"2026-12-20 12:12:42","online":"1","primary_name":"sam-s10"},
  {"first_seen":"2026-04-27 02:30:42","id":"29","last_seen":"2026-12-20 12:12:42","online":"1","primary_name":"wndr8k1"},
  {"first_seen":"2026-04-27 02:30:42","id":"30","last_seen":"2026-12-20 12:12:42","online":"1","primary_name":"lenny-air"},
  {"first_seen":"2026-04-27 02:30:42","id":"47","last_seen":"2026-12-20 12:12:42","online":"1","primary_name":"wndr8k2-down"},
  {"first_seen":"2026-04-27 02:30:42","id":"48","last_seen":"2026-12-20 12:12:42","online":"1","primary_name":"lenny"},
  {"first_seen":"2026-05-26 15:57:46","id":"209","last_seen":"2026-12-23 10:31:58","online":"1","primary_name":"clevo-lx"},
  {"first_seen":"2026-11-14 20:03:34","id":"815","last_seen":"2026-12-19 23:29:44","online":"1","primary_name":"clevo-lx.grfx.com"}
 ]
}
--- nas3
{
 "addresses": [
  {"addr":"192.168.223.221","family":"v4","last_observed":"2026-12-23 10:30:59","mac":"00:0a:f7:82:6e:4e","source":"nas3:self"},
  {"addr":"192.168.0.99","family":"v4","last_observed":"2026-12-16 08:00:24","mac":"00:0a:f7:82:6e:4f","source":"nas3:self"},
  {"addr":"192.168.223.220","family":"v4","last_observed":"2026-12-23 10:30:59","mac":"00:0a:f7:82:6e:4f","source":"nas3:self"},
  {"addr":"192.168.15.22","family":"v4","last_observed":"2026-12-23 09:33:24","mac":"00:10:18:54:fb:8a","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.1.138","family":"v4","last_observed":"2026-10-05 14:10:44","mac":"00:10:60:c2:4c:80","source":"nas3:self"},
  {"addr":"10.0.3.1","family":"v4","last_observed":"2026-12-23 10:30:59","mac":"00:16:3e:00:00:00","source":"nas3:self"},
  {"addr":"192.168.15.104","family":"v4","last_observed":"2026-12-23 10:30:59","mac":"00:d8:61:34:ea:b8","min_rtt_ms":"0.083","source":"nas3:self"},
  {"addr":"192.168.15.252","family":"v4","last_observed":"2026-12-19 23:29:24","mac":"00:e0:4c:68:08:69","min_rtt_ms":"0.544","source":"gateway3:self"},
  {"addr":"192.168.15.182","family":"v4","last_observed":"2026-12-23 00:27:58","mac":"14:92:f9:20:8c:64","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.0.154","family":"v4","last_observed":"2026-09-27 14:03:45","mac":"50:e0:85:73:0f:e1","source":"gateway3:self"},
  {"addr":"192.168.223.227","family":"v4","last_observed":"2026-12-14 04:21:34","mac":"88:d7:f6:41:ce:d2","min_rtt_ms":"0.694","source":"net-import-dnsmasq:wndr6400-down"},
  {"addr":"24.6.238.179","family":"v4","last_observed":"2026-08-31 15:11:17","mac":"96:02:8e:fd:26:c0","source":"gateway3:self"},
  {"addr":"24.6.37.247","family":"v4","last_observed":"2026-12-19 23:29:24","mac":"96:02:8e:fd:26:c0","source":"gateway3:self"},
  {"addr":"192.168.15.175","family":"v4","last_observed":"2026-12-23 09:59:15","mac":"9c:b6:d0:3f:45:cb","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.223.239","family":"v4","last_observed":"2026-10-08 11:34:23","mac":"9c:b6:d0:3f:45:cb","source":"nas3:nmap"},
  {"addr":"192.168.15.221","family":"v4","mac":"b4:bf:e9:e6:3a:88","source":"bigsony:net-reserve"},
  {"addr":"192.168.15.184","family":"v4","last_observed":"2026-09-27 10:48:39","mac":"b8:86:87:e2:5a:46","source":"gateway2:self"},
  {"addr":"192.168.223.229","family":"v4","mac":"e4:b3:18:be:2d:28","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.133","family":"v4","last_observed":"2026-12-20 12:12:57","mac":"f4:1c:26:a8:2b:71","source":"192.168.15.252:7533:dnsmasq"}
 ],
 "dhcp_leases": [
  {"expires":"2026-12-23 09:57:24","hostname":"workhorse.grfx.com","ip":"192.168.15.22","mac":"00:10:18:54:fb:8a"},
  {"expires":"2026-09-28 19:04:51","hostname":"nas3","ip":"192.168.15.104","mac":"00:d8:61:34:ea:b8"},
  {"hostname":"sockit-netan.grfx.com","ip":"192.168.15.180","mac":"02:53:4f:43:4b:49"},
  {"ip":"192.168.15.182","mac":"02:53:4f:43:4b:49"},
  {"hostname":"sockit-netan.grfx.com","ip":"192.168.15.184","mac":"02:53:4f:43:4b:49"},
  {"ip":"192.168.15.180","mac":"0a:6a:4e:33:32:08"},
  {"expires":"2026-12-24 00:27:58","ip":"192.168.15.182","mac":"14:92:f9:20:8c:64"},
  {"expires":"2026-12-14 09:32:31","hostname":"workhorse","ip":"192.168.223.227","mac":"88:d7:f6:41:ce:d2"},
  {"expires":"1970-01-03 23:25:04","hostname":"AMF-Laptop","ip":"192.168.15.172","mac":"9c:b6:d0:3f:45:cb"},
  {"expires":"2026-12-24 09:59:15","hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.175","mac":"9c:b6:d0:3f:45:cb"},
  {"hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.180","mac":"9c:b6:d0:3f:45:cb"},
  {"hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.184","mac":"9c:b6:d0:3f:45:cb"},
  {"expires":"2026-04-27 13:24:45","hostname":"AMF-Laptop","ip":"192.168.15.81","mac":"9c:b6:d0:3f:45:cb"},
  {"expires":"2026-09-02 01:59:37","hostname":"amflp11-air","ip":"192.168.223.239","mac":"9c:b6:d0:3f:45:cb"},
  {"hostname":"soil-3928.grfx.com","ip":"192.168.15.180","mac":"b4:bf:e9:e6:39:28"},
  {"hostname":"soil-3a88.grfx.com","ip":"192.168.15.182","mac":"b4:bf:e9:e6:3a:88"},
  {"expires":"2026-09-27 11:29:25","hostname":"gateway2","ip":"192.168.15.184","mac":"b8:86:87:e2:5a:46"},
  {"expires":"2026-04-29 09:32:51","hostname":"gateway2","ip":"192.168.15.83","mac":"b8:86:87:e2:5a:46"},
  {"ip":"192.168.15.180","mac":"be:73:ae:e7:46:f0"},
  {"expires":"2026-12-20 12:34:49","hostname":"wc13","ip":"192.168.15.133","mac":"f4:1c:26:a8:2b:71"},
  {"expires":"2026-08-28 08:14:18","hostname":"wc13","ip":"192.168.15.180","mac":"f4:1c:26:a8:2b:71"}
 ],
 "dhcp_reservations": [
  {"ip":"192.168.15.104","mac":"00:d8:61:34:ea:b8","name":"nas3-up","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.133","mac":"f4:1c:26:a8:2b:71","name":"wc13","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.217","mac":"50:e0:85:73:0f:e1","name":"dell57_1-air","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.22","mac":"00:10:18:54:fb:8a","name":"workhorse-up","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.221","mac":"b4:bf:e9:e6:3a:88","name":"Mint","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.222","mac":"b4:bf:e9:e6:39:28","name":"Beds-1","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.248","mac":"00:e0:4c:68:0c:be","name":"gateway3-dwn2","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.252","mac":"00:e0:4c:68:08:69","name":"gateway3-down","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.223.214","mac":"e4:54:e8:14:5f:78","name":"dell57_1","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.220","mac":"00:0a:f7:82:6e:4f","name":"nas3-dwn2","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.221","mac":"00:0a:f7:82:6e:4e","name":"nas3-down","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.227","mac":"88:d7:f6:41:ce:d2","name":"workhorse","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.229","mac":"e4:b3:18:be:2d:28","name":"spectre","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.239","mac":"9c:b6:d0:3f:45:cb","name":"amflp11-air","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.0.169","mac":"7c:ad:74:9b:76:dc","name":"spa232d2-up","subnet_cidr":"192.168.0.0/24"},
  {"ip":"192.168.15.1","mac":"7c:ad:74:9b:76:db","name":"spa232d2-down","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.223.1","mac":"00:50:ba:78:dd:dd","name":"fw_router","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.228.2","mac":"00:0f:3d:64:42:17","name":"wifi-g-up","subnet_cidr":"192.168.228.0/24"}
 ],
 "hostnames": [
  {"machine_id":"33","name":"workhorse","source":"dhcp"},
  {"machine_id":"33","name":"workhorse","source":"reservation"},
  {"machine_id":"33","name":"workhorse.grfx.com","source":"dhcp"},
  {"machine_id":"90","name":"spectre","source":"dhcp.master"},
  {"machine_id":"90","name":"spectre","source":"reservation"},
  {"machine_id":"288","name":"rgn-free","source":"dhcp.master"},
  {"machine_id":"288","name":"rgn-free","source":"reservation"},
  {"machine_id":"291","name":"Mint","source":"dhcp_reservation"},
  {"machine_id":"291","name":"Mint","source":"reservation"},
  {"machine_id":"291","name":"mpy-esp32","source":"dhcp"},
  {"machine_id":"291","name":"mpy-esp32.grfx.com","source":"dhcp"},
  {"machine_id":"291","name":"soil-3928","source":"dhcp"},
  {"machine_id":"291","name":"soil-3928.grfx.com","source":"dhcp"},
  {"machine_id":"291","name":"soil-3a88","source":"dhcp"},
  {"machine_id":"291","name":"soil-3a88.grfx.com","source":"dhcp"},
  {"machine_id":"298","name":"sockit-netan","source":"dhcp"},
  {"machine_id":"298","name":"sockit-netan.grfx.com","source":"dhcp"},
  {"machine_id":"301","name":"Barrel.grfx.com","source":"dhcp"},
  {"machine_id":"301","name":"Beds-1","source":"reservation"},
  {"machine_id":"301","name":"Beds-1.grfx.com","source":"dhcp"},
  {"machine_id":"301","name":"mpy-esp32","source":"dhcp"},
  {"machine_id":"301","name":"mpy-esp32.grfx.com","source":"dhcp"},
  {"machine_id":"301","name":"soil-3928","source":"dhcp"},
  {"machine_id":"301","name":"soil-3928.grfx.com","source":"dhcp"},
  {"machine_id":"301","name":"soil-3a88.grfx.com","source":"dhcp"},
  {"machine_id":"301","name":"u32u-air.grfx.com","source":"dhcp"},
  {"machine_id":"671","name":"gateway3-dwn2","source":"dhcp.master"},
  {"machine_id":"671","name":"gateway3-dwn2","source":"reservation"},
  {"machine_id":"753","name":"AMF-Laptop","source":"dhcp"},
  {"machine_id":"753","name":"AMF-Laptop.grfx.com","source":"dhcp"},
  {"machine_id":"753","name":"amflp11-air","source":"dhcp"},
  {"machine_id":"753","name":"amflp11-air","source":"reservation"},
  {"machine_id":"753","name":"amflp11-air.grfx.com","source":"dhcp"},
  {"machine_id":"776","name":"Smart_Camera","source":"dhcp"},
  {"machine_id":"776","name":"Smart_Camera.grfx.com","source":"dhcp"},
  {"machine_id":"776","name":"wc13","source":"dhcp"},
  {"machine_id":"776","name":"wc13","source":"dhcp_reservation"},
  {"machine_id":"776","name":"wc13","source":"reservation"},
  {"machine_id":"776","name":"wc13.grfx.com","source":"dhcp"},
  {"machine_id":"783","name":"gateway2","source":"self"},
  {"machine_id":"783","name":"gateway2-down","source":"dhcp.master"},
  {"machine_id":"783","name":"gateway2-down","source":"reservation"},
  {"machine_id":"783","name":"gateway2.grfx.com","source":"dhcp"},
  {"machine_id":"844","name":"dell57_1","source":"reservation"},
  {"machine_id":"844","name":"gateway3","source":"self"},
  {"machine_id":"845","name":"nas3-down","source":"dhcp.master"},
  {"machine_id":"845","name":"nas3-down","source":"reservation"},
  {"machine_id":"846","name":"nas3","source":"self"}
 ],
 "interfaces": [
  {"kind":"ethernet","mac":"00:0a:f7:82:6e:4e","machine_id":"846"},
  {"kind":"ethernet","mac":"00:0a:f7:82:6e:4f","machine_id":"846"},
  {"kind":"ethernet","mac":"00:10:18:54:fb:8a","machine_id":"33"},
  {"kind":"ethernet","mac":"00:10:60:c2:4c:80","machine_id":"845"},
  {"kind":"ethernet","mac":"00:16:3e:00:00:00","machine_id":"846"},
  {"kind":"ethernet","mac":"00:d8:61:34:ea:b8","machine_id":"846"},
  {"kind":"ethernet","mac":"00:e0:4c:68:08:69","machine_id":"844"},
  {"kind":"ethernet","mac":"00:e0:4c:68:0c:be","machine_id":"671"},
  {"kind":"unknown","mac":"02:53:4f:43:4b:49","machine_id":"298"},
  {"kind":"unknown","mac":"0a:6a:4e:33:32:08"},
  {"kind":"ethernet","mac":"14:92:f9:20:8c:64"},
  {"kind":"wifi","mac":"28:c6:8e:13:82:dd","machine_id":"846"},
  {"kind":"wifi","mac":"50:e0:85:73:0f:e1","machine_id":"844"},
  {"kind":"ethernet","mac":"88:d7:f6:41:ce:d2","machine_id":"33"},
  {"kind":"ethernet","mac":"96:02:8e:fd:26:c0","machine_id":"844"},
  {"kind":"ethernet","mac":"9c:b6:d0:3f:45:cb","machine_id":"753"},
  {"kind":"ethernet","mac":"b4:bf:e9:e6:39:28","machine_id":"301"},
  {"kind":"ethernet","mac":"b4:bf:e9:e6:3a:88","machine_id":"291"},
  {"kind":"wifi","mac":"b8:86:87:e2:5a:46","machine_id":"783"},
  {"kind":"unknown","mac":"be:73:ae:e7:46:f0","machine_id":"288"},
  {"kind":"ethernet","mac":"e4:54:e8:14:5f:78","machine_id":"844"},
  {"kind":"ethernet","mac":"e4:b3:18:be:2d:28","machine_id":"90"},
  {"kind":"ethernet","mac":"f4:1c:26:a8:2b:71","machine_id":"776"}
 ],
 "machines": [
  {"id":"33","primary_name":"workhorse"},
  {"id":"90","primary_name":"spectre"},
  {"id":"288","primary_name":"rgn-free"},
  {"id":"291","primary_name":"Mint"},
  {"id":"298","primary_name":"sockit-netan.grfx.com"},
  {"id":"301","primary_name":"Beds-1"},
  {"id":"671","primary_name":"gateway3-dwn2"},
  {"id":"753","primary_name":"amflp11-air"},
  {"id":"776","primary_name":"wc13"},
  {"id":"783","primary_name":"gateway2-down"},
  {"id":"844","primary_name":"dell57_1"},
  {"id":"845","primary_name":"nas3-down"},
  {"id":"846","primary_name":"nas3"}
 ]
}
--- local
{
 "addresses": [
  {"addr":"192.168.223.238","family":"v4","mac":"00:08:ca:6b:14:81","source":"nas3:dhcp.master"},
  {"addr":"192.168.223.221","family":"v4","last_observed":"2026-12-22 20:13:18","mac":"00:0a:f7:82:6e:4e","source":"nas3:dhcp.master"},
  {"addr":"192.168.0.99","family":"v4","last_observed":"2026-12-16 08:00:24","mac":"00:0a:f7:82:6e:4f","source":"nas3:self"},
  {"addr":"192.168.223.220","family":"v4","last_observed":"2026-12-22 20:13:18","mac":"00:0a:f7:82:6e:4f","source":"nas3:self"},
  {"addr":"192.168.15.134","family":"v4","last_observed":"2026-08-27 21:49:20","mac":"00:10:18:54:fb:8a","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.22","family":"v4","last_observed":"2026-12-22 08:28:02","mac":"00:10:18:54:fb:8a","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.1.138","family":"v4","last_observed":"2026-10-05 14:10:44","mac":"00:10:60:c2:4c:80","source":"nas3:self"},
  {"addr":"10.0.3.1","family":"v4","last_observed":"2026-12-22 20:13:18","mac":"00:16:3e:00:00:00","source":"nas3:self"},
  {"addr":"192.168.15.104","family":"v4","last_observed":"2026-12-22 20:13:18","mac":"00:d8:61:34:ea:b8","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.252","family":"v4","last_observed":"2026-12-19 23:29:24","mac":"00:e0:4c:68:08:69","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.248","family":"v4","mac":"00:e0:4c:68:0c:be","source":"nas3:dhcp.master"},
  {"addr":"10.0.2.15","family":"v4","last_observed":"2026-12-23 10:31:48","mac":"08:00:27:01:4a:74","source":"spectre-vbox:self"},
  {"addr":"192.168.223.187","family":"v4","mac":"10:a5:d0:2c:c9:cd","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.182","family":"v4","last_observed":"2026-12-22 19:25:13","mac":"14:92:f9:20:8c:64","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.15.179","family":"v4","last_observed":"2026-06-02 19:01:49","mac":"18:cf:5e:fd:e0:aa","source":"192.168.15.231:DHCP"},
  {"addr":"192.168.0.154","family":"v4","last_observed":"2026-09-27 14:03:45","mac":"50:e0:85:73:0f:e1","source":"gateway3:self"},
  {"addr":"192.168.223.237","family":"v4","mac":"54:04:a6:ac:eb:3a","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.29","family":"v4","last_observed":"2026-12-22 22:23:55","mac":"64:6e:e0:ed:50:da","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.15.172","family":"v4","last_observed":"2026-06-02 19:01:49","mac":"6a:c8:c5:59:32:a4","source":"192.168.15.231:DHCP"},
  {"addr":"192.168.223.232","family":"v4","last_observed":"2026-10-11 01:17:46","mac":"80:ee:73:dc:de:91","source":"nas3:dhcp.master"},
  {"addr":"192.168.223.227","family":"v4","last_observed":"2026-12-14 04:21:34","mac":"88:d7:f6:41:ce:d2","source":"nas3:dhcp.master"},
  {"addr":"24.6.238.179","family":"v4","last_observed":"2026-08-31 15:11:17","mac":"96:02:8e:fd:26:c0","source":"gateway3:self"},
  {"addr":"24.6.37.247","family":"v4","last_observed":"2026-12-19 23:29:24","mac":"96:02:8e:fd:26:c0","source":"gateway3:self"},
  {"addr":"192.168.15.175","family":"v4","last_observed":"2026-12-20 12:12:57","mac":"9c:b6:d0:3f:45:cb","source":"192.168.15.252:7533:dnsmasq"},
  {"addr":"192.168.223.239","family":"v4","last_observed":"2026-10-08 11:34:23","mac":"9c:b6:d0:3f:45:cb","source":"nas3:dhcp.master"},
  {"addr":"192.168.223.113","family":"v4","mac":"ac:9b:0a:a2:4f:46","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.222","family":"v4","mac":"b4:bf:e9:e6:39:28","source":"bigsony:net-reserve"},
  {"addr":"192.168.15.221","family":"v4","mac":"b4:bf:e9:e6:3a:88","source":"bigsony:net-reserve"},
  {"addr":"192.168.15.184","family":"v4","last_observed":"2026-09-27 10:48:39","mac":"b8:86:87:e2:5a:46","source":"gateway2:self"},
  {"addr":"192.168.15.79","family":"v4","last_observed":"2026-05-15 08:11:45","mac":"d2:2c:d1:02:60:aa","source":"192.168.15.163:DHCP"},
  {"addr":"192.168.15.170","family":"v4","last_observed":"2026-12-03 02:09:41","mac":"d4:53:83:b2:c9:be","source":"192.168.15.231:DHCP"},
  {"addr":"192.168.223.189","family":"v4","mac":"d4:53:83:b2:c9:be","source":"nas3:dhcp.master"},
  {"addr":"192.168.223.229","family":"v4","mac":"e4:b3:18:be:2d:28","source":"nas3:dhcp.master"},
  {"addr":"192.168.15.133","family":"v4","last_observed":"2026-08-30 16:07:33","mac":"f4:1c:26:a8:2b:71"}
 ],
 "dhcp_leases": [
  {"expires":"2026-12-07 12:46:41","hostname":"u32u-debian.grfx.com","ip":"192.168.15.179","mac":"00:08:ca:6b:14:81"},
  {"expires":"2026-12-23 09:57:24","hostname":"workhorse.grfx.com","ip":"192.168.15.22","mac":"00:10:18:54:fb:8a"},
  {"ip":"192.168.15.177","mac":"00:16:6c:1a:d9:b1"},
  {"ip":"192.168.15.178","mac":"00:16:6c:1a:d9:b1"},
  {"ip":"192.168.15.179","mac":"00:16:6c:1a:d9:b1"},
  {"expires":"2026-09-28 19:04:51","hostname":"nas3","ip":"192.168.15.104","mac":"00:d8:61:34:ea:b8"},
  {"hostname":"sockit-netan.grfx.com","ip":"192.168.15.175","mac":"02:53:4f:43:4b:49"},
  {"hostname":"Barrel.grfx.com","ip":"192.168.15.179","mac":"02:53:4f:43:4b:49"},
  {"hostname":"sockit-netan.grfx.com","ip":"192.168.15.180","mac":"02:53:4f:43:4b:49"},
  {"ip":"192.168.15.182","mac":"02:53:4f:43:4b:49"},
  {"hostname":"sockit-netan.grfx.com","ip":"192.168.15.184","mac":"02:53:4f:43:4b:49"},
  {"ip":"192.168.15.180","mac":"0a:6a:4e:33:32:08"},
  {"hostname":"android-4e06d6e1bd61f73c","ip":"192.168.15.175","mac":"10:a5:d0:2c:c9:cd"},
  {"expires":"2026-12-24 00:27:58","ip":"192.168.15.182","mac":"14:92:f9:20:8c:64"},
  {"ip":"192.168.15.175","mac":"2a:80:54:e8:23:62"},
  {"ip":"192.168.15.176","mac":"2a:80:54:e8:23:62"},
  {"ip":"192.168.15.177","mac":"2a:80:54:e8:23:62"},
  {"hostname":"Beds-1.grfx.com","ip":"192.168.15.179","mac":"2a:80:54:e8:23:62"},
  {"ip":"192.168.15.175","mac":"4a:d6:bd:ee:93:93"},
  {"ip":"192.168.15.177","mac":"4a:d6:bd:ee:93:93"},
  {"hostname":"u32u-debian","ip":"192.168.15.175","mac":"54:04:a6:ac:eb:3a"},
  {"hostname":"ToughOne.grfx.com","ip":"192.168.15.175","mac":"64:6e:e0:ed:50:da"},
  {"hostname":"ToughOne.grfx.com","ip":"192.168.15.177","mac":"64:6e:e0:ed:50:da"},
  {"hostname":"ToughOne","ip":"192.168.15.179","mac":"64:6e:e0:ed:50:da"},
  {"expires":"2026-12-22 22:47:55","hostname":"ToughOne.grfx.com","ip":"192.168.15.29","mac":"64:6e:e0:ed:50:da"},
  {"hostname":"Galaxy-Tab-A-8-4-2020.grfx.com","ip":"192.168.15.175","mac":"6a:c8:c5:59:32:a4"},
  {"ip":"192.168.15.179","mac":"80:ee:73:dc:de:91"},
  {"expires":"2026-10-11 11:13:23","hostname":"amfpc","ip":"192.168.223.232","mac":"80:ee:73:dc:de:91"},
  {"expires":"2026-12-14 09:32:31","hostname":"workhorse","ip":"192.168.223.227","mac":"88:d7:f6:41:ce:d2"},
  {"hostname":"Pixel-7.grfx.com","ip":"192.168.15.175","mac":"96:1e:aa:17:17:00"},
  {"expires":"1970-01-03 23:25:04","hostname":"AMF-Laptop","ip":"192.168.15.172","mac":"9c:b6:d0:3f:45:cb"},
  {"expires":"2026-12-24 09:59:15","hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.175","mac":"9c:b6:d0:3f:45:cb"},
  {"hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.176","mac":"9c:b6:d0:3f:45:cb"},
  {"hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.178","mac":"9c:b6:d0:3f:45:cb"},
  {"hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.180","mac":"9c:b6:d0:3f:45:cb"},
  {"hostname":"AMF-Laptop.grfx.com","ip":"192.168.15.184","mac":"9c:b6:d0:3f:45:cb"},
  {"expires":"2026-04-27 13:24:45","hostname":"AMF-Laptop","ip":"192.168.15.81","mac":"9c:b6:d0:3f:45:cb"},
  {"expires":"2026-09-02 01:59:37","hostname":"amflp11-air","ip":"192.168.223.239","mac":"9c:b6:d0:3f:45:cb"},
  {"expires":"2026-11-24 17:34:44","ip":"192.168.15.158","mac":"ac:9b:0a:a2:4f:46"},
  {"hostname":"Barrel.grfx.com","ip":"192.168.15.179","mac":"ac:9b:0a:a2:4f:46"},
  {"hostname":"soil-3928.grfx.com","ip":"192.168.15.175","mac":"b4:bf:e9:e6:39:28"},
  {"ip":"192.168.15.179","mac":"b4:bf:e9:e6:39:28"},
  {"hostname":"soil-3928.grfx.com","ip":"192.168.15.180","mac":"b4:bf:e9:e6:39:28"},
  {"hostname":"soil-3a88.grfx.com","ip":"192.168.15.178","mac":"b4:bf:e9:e6:3a:88"},
  {"hostname":"soil-3a88.grfx.com","ip":"192.168.15.182","mac":"b4:bf:e9:e6:3a:88"},
  {"expires":"2026-09-27 11:29:25","hostname":"gateway2","ip":"192.168.15.184","mac":"b8:86:87:e2:5a:46"},
  {"expires":"2026-04-29 09:32:51","hostname":"gateway2","ip":"192.168.15.83","mac":"b8:86:87:e2:5a:46"},
  {"ip":"192.168.15.179","mac":"be:73:ae:e7:46:f0"},
  {"ip":"192.168.15.180","mac":"be:73:ae:e7:46:f0"},
  {"expires":"2026-12-23 13:11:57","ip":"192.168.15.170","mac":"d2:2c:d1:02:60:aa"},
  {"expires":"2026-12-06 03:57:02","ip":"192.168.15.173","mac":"d2:2c:d1:02:60:aa"},
  {"hostname":"OnePlus-13","ip":"192.168.15.174","mac":"d2:2c:d1:02:60:aa"},
  {"hostname":"OnePlus-13.grfx.com","ip":"192.168.15.175","mac":"d2:2c:d1:02:60:aa"},
  {"expires":"2026-05-16 08:11:17","hostname":"OnePlus-13","ip":"192.168.15.79","mac":"d2:2c:d1:02:60:aa"},
  {"expires":"2026-12-24 10:27:26","hostname":"Anne-s-S10.grfx.com","ip":"192.168.15.163","mac":"d4:53:83:b2:c9:be"},
  {"hostname":"Anne-s-S10.grfx.com","ip":"192.168.15.175","mac":"d4:53:83:b2:c9:be"},
  {"expires":"2026-06-23 21:05:19","hostname":"Anne-s-S10","ip":"192.168.15.85","mac":"d4:53:83:b2:c9:be"},
  {"expires":"2026-12-20 12:34:49","hostname":"wc13","ip":"192.168.15.133","mac":"f4:1c:26:a8:2b:71"},
  {"expires":"2026-08-28 08:14:18","hostname":"wc13","ip":"192.168.15.180","mac":"f4:1c:26:a8:2b:71"}
 ],
 "dhcp_reservations": [
  {"ip":"192.168.15.104","mac":"00:d8:61:34:ea:b8","name":"nas3-up","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.133","mac":"f4:1c:26:a8:2b:71","name":"wc13","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.217","mac":"50:e0:85:73:0f:e1","name":"dell57_1-air","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.22","mac":"00:10:18:54:fb:8a","name":"workhorse-up","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.221","mac":"b4:bf:e9:e6:3a:88","name":"Mint","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.222","mac":"b4:bf:e9:e6:39:28","name":"Beds-1","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.248","mac":"00:e0:4c:68:0c:be","name":"gateway3-dwn2","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.252","mac":"00:e0:4c:68:08:69","name":"gateway3-down","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.15.29","mac":"64:6e:e0:ed:50:da","name":"ToughOne","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.223.113","mac":"ac:9b:0a:a2:4f:46","name":"rgn-free","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.187","mac":"10:a5:d0:2c:c9:cd","name":"sam-n3","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.189","mac":"d4:53:83:b2:c9:be","name":"sam-s10","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.214","mac":"e4:54:e8:14:5f:78","name":"dell57_1","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.220","mac":"00:0a:f7:82:6e:4f","name":"nas3-dwn2","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.221","mac":"00:0a:f7:82:6e:4e","name":"nas3-down","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.227","mac":"88:d7:f6:41:ce:d2","name":"workhorse","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.229","mac":"e4:b3:18:be:2d:28","name":"spectre","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.232","mac":"80:ee:73:dc:de:91","name":"amfpc","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.237","mac":"54:04:a6:ac:eb:3a","name":"u32u","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.238","mac":"00:08:ca:6b:14:81","name":"u32u-air","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.223.239","mac":"9c:b6:d0:3f:45:cb","name":"amflp11-air","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.0.169","mac":"7c:ad:74:9b:76:dc","name":"spa232d2-up","subnet_cidr":"192.168.0.0/24"},
  {"ip":"192.168.15.1","mac":"7c:ad:74:9b:76:db","name":"spa232d2-down","subnet_cidr":"192.168.15.0/24"},
  {"ip":"192.168.223.1","mac":"00:50:ba:78:dd:dd","name":"fw_router","subnet_cidr":"192.168.223.0/24"},
  {"ip":"192.168.228.2","mac":"00:0f:3d:64:42:17","name":"wifi-g-up","subnet_cidr":"192.168.228.0/24"}
 ],
 "hostnames": [
  {"machine_id":"1","name":"spectre-vbox","source":"self"},
  {"machine_id":"11","name":"AmfPC","source":"dhcp"},
  {"machine_id":"11","name":"amfpc","source":"dhcp.master"},
  {"machine_id":"11","name":"amfpc","source":"reservation"},
  {"machine_id":"11","name":"amfpc-air","source":"dhcp"},
  {"machine_id":"11","name":"amfpc-air","source":"dhcp.master"},
  {"machine_id":"11","name":"amfpc-air","source":"reservation"},
  {"machine_id":"11","name":"amfpc-air.grfx.com","source":"dhcp"},
  {"machine_id":"11","name":"amfpc.grfx.com","source":"dhcp"},
  {"machine_id":"11","name":"Barrel.grfx.com","source":"dhcp"},
  {"machine_id":"23","name":"Anne-s-S10","source":"dhcp"},
  {"machine_id":"23","name":"Anne-s-S10.grfx.com","source":"dhcp"},
  {"machine_id":"23","name":"sam-s10","source":"dhcp.master"},
  {"machine_id":"23","name":"sam-s10","source":"reservation"},
  {"machine_id":"33","name":"workhorse","source":"dhcp"},
  {"machine_id":"33","name":"workhorse","source":"dhcp.master"},
  {"machine_id":"33","name":"workhorse","source":"reservation"},
  {"machine_id":"33","name":"workhorse-up","source":"dhcp.master"},
  {"machine_id":"33","name":"workhorse-up","source":"reservation"},
  {"machine_id":"33","name":"workhorse.grfx.com","source":"dhcp"},
  {"machine_id":"84","name":"spectre","source":"dhcp.master"},
  {"machine_id":"84","name":"spectre","source":"reservation"},
  {"machine_id":"90","name":"U32U","source":"dhcp"},
  {"machine_id":"90","name":"u32u","source":"dhcp.master"},
  {"machine_id":"90","name":"u32u","source":"reservation"},
  {"machine_id":"90","name":"u32u-debian","source":"dhcp"},
  {"machine_id":"90","name":"u32u-debian.grfx.com","source":"dhcp"},
  {"machine_id":"90","name":"U32U.grfx.com","source":"dhcp"},
  {"machine_id":"117","name":"android-4e06d6e1bd61f73c","source":"dhcp"},
  {"machine_id":"117","name":"android-4e06d6e1bd61f73c.grfx.com","source":"dhcp"},
  {"machine_id":"117","name":"sam-n3","source":"dhcp.master"},
  {"machine_id":"117","name":"sam-n3","source":"reservation"},
  {"machine_id":"164","name":"dell57_1","source":"dhcp.master"},
  {"machine_id":"164","name":"dell57_1","source":"reservation"},
  {"machine_id":"164","name":"dell57_1-air","source":"dhcp.master"},
  {"machine_id":"164","name":"dell57_1-air","source":"reservation"},
  {"machine_id":"164","name":"gateway3-down","source":"dhcp.master"},
  {"machine_id":"164","name":"gateway3-down","source":"reservation"},
  {"machine_id":"164","name":"gateway3-dwn2","source":"dhcp.master"},
  {"machine_id":"164","name":"gateway3-dwn2","source":"reservation"},
  {"machine_id":"190","name":"Galaxy-Tab-A-8-4-2020","source":"dhcp"},
  {"machine_id":"190","name":"Galaxy-Tab-A-8-4-2020","source":"dhcp_reservation"},
  {"machine_id":"190","name":"Galaxy-Tab-A-8-4-2020","source":"reservation"},
  {"machine_id":"190","name":"Galaxy-Tab-A-8-4-2020.grfx.com","source":"dhcp"},
  {"machine_id":"193","name":"Patio-PC","source":"dhcp"},
  {"machine_id":"208","name":"Barrel","source":"dhcp"},
  {"machine_id":"208","name":"Barrel","source":"dhcp_reservation"},
  {"machine_id":"208","name":"Barrel","source":"reservation"},
  {"machine_id":"208","name":"rgn-free","source":"dhcp.master"},
  {"machine_id":"208","name":"rgn-free","source":"reservation"},
  {"machine_id":"211","name":"Beds-1","source":"dhcp_reservation"},
  {"machine_id":"211","name":"Beds-1","source":"reservation"},
  {"machine_id":"211","name":"Mint","source":"dhcp_reservation"},
  {"machine_id":"211","name":"Mint","source":"reservation"},
  {"machine_id":"211","name":"mpy-esp32","source":"dhcp"},
  {"machine_id":"211","name":"mpy-esp32.grfx.com","source":"dhcp"},
  {"machine_id":"211","name":"soil-3928","source":"dhcp"},
  {"machine_id":"211","name":"soil-3928.grfx.com","source":"dhcp"},
  {"machine_id":"211","name":"soil-3a88","source":"dhcp"},
  {"machine_id":"211","name":"soil-3a88.grfx.com","source":"dhcp"},
  {"machine_id":"212","name":"sockit-netan","source":"dhcp"},
  {"machine_id":"212","name":"sockit-netan.grfx.com","source":"dhcp"},
  {"machine_id":"215","name":"Barrel","source":"dhcp"},
  {"machine_id":"215","name":"Barrel","source":"reservation"},
  {"machine_id":"215","name":"Barrel.grfx.com","source":"dhcp"},
  {"machine_id":"215","name":"Beds-1","source":"dhcp_reservation"},
  {"machine_id":"215","name":"Beds-1","source":"reservation"},
  {"machine_id":"215","name":"Beds-1.grfx.com","source":"dhcp"},
  {"machine_id":"215","name":"Mint","source":"dhcp_reservation"},
  {"machine_id":"215","name":"Mint","source":"reservation"},
  {"machine_id":"215","name":"mpy-esp32","source":"dhcp"},
  {"machine_id":"215","name":"mpy-esp32.grfx.com","source":"dhcp"},
  {"machine_id":"215","name":"soil-3928","source":"dhcp"},
  {"machine_id":"215","name":"soil-3928.grfx.com","source":"dhcp"},
  {"machine_id":"215","name":"soil-3a88.grfx.com","source":"dhcp"},
  {"machine_id":"215","name":"u32u-air","source":"dhcp"},
  {"machine_id":"215","name":"u32u-air","source":"dhcp.master"},
  {"machine_id":"215","name":"u32u-air","source":"reservation"},
  {"machine_id":"215","name":"u32u-air.grfx.com","source":"dhcp"},
  {"machine_id":"216","name":"AMF-Laptop","source":"dhcp"},
  {"machine_id":"216","name":"AMF-Laptop.grfx.com","source":"dhcp"},
  {"machine_id":"216","name":"amflp11-air","source":"dhcp"},
  {"machine_id":"216","name":"amflp11-air","source":"reservation"},
  {"machine_id":"216","name":"amflp11-air.grfx.com","source":"dhcp"},
  {"machine_id":"217","name":"Barrel.grfx.com","source":"dhcp"},
  {"machine_id":"217","name":"Beds-1.grfx.com","source":"dhcp"},
  {"machine_id":"217","name":"Ladis-s-Tab-A8","source":"dhcp"},
  {"machine_id":"217","name":"Ladis-s-Tab-A8","source":"dhcp_reservation"},
  {"machine_id":"217","name":"Ladis-s-Tab-A8","source":"reservation"},
  {"machine_id":"217","name":"Ladis-s-Tab-A8.grfx.com","source":"dhcp"},
  {"machine_id":"225","name":"Pixel-7.grfx.com","source":"dhcp"},
  {"machine_id":"232","name":"gateway2","source":"self"},
  {"machine_id":"232","name":"gateway2-down","source":"dhcp.master"},
  {"machine_id":"232","name":"gateway2-down","source":"reservation"},
  {"machine_id":"232","name":"gateway2.grfx.com","source":"dhcp"},
  {"machine_id":"243","name":"Smart_Camera","source":"dhcp"},
  {"machine_id":"243","name":"Smart_Camera.grfx.com","source":"dhcp"},
  {"machine_id":"243","name":"wc13","source":"dhcp"},
  {"machine_id":"243","name":"wc13","source":"dhcp_reservation"},
  {"machine_id":"243","name":"wc13","source":"reservation"},
  {"machine_id":"243","name":"wc13-air","source":"dhcp_reservation"},
  {"machine_id":"243","name":"wc13-air","source":"reservation"},
  {"machine_id":"243","name":"wc13.grfx.com","source":"dhcp"},
  {"machine_id":"243","name":"wc13.grfx.com","source":"dhcp_reservation"},
  {"machine_id":"243","name":"wc13.grfx.com","source":"reservation"},
  {"machine_id":"251","name":"nas3-down","source":"dhcp.master"},
  {"machine_id":"251","name":"nas3-down","source":"reservation"},
  {"machine_id":"251","name":"nas3-dwn2","source":"dhcp.master"},
  {"machine_id":"251","name":"nas3-dwn2","source":"reservation"},
  {"machine_id":"251","name":"nas3-up","source":"dhcp.master"},
  {"machine_id":"251","name":"nas3-up","source":"reservation"},
  {"machine_id":"252","name":"dell57_1","source":"dhcp.master"},
  {"machine_id":"252","name":"dell57_1","source":"reservation"},
  {"machine_id":"252","name":"dell57_1-air","source":"dhcp.master"},
  {"machine_id":"252","name":"dell57_1-air","source":"reservation"},
  {"machine_id":"252","name":"gateway3","source":"self"},
  {"machine_id":"252","name":"gateway3-down","source":"dhcp.master"},
  {"machine_id":"252","name":"gateway3-down","source":"reservation"},
  {"machine_id":"252","name":"gateway3-dwn2","source":"dhcp.master"},
  {"machine_id":"252","name":"gateway3-dwn2","source":"reservation"},
  {"machine_id":"253","name":"OnePlus-13.grfx.com","source":"dhcp"},
  {"machine_id":"269","name":"toughbook","source":"self"},
  {"machine_id":"272","name":"nas3","source":"self"}
 ],
 "interfaces": [
  {"kind":"ethernet","mac":"00:08:ca:6b:14:81","machine_id":"215"},
  {"kind":"ethernet","mac":"00:0a:f7:82:6e:4e","machine_id":"272"},
  {"kind":"ethernet","mac":"00:0a:f7:82:6e:4f","machine_id":"272"},
  {"kind":"ethernet","mac":"00:10:18:54:fb:8a","machine_id":"33"},
  {"kind":"ethernet","mac":"00:10:60:c2:4c:80"},
  {"kind":"ethernet","mac":"00:16:3e:00:00:00","machine_id":"272"},
  {"kind":"ethernet","mac":"00:16:6c:1a:d9:b1","machine_id":"215"},
  {"kind":"ethernet","mac":"00:d8:61:34:ea:b8","machine_id":"272"},
  {"kind":"ethernet","mac":"00:e0:4c:68:08:69","machine_id":"252"},
  {"kind":"ethernet","mac":"00:e0:4c:68:0c:be","machine_id":"164"},
  {"kind":"unknown","mac":"02:53:4f:43:4b:49","machine_id":"212"},
  {"kind":"ethernet","mac":"08:00:27:01:4a:74","machine_id":"1"},
  {"kind":"unknown","mac":"0a:6a:4e:33:32:08"},
  {"kind":"ethernet","mac":"10:a5:d0:2c:c9:cd","machine_id":"117"},
  {"kind":"ethernet","mac":"14:92:f9:20:8c:64"},
  {"kind":"wifi","mac":"18:cf:5e:fd:e0:aa","machine_id":"193"},
  {"kind":"wifi","mac":"28:c6:8e:13:82:dd","machine_id":"272"},
  {"kind":"wifi","mac":"2a:80:54:e8:23:62","machine_id":"217"},
  {"kind":"unknown","mac":"4a:d6:bd:ee:93:93"},
  {"kind":"wifi","mac":"50:e0:85:73:0f:e1","machine_id":"252"},
  {"kind":"ethernet","mac":"54:04:a6:ac:eb:3a","machine_id":"90"},
  {"kind":"wifi","mac":"64:6e:e0:ed:50:da","machine_id":"269"},
  {"kind":"ethernet","mac":"6a:c8:c5:59:32:a4","machine_id":"190"},
  {"kind":"ethernet","mac":"80:ee:73:dc:de:91","machine_id":"11"},
  {"kind":"ethernet","mac":"88:d7:f6:41:ce:d2","machine_id":"33"},
  {"kind":"ethernet","mac":"96:02:8e:fd:26:c0","machine_id":"252"},
  {"kind":"unknown","mac":"96:1e:aa:17:17:00","machine_id":"225"},
  {"kind":"ethernet","mac":"9c:b6:d0:3f:45:cb","machine_id":"216"},
  {"kind":"ethernet","mac":"ac:9b:0a:a2:4f:46","machine_id":"208"},
  {"kind":"ethernet","mac":"b4:bf:e9:e6:39:28","machine_id":"215"},
  {"kind":"ethernet","mac":"b4:bf:e9:e6:3a:88","machine_id":"211"},
  {"kind":"wifi","mac":"b8:86:87:e2:5a:46","machine_id":"232"},
  {"kind":"unknown","mac":"be:73:ae:e7:46:f0","machine_id":"208"},
  {"kind":"ethernet","mac":"d2:2c:d1:02:60:aa","machine_id":"253"},
  {"kind":"ethernet","mac":"d4:53:83:b2:c9:be","machine_id":"23"},
  {"kind":"ethernet","mac":"e4:54:e8:14:5f:78","machine_id":"252"},
  {"kind":"ethernet","mac":"e4:b3:18:be:2d:28","machine_id":"84"},
  {"kind":"ethernet","mac":"f4:1c:26:a8:2b:71","machine_id":"243"}
 ],
 "machines": [
  {"id":"1","primary_name":"spectre-vbox"},
  {"id":"11","primary_name":"amfpc"},
  {"id":"23","primary_name":"sam-s10"},
  {"id":"33","primary_name":"workhorse"},
  {"id":"84","primary_name":"spectre"},
  {"id":"90","primary_name":"u32u"},
  {"id":"117","primary_name":"sam-n3"},
  {"id":"164","primary_name":"gateway3-dwn2"},
  {"id":"190","primary_name":"Galaxy-Tab-A-8-4-2020"},
  {"id":"193","primary_name":"Patio-PC"},
  {"id":"208","primary_name":"rgn-free"},
  {"id":"211","primary_name":"Mint"},
  {"id":"212","primary_name":"sockit-netan.grfx.com"},
  {"id":"215","primary_name":"u32u-air"},
  {"id":"216","primary_name":"amflp11-air"},
  {"id":"217","primary_name":"Ladis-s-Tab-A8"},
  {"id":"225","primary_name":"Pixel-7.grfx.com"},
  {"id":"232","primary_name":"gateway2-down"},
  {"id":"243","primary_name":"wc13"},
  {"id":"251","primary_name":"nas3-down"},
  {"id":"252","primary_name":"dell57_1"},
  {"id":"253","primary_name":"OnePlus-13.grfx.com"},
  {"id":"269","primary_name":"toughbook"},
  {"id":"272","primary_name":"nas3"}
 ]
}
