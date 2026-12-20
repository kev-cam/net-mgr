#!/usr/bin/perl
# [forward] allow_peers gates FORWARD from non-loopback peers. The key was
# read from the wrong hash ({cfg} instead of {config}) until 2026-12, so
# only loopback could forward; this pins the config path and the CIDR match.
use strict;
use warnings;
use Test::More;
use NetMgr::Manager;

package FakeSock { sub new { bless { h => $_[1] }, $_[0] } sub peerhost { $_[0]{h} } }

sub may {
    my ($allow, $peer) = @_;
    my $m = bless { config => { defined $allow ? (forward => { allow_peers => $allow }) : () } },
        'NetMgr::Manager';
    return $m->_peer_may_forward({ sock => FakeSock->new($peer) });
}

ok( may(undef, '127.0.0.1'),  'loopback v4 always allowed');
ok( may(undef, '::1'),        'loopback v6 always allowed');
ok(!may(undef, '192.168.15.5'), 'no allow_peers: LAN peer refused');
ok(!may('',    '192.168.15.5'), 'empty allow_peers: LAN peer refused');

my $list = '192.168.15.0/24, 192.168.223.0/24 10.1.2.3';
ok( may($list, '192.168.15.5'),    'inside first CIDR');
ok( may($list, '192.168.223.221'), 'inside second CIDR (whitespace/comma split)');
ok( may($list, '10.1.2.3'),        'bare IP = /32 match');
ok(!may($list, '10.1.2.4'),        'bare IP does not widen');
ok(!may($list, '192.168.16.1'),    'outside every CIDR');
ok(!may($list, 'fd98::5'),         'non-loopback IPv6 refused (v4-only list)');
ok( may('0.0.0.0/0', '8.8.8.8'),   '/0 matches anything v4');
ok(!may($list, undef),             'no peer address refused');
ok(!bless({ config => { forward => { allow_peers => $list } } }, 'NetMgr::Manager')
      ->_peer_may_forward({}), 'no socket refused');

done_testing;
