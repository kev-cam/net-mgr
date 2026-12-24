#!/usr/bin/perl
# NetMgr::Reach: parallel TCP connect probes that pick the best-RANKED
# candidate that answers, not the fastest. Open targets are listeners this
# test opens on 127.0.0.1; dead ones are TEST-NET-1 (192.0.2.0/24, RFC 5737),
# which nothing answers, so a connect there times out (or, on a host with no
# default route, fails at once — the parallelism checks skip then). Timing
# bounds are loose on purpose (a loaded CI box), but each one would fail for
# a sequential implementation or one that waited out the full budget.
use strict;
use warnings;
use Test::More;
use IO::Socket::INET;
use Time::HiRes qw(time);
use Errno ();
use FindBin;
use lib "$FindBin::Bin/../lib";
use NetMgr::Reach qw(probe pick reach_key);

my $CYGWIN = $^O =~ /cygwin|MSWin/i;

sub listener {
    return IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0,
                                 Proto => 'tcp', Listen => 16, ReuseAddr => 1);
}
my @keep;                       # listeners stay open for the whole test
sub open_port { my $l = listener() or return; push @keep, $l; return $l->sockport }

# A port that was free a moment ago: bind, read it back, close.
sub closed_port { my $l = listener() or return; my $p = $l->sockport; close $l; return $p }

sub timed { my $t = time; my $r = $_[0]->(); return ($r, time - $t) }

my $p1 = open_port();
my $p2 = open_port();
plan skip_all => 'cannot listen on 127.0.0.1' unless $p1 && $p2;

# ---- helpers
is(reach_key({ ip => '10.0.0.1', port => 22 }), '10.0.0.1:22', 'reach_key is ip:port');
is(NetMgr::Reach::_classify(Errno::ECONNREFUSED()), 'refused',     'ECONNREFUSED -> refused');
is(NetMgr::Reach::_classify(Errno::ECONNRESET()),   'refused',     'ECONNRESET -> refused');
is(NetMgr::Reach::_classify(Errno::ETIMEDOUT()),    'timeout',     'ETIMEDOUT -> timeout');
is(NetMgr::Reach::_classify(Errno::EHOSTUNREACH()), 'unreachable', 'EHOSTUNREACH -> unreachable');
is(NetMgr::Reach::_classify(Errno::ENETUNREACH()),  'unreachable', 'ENETUNREACH -> unreachable');

# ---- open vs refused, on loopback
{
    my $cp = closed_port();
    my @t = ({ ip => '127.0.0.1', port => $p1, rank => 1 },
             { ip => '127.0.0.1', port => $cp, rank => 2 });
    # Windows answers a loopback connect to a closed port only after its SYN
    # retries (~1-2 s), so give the refusal room there.
    my $r = probe(\@t, timeout_ms => ($CYGWIN ? 4000 : 1500), all => 1);
    is($r->{"127.0.0.1:$p1"}{state}, 'open',    'listener -> open');
    is($r->{"127.0.0.1:$cp"}{state}, 'refused', 'closed loopback port -> refused, not timeout');
    ok($r->{"127.0.0.1:$p1"}{ms} < 500, 'open reported with its connect time');
    is(pick(\@t, $r)->{port}, $p1, 'pick: the open one');
    is(pick([ $t[1] ], $r), undef, 'pick: undef when nothing in the list is open');
}

# ---- a connect that fails on the spot is never 'open' -------------------------
# A multicast or broadcast address can never take a TCP connection: connect()
# fails synchronously (ENETUNREACH here, EACCES/EINVAL elsewhere). In
# non-blocking mode IO::Socket::IP still returns its socket, which select()
# then calls writable with SO_ERROR 0 — that read as 'open', so an unroutable
# rank 1 beat a reachable rank 2. The same path is taken by any address this
# host has no route to (no default route, an 'unreachable' route, a VPN
# kill-switch's EPERM), which a test cannot set up without privileges.
for my $bad ('224.0.0.1', '255.255.255.255') {
    my @t = ({ ip => $bad,       port => 22,  rank => 1 },
             { ip => '127.0.0.1', port => $p1, rank => 2 });
    my $r = probe(\@t, timeout_ms => 800, grace_ms => 100);
    isnt($r->{"$bad:22"}{state}, 'open', "$bad: an immediate connect failure is not 'open'");
    is(pick(\@t, $r)->{rank}, 2, "$bad as rank 1: the reachable rank 2 is picked");
    my $alone = probe([ { ip => $bad, port => 22, rank => 1 } ], timeout_ms => 500);
    is(pick([ { ip => $bad, port => 22, rank => 1 } ], $alone), undef,
       "$bad alone: nothing is picked (so net-run-app can say nothing answered)");
}
{
    # The two halves of the fix on their own: _start gives up on the spot, and
    # a socket that never connected has no peer even when select() says ready.
    my $s = NetMgr::Reach::_start({ ip => '224.0.0.1', port => 22 });
    my $e = $! + 0;
    ok(!defined $s && $e, '_start: an immediate failure returns undef with $! set')
        or diag('got ' . (defined $s ? 'a socket' : 'undef') . " errno=$e");
    SKIP: {
        my $raw = eval { require IO::Socket::IP;
                         IO::Socket::IP->new(PeerHost => '224.0.0.1', PeerPort => 22,
                                             Type => Socket::SOCK_STREAM(), Blocking => 0) };
        skip 'this IO::Socket::IP returns undef on an immediate failure', 1 unless $raw;
        ok(NetMgr::Reach::_connect_result($raw), '_connect_result: no peer -> an error, not connected');
    }
    my $ok = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $p1, Proto => 'tcp');
    is(NetMgr::Reach::_connect_result($ok), 0, '_connect_result: a connected socket -> 0');
}

# ---- does the network here swallow TEST-NET-1 (timeout) or reject it at once?
my $black = probe([ { ip => '192.0.2.1', port => 9, rank => 1 } ], timeout_ms => 400);
my $BLACKHOLE = $black->{'192.0.2.1:9'}{state} eq 'timeout';
diag("192.0.2.1 here: $black->{'192.0.2.1:9'}{state}") unless $BLACKHOLE;

# ---- ranks 1-5 dead, rank 6 open: picked well inside the budget
{
    my @t = ((map { { ip => "192.0.2.$_", port => 22, rank => $_ } } 1 .. 5),
             { ip => '127.0.0.1', port => $p1, rank => 6 });
    my ($r, $dt) = timed(sub { probe(\@t, timeout_ms => 1500, grace_ms => 150) });
    is(pick(\@t, $r)->{rank}, 6, 'only rank 6 answers -> rank 6');
    ok($dt < 1.0, sprintf('decided in %.0f ms, well inside the 1500 ms budget '
                        . '(grace after the first open, not the full timeout)', $dt * 1000));
    SKIP: {
        skip 'TEST-NET-1 is rejected at once here, not blackholed', 1 unless $BLACKHOLE;
        ok($r->{'192.0.2.1:22'}{state} eq 'timeout' && $r->{'192.0.2.1:22'}{undecided},
           'the still-pending better ranks are reported timeout/undecided');
    }
}

# ---- ten blackholes cost one timeout window, not ten
SKIP: {
    skip 'TEST-NET-1 is rejected at once here, not blackholed', 2 unless $BLACKHOLE;
    my @t = map { { ip => "192.0.2.$_", port => 5900, rank => $_ } } 1 .. 10;
    my ($r, $dt) = timed(sub { probe(\@t, timeout_ms => 600) });
    ok($dt < 1.0, sprintf('10 dead targets x 600 ms finished in %.0f ms (parallel)', $dt * 1000));
    is(scalar(grep { $r->{ reach_key($_) }{state} eq 'timeout' } @t), 10,
       'all ten classified timeout');
}

# ---- max_parallel queues the rest: 4 blackholes, 2 at a time = two windows
SKIP: {
    skip 'TEST-NET-1 is rejected at once here, not blackholed', 1 unless $BLACKHOLE;
    my @t = map { { ip => "192.0.2.$_", port => 22, rank => $_ } } 1 .. 4;
    my (undef, $dt) = timed(sub { probe(\@t, timeout_ms => 300, max_parallel => 2) });
    ok($dt >= 0.55 && $dt < 1.2, sprintf('max_parallel 2: two windows (%.0f ms)', $dt * 1000));
}

# ---- rank 1 and rank 2 both open, rank 2 answers FIRST: rank 1 still wins
{
    my @t = ({ ip => '127.0.0.1', port => $p1, rank => 1, delay_ms => 60 },
             { ip => '127.0.0.1', port => $p2, rank => 2 });
    my ($r, $dt) = timed(sub { probe(\@t, timeout_ms => 1500, grace_ms => 150) });
    is(pick(\@t, $r)->{rank}, 1, 'rank 2 opened first, rank 1 inside the grace window -> rank 1');
    ok($dt < 0.15 + 0.3, sprintf('returned once rank 1 settled (%.0f ms), not at the timeout', $dt * 1000));
    ok(!$r->{"127.0.0.1:$p1"}{undecided}, 'rank 1 was decided, not abandoned');
}
{
    # Rank 1 too slow for the grace window: rank 2 is used, and we do not wait.
    my @t = ({ ip => '127.0.0.1', port => $p1, rank => 1, delay_ms => 600 },
             { ip => '127.0.0.1', port => $p2, rank => 2 });
    my ($r, $dt) = timed(sub { probe(\@t, timeout_ms => 1500, grace_ms => 100) });
    is(pick(\@t, $r)->{rank}, 2, 'rank 1 not answered when grace ran out -> rank 2');
    ok($dt < 0.5, sprintf('grace bounded the wait (%.0f ms < 600 ms delay)', $dt * 1000));
    ok($r->{"127.0.0.1:$p1"}{undecided}, 'rank 1 reported undecided');
}
{
    # Same moment, listed worse-first: rank order decides, not input order.
    my @t = ({ ip => '127.0.0.1', port => $p2, rank => 2 },
             { ip => '127.0.0.1', port => $p1, rank => 1 });
    my $r = probe(\@t);
    is(pick(\@t, $r)->{rank}, 1, 'both open at once, listed rank 2 first -> rank 1');
}

# ---- all => 1 waits for every target (what a listing wants)
SKIP: {
    skip 'TEST-NET-1 is rejected at once here, not blackholed', 2 unless $BLACKHOLE;
    my @t = ({ ip => '192.0.2.7', port => 22, rank => 1 },
             { ip => '127.0.0.1', port => $p1, rank => 2 });
    my ($r, $dt) = timed(sub { probe(\@t, timeout_ms => 400, all => 1) });
    ok($dt >= 0.35, sprintf('all: waited for the dead one (%.0f ms)', $dt * 1000));
    ok($r->{'192.0.2.7:22'}{state} eq 'timeout' && !$r->{'192.0.2.7:22'}{undecided},
       'all: the dead one is a real timeout, not undecided');
}

# ---- duplicates are probed once, at the best rank
{
    my @t = ({ ip => '127.0.0.1', port => $p1, rank => 3 },
             { ip => '127.0.0.1', port => $p1, rank => 1 });
    my $r = probe(\@t);
    is(scalar(keys %$r), 1, 'same ip:port twice -> one probe');
    is(pick(\@t, $r)->{rank}, 1, 'pick returns the better-ranked entry');
}

# ---- nothing at all
is_deeply(probe([]), {}, 'no targets -> empty result');

done_testing;
