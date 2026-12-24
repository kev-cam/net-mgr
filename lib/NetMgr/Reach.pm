package NetMgr::Reach;
# Which of a host's candidate addresses answers, from HERE, on the port the
# caller is about to use. net-lookup ranks addresses on what the fleet knows
# (identity, liveness, path); only the caller can say what it can reach — a
# fresh address on a subnet behind client isolation, a dongle that is
# unplugged, a Wi-Fi laptop that cannot route to the wired VLAN. So every
# candidate gets a TCP connect to the service port, all at once, and the
# best-RANKED one that opens wins, not the fastest: a rank-2 address that
# answers 3 ms before rank 1 must not steal the session.
#
# TCP connect, not ICMP: ping needs Linux syntax (Cygwin's is Windows ping),
# VirtualBox NAT fakes echo replies, and Windows firewalls drop it while
# answering on the port that matters. Closed ports behind NAT or a Windows
# firewall usually TIME OUT rather than refuse, so nothing here relies on an
# RST: 'refused' is reported when it happens, but a timeout is the common
# shape of "not this one".
#
# Non-blocking connects + IO::Select only, no external commands, so it works
# the same on Linux and Cygwin. Targets must be numeric addresses (no DNS
# here, which would block).
#
# probe(\@targets, %opt)
#   @targets: { ip => ADDR, port => N, rank => N }, rank 1 best. Optional
#   delay_ms starts that connect late (staggered attempts; the tests use it to
#   make a better-ranked target answer after a worse one).
#   %opt: timeout_ms (1500, per connect), grace_ms (150), max_parallel (32),
#   all (wait for every target instead of returning early — for listings).
#   Returns { "ip:port" => { state => open|refused|unreachable|timeout,
#   ms => N } }. It returns as soon as the best-ranked open target is
#   decided: every better-ranked target has failed, or grace_ms has passed
#   since the first open. A target still pending at that point is reported as
#   'timeout' with undecided => 1 (it had not answered by the time we stopped
#   waiting).
#
# pick(\@ranked_targets, \%results) -> the first target in rank order whose
# state is open, or undef.

use strict;
use warnings;
use Exporter 'import';
use IO::Select;
use Socket qw(SOCK_STREAM SOL_SOCKET SO_ERROR);
use Errno ();
use Time::HiRes qw(time);

our @EXPORT_OK = qw(probe pick reach_key);

# IO::Socket::IP (core since 5.20) does v4 and v6; IO::Socket::INET is the
# v4-only fallback for an older perl.
my $HAVE_IP = eval { require IO::Socket::IP; 1 } ? 1 : 0;
require IO::Socket::INET unless $HAVE_IP;
my $NUMERIC = eval { Socket::AI_NUMERICHOST() } // 0;

sub reach_key { my ($t) = @_; return "$t->{ip}:$t->{port}" }

# SO_ERROR / connect errno -> state. A reset is a refusal for our purposes
# (something answered and said no); everything else that is not a timeout
# means the path is not there (no route, host down, filtered with ICMP).
sub _classify {
    my ($err) = @_;
    local $! = $err;
    return 'refused' if $!{ECONNREFUSED} || $!{ECONNRESET};
    return 'timeout' if $!{ETIMEDOUT};
    return 'unreachable';
}

# Errors a non-blocking connect() reports while it is still under way.
my %IN_PROGRESS = map { ($_ => 1) } grep { defined }
    map { my $f = Errno->can($_); $f ? $f->() : undef } qw(EINPROGRESS EALREADY EWOULDBLOCK EAGAIN EINTR);

# Start one non-blocking connect. Returns the socket (connect in progress or
# already done), or undef with $! set when it failed on the spot (no route,
# a local firewall rule, an address that cannot take a TCP connection at all).
#
# The failure has to be read here: in non-blocking mode IO::Socket::IP hands
# back its socket even when connect() failed synchronously ("setup is allowed to
# return false in nonblocking mode"), with $! holding the real error. That
# socket is in CLOSE state, which select() reports writable with SO_ERROR 0 —
# the error never reached the socket — so it would read as 'open': rank 1 on a
# subnet this host has no route to (ENETUNREACH) or behind a VPN kill-switch
# (EPERM) "answered", and the reachable rank 2 was passed over.
sub _start {
    my ($t) = @_;
    local $@;
    $! = 0;                         # not local: the caller reads $! on undef
    my $s = $HAVE_IP
        ? IO::Socket::IP->new(PeerHost => $t->{ip}, PeerPort => $t->{port},
                              Type => SOCK_STREAM, Blocking => 0,
                              ($NUMERIC ? (GetAddrInfoFlags => $NUMERIC) : ()))
        : IO::Socket::INET->new(PeerAddr => $t->{ip}, PeerPort => $t->{port},
                                Proto => 'tcp', Blocking => 0);
    my $e = $! + 0;
    if (!$s) { $! = $e; return undef }
    return $s if defined getpeername($s);           # connected on the spot
    return $s if !$e || $IN_PROGRESS{$e};           # under way
    close $s;
    $! = $e;
    return undef;
}

# Whether a socket select() reported writable really connected: SO_ERROR first
# (the asynchronous result), then a peer — a socket whose connect failed before
# it ever went asynchronous has neither an error queued nor a peer. Returns 0
# when connected, else the errno to classify.
sub _connect_result {
    my ($s) = @_;
    my $err = $s->getsockopt(SOL_SOCKET, SO_ERROR) // 0;
    return $err if $err;
    return 0 if defined getpeername($s);
    return Errno::ENOTCONN();
}

sub probe {
    my ($targets, %opt) = @_;
    my $timeout = ($opt{timeout_ms}   // 1500) / 1000;
    my $grace   = ($opt{grace_ms}     // 150)  / 1000;
    my $maxpar  =  $opt{max_parallel} // 32;
    $maxpar = 1 if $maxpar < 1;
    my $all     =  $opt{all};

    # Rank order (input order breaks ties); one probe per ip:port, at the
    # best rank it was offered under.
    my $i = 0;
    my (@order, %seen);
    for my $t (sort { ($a->[0]{rank} // 1e9) <=> ($b->[0]{rank} // 1e9)
                      || $a->[1] <=> $b->[1] }
               map { [ $_, $i++ ] } @$targets) {
        my $k = reach_key($t->[0]);
        next if $seen{$k}++;
        push @order, { %{ $t->[0] }, key => $k };
    }

    my %res;
    my $t0 = time;
    my $first_open;                     # when the first target opened
    my %live;                           # key -> { sock, start, t }
    my @queue = @order;                 # not yet started, rank order
    my $wsel = IO::Select->new;

    my $finish = sub {
        my ($t, $state, $start) = @_;
        $res{ $t->{key} } = { state => $state,
                              ms => int((time - $start) * 1000 + 0.5) };
        if (my $l = delete $live{ $t->{key} }) {
            $wsel->remove($l->{sock});
            close $l->{sock};
        }
        $first_open //= time if $state eq 'open';
    };

    # Decided: everything is final, or (unless asked to wait for all) the
    # best open target has nothing better-ranked still pending, or the grace
    # window after the first open has run out.
    my $decided = sub {
        return 1 if keys(%res) == @order;
        return 0 if $all || !defined $first_open;
        for my $t (@order) {
            my $r = $res{ $t->{key} };
            return 1 if $r && $r->{state} eq 'open';
            last unless $r;             # a better-ranked target still pending
        }
        return time >= $first_open + $grace;
    };

    while (!$decided->()) {
        my $now = time;
        # Fill free slots, in rank order, with targets whose delay is up.
        for (my $q = 0; $q < @queue && keys(%live) < $maxpar; ) {
            my $t = $queue[$q];
            if ($now < $t0 + ($t->{delay_ms} // 0) / 1000) { $q++; next }
            splice @queue, $q, 1;
            my $start = time;
            my $s = _start($t);
            if (!$s) {
                $res{ $t->{key} } = { state => _classify($! + 0), ms => 0 };
                next;
            }
            $live{ $t->{key} } = { sock => $s, start => $start, t => $t };
            $wsel->add($s);
        }
        last if $decided->();

        # Sleep until something can change: a socket settles, a connect times
        # out, a delayed target is due, or the grace window closes.
        my @wake = map { $_->{start} + $timeout } values %live;
        push @wake, map { $t0 + ($_->{delay_ms} // 0) / 1000 } @queue
            if keys(%live) < $maxpar;
        push @wake, $first_open + $grace if defined $first_open && !$all;
        last unless @wake;              # nothing running, nothing due
        my $wait = (sort { $a <=> $b } @wake)[0] - time;
        $wait = 0 if $wait < 0;

        my ($w, $e) = IO::Select->select(undef, $wsel, $wsel, $wait);
        my %ready = map { (0 + $_) => $_ } @{ $w || [] }, @{ $e || [] };
        for my $l (values %live) {
            next unless $ready{ 0 + $l->{sock} };
            my $err = _connect_result($l->{sock});
            $finish->($l->{t}, $err ? _classify($err) : 'open', $l->{start});
        }
        my $late = time;
        for my $l (values %live) {
            $finish->($l->{t}, 'timeout', $l->{start})
                if $late >= $l->{start} + $timeout;
        }
    }

    # Stopped early: whatever has not answered did not answer in time.
    for my $l (values %live) {
        $finish->($l->{t}, 'timeout', $l->{start});
        $res{ $l->{t}{key} }{undecided} = 1;
    }
    for my $t (@queue) {
        $res{ $t->{key} } //= { state => 'timeout', ms => 0, undecided => 1 };
    }
    return \%res;
}

sub pick {
    my ($ranked, $res) = @_;
    my $i = 0;
    for my $p (sort { ($a->[0]{rank} // 1e9) <=> ($b->[0]{rank} // 1e9)
                      || $a->[1] <=> $b->[1] }
               map { [ $_, $i++ ] } @$ranked) {
        my $r = $res->{ reach_key($p->[0]) };
        return $p->[0] if $r && ($r->{state} // '') eq 'open';
    }
    return undef;
}

1;
