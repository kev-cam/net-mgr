#!/usr/bin/perl
# net-run-app (net-ssh, net-vnc, net-rsync, ...): which token is the host,
# which TCP port the app will use for it (the port every candidate address is
# probed on), the leading options that must never swallow an app option, the
# remmina port mapping, net-lookup's --tsv, and how lookup_host turns ranked
# candidates plus probe results into one address (or a pass-through, or exit
# 255). The last block runs the real script through a symlink against a fake
# net-lookup and a loopback listener, with echo as the viewer — no daemon, no
# real ssh or vnc session. Then the jump-host fallback: --via / --no-via /
# `via =` and the daemon's cluster master; the plan per link with the probes
# and the control master canned (the exact argv through the jump for ssh,
# scp, sftp, rsync, vnc and --x11vnc; mosh's and rsync-daemon's refusals);
# and the pieces that talk to ssh against a FAKE ssh on PATH that acts out
# -fNM/-S, -O check/exit/forward, -G and -W (parallel channels, stragglers
# killed, a master that refuses or hangs). No real network beyond loopback.
use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../lib";
use File::Temp qw(tempdir);
use IO::Socket::INET;
use Time::HiRes ();

# net-run-app is a script; `main() unless caller` keeps it from running here.
require "$FindBin::Bin/../bin/net-run-app";
our ($SELF, %OPT, $IP_USED);

# ---- stubs: lookup_host records what it was asked; ssh -G is canned -------
my (@calls, @gcalls, %IP, %SSHG);
our $REAL_LOOKUP_HOST = \&main::lookup_host;     # tested on its own further down
{
    no warnings qw(redefine once);
    *main::lookup_host = sub {
        my ($h, %c) = @_;
        push @calls, { host => $h, %c };
        return $IP{$h};
    };
    # ssh -G, canned: %SSHG by host, or by a glob ('192.168.223.*') the way a
    # Host block matches; command-line options win, as with the real one.
    *main::ssh_config_many = sub {
        my ($hosts, @a) = @_;
        return map {
            my $h = $_;
            push @gcalls, [ $h, @a ];
            my ($blk) = grep { my $rx = quotemeta $_; $rx =~ s/\\\*/.*/g; $h =~ /^$rx\z/ }
                        sort { length $b <=> length $a } keys %SSHG;
            my %g = (port => 22, user => 'me', %{ defined $blk ? $SSHG{$blk} : {} });
            my %cli;
            for (my $i = 0; $i < @a; $i += 2) {
                my ($f, $v) = @a[$i, $i + 1];
                $cli{proxyjump} //= $v if $f eq '-J';
                $cli{port}      //= $v if $f eq '-p';
                $cli{lc $1} //= $2 if $f eq '-o' && $v =~ /^(port|proxyjump|proxycommand)[= ](.*)\z/is;
            }
            if (defined $cli{proxyjump} || defined $cli{proxycommand}) {
                delete @g{qw(proxyjump proxycommand)};
            }
            +{ %g, %cli };
        } @$hosts;
    };
}
%IP = (host => '10.1.1.1', a => '10.1.1.2', b => '10.1.1.3', lenny => '192.168.15.237');

# Rewrite argv as $link would; returns (new argv, lookups made).
sub rw {
    my ($link, @argv) = @_;
    @calls = @gcalls = ();
    local $SELF = $link;
    if ($link eq 'net-vnc') { rewrite_vnc(\@argv, {}) } else { rewrite_args($link, \@argv) }
    return (\@argv, [@calls]);
}
sub port_of {
    my ($link, @argv) = @_;
    my (undef, $c) = rw($link, @argv);
    return @$c ? $c->[0]{port} : 'no lookup';
}

# ---- ssh -------------------------------------------------------------------
is(port_of('net-ssh', 'host'),                 22,   'ssh: default from ssh -G');
is(port_of('net-ssh', '-p', '2222', 'host'),   2222, 'ssh: -p N');
is(port_of('net-ssh', '-p2222', 'host'),       2222, 'ssh: -pN');
is(port_of('net-ssh', '-vp', '2222', 'host'),  2222, 'ssh: -vp N (bundled; was taken as the host)');
is(port_of('net-ssh', '-o', 'Port=2200', 'host'), 2200, 'ssh: -o Port=N');
is(port_of('net-ssh', '-oPort=2201', 'host'),  2201, 'ssh: -oPort=N');
is(port_of('net-ssh', '-o', 'Port 2202', 'host'), 2202, 'ssh: -o "Port N"');
is(port_of('net-ssh', 'host', '-p', '2203', 'uptime'), 2203, 'ssh: option after the host (ssh re-reads them)');
{
    my ($argv, $c) = rw('net-ssh', '-v', 'host', 'ls', '-l');
    is_deeply($argv, [ '-v', 'me@10.1.1.1', 'ls', '-l' ],
              'ssh: host rewritten, user from ssh -G, command untouched');
    is($c->[0]{host}, 'host', 'ssh: looked up the bare host');
}
{
    local $SSHG{host} = { port => 2022 };
    my ($argv, $c) = rw('net-ssh', 'host');
    is($c->[0]{port}, 2022, 'ssh: Port= from ssh_config');
    is_deeply($argv, [ '-o', 'Port=2022', 'me@10.1.1.1' ],
              'ssh: config Port carried as -o (the IP no longer matches the Host block)');
    ($argv) = rw('net-ssh', '-p', '2222', 'host');
    is_deeply($argv, [ '-p', '2222', 'me@10.1.1.1' ], 'ssh: explicit -p: nothing carried');
}
{
    local $SSHG{host} = { proxyjump => 'nas3' };
    my ($argv, $c) = rw('net-ssh', 'host');
    is($c->[0]{proxy}, 'ProxyJump nas3', 'ssh: ProxyJump from config -> lookup told not to probe');
    is_deeply($argv, [ '-o', 'ProxyJump=nas3', 'me@10.1.1.1' ], 'ssh: config ProxyJump carried');
    local $SSHG{host} = { proxycommand => 'ssh -W %h:%p nas3' };
    ($argv, $c) = rw('net-ssh', 'host');
    is($c->[0]{proxy}, 'ProxyCommand ssh -W %h:%p nas3', 'ssh: ProxyCommand -> not probed');
    is_deeply($argv, [ '-o', 'ProxyCommand=ssh -W %h:%p nas3', 'me@10.1.1.1' ],
              'ssh: config ProxyCommand carried');
}
{
    my ($argv, $c) = rw('net-ssh', '-J', 'nas3', 'host');
    is($c->[0]{proxy}, 'ProxyJump nas3', 'ssh: -J on the command line -> not probed');
    is_deeply($argv, [ '-J', 'nas3', 'me@10.1.1.1' ], 'ssh: -J given: not carried twice');
    is_deeply($gcalls[0], [ 'host', '-J', 'nas3' ], 'ssh -G sees the command-line -J');
}
{
    my ($argv) = rw('net-ssh', 'bob@host');
    is_deeply($argv, [ 'bob@10.1.1.1' ], 'ssh: explicit user kept');
    my $c;
    ($argv, $c) = rw('net-ssh', 'bob@192.168.15.104');
    ok(!@$c, 'ssh: IPv4 literal -> no lookup');
    is_deeply($argv, [ 'bob@192.168.15.104' ], 'ssh: IPv4 literal passes through');
    ($argv, $c) = rw('net-ssh', 'fe80::1');
    ok(!@$c, 'ssh: IPv6 literal -> no lookup');
    ($argv, $c) = rw('net-ssh', 'www.example.org');
    is_deeply($argv, [ 'www.example.org' ], 'ssh: a name net-mgr does not know passes through, no user added');
    ($argv, $c) = rw('net-ssh', '-V');
    ok(!@$c, 'ssh: no destination -> no lookup');
}

# ---- mosh ------------------------------------------------------------------
is(port_of('net-mosh', 'host'), 22, 'mosh: ssh port from ssh -G');
is(port_of('net-mosh', '--ssh=ssh -p 2222', 'host'), 2222, 'mosh: --ssh=CMD with -p');
is(port_of('net-mosh', '--ssh', 'ssh -oPort=2223', 'host'), 2223, 'mosh: --ssh CMD (separate)');
{
    my (undef, $c) = rw('net-mosh', '-p', '60001', 'host');
    is($c->[0]{host}, 'host', 'mosh: -p takes a value (60001 is not the host)');
    is($c->[0]{port}, 22, 'mosh: its -p is the UDP port, not probed');
    (undef, $c) = rw('net-mosh', '-a', '-o', 'host');
    is($c->[0]{host}, 'host', 'mosh: -o is a flag for mosh, not ssh -o OPT');
}

# ---- sftp / scp ------------------------------------------------------------
{
    my ($argv, $c) = rw('net-sftp', '-P', '2222', 'host:/tmp');
    is($c->[0]{host}, 'host', 'sftp: -P N takes a value (2222 was taken as the host)');
    is($c->[0]{port}, 2222, 'sftp: -P N');
    is_deeply($argv, [ '-P', '2222', 'me@10.1.1.1:/tmp' ], 'sftp: host:path rewritten');
}
is(port_of('net-sftp', '-p', 'host'), 22, 'sftp: -p is preserve, not the port');
is(port_of('net-sftp', '-o', 'Port=2224', 'host:/x'), 2224, 'sftp: -o Port=N');
is(port_of('net-scp', '-P', '2222', 'file', 'host:/tmp/'), 2222, 'scp: -P N');
is(port_of('net-scp', '-rP2225', 'dir', 'host:/tmp'), 2225, 'scp: -rPN bundled');
is(port_of('net-scp', '-p', 'file', 'host:'), 22, 'scp: -p is preserve');
{
    my ($argv, $c) = rw('net-scp', '-3', 'a:/x', 'b:/y');
    is(scalar @$c, 2, 'scp: both remote ends looked up');
    is_deeply($argv, [ '-3', 'me@10.1.1.2:/x', 'me@10.1.1.3:/y' ], 'scp: both rewritten');
}

# ---- rsync -----------------------------------------------------------------
is(port_of('net-rsync', '-av', 'src', 'host:/dst'), 22, 'rsync: ssh port by default');
is(port_of('net-rsync', '-e', 'ssh -p 2226', 'src', 'host:/dst'), 2226, 'rsync: -e "ssh -p N"');
is(port_of('net-rsync', '-avze', 'ssh -p 2227', 'src', 'host:/dst'), 2227, 'rsync: -avze CMD (bundled)');
is(port_of('net-rsync', '--rsh=ssh -oPort=2228', 'src', 'host:/dst'), 2228, 'rsync: --rsh=CMD');
is(port_of('net-rsync', '--rsh', "ssh -o 'Port 2229'", 'src', 'host:/dst'), 2229, 'rsync: --rsh CMD, quoted -o');
{
    local $ENV{RSYNC_RSH} = 'ssh -p 2230';
    is(port_of('net-rsync', 'src', 'host:/dst'), 2230, 'rsync: RSYNC_RSH');
    is(port_of('net-rsync', 'host::mod', 'dst'), 873, 'rsync: RSYNC_RSH does not make host::mod go over ssh');
}
{
    my ($argv, $c) = rw('net-rsync', '-a', 'host::module/x', 'dst');
    is($c->[0]{port}, 873, 'rsync: host::module -> 873 (the daemon)');
    is_deeply($argv, [ '-a', '10.1.1.1::module/x', 'dst' ], 'rsync daemon: no ssh user prepended');
    ok(!@gcalls, 'rsync daemon: no ssh -G');
}
is(port_of('net-rsync', '--port=8873', 'host::mod', 'dst'), 8873, 'rsync: --port=N for the daemon');
is(port_of('net-rsync', '-e', 'ssh', 'host::mod', 'dst'), 22, 'rsync: -e + host::mod is the daemon over ssh');
{
    my ($argv, $c) = rw('net-rsync', 'rsync://host/mod/', 'dst');
    is($c->[0]{port}, 873, 'rsync://host/ -> 873');
    is_deeply($argv, [ 'rsync://10.1.1.1/mod/', 'dst' ], 'rsync:// URL rewritten');
    ($argv, $c) = rw('net-rsync', 'rsync://u@host:8730/mod', 'dst');
    is($c->[0]{port}, 8730, 'rsync://host:P -> P');
    is_deeply($argv, [ 'rsync://u@10.1.1.1:8730/mod', 'dst' ], 'rsync:// URL keeps user and port');
    ($argv, $c) = rw('net-rsync', './a:b', '/tmp/x:y', '../c:d', 'host:/e');
    is(scalar @$c, 1, 'rsync: local paths with ":" are not hosts');
    ($argv, $c) = rw('net-rsync', '--ipv4', '-av', 'src', 'host:/d');
    is_deeply($argv, [ '--ipv4', '-av', 'src', 'me@10.1.1.1:/d' ], 'rsync: --ipv4 left for rsync');
}

# ---- vnc ---------------------------------------------------------------------
is(port_of('net-vnc', 'host'),        5900, 'vnc: bare host -> 5900');
is(port_of('net-vnc', 'host:1'),      5901, 'vnc: host:1 -> 5901');
is(port_of('net-vnc', 'host:99'),     5999, 'vnc: host:99 -> 5999');
is(port_of('net-vnc', 'host:5901'),   5901, 'vnc: host:N, N >= 100 -> N is the port');
is(port_of('net-vnc', 'host::5902'),  5902, 'vnc: host::P -> P');
is(port_of('net-vnc', '-FullScreen', 'host:2'), 5902, 'vnc: boolean -Param skipped');
is(port_of('net-vnc', 'FullScreen=1', 'host:3'), 5903, 'vnc: Param=value skipped');
{
    my ($argv, $c) = rw('net-vnc', '-passwd', '/home/u/.vnc/passwd', 'lenny:1');
    is($c->[0]{host}, 'lenny', 'vnc: -passwd FILE takes a value (the file was taken as the host)');
    is_deeply($argv, [ '-passwd', '/home/u/.vnc/passwd', '192.168.15.237:1' ], 'vnc: host:N rewritten');
    ($argv, $c) = rw('net-vnc', '-via', 'gw', 'host:1');
    is($c->[0]{host}, 'host', 'vnc: -via GW takes a value');
    is($c->[0]{proxy}, '-via gw', 'vnc: -via -> not probed from here');
    ($argv, $c) = rw('net-vnc', '192.168.15.237:1');
    ok(!@$c, 'vnc: IPv4 literal -> no lookup');
    ($argv, $c) = rw('net-vnc', 'localhost::5905');
    ok(!@$c, 'vnc: localhost (the x11vnc tunnel) -> no lookup');
}
is(vnc_port(''), 5900, 'vnc_port: none'); is(vnc_port(':0'), 5900, 'vnc_port: :0');
is(vnc_port(':100'), 100, 'vnc_port: :100 is a port');

# ---- vnc: the host is vncviewer's LAST positional ----------------------------
# A TigerVNC parameter that takes a value but was not listed made that value
# the host ('All' and '1' were looked up; lenny went to DNS unprobed, and
# remmina got vnc://All:5900).
for my $case ([ [ '-FullScreenMode', 'All', 'lenny:2' ],      'value param not in the old list' ],
              [ [ '-LowColorLevel', '1', 'lenny:2' ],          'int param' ],
              [ [ '-FullScreen', '1', 'lenny:2' ],             'boolean with an explicit value' ],
              [ [ '-Shared', 'yes', 'lenny:2' ],               'boolean with yes' ],
              [ [ 'lenny:2', '-ViewOnly', 'on' ],              'host first, a boolean with on after it' ],
              [ [ '-ViewOnly', 'off', 'lenny:2' ],             'boolean with off' ],
              [ [ '-FullScreenSelectedMonitors', '1,2', 'lenny:2' ], 'monitor list' ],
              [ [ '-PointerEventInterval', '17', 'lenny:2' ],  'PointerEventInterval' ],
              [ [ 'lenny:2', '-FullScreenMode', 'All' ],       'host first, a value param after it' ],
              [ [ '-ViewOnly', 'lenny:2', '-FullScreenMode', 'All' ], 'boolean, host, then a value param' ],
              [ [ '-SomeNewParam', 'x', 'lenny:2' ],           'an unknown param\'s value is not the host' ],
              [ [ '-SomeNewFlag', 'lenny:2' ],                 'an unknown flag before the only host' ],
              [ [ '-SomeNewFlag', 'lenny:2', '-Other', 'zz' ],  'two maybe-values: the one with a :display' ]) {
    my ($argv, $label) = @$case;
    my ($new, $c) = rw('net-vnc', @$argv);
    is_deeply([ map { $_->{host} } @$c ], [ 'lenny' ], "vnc: @$argv: looks up lenny ($label)");
    is($c->[0]{port}, 5902, "vnc: @$argv: on 5902");
    is_deeply($new, [ map { $_ eq 'lenny:2' ? '192.168.15.237:2' : $_ } @$argv ], "vnc: @$argv: only the host rewritten");
}
{
    my ($new, $c) = rw('net-vnc', '-via', 'gw', 'lenny:1');
    is($main::VNC_VIA, 'gw', 'vnc: -via GW remembered (main sends it to vncviewer, not remmina)');
    rw('net-vnc', 'lenny:1');
    is($main::VNC_VIA, undef, 'vnc: no -via, nothing remembered');
}

# ---- rsync: options that take a separate value -------------------------------
# rsync accepts "--chown kev:kev" with the value as the next token; read as a
# host:path, 'kev' resolved to the leg Kev-s-Phone (dead) and the run exited
# 255, or the value was rewritten into "--chown claude@IP:kev".
for my $opt ([ '--chown', 'kev:kev' ], [ '--usermap', 'a:b' ], [ '--groupmap', 'x:y' ],
             [ '--exclude', 'x:y' ], [ '--include', 'p:q' ], [ '--filter', '- x:y' ],
             [ '-f', 'merge a:b' ], [ '--chmod', 'u:rwx' ], [ '--info', 'progress2' ],
             [ '--iconv', 'utf8:latin1' ], [ '--copy-as', 'u:g' ], [ '--log-file', 'l:x' ],
             [ '--temp-dir', 'd:t' ], [ '-T', 'd:t' ], [ '-@', '2' ], [ '--modify-window', '2' ],
             [ '--partial-dir', 'p:d' ], [ '--backup-dir', 'b:d' ], [ '--suffix', 's:x' ],
             [ '--compare-dest', 'c:d' ], [ '--link-dest', 'l:d' ], [ '--files-from', 'f:l' ],
             [ '--out-format', '%n:%l' ], [ '--remote-option', 'a:b' ], [ '-M', 'a:b' ],
             [ '--rsync-path', 'sudo:rsync' ], [ '--skip-compress', 'gz:zip' ], [ '--zc', 'zstd' ],
             [ '--stop-at', '2026-12-24T10:00' ], [ '--log-format', '%n:%l' ]) {
    my @argv = ('-a', @$opt, 'src', 'lenny:/dst');
    my ($new, $c) = rw('net-rsync', @argv);
    is_deeply([ map { $_->{host} } @$c ], [ 'lenny' ], "rsync: $opt->[0] '$opt->[1]': its value is not a host");
    is_deeply($new, [ '-a', @$opt, 'src', 'me@192.168.15.237:/dst' ], "rsync: $opt->[0] '$opt->[1]': value untouched");
}
{
    my ($new, $c) = rw('net-rsync', '-a', '--chown=kev:kev', 'src', 'lenny:/dst');
    is_deeply([ map { $_->{host} } @$c ], [ 'lenny' ], 'rsync: --chown=kev:kev (one token) as before');
    ($new, $c) = rw('net-rsync', '-a@2', 'src', 'lenny:/dst');
    is_deeply([ map { $_->{host} } @$c ], [ 'lenny' ], 'rsync: -a@2 (bundled)');
}

# ---- carrying the alias's Port / ProxyJump past the rewrite --------------------
# Only net-ssh and net-sftp used to carry them; scp, rsync, mosh and --x11vnc
# connected to the bare address on 22, directly — while the lookup had skipped
# its probe because of a ProxyJump the app would never use.
{
    local $SSHG{pj} = { port => 2222, proxyjump => 'nas3', user => 'kev' };
    local $IP{pj} = '10.1.1.1';
    my ($argv, $c) = rw('net-scp', '-F', 'cfg', 'f', 'pj:/tmp');
    is_deeply($argv, [ '-o', 'Port=2222', '-o', 'ProxyJump=nas3', '-F', 'cfg', 'f', 'kev@10.1.1.1:/tmp' ],
              'scp: one remote: Port and ProxyJump carried as -o');
    is($c->[0]{proxy}, 'ProxyJump nas3', 'scp: ... and the probe is skipped because scp WILL go through nas3');
    ($argv) = rw('net-scp', 'pj:/a', 'pj:/b');
    is_deeply($argv, [ '-o', 'Port=2222', '-o', 'ProxyJump=nas3', 'kev@10.1.1.1:/a', 'kev@10.1.1.1:/b' ],
              'scp: two remotes wanting the same: carried once');
    ($argv, $c) = rw('net-scp', 'pj:/a', 'host:/b');
    is_deeply($argv, [ 'kev@10.1.1.1:/a', 'me@10.1.1.1:/b' ], 'scp: two remotes wanting different settings: nothing carried');
    ok(!defined $c->[0]{proxy}, 'scp: ... so pj is probed like any address (scp goes to it directly)');
    my %p = $c->[0]{paths}->('10.1.1.1');
    is_deeply($p{'10.1.1.1'}, { port => 22, proxy => undef }, 'scp: ... on the port ssh -G gives the bare address');
    ($argv) = rw('net-scp', '-P', '2200', 'f', 'pj:/tmp');
    is_deeply($argv, [ '-o', 'ProxyJump=nas3', '-P', '2200', 'f', 'kev@10.1.1.1:/tmp' ],
              'scp: explicit -P: only the proxy carried');

    ($argv, $c) = rw('net-rsync', '-a', 'src', 'pj:/dst');
    is_deeply($argv, [ '--rsh=ssh -o Port=2222 -o ProxyJump=nas3', '-a', 'src', 'kev@10.1.1.1:/dst' ],
              'rsync: carried in a new --rsh');
    is($c->[0]{proxy}, 'ProxyJump nas3', 'rsync: ... and so not probed');
    ($argv) = rw('net-rsync', '-a', '-e', 'ssh -i k', 'src', 'pj:/dst');
    is_deeply($argv, [ '-a', '-e', 'ssh -i k', '--rsh=ssh -i k -o Port=2222 -o ProxyJump=nas3', 'src', 'kev@10.1.1.1:/dst' ],
              'rsync: added to the user\'s own -e, right after it (rsync takes the last)');
    {
        local $ENV{RSYNC_RSH} = 'ssh -c aes128-ctr';
        ($argv) = rw('net-rsync', 'src', 'pj:/dst');
        is($argv->[0], '--rsh=ssh -c aes128-ctr -o Port=2222 -o ProxyJump=nas3', 'rsync: built on RSYNC_RSH');
    }
    local $SSHG{pc} = { proxycommand => 'ssh -W %h:%p nas3' };
    local $IP{pc} = '10.1.1.4';
    ($argv) = rw('net-rsync', 'src', 'pc:/dst');
    is($argv->[0], '--rsh=ssh -o "ProxyCommand=ssh -W %h:%p nas3"', 'rsync: a ProxyCommand with blanks is quoted for rsync');
    ($argv, $c) = rw('net-rsync', '-e', 'rsh', 'src', 'pj:/dst');
    is_deeply($argv, [ '-e', 'rsh', 'src', 'kev@10.1.1.1:/dst' ], 'rsync: a remote shell that is not ssh gets nothing');
    ($argv) = rw('net-rsync', 'pj:/dst', 'host::mod');
    ok(!grep({ /^--rsh/ } @$argv), 'rsync: never an -e when a host::module token is on the line');

    ($argv, $c) = rw('net-mosh', 'pj');
    is_deeply($argv, [ '--ssh=ssh -o Port=2222', 'kev@10.1.1.1' ], 'mosh: Port carried in --ssh, the proxy not');
    ok(!defined $c->[0]{proxy}, 'mosh: never skips the probe for a config proxy (its own ProxyCommand wins)');
    %p = $c->[0]{paths}->('10.1.1.1');
    is_deeply($p{'10.1.1.1'}, { port => 2222, proxy => undef }, 'mosh: probed directly, on the carried port');
    ($argv) = rw('net-mosh', '--ssh=ssh -v', 'pj');
    is_deeply($argv, [ '--ssh=ssh -v', '--ssh=ssh -v -o Port=2222', 'kev@10.1.1.1' ], 'mosh: added to the user\'s --ssh');

    # --x11vnc: the same as net-ssh, in its ssh options and login.
    my @calls_before = @calls = ();
    local $SELF = 'net-vnc';
    my ($login, @extra) = x11vnc_login('', 'pj', '-v');
    is($login, 'kev@10.1.1.1', 'x11vnc: the alias\'s User in the login');
    is_deeply(\@extra, [ '-v', '-o', 'Port=2222', '-o', 'ProxyJump=nas3' ], 'x11vnc: Port and ProxyJump appended to its ssh options');
    is($calls[0]{proxy}, 'ProxyJump nas3', 'x11vnc: not probed (it will go through nas3)');
    ($login, @extra) = x11vnc_login('bob@', 'pj', '-p', '2200');
    is_deeply([ $login, @extra ], [ 'bob@10.1.1.1', '-p', '2200', '-o', 'ProxyJump=nas3' ], 'x11vnc: explicit user and -p kept');
    ($login, @extra) = x11vnc_login('', 'nosuch');
    is($login, 'nosuch', 'x11vnc: a name net-mgr does not know: as typed, nothing carried');
}

# ---- an ssh_config block for the ADDRESS (finding: probe ignored it) ----------
{
    local $SSHG{'192.168.223.*'} = { proxyjump => 'nas3' };
    local $SSHG{'10.9.*'} = { port => 2200 };
    local $IP{clevo} = '192.168.223.117';
    my (undef, $c) = rw('net-ssh', 'clevo');
    ok(!defined $c->[0]{proxy}, 'ip block: the alias has no proxy, so not every address is unprobed');
    my %p = $c->[0]{paths}->('192.168.223.117', '192.168.15.135', '10.9.1.1');
    is_deeply(\%p, { '192.168.223.117' => { port => 22, proxy => 'ProxyJump nas3' },
                     '192.168.15.135'  => { port => 22, proxy => undef },
                     '10.9.1.1'        => { port => 2200, proxy => undef } },
              'ip block: each address gets its own ssh -G view: .223 via nas3, 10.9.* on 2200');
    local $SSHG{clevo} = { port => 2022 };
    (undef, $c) = rw('net-ssh', 'clevo');
    %p = $c->[0]{paths}->('10.9.1.1');
    is($p{'10.9.1.1'}{port}, 2022, 'ip block: a carried alias Port beats the address block (command line first)');
}

# ---- remmina: vncviewer syntax -> vnc://host:port ---------------------------
is_deeply([ remmina_target('10.0.0.1') ],        [ '10.0.0.1', 5900 ], 'remmina: bare');
is_deeply([ remmina_target('10.0.0.1:1') ],      [ '10.0.0.1', 5901 ], 'remmina: :1 -> 5901');
is_deeply([ remmina_target('10.0.0.1:5901') ],   [ '10.0.0.1', 5901 ], 'remmina: :5901 -> 5901 (was 11801)');
is_deeply([ remmina_target('10.0.0.1::5902') ],  [ '10.0.0.1', 5902 ], 'remmina: ::5902');
is_deeply([ remmina_target('[fe80::1]:1') ],     [ '[fe80::1]', 5901 ], 'remmina: bracketed v6');

# ---- leading options ---------------------------------------------------------
sub lead { my ($self, @a) = @_; my $o = parse_leading(\@a, $self); return ($o, \@a) }
{
    my ($o, $rest) = lead('net-rsync', '--listen', 'h:1', '--list', '--ipv4', 'x');
    is_deeply($o->{lookup_opts}, [ '--listen', 'h:1' ], 'lead: --listen forwarded to net-lookup');
    ok($o->{list}, 'lead: --list');
    is_deeply($rest, [ '--ipv4', 'x' ], 'lead: --ipv4 (not --ip) stops the scan, reaches rsync');
    ($o, $rest) = lead('net-ssh', '--listen=h:1', '--server', 'nas3', 'host');
    is_deeply($o->{lookup_opts}, [ '--listen', 'h:1', '--server', 'nas3' ], 'lead: --opt=val and --opt val');
    ($o, $rest) = lead('net-ssh', '--ip=192.168.15.135', '--probe-ms', '300', '--no-probe', 'clevo-lx');
    is($o->{ip}, '192.168.15.135', 'lead: --ip=ADDR');
    is($o->{probe_ms}, 300, 'lead: --probe-ms N');
    ok($o->{no_probe}, 'lead: --no-probe');
    is_deeply($rest, [ 'clevo-lx' ], 'lead: host left');
    ($o, $rest) = lead('net-vnc', '-FullScreen', '--list', 'h:1');
    is_deeply($rest, [ '-FullScreen', '--list', 'h:1' ], 'lead: nothing taken after an app option');
    ok(!$o->{list}, 'lead: --list after an app option is the app\'s');
    ($o, $rest) = lead('net-rsync', '--list-only', 'h:/');
    is_deeply($rest, [ '--list-only', 'h:/' ], 'lead: exact names only (--list-only is rsync\'s)');
    ($o, $rest) = lead('net-vnc', '--rescan', '--x11vnc', '--scale', '0.5', 'h:1');
    ok($o->{rescan} && $o->{x11vnc}, 'lead: --rescan --x11vnc');
    is_deeply($rest, [ '--scale', '0.5', 'h:1' ], 'lead: x11vnc\'s --scale left for it');
    ($o, $rest) = lead('net-ssh', '--x11vnc', 'h');
    is_deeply($rest, [ '--x11vnc', 'h' ], 'lead: --x11vnc is net-vnc only');
    ($o, $rest) = lead('net-ssh', '--', '--list');
    is_deeply($rest, [ '--', '--list' ], 'lead: -- ends the scan and stays');
    ok(!eval { lead('net-ssh', '--ip', 'clevo-lx'); 1 }, 'lead: --ip needs an address');
    like($@, qr/--ip needs a numeric address/, 'lead: ... and says so');
    ok(!eval { lead('net-ssh', '--list=1'); 1 }, 'lead: --list takes no value');
    ok(!eval { lead('net-ssh', '--server'); 1 }, 'lead: --server needs a value');
    ok(!eval { lead('net-ssh', '--probe-ms', '0', 'h'); 1 }, 'lead: --probe-ms must be > 0');
}

# ---- net-lookup --tsv --------------------------------------------------------
{
    my $tsv = "#rank\tip\tfamily\tmac\tkind\ttrust\tlive\tscore\tobserved\tsource\tnames\n"
            . "1\t192.168.15.237\tv4\tb0:3c:dc:3e:f0:99\tethernet\t2\tlive\t5\t2026-12-20 12:12:57\tdhcp\tlenny-air\n"
            . "2\t192.168.223.205\tv4\t00:e0:4c:68:00:b4\t-\t2\tdead\t3\t2026-10-11 09:00:00\tlease\tlenny\n";
    my $r = parse_tsv($tsv);
    is(scalar @$r, 2, 'tsv: two rows');
    is_deeply([ map { "$_->{rank} $_->{ip} $_->{live} $_->{names}" } @$r ],
              [ '1 192.168.15.237 live lenny-air', '2 192.168.223.205 dead lenny' ], 'tsv: fields by header');
    $r = parse_tsv("#rank\tip\tlive\textra\n2\t10.0.0.2\tstale\tx\n1\t10.0.0.1\tlive\ty\n");
    is_deeply([ map { $_->{ip} } @$r ], [ '10.0.0.1', '10.0.0.2' ], 'tsv: sorted by rank, unknown columns ok');
    $r = parse_tsv("10.0.0.9\n10.0.0.8\tname\n");
    is_deeply([ map { "$_->{rank} $_->{ip}" } @$r ], [ '1 10.0.0.9', '2 10.0.0.8' ], 'tsv: bare lines taken in order');
    is_deeply(parse_tsv(''), [], 'tsv: empty');
}
ok(_is_ip_literal('192.168.1.2') && _is_ip_literal('fe80::1%eth0') && _is_ip_literal('::1'),
   'ip literal: v4, scoped v6, ::1');
ok(!_is_ip_literal('lenny') && !_is_ip_literal('clevo-lx') && !_is_ip_literal('1.2.3'),
   'ip literal: names are not');

# ---- lookup_host: candidates + probe results -> one address -------------------
{
    # The real lookup_host, with net-lookup, the probe and the key recorder canned.
    my (@rows, %state, @probed, @recorded, $legacy, $known);
    no warnings qw(redefine once);
    local *main::_lookup_candidates = sub { return defined $legacy ? undef : ([ @rows ], $known // !!@rows) };
    local *main::_legacy_lookup     = sub { return $legacy };
    local *NetMgr::Reach::probe     = sub {
        my ($t, %o) = @_;
        push @probed, { n => scalar @$t, %o };
        return { map { ("$_->{ip}:$_->{port}" => { state => $state{ $_->{ip} } // 'timeout', ms => 7 }) } @$t };
    };
    local *main::_record_host_key_bg = sub { push @recorded, [@_] };
    # Undo the rewrite stub: this block tests the real one.
    local *main::lookup_host = $REAL_LOOKUP_HOST;

    my $run = sub {
        my (%c) = @_;
        my $err = '';
        open my $fh, '>', \$err;
        local *STDERR = $fh;
        local $SELF = 'net-vnc';
        @probed = @recorded = ();
        my $ip = main::lookup_host('lenny', %c);
        close $fh;
        return ($ip, $err);
    };
    @rows = ({ rank => 1, ip => '192.168.223.205', live => 'dead',  names => 'lenny' },
             { rank => 2, ip => '192.168.15.237',  live => 'live',  names => 'lenny-air' });
    %state = ('192.168.15.237' => 'open');
    my ($ip, $err) = $run->(port => 5901);
    is($ip, '192.168.15.237', 'lookup: rank 1 dead, rank 2 open -> rank 2');
    like($err, qr/^net-vnc: lenny: using 192\.168\.15\.237 \(rank 2, lenny-air\); 1 better-ranked address did not answer on tcp\/5901\n\z/,
         'lookup: ONE stderr line names it and counts the better-ranked misses');
    ok(!@recorded, 'lookup: no host-key recording off tcp/22');
    is($probed[0]{timeout_ms}, 1500, 'lookup: default probe timeout 1500 ms');

    %state = ('192.168.223.205' => 'open', '192.168.15.237' => 'open');
    ($ip, $err) = $run->(port => 22);
    is($ip, '192.168.223.205', 'lookup: rank 1 open -> rank 1');
    is($err, '', 'lookup: rank 1 -> silent');
    is_deeply($recorded[0], [ 'lenny', '192.168.223.205' ], 'lookup: tcp/22 seen open -> host key recorded');

    {
        local $OPT{no_probe} = 1;
        %state = ();
        ($ip, $err) = $run->(port => 22);
        is($ip, '192.168.223.205', '--no-probe: rank 1');
        ok(!@probed, '--no-probe: nothing probed');
        ok(!@recorded, '--no-probe: host key not recorded (not confirmed)');
    }
    ($ip) = $run->(port => 22, proxy => 'ProxyJump nas3');
    ok($ip eq '192.168.223.205' && !@probed, 'proxy: rank 1, unprobed');
    {
        local $OPT{probe_ms} = 400;
        %state = ('192.168.15.237' => 'open');
        $run->(port => 5901);
        is($probed[0]{timeout_ms}, 400, '--probe-ms reaches the probe');
    }
    {
        local $OPT{ip} = '192.168.15.135';
        local $IP_USED = 0;
        ($ip) = $run->(port => 22);
        is($ip, '192.168.15.135', '--ip: used as is');
        ok(!@probed, '--ip: no probe');
        %state = ('192.168.15.237' => 'open');
        ($ip) = $run->(port => 22);
        is($ip, '192.168.15.237', '--ip: answers the first host only');
    }
    {
        local $OPT{list} = 1;
        %state = ('192.168.15.237' => 'open');
        ($ip, $err) = $run->(port => 5901);
        is($ip, undef, '--list: nothing rewritten');
        ok($probed[0]{all}, '--list: probe waits for every candidate');
        like($err, qr/2 candidates, probed on tcp\/5901/, '--list: header');
        like($err, qr/^\s+1\s+192\.168\.223\.205\s+dead\s+timeout\s+7\s+lenny$/m, '--list: rank 1 row');
        like($err, qr/^\s+=>\s+2\s+192\.168\.15\.237\s+live\s+open\s+7\s+lenny-air$/m, '--list: chosen row marked');
        like($err, qr/would use 192\.168\.15\.237/, '--list: says what it would use');
    }
    @rows = ();
    ($ip, $err) = $run->(port => 22);
    ok(!defined $ip && $err eq '', 'unknown name: undef (pass through), silent');
    $legacy = '10.9.9.9';
    ($ip) = $run->(port => 22);
    is($ip, '10.9.9.9', 'net-lookup without --tsv: the old --verify passes');
    $legacy = undef;

    # Known name, nothing answers: the table, a hint, exit 255 (in a child).
    @rows = ({ rank => 1, ip => '192.168.223.250', live => 'dead', names => 'clevo-lx' },
             { rank => 2, ip => '192.168.15.135',  live => 'live', names => 'clevo-lx' });
    %state = ('192.168.223.250' => 'timeout', '192.168.15.135' => 'refused');
    my $dir = tempdir(CLEANUP => 1);
    my $pid = fork;
    if (defined $pid && !$pid) {
        open STDERR, '>', "$dir/err";
        local $SELF = 'net-ssh';
        main::lookup_host('clevo-lx', port => 22);
        POSIX::_exit(0);
    }
    waitpid $pid, 0;
    is($? >> 8, 255, 'nothing open: exit 255');
    {
        # Known name with no usable address (net-lookup exit 3): exit 255, not DNS.
        my @saved = @rows;
        @rows = ();
        $known = 1;
        my $pid3 = fork;
        if (defined $pid3 && !$pid3) {
            open STDERR, '>', "$dir/err3";
            local $SELF = 'net-ssh';
            main::lookup_host('Patio-PC', port => 22);
            POSIX::_exit(0);
        }
        waitpid $pid3, 0;
        is($? >> 8, 255, 'known name, no usable address: exit 255');
        my $e3 = do { local (@ARGV, $/) = ("$dir/err3"); <> };
        like($e3, qr/Patio-PC: known to net-mgr, but none of its addresses is current/,
             'known name, no usable address: says so, no DNS fallback');
        @rows = @saved;
        $known = undef;
    }
    my $e = do { local (@ARGV, $/) = ("$dir/err"); <> };
    like($e, qr/^\s+2\s+192\.168\.15\.135\s+live\s+refused/m, 'nothing open: the candidate table');
    like($e, qr/no address answered on tcp\/22 within 1500 ms; choose one with --ip ADDR/, 'nothing open: the hint');

    # Per-address paths (each candidate's own ssh -G view): an address reached
    # through a proxy is acceptable unprobed, in rank order; each of the others
    # is probed on its own port.
    my %paths;
    my $paths = sub { map { ($_ => $paths{$_} // { port => 22, proxy => undef }) } @_ };
    @rows = ({ rank => 1, ip => '192.168.223.117', live => 'live', names => 'clevo-lx' },
             { rank => 2, ip => '192.168.15.135',  live => 'live', names => 'clevo-lx' });
    %paths = ('192.168.223.117' => { port => 22, proxy => 'ProxyJump nas3' });
    %state = ('192.168.15.135' => 'open');
    ($ip, $err) = $run->(port => 22, paths => $paths);
    ok($ip eq '192.168.223.117' && !@probed, 'paths: rank 1 goes through ProxyJump (its Host block): used, nothing probed');
    ok(!@recorded, 'paths: ... and no host key recorded for an address never seen answer');
    @rows = reverse map { { %$_, rank => 3 - $_->{rank} } } @rows;      # 15.135 first now
    %state = ();
    ($ip, $err) = $run->(port => 22, paths => $paths);
    is($ip, '192.168.223.117', 'paths: rank 1 direct and silent, rank 2 through a proxy -> rank 2');
    is($probed[0]{n}, 1, 'paths: ... only rank 1 was probed');
    like($err, qr/using 192\.168\.223\.117 \(rank 2, clevo-lx, through ProxyJump nas3\); 1 better-ranked address did not answer on tcp\/22/,
         'paths: ... and says so');
    %state = ('192.168.15.135' => 'open');
    ($ip) = $run->(port => 22, paths => $paths);
    is($ip, '192.168.15.135', 'paths: rank 1 direct and open -> rank 1');
    %paths = ('192.168.15.135' => { port => 2200, proxy => undef }, '192.168.223.117' => { port => 22, proxy => undef });
    my @ports;
    {
        no warnings 'redefine';
        local *NetMgr::Reach::probe = sub {
            my ($t, %o) = @_;
            push @probed, { n => scalar @$t };
            push @ports, map { "$_->{ip}:$_->{port}" } @$t;
            return { map { ("$_->{ip}:$_->{port}" => { state => 'open', ms => 3 }) } @$t };
        };
        @recorded = ();
        ($ip) = $run->(port => 22, paths => $paths);
        is_deeply(\@ports, [ '192.168.15.135:2200', '192.168.223.117:22' ],
                  'paths: each address probed on the port ssh -G gives IT (a Host block with Port 2200)');
        is($ip, '192.168.15.135', 'paths: ... rank 1 open on 2200 -> rank 1');
        ok(!@recorded, 'paths: ... no key recorded: the session goes to 2200, ssh-keyscan reads 22');
        local $OPT{list} = 1;
        (undef, $err) = $run->(port => 22, paths => $paths);
        like($err, qr/probed on each address's own port/, '--list: mixed ports said');
        like($err, qr/^\s+=>\s+1\s+192\.168\.15\.135\s+live\s+open:2200\b/m, '--list: the odd port shown with the state');
    }
    %paths = ('192.168.15.135' => { port => 22, proxy => 'ProxyJump nas3' });
    {
        local $OPT{list} = 1;
        (undef, $err) = $run->(port => 22, paths => $paths);
        like($err, qr/rank 1 used unprobed: goes through ProxyJump nas3 \(ssh_config for 192\.168\.15\.135\)/,
             '--list: a proxied rank 1 is named with the address whose config sent it there');
        like($err, qr/^\s+=>\s+1\s+192\.168\.15\.135\s+live\s+proxy\b/m, '--list: its probe column says proxy');
    }
}

# ---- NET_RUN_APP_NO_RECORD ------------------------------------------------------
{
    my $dir = tempdir(CLEANUP => 1);
    open my $fl, '>', "$dir/net-lookup" or die;
    print $fl "#!$^X\nopen my \$l, '>>', '$dir/rec'; print \$l \"\@ARGV\\n\";\n";
    close $fl;
    chmod 0755, "$dir/net-lookup";
    local $ENV{PATH} = "$dir:$ENV{PATH}";
    {
        local $ENV{NET_RUN_APP_NO_RECORD} = '1';
        main::_record_host_key_bg('lenny', '192.0.2.5');
        select undef, undef, undef, 0.5;
        ok(!-e "$dir/rec", 'NET_RUN_APP_NO_RECORD=1: --record-key is never started');
    }
    {
        local $ENV{NET_RUN_APP_NO_RECORD} = '0';
        main::_record_host_key_bg('lenny', '192.0.2.5');
        for (1 .. 40) { last if -s "$dir/rec"; select undef, undef, undef, 0.05 }
        my $rec = -e "$dir/rec" ? do { local (@ARGV, $/) = ("$dir/rec"); <> } : '';
        like($rec, qr/^--record-key --keyname lenny 192\.0\.2\.5$/m, 'NET_RUN_APP_NO_RECORD=0 (or unset): recorded (the fake net-lookup)');
    }
    like(main::usage(), qr/NET_RUN_APP_NO_RECORD=1/, 'usage documents NET_RUN_APP_NO_RECORD');
}

# ---- control characters from the daemon never reach the terminal --------------------
{
    my $tsv = "#rank\tip\tfamily\tmac\tkind\ttrust\tlive\tscore\tobserved\tsource\tnames\n"
            . "1\t192.0.2.11\tv4\t-\t-\t1\tlive\t3\t-\tx\x07y\tBarrel-\e]52;c;cHduZWQ=\a\e[2K\e[1A\n";
    my $r = parse_tsv($tsv);
    unlike(join('', map { values %$_ } @$r), qr/[\x00-\x1f\x7f]/, 'parse_tsv: control characters blanked in every field');
    is($r->[0]{names}, 'Barrel- ]52;c;cHduZWQ= [2K [1A', 'parse_tsv: ... the rest of the name kept');
    my $err = '';
    {
        open my $fh, '>', \$err;
        local *STDERR = $fh;
        local $SELF = 'net-ssh';
        main::_print_candidates('Barrel', 22, $r, undef, undef, 'test');
        close $fh;
    }
    unlike($err, qr/[\x00-\x09\x0b-\x1f\x7f]/, 'candidate table: no escape sequence reaches stderr');
    $r = parse_tsv("#rank\tip\tnames\n1\t192.0.2.12\tBarrel-\xc2\x9b2J\xc2\x9d52;c;eA==\xc2\x9c-caf\xc3\xa9\n");
    is($r->[0]{names}, "Barrel- 2J 52;c;eA== -caf\xc3\xa9", 'parse_tsv: UTF-8-encoded C1 controls (CSI, OSC, ST) blanked; UTF-8 text kept');
    my %meta;
    parse_tsv("#rank\tip\n1\t192.0.2.1\n#meta\tcluster_master=nas3\tdaemon=127.0.0.1:7531\town_dropped=10.0.2.15,10.0.3.1\tx=\e]0;y\n", \%meta);
    is_deeply(\%meta, { cluster_master => 'nas3', daemon => '127.0.0.1:7531', own_dropped => '10.0.2.15,10.0.3.1', x => ' ]0;y' },
              'parse_tsv: the #meta line, cleaned');
}
{
    # net-lookup exit 3 because the only addresses are this host's own: say THAT.
    no warnings qw(redefine once);
    local *main::_lookup_candidates = sub { return ([], 1, { own_dropped => '10.0.2.15' }) };
    local *main::lookup_host = $REAL_LOOKUP_HOST;
    my ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; main::lookup_host('spectre', port => 22, hop => 'ssh') });
    is($rc, 255, 'own address only: exit 255');
    like($e, qr/^net-ssh: spectre: known to net-mgr, but its only address \(10\.0\.2\.15\) is this machine's own: from here that reaches this machine, not spectre; give one with --ip ADDR$/m,
         'own address only: says so (not "gone or now another machine\'s")');
}

# ---- the real script, end to end -----------------------------------------------
SKIP: {
    my $lst = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0,
                                    Proto => 'tcp', Listen => 8, ReuseAddr => 1);
    my $tmp = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0,
                                    Proto => 'tcp', Listen => 1, ReuseAddr => 1);
    skip 'cannot listen on 127.0.0.1', 1 unless $lst && $tmp;
    my ($port, $closed) = ($lst->sockport, $tmp->sockport);
    close $tmp;
    my $dir = tempdir(CLEANUP => 1);
    symlink("$FindBin::Bin/../bin/net-run-app", "$dir/net-vnc") or skip 'no symlinks', 1;
    # A net-lookup that knows 'fakehost' (rank 1 a TEST-NET blackhole, rank 2
    # this listener) and 'deadhost' (a closed loopback port), logs its argv,
    # and with FAKE_LEGACY=1 rejects --tsv the way an old one does.
    open my $fl, '>', "$dir/net-lookup" or die;
    print $fl <<"EOS";
#!$^X
open my \$log, '>>', '$dir/log'; print \$log "\@ARGV\\n"; close \$log;
if (\$ENV{FAKE_LEGACY}) {
    if (grep { \$_ eq '--tsv' } \@ARGV) { print STDERR "Unknown option: tsv\\n"; print "Usage: ...\\n"; exit 2 }
    if (grep { \$_ eq '--verify' } \@ARGV) { print "127.0.0.9\\n"; exit 0 }
}
my (\$i) = grep { \$ARGV[\$_] eq '--exact' } 0 .. \$#ARGV;
my \$h = defined \$i ? \$ARGV[\$i + 1] : '';
print "#rank\\tip\\tfamily\\tmac\\tkind\\ttrust\\tlive\\tscore\\tobserved\\tsource\\tnames\\n";
if (\$h eq 'fakehost') {
    print "1\\t192.0.2.1\\tv4\\t-\\t-\\t2\\tdead\\t3\\t-\\tlease\\tfakehost\\n";
    print "2\\t127.0.0.1\\tv4\\t-\\t-\\t1\\tlive\\t3\\t-\\tfakehost:self\\tfakehost-air\\n";
    exit 0;
}
if (\$h eq 'deadhost') { print "1\\t127.0.0.1\\tv4\\t-\\t-\\t1\\tlive\\t3\\t-\\t-\\tdeadhost\\n"; exit 0 }
exit 1;
EOS
    close $fl;
    chmod 0755, "$dir/net-lookup";
    local $ENV{PATH} = "$dir:$ENV{PATH}";
    local $ENV{NET_VNC_VIEWER} = 'echo';
    # No ~/.net-run-app.conf of the user's: its via = would send these runs
    # through a real jump host when nothing answers.
    local $ENV{HOME} = $dir;
    my $sh = sub { my $cmd = shift; my $out = `$cmd 2>"$dir/err"`; my $rc = $? >> 8;
                   my $err = do { local (@ARGV, $/) = ("$dir/err"); <> } // '';
                   return ($out, $err, $rc) };

    my ($out, $err, $rc) = $sh->("$dir/net-vnc fakehost::$port");
    is($out, "127.0.0.1::$port\n", 'e2e: viewer gets the open rank-2 address, ::port kept');
    like($err, qr/using 127\.0\.0\.1 \(rank 2, fakehost-air\); 1 better-ranked address did not answer on tcp\/$port/,
         'e2e: one line says rank 1 did not answer');
    my $log = do { local (@ARGV, $/) = ("$dir/log"); <> };
    like($log, qr/^--exact fakehost --legs --tsv$/m, 'e2e: ONE net-lookup call, --exact --legs --tsv');

    ($out, $err, $rc) = $sh->("$dir/net-vnc --listen 127.0.0.1:1 --list fakehost::$port");
    is($rc, 0, 'e2e --list: exit 0');
    is($out, '', 'e2e --list: nothing launched');
    like($err, qr/=>\s+2\s+127\.0\.0\.1\s+live\s+open/, 'e2e --list: table');
    $log = do { local (@ARGV, $/) = ("$dir/log"); <> };
    like($log, qr/^--listen 127\.0\.0\.1:1 --exact fakehost/m, 'e2e: --listen forwarded to net-lookup');

    ($out, $err, $rc) = $sh->("$dir/net-vnc unknownhost:1");
    is($out, "unknownhost:1\n", 'e2e: unknown name passes through unchanged');
    ($out, $err, $rc) = $sh->("$dir/net-vnc --ip 127.0.0.5 fakehost:1");
    is($out, "127.0.0.5:1\n", 'e2e: --ip');
    ($out, $err, $rc) = $sh->("$dir/net-vnc deadhost::$closed");
    is($rc, 255, 'e2e: nothing answers -> exit 255');
    is($out, '', 'e2e: ... and nothing launched');
    like($err, qr/deadhost: 1 candidate.*\n.*\n.*refused/, 'e2e: ... with the table');
    {
        local $ENV{FAKE_LEGACY} = 1;
        ($out, $err, $rc) = $sh->("$dir/net-vnc fakehost:1");
        is($out, "127.0.0.9:1\n", 'e2e: old net-lookup (no --tsv) -> the old --verify pass');
        unlike($err, qr/Unknown option|Usage/, 'e2e: ... without its usage noise');
    }

    # remmina cannot carry -via: with it, vncviewer runs (fakes for both).
    for my $v (qw(remmina vncviewer)) {
        open my $fv, '>', "$dir/$v" or die;
        print $fv "#!/bin/sh\necho $v \"\$@\"\n";
        close $fv;
        chmod 0755, "$dir/$v";
    }
    {
        local $ENV{NET_VNC_VIEWER};
        delete $ENV{NET_VNC_VIEWER};
        ($out) = $sh->("$dir/net-vnc fakehost::$port");
        is($out, "remmina -c vnc://127.0.0.1:$port\n", 'e2e: no -via: remmina, at the probed address');
        ($out, $err) = $sh->("$dir/net-vnc -via gw fakehost:1");
        is($out, "vncviewer -via gw 192.0.2.1:1\n", 'e2e: -via: vncviewer does the tunnel (rank 1, unprobed), not remmina');
    }

    # ssh-based links against a REAL `ssh -G -F cfg` (it only evaluates the
    # config — the fake ssh below hands -G to the real one and echoes anything
    # else; scp is an echo too). pj's Host block: ProxyJump, Port, User.
    # 192.0.2.* has its own block with a ProxyJump; 127.0.0.1 none.
    SKIP: {
        my $real_ssh = (grep { -x "$_/ssh" } grep { $_ ne $dir } split /:/, $ENV{PATH})[0];
        skip 'no ssh to evaluate ssh_config with', 8 unless $real_ssh;
        open my $fs, '>', "$dir/ssh" or die;
        print $fs "#!/bin/sh\nif [ \"\$1\" = -G ]; then exec '$real_ssh/ssh' \"\$@\"; fi\necho SSH \"\$@\"\n";
        close $fs;
        open my $fc, '>', "$dir/scp" or die;
        print $fc "#!/bin/sh\necho SCP \"\$@\"\n";
        close $fc;
        chmod 0755, "$dir/ssh", "$dir/scp";
        symlink("$FindBin::Bin/../bin/net-run-app", "$dir/$_") for qw(net-ssh net-scp);
        open my $cfg, '>', "$dir/cfg" or die;
        print $cfg "Host pj\n  ProxyJump nas3\n  Port 2222\n  User kev\n\n"
                 . "Host 192.0.2.*\n  ProxyJump nas3\n\n";
        close $cfg;
        open my $cfg2, '>', "$dir/cfg2" or die;
        print $cfg2 "Host 192.0.2.*\n  Port 2200\n";
        close $cfg2;
        # The fake net-lookup knows pj like fakehost.
        my $nl = do { local (@ARGV, $/) = ("$dir/net-lookup"); <> };
        $nl =~ s/if \(\$h eq 'fakehost'\)/if (\$h eq 'fakehost' || \$h eq 'pj')/;
        open my $fw, '>', "$dir/net-lookup" or die; print $fw $nl; close $fw;
        local $ENV{NET_RUN_APP_NO_RECORD} = 1;

        ($out, $err) = $sh->("$dir/net-scp -F $dir/cfg f pj:/tmp");
        is($out, "SCP -o Port=2222 -o ProxyJump=nas3 -F $dir/cfg f kev\@192.0.2.1:/tmp\n",
           'e2e scp: the alias\'s Port, ProxyJump and User travel with the rank-1 address');
        ($out, $err) = $sh->("$dir/net-ssh -F $dir/cfg fakehost");
        like($out, qr/^SSH -F \Q$dir\E\/cfg \S+\@192\.0\.2\.1$/,
             'e2e ssh: no alias block, but 192.0.2.*\'s ProxyJump: rank 1 used through it');
        ($out, $err) = $sh->("$dir/net-ssh --list -F $dir/cfg fakehost");
        like($err, qr/rank 1 used unprobed: goes through ProxyJump nas3 \(ssh_config for 192\.0\.2\.1\)/,
             'e2e ssh --list: ... says whose block sent it there');
        ($out, $err) = $sh->("$dir/net-ssh --list --probe-ms 300 -F $dir/cfg2 fakehost");
        like($err, qr/probed on each address's own port/, 'e2e ssh --list: 192.0.2.* probed on its block\'s 2200, 127.0.0.1 on 22');
        like($err, qr/^\s+1\s+192\.0\.2\.1\s+dead\s+\S+:2200\b/m, 'e2e ssh --list: ... the 2200 shown');
        ($out, $err) = $sh->("$dir/net-ssh --list -F $dir/cfg pj");
        like($err, qr/rank 1 used unprobed \(ProxyJump nas3\)/, 'e2e ssh: the alias\'s own ProxyJump: rank 1, unprobed');
        ($out) = $sh->("$dir/net-ssh -F $dir/cfg pj");
        is($out, "SSH -o Port=2222 -o ProxyJump=nas3 -F $dir/cfg kev\@192.0.2.1\n", 'e2e ssh: ... carried');
        my $log = do { local (@ARGV, $/) = ("$dir/log"); <> };
        unlike($log, qr/--record-key/, 'e2e: NET_RUN_APP_NO_RECORD=1: no --record-key at all');
    }
}

# ==== jump hosts: nothing answers directly, so go through one =====================

# Run $code in a child with stderr to a file: (exit code, stderr). For the paths
# that exit 255.
sub in_child {
    my ($code) = @_;
    my $dir = tempdir(CLEANUP => 1);
    my $pid = fork;
    if (defined $pid && !$pid) {
        open STDERR, '>', "$dir/err";
        $code->();
        POSIX::_exit(0);
    }
    waitpid $pid, 0;
    my $rc = $? >> 8;
    my $err = do { local (@ARGV, $/) = ("$dir/err"); <> } // '';
    return ($rc, $err);
}

# ---- options ----------------------------------------------------------------------
{
    my ($o, $rest) = lead('net-ssh', '--via', 'nas3', 'clevo-lx');
    is_deeply([ $o->{via}, $rest ], [ [ 'nas3' ], [ 'clevo-lx' ] ], 'via: --via HOST taken, host left');
    ($o) = lead('net-ssh', '--via=nas3,gateway3', '--via', 'kev@zmc1', 'h');
    is_deeply($o->{via}, [ 'nas3', 'gateway3', 'kev@zmc1' ], 'via: --via=A,B and a second --via [user@]host add up, in order');
    ($o, $rest) = lead('net-vnc', '--no-via', '--list', 'h:1');
    ok($o->{no_via} && $o->{list}, 'via: --no-via');
    ok(!eval { lead('net-ssh', '--via', '-oProxyCommand=touch /tmp/x', 'h'); 1 }, 'via: an option-looking jump host is refused');
    like($@, qr/not a host name/, 'via: ... saying so');
    ok(!eval { lead('net-ssh', '--via', 'a b;c', 'h'); 1 }, 'via: blanks/metacharacters refused');
    ok(!eval { lead('net-ssh', '--via', 'nas3', '--no-via', 'h'); 1 }, 'via: --via with --no-via contradicts');
    like($@, qr/contradict/, 'via: ... saying so');
    ok(!eval { lead('net-ssh', '--via'); 1 }, 'via: --via needs a value');
    ($o, $rest) = lead('net-rsync', '--via-x', 'h:/');
    is_deeply($rest, [ '--via-x', 'h:/' ], 'via: exact names only (--via-x is the app\'s)');
}

# ---- which jump hosts: --via, then via = in the config, then the daemon's master -----
{
    my $home = tempdir(CLEANUP => 1);
    local $ENV{HOME} = $home;
    local %OPT = ();
    local %main::LOOKUP_META = (cluster_master => 'nas3', cluster_role => 'follower',
                                cluster_member => 'spectre-vbox', daemon => '127.0.0.1:7531');
    local $SELF = 'net-ssh';
    no warnings qw(redefine once);
    local *Sys::Hostname::hostname = sub { 'lenny' };
    my $specs = sub { my ($sp, $from, $why) = main::_jump_specs($_[0] // 'clevo-lx'); return (join(',', @$sp), $from, $why // '') };
    my ($sp, $from) = $specs->();
    is($sp, 'nas3', 'jump: unconfigured -> the cluster master the answering daemon names');
    like($from, qr/the cluster master per the daemon at 127\.0\.0\.1:7531/, 'jump: ... and says where it came from');
    {
        local %main::LOOKUP_META = (cluster_master => '', cluster_role => 'master', cluster_member => 'nas3');
        is(($specs->())[0], 'nas3', 'jump: a master daemon with no cluster_master: its own member name');
        local %main::LOOKUP_META = (cluster_master => '', cluster_role => 'follower', daemon => '127.0.0.1:7531');
        my ($s2, undef, $why) = $specs->();
        is($s2, '', 'jump: a follower naming no master: none');
        like($why, qr/names no cluster master; set 'via = HOST' in .*\.net-run-app\.conf or give --via HOST/, 'jump: ... and how to set one');
        local %main::LOOKUP_META = (cluster_master => '-oProxyCommand=x');
        is(($specs->())[0], '', 'jump: a master name that is no host name is not used');
    }
    open my $c, '>', "$home/.net-run-app.conf" or die;
    print $c "via = gateway3   # the top level\n\n[net-vnc]\ncmd = vncviewer %HOST%\nvia = zmc1, nas3\n\n[net-scp]\nvia = none\n";
    close $c;
    is(($specs->())[0], 'gateway3', 'jump: top-level via = beats the daemon\'s master');
    { local $SELF = 'net-vnc'; is(($specs->())[0], 'zmc1,nas3', 'jump: a link\'s own via = beats the top level, in order'); }
    { local $SELF = 'net-scp'; my ($s3, undef, $why) = $specs->();
      is($s3, '', 'jump: via = none turns it off'); like($why, qr/via = none in /, 'jump: ... said'); }
    open $c, '>>', "$home/.net-run-app.conf" or die;
    print $c "\n[default]\nvia = bastion\n";
    close $c;
    is(($specs->())[0], 'bastion', 'jump: [default] beats the top level');
    { local $SELF = 'net-vnc'; is(($specs->())[0], 'zmc1,nas3', 'jump: ... and the link\'s section beats [default]'); }
    is(main::config_get_cmd('net-vnc'), 'vncviewer %HOST%', 'jump: the saved Cygwin cmd still reads back');
    { local $OPT{via} = [ 'kev@nas3' ]; is(($specs->())[0], 'kev@nas3', 'jump: --via beats the config'); }
    { local $OPT{no_via} = 1; my ($s4, undef, $why) = $specs->(); is("$s4/$why", '/--no-via', 'jump: --no-via: none'); }
    unlink "$home/.net-run-app.conf";
    my ($s5, undef, $why5) = $specs->('nas3.grfx.com');
    is($s5, '', 'jump: never the target itself (nas3.grfx.com through nas3)');
    like($why5, qr/nas3 is nas3\.grfx\.com itself/, 'jump: ... said');
    local *Sys::Hostname::hostname = sub { 'nas3.grfx.com' };
    my ($s6, undef, $why6) = $specs->();
    is($s6, '', 'jump: never this machine itself (on nas3)');
    like($why6, qr/this machine/, 'jump: ... said');
}

# ---- the plan per link: lookup, direct probe, jump, master, probes through it -------
{
    no warnings qw(redefine once);
    my $home = tempdir(CLEANUP => 1);
    local $ENV{HOME} = $home;
    local $ENV{NET_RUN_APP_NO_RECORD};
    my %rows = (
        'clevo-lx' => [ { rank => 1, ip => '192.168.223.117', live => 'live', names => 'clevo-lx' },
                        { rank => 2, ip => '192.168.15.135',  live => 'live', names => 'clevo-lx' } ],
        'nas3'     => [ { rank => 1, ip => '192.168.15.104',  live => 'live', names => 'nas3' },
                        { rank => 2, ip => '192.168.223.220', live => 'live', names => 'nas3' } ],
        'nas3-up'  => [ { rank => 1, ip => '192.168.15.104',  live => 'live', names => 'nas3-up' } ],
        'lenny'    => [ { rank => 1, ip => '192.168.15.237',  live => 'live', names => 'lenny' } ],
    );
    my %meta = (cluster_master => 'nas3', cluster_role => 'follower', daemon => '127.0.0.1:7531');
    my (@looked, @direct, @masters, @closed, @through, @fwd, @recorded);
    my %open = ('192.168.15.104:22' => 1);          # nas3 answers from here; clevo-lx does not
    our (%thru, $master_err, %master_err_for, $probe_hook, $tty);
    local $main::HOP_MUX = 1;                      # a master carries channels (not Cygwin)
    $tty = 0;
    local *main::_on_tty = sub { $tty };
    local *main::_lookup_candidates = sub {
        my ($h) = @_;
        push @looked, $h;
        my $r = $rows{$h};
        return $r ? ([ map { { %$_ } } @$r ], 1, { %meta }) : ([], 0, { %meta });
    };
    local *NetMgr::Reach::probe = sub {
        my ($t, %o) = @_;
        push @direct, map { "$_->{ip}:$_->{port}" } @$t;
        return { map { ("$_->{ip}:$_->{port}" => { state => $open{"$_->{ip}:$_->{port}"} ? 'open' : 'timeout', ms => 5 }) } @$t };
    };
    local *main::_jump_master = sub {
        my ($j) = @_;
        $j->{sock} = '/run/user/1000/net-run-app/j42-1';
        $j->{master_cmd} = [ 'ssh', '-fNM', '-S', $j->{sock}, '...', $j->{dest} ];
        push @masters, $j;
        my $e = $master_err_for{ $j->{name} } // $master_err;
        return defined $e ? (0, $e) : (1);
    };
    local *main::_jump_close   = sub { push @closed, $_[0]{name} };
    local *main::_jump_probe   = sub {
        my ($j, $t, %o) = @_;
        push @through, { via => $j->{name}, plain => $j->{plain} ? 1 : 0, targets => [ map { "$_->{ip}:$_->{port}" } @$t ], %o };
        if ($probe_hook) { my $r = $probe_hook->($j, $t); return $r if $r }
        return { map { ("$_->{ip}:$_->{port}" => { state => $thru{"$_->{ip}:$_->{port}"} // 'timeout', ms => 9 }) } @$t };
    };
    local *main::_hop_forward  = sub { my ($j, $ip, $port) = @_; push @fwd, "$j->{name} $ip:$port"; return 40001 };
    local *main::_record_host_key_bg = sub { push @recorded, [@_] };
    local *main::lookup_host   = $REAL_LOOKUP_HOST;
    my $hrw = sub {                 # rewrite as $link would: (argv, stderr)
        my ($link, @argv) = @_;
        @looked = @direct = @masters = @closed = @through = @fwd = @recorded = ();
        my $err = '';
        open my $fh, '>', \$err;
        local *STDERR = $fh unless $ENV{HOP_DEBUG};
        local $SELF = $link;
        if ($link eq 'net-vnc') { rewrite_vnc(\@argv, {}) } else { rewrite_args($link, \@argv) }
        close $fh;
        return (\@argv, $err);
    };
    my $PC = 'ProxyCommand=ssh -S /run/user/1000/net-run-app/j42-1 -o ControlMaster=no '
           . "-o HostName=192.168.15.104 -o HostKeyAlias=nas3 -W '[%h]:%p' nas3";
    %thru = ('192.168.223.117:22' => 'failed', '192.168.15.135:22' => 'open', '192.168.223.117:5901' => 'open');

    my ($argv, $err) = $hrw->('net-ssh', 'clevo-lx', 'uptime');
    is_deeply($argv, [ '-o', $PC, 'me@192.168.15.135', 'uptime' ],
              'hop ssh: no direct answer -> through nas3\'s master: -o ProxyCommand=ssh -S SOCK -W [%h]:%p nas3');
    is($err, "net-ssh: clevo-lx: no direct path from here; going through nas3 to 192.168.15.135\n",
       'hop ssh: ONE stderr line, the agreed wording');
    is_deeply(\@direct, [ '192.168.223.117:22', '192.168.15.135:22', '192.168.15.104:22', '192.168.223.220:22' ],
              'hop ssh: clevo-lx probed directly first, then nas3 (the daemon\'s cluster master) on its ssh port');
    is_deeply($through[0]{targets}, [ '192.168.223.117:22', '192.168.15.135:22' ], 'hop ssh: every candidate tried through the jump');
    is($through[0]{timeout_ms}, 2500, 'hop ssh: through-jump budget = --probe-ms + 1000');
    ok(!@recorded, 'hop ssh: no host key recorded (22 was never seen from here)');
    is($masters[0]{jip}, '192.168.15.104', 'hop ssh: the master goes to nas3\'s probed address');
    ok(!@closed, 'hop ssh: the master stays up for the app');

    ($argv) = $hrw->('net-scp', '-r', 'dir', 'clevo-lx:/tmp/');
    is_deeply($argv, [ '-o', $PC, '-r', 'dir', 'me@192.168.15.135:/tmp/' ], 'hop scp: -o ProxyCommand in front');
    ($argv) = $hrw->('net-sftp', 'clevo-lx:/tmp');
    is_deeply($argv, [ '-o', $PC, 'me@192.168.15.135:/tmp' ], 'hop sftp: -o ProxyCommand in front');
    ($argv) = $hrw->('net-rsync', '-a', 'src', 'clevo-lx:/dst');
    is_deeply($argv, [ qq{--rsh=ssh -o "$PC"}, '-a', 'src', 'me@192.168.15.135:/dst' ],
              'hop rsync: the ProxyCommand inside a new --rsh, quoted for rsync');
    ($argv) = $hrw->('net-rsync', '-a', '-e', 'ssh -i k', 'src', 'clevo-lx:/dst');
    is_deeply($argv, [ '-a', '-e', 'ssh -i k', qq{--rsh=ssh -i k -o "$PC"}, 'src', 'me@192.168.15.135:/dst' ],
              'hop rsync: added to the user\'s own -e');
    {
        local $SSHG{'clevo-lx'} = { port => 2222, user => 'kev' };
        %thru = ('192.168.15.135:2222' => 'open');
        ($argv) = $hrw->('net-ssh', 'clevo-lx');
        is_deeply($argv, [ '-o', 'Port=2222', '-o', $PC, 'kev@192.168.15.135' ],
                  'hop ssh: the alias\'s Port and User still travel, with the ProxyCommand');
        is_deeply($through[0]{targets}, [ '192.168.223.117:2222', '192.168.15.135:2222' ], 'hop ssh: ... probed through on that port');
        ($argv) = $hrw->('net-rsync', 'src', 'clevo-lx:/d');
        is($argv->[0], qq{--rsh=ssh -o Port=2222 -o "$PC"}, 'hop rsync: Port and ProxyCommand in the --rsh');
        %thru = ('192.168.223.117:22' => 'failed', '192.168.15.135:22' => 'open', '192.168.223.117:5901' => 'open');
    }
    ($argv, $err) = $hrw->('net-vnc', '-FullScreen', 'clevo-lx:1');
    is_deeply($argv, [ '-FullScreen', '127.0.0.1::40001' ], 'hop vnc: the viewer gets 127.0.0.1::PORT');
    is_deeply(\@fwd, [ 'nas3 192.168.223.117:5901' ], 'hop vnc: ... a forward through nas3 to 223.117:5901');
    like($err, qr/^net-vnc: clevo-lx: no direct path from here; going through nas3 to 192\.168\.223\.117\n\z/, 'hop vnc: the line');
    {
        local $SELF = 'net-vnc';
        @through = ();
        my ($login, @extra) = do { local *STDERR; open STDERR, '>', \my $e; x11vnc_login('', 'clevo-lx', '-v') };
        is_deeply([ $login, @extra ], [ 'me@192.168.15.135', '-v', '-o', $PC ], 'hop x11vnc: its ssh gets the ProxyCommand');
    }

    # Refusals: mosh, rsync's daemon, a non-ssh shell.
    my ($rc, $e) = in_child(sub { local $SELF = 'net-mosh'; my @a = ('clevo-lx'); rewrite_args('net-mosh', \@a) });
    is($rc, 255, 'hop mosh: exit 255');
    like($e, qr/no address answered on tcp\/22.*\n.*mosh needs a direct UDP path to the host .* net-ssh can/s,
         'hop mosh: the table and why mosh cannot hop (and that net-ssh can)');
    ($rc, $e) = in_child(sub { local $SELF = 'net-rsync'; my @a = ('-a', 'clevo-lx::mod', 'd'); rewrite_args('net-rsync', \@a) });
    is($rc, 255, 'hop rsync daemon: exit 255');
    like($e, qr/rsync's daemon protocol \(host::module, rsync:\/\/, tcp\/873\) cannot go through a jump host/, 'hop rsync daemon: said');
    ($rc, $e) = in_child(sub { local $SELF = 'net-rsync'; my @a = ('rsync://clevo-lx/mod', 'd'); rewrite_args('net-rsync', \@a) });
    is($rc, 255, 'hop rsync://: exit 255 too');
    ($rc, $e) = in_child(sub { local $SELF = 'net-mosh'; local $OPT{via} = [ 'nas3' ]; my @a = ('clevo-lx'); rewrite_args('net-mosh', \@a) });
    like($e, qr/--via: mosh needs a direct UDP path/, 'hop mosh --via: refused at once');
    ($rc, $e) = in_child(sub { local $SELF = 'net-rsync'; my @a = ('-e', 'rsh', 'src', 'clevo-lx:/d'); rewrite_args('net-rsync', \@a) });
    is($rc, 255, 'hop rsync -e rsh: exit 255 (the remote shell is not ssh)');
    {
        # scp with one end direct and one through the jump: one command line cannot say it.
        local $open{'192.168.15.237:22'} = 1;
        ($rc, $e) = in_child(sub { local $SELF = 'net-scp'; my @a = ('lenny:/a', 'clevo-lx:/b'); rewrite_args('net-scp', \@a) });
        is($rc, 255, 'hop scp, one end direct, one through nas3: exit 255');
        like($e, qr/clevo-lx can only be reached through nas3, lenny directly; scp gives every connection the same ssh options/,
             'hop scp mixed: said');
    }

    # The master cannot be opened: the table, why, the key requirement, exit 255.
    {
        local $master_err = 'tester@nas3: Permission denied (publickey)';
        ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; my @a = ('clevo-lx'); rewrite_args('net-ssh', \@a) });
        is($rc, 255, 'hop, master refused: exit 255');
        like($e, qr/^net-ssh: clevo-lx: 2 candidates, probed on tcp\/22/m, 'hop, master refused: the candidate table');
        like($e, qr/no control connection to the jump host nas3 \(192\.168\.15\.104\): tester\@nas3: Permission denied \(publickey\); going through nas3 needs an ssh login there that works from here, i\.e\. your key on nas3 \(not on a terminal, so BatchMode=yes/,
             'hop, master refused: why, and that it needs the key (BatchMode off a terminal)');
    }
    {
        # The jump host itself does not answer directly.
        local $rows{nas3} = [ { rank => 1, ip => '192.168.15.104', live => 'live', names => 'nas3' } ];
        local $open{'192.168.15.104:22'} = 0;
        ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; my @a = ('clevo-lx'); rewrite_args('net-ssh', \@a) });
        like($e, qr/the jump host nas3: no address answered on tcp\/22/, 'hop: an unreachable jump host is said, exit ' . $rc);
    }
    ($argv) = $hrw->('net-ssh', 'clevo-lx');
    is($argv->[-1], 'me@192.168.15.135', 'hop: (jump host reachable again)');
    {
        # Nothing through the jump either: its table, exit 255, master closed.
        local %thru = ();
        ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; my @a = ('clevo-lx'); rewrite_args('net-ssh', \@a) });
        is($rc, 255, 'hop, nothing answers through nas3 either: exit 255');
        like($e, qr/^net-ssh: clevo-lx \(through nas3\): 2 candidates, probed on tcp\/22 through nas3/m, 'hop: ... the through-jump table');
        like($e, qr/nothing answered through nas3 either/, 'hop: ... said');
    }
    {
        # A jump host that is the target (nas3-up is nas3): not used.
        local $open{'192.168.15.104:22'} = 0;
        ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; my @a = ('nas3-up'); rewrite_args('net-ssh', \@a) });
        like($e, qr/the jump host nas3 shares 192\.168\.15\.104 with the target: it is the host itself/, 'hop: never through the target itself');
    }
    {
        # Several jump hosts: tried in order until one works. deadjump is not
        # known to net-mgr (so by name, unprobed) and refuses the login.
        local $OPT{via} = [ 'deadjump', 'nas3' ];
        local $master_err_for{deadjump} = 'Connection timed out';
        ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
        is_deeply([ map { $_->{name} } @masters ], [ 'deadjump', 'nas3' ], 'jumps in order: deadjump tried first, then nas3');
        ok(!defined $masters[0]{jip}, 'jumps in order: a jump net-mgr does not know goes by name (no HostName)');
        is_deeply($argv, [ '-o', $PC, 'me@192.168.15.135' ], 'jumps in order: through the one that worked');
        ($rc, $e) = in_child(sub { local $SELF = 'net-rsync'; my @a = ('192.168.223.117::mod', 'd'); rewrite_args('net-rsync', \@a) });
        like($e, qr/--via: rsync's daemon protocol/, '--via with an address as host::module: refused, not sent direct');
    }
    {
        local $OPT{no_via} = 1;
        ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; my @a = ('clevo-lx'); rewrite_args('net-ssh', \@a) });
        is($rc, 255, '--no-via: exit 255 as before');
        like($e, qr/no jump host to go through \(--no-via\)/, '--no-via: said');
    }
    {
        # --via: no direct probe of the target; straight through the jump.
        local $OPT{via} = [ 'nas3' ];
        local $open{'192.168.15.135:22'} = 1;           # would answer directly — not asked
        ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
        is_deeply(\@direct, [ '192.168.15.104:22', '192.168.223.220:22' ], '--via: only the jump host probed from here');
        is_deeply($argv, [ '-o', $PC, 'me@192.168.15.135' ], '--via: through nas3');
        like($err, qr/going through nas3 to 192\.168\.15\.135 \(--via\)/, '--via: said');
        {
            local $SSHG{'clevo-lx'} = { proxyjump => 'bastion' };
            ($argv) = $hrw->('net-ssh', 'clevo-lx');
            is_deeply($argv, [ '-o', $PC, 'me@192.168.15.135' ], '--via: replaces the alias\'s own ProxyJump (not carried twice)');
        }
        ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; my @a = ('-J', 'bastion', 'clevo-lx'); rewrite_args('net-ssh', \@a) });
        is($rc, 2, '--via with the command line\'s own -J: exit 2');
        like($e, qr/--via contradicts the command line's own proxy option/, '--via -J: said');
        local $thru{'192.168.223.117:22'} = 'open';
        local $thru{'some.internet.host:22'} = 'open';
        ($argv) = $hrw->('net-ssh', '192.168.223.117');
        is_deeply($argv, [ '-o', $PC, '192.168.223.117' ], '--via ADDRESS: the address as typed, through nas3');
        is_deeply($through[0]{targets}, [ '192.168.223.117:22' ], '--via ADDRESS: ... probed through nas3');
        ($argv) = $hrw->('net-ssh', 'some.internet.host');
        is_deeply($argv, [ '-o', $PC, 'some.internet.host' ], '--via NAME net-mgr does not know: as typed, through nas3 (which resolves it)');
        local $OPT{ip} = '192.168.223.117';
        local $IP_USED = 0;
        ($argv) = $hrw->('net-ssh', 'clevo-lx');
        is_deeply($argv, [ '-o', $PC, 'me@192.168.223.117' ], '--via --ip ADDR: that address, through nas3');
    }

    # scp: an end left as typed (localhost, an address, a name net-mgr does
    # not know) is direct too, so it is refused, not sent through the jump.
    for my $other ('localhost:/tmp/x', '192.168.56.101:/y', 'otherbox:/y') {
        my ($oh) = $other =~ /^([^:]+)/;
        ($rc, $e) = in_child(sub { local $SELF = 'net-scp'; my @a = ('clevo-lx:/a', $other); rewrite_args('net-scp', \@a) });
        is($rc, 255, "hop scp, the other end $oh (not rewritten): exit 255");
        like($e, qr/clevo-lx can only be reached through nas3, \Q$oh\E directly/, "hop scp, the other end $oh: said");
    }

    # On a terminal the master may ask: whose question it is comes first.
    {
        local $tty = 1;
        ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
        is($err, "net-ssh: clevo-lx: no direct path from here; logging in to the jump host nas3 (192.168.15.104) first; "
               . "a password or host-key question now is nas3's\n"
               . "net-ssh: clevo-lx: no direct path from here; going through nas3 to 192.168.15.135\n",
           'hop on a terminal: the jump host named before its login, then the usual line');
    }

    # No connection sharing (Cygwin, MSYS2, Windows' OpenSSH): no master; the
    # probes and the app's ProxyCommand log in to the jump on their own.
    my $PCP = "ProxyCommand=ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none "
            . "-o HostName=192.168.15.104 -o HostKeyAlias=nas3 -W '[%h]:%p' nas3";
    {
        local $main::HOP_MUX = 0;
        local %main::JUMP_UP = ();
        ($argv, $err) = $hrw->('net-ssh', 'clevo-lx', 'uptime');
        is_deeply($argv, [ '-o', $PCP, 'me@192.168.15.135', 'uptime' ],
                  'plain hop: a ProxyCommand that logs in to nas3 itself (ssh -J style), BatchMode off a terminal');
        ok(!@masters, 'plain hop: no control master');
        ok($through[0]{plain}, 'plain hop: the probes log in on their own');
        is($through[0]{timeout_ms}, 4500, 'plain hop: budget = --probe-ms + 3000 (a login each)');
        is($err, "net-ssh: clevo-lx: no direct path from here; going through nas3 to 192.168.15.135\n", 'plain hop: the one line');
        ($argv) = $hrw->('net-vnc', 'clevo-lx:1');
        is_deeply([ $argv, \@fwd ], [ [ '127.0.0.1::40001' ], [ 'nas3 192.168.223.117:5901' ] ], 'plain hop vnc: a local forward');
        {
            local $tty = 1;
            ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
            is($argv->[1], $PCP =~ s/-o BatchMode=yes //r, 'plain hop on a terminal: the ProxyCommand may ask');
            unlike($err, qr/logging in to the jump host/, 'plain hop on a terminal: no master login to announce');
        }
        # The jump refuses the BatchMode probes' login.
        local $probe_hook = sub {
            my ($j, $t) = @_;
            $j->{probe_jump_err} = 'tester@192.168.15.104: Permission denied (publickey,password)';
            return { map { ("$_->{ip}:$_->{port}" => { state => 'failed', ms => 40 }) } @$t };
        };
        ($rc, $e) = in_child(sub { local $SELF = 'net-ssh'; my @a = ('clevo-lx'); rewrite_args('net-ssh', \@a) });
        is($rc, 255, 'plain hop, login refused, no terminal: exit 255');
        like($e, qr/no login to the jump host nas3 \(192\.168\.15\.104\): tester\@192\.168\.15\.104: Permission denied \(publickey,password\); going through nas3 needs an ssh login there that works from here, i\.e\. your key on nas3 \(not on a terminal/,
             'plain hop, login refused: why, and what it needs');
        {
            local $tty = 1;
            ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
            is_deeply($argv, [ '-o', $PCP =~ s/-o BatchMode=yes //r, 'me@192.168.223.117' ],
                      'plain hop, login refused, on a terminal: rank 1 unprobed; its own ssh can ask');
            like($err, qr/cannot probe through nas3 without a key login there \(.*Permission denied.*\); trying rank 1, 192\.168\.223\.117; nas3 will ask first/,
                 'plain hop, login refused, on a terminal: said');
        }
    }
    # A master that takes no channels (send fds failed): closed, and plain
    # logins for the rest of the run.
    {
        local $main::HOP_MUX = 1;
        local %main::JUMP_UP = ();
        local $probe_hook = sub {
            my ($j, $t) = @_;
            return undef if $j->{plain};
            $j->{probe_mux_err} = 'mux_client_request_stdio_fwd: send fds failed';
            return { map { ("$_->{ip}:$_->{port}" => { state => 'failed', ms => 3 }) } @$t };
        };
        ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
        is(scalar @masters, 1, 'mux broken: the master came up');
        is_deeply(\@closed, [ 'nas3' ], 'mux broken: ... and is closed once its channels fail that way');
        is_deeply([ map { $_->{plain} } @through ], [ 0, 1 ], 'mux broken: probed again, each a login of its own');
        is_deeply($argv, [ '-o', $PCP, 'me@192.168.15.135' ], 'mux broken: the app goes plain too');
        is($main::HOP_MUX, 0, 'mux broken: plain for the rest of the run');
        local $OPT{list} = 1;
        ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
        like($err, qr/no connection sharing with this ssh .*each probe through nas3 logs in to it on its own/, '--list, plain: said');
        like($err, qr/clevo-lx \(through nas3\): 2 candidates, probed on tcp\/22 through nas3 \(a login each\), 4500 ms each/,
             '--list, plain: the through-jump table');
    }

    # --list: the whole plan, nothing run, the master closed, nothing recorded.
    {
        local $OPT{list} = 1;
        ($argv, $err) = $hrw->('net-ssh', 'clevo-lx');
        is_deeply($argv, [ 'clevo-lx' ], '--list hop: nothing rewritten');
        like($err, qr/^net-ssh: clevo-lx: 2 candidates, probed on tcp\/22, 1500 ms each\n/, '--list hop: the direct table first');
        like($err, qr/^net-ssh: nas3: 2 candidates, the jump host \(the cluster master per the daemon at 127\.0\.0\.1:7531\); probed on tcp\/22/m,
             '--list hop: the jump host\'s own table');
        like($err, qr/^net-ssh: clevo-lx: no direct path from here; would go through nas3 \(192\.168\.15\.104\)$/m, '--list hop: the plan');
        like($err, qr/^net-ssh: clevo-lx: control master to nas3 \(192\.168\.15\.104\) is up: ssh -fNM /m, '--list hop: the master');
        like($err, qr/^\s+=>\s+2\s+192\.168\.15\.135\s+live\s+open\s+9\s+clevo-lx$/m, '--list hop: the through-jump table, its pick marked');
        like($err, qr/would go through nas3 to 192\.168\.15\.135\n\z/, '--list hop: what it would do');
        ok($through[0]{all}, '--list hop: waits for every channel');
        is_deeply(\@closed, [ 'nas3' ], '--list hop: the master is closed afterwards');
        ok(!@recorded, '--list hop: nothing recorded');
        local $master_err = 'Permission denied (publickey)';
        ($argv, $err) = $hrw->('net-vnc', 'clevo-lx:1');
        like($err, qr/no control connection to the jump host nas3.*\n.*it would exit 255\n\z/, '--list hop, master refused: said; it would exit 255');
        ok(!@fwd, '--list hop vnc: no forward');
    }
}

# ---- the pieces that talk to ssh, against a FAKE ssh on PATH ------------------------
SKIP: {
    my $dir = tempdir(CLEANUP => 1);
    open my $fs, '>', "$dir/ssh" or die;
    print $fs "#!$^X\n" . <<'EOS';
# Fake ssh: -G (canned), a control master (-fNM -S: binds the socket, or per
# FAKE_MASTER refuses/hangs), -O check/exit/forward, -W channels per FAKE_W
# (ip:port=open|fail/DELAYms; anything else hangs) through the master (or,
# FAKE_MUX=nofd, refused as Cygwin's ssh does) or as plain logins (no -S;
# FAKE_JUMP=deny refuses the key), a backgrounded -f -L, else the app: echo.
use strict; use warnings;
use Time::HiRes qw(sleep time);
use IO::Socket::UNIX;
my $dir = $ENV{FAKE_SSH_DIR};
my $t0 = time;
sub logl { open my $l, '>>', "$dir/ssh.log" or return; print $l join("\x1f", @_), "\n"; close $l }
logl('call', $$, sprintf('%.3f', $t0), @ARGV);
my (%o, $dest, %flag);
my @a = @ARGV;
while (@a) {
    my $x = shift @a;
    if ($x =~ /^-([SOWLFpliJo])$/) { push @{ $o{$1} }, shift @a; next }
    if ($x =~ /^-([fNMGvnTt]+)$/) { $flag{$_} = 1 for split //, $1; next }
    $dest = $x; last;
}
my %oo = map { /^([^=\s]+)[=\s](.*)$/ ? (lc $1 => $2) : () } @{ $o{o} || [] };
my $S = ($o{S} || [])->[0];
if ($flag{G}) {
    my $h = $dest // '';
    my $port = $ENV{"FAKE_PORT_$h"} // $ENV{FAKE_SSH_PORT} // 22;
    print "user tester\nhostname $h\nport $port\nuserknownhostsfile $dir/known_hosts\nglobalknownhostsfile $dir/none\n";
    exit 0;
}
if ($flag{M}) {
    my $mode = $ENV{FAKE_MASTER} // 'ok';
    logl('master', $$, $mode, $oo{batchmode} // '-', $oo{hostkeyalias} // '-');
    if ($mode eq 'deny') { print STDERR "tester\@$dest: Permission denied (publickey,password).\n"; exit 255 }
    if ($mode eq 'hang') { sleep 30; exit 255 }
    my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM(), Local => $S, Listen => 1) or die "bind $S: $!\n";
    close $s;
    exit 0;
}
if ($o{O}) {
    my $op = $o{O}[0];
    exit(-S $S ? 0 : 255) if $op eq 'check';
    if ($op eq 'exit') { unlink $S; logl('exit', $$); exit 0 }
    if ($op eq 'forward') { logl('forward', $$, $o{L}[0]); exit 0 }
    exit 255;
}
if ($flag{f} && $o{L}) {         # a forward of its own (no master): ssh -f -L ... JUMP sleep 60
    logl('bgfwd', $$, $o{L}[0], "@a");
    exit 0;
}
if ($o{W} && !$S) {              # a plain login per channel (FAKE_JUMP=deny refuses it)
    my $w = $o{W}[0];
    my %plan = map { /^(.+?)=(\w+)(?:\/(\d+))?$/ ? ($1 => [ $2, ($3 // 0) / 1000 ]) : () } split /,/, $ENV{FAKE_W} // '';
    my ($what, $delay) = @{ $plan{$w} || [ 'hang', 0 ] };
    $SIG{TERM} = sub { logl('term', $$, $w); exit 0 };
    logl('pw', $$, sprintf('%.3f', $t0), $w, $what);
    if (($ENV{FAKE_JUMP} // '') eq 'deny') { sleep 0.05; print STDERR "tester\@$dest: Permission denied (publickey,password).\n"; exit 255 }
    sleep 0.15;
    print STDERR "debug1: Authenticated to $dest ([127.0.0.1]:22) using \"publickey\".\n";
    sleep $delay;
    if ($what eq 'open') { $| = 1; print "SSH-2.0-Fake\r\n"; sleep 30; exit 0 }
    if ($what eq 'fail') { print STDERR "channel 0: open failed: connect failed: Connection refused\nstdio forwarding failed\n"; exit 255 }
    sleep 30; exit 0;
}
if ($o{W}) {
    my $w = $o{W}[0];
    if (!$S || !-S $S) { print STDERR "Control socket connect($S): No such file or directory\n"; exit 255 }
    my %plan = map { /^(.+?)=(\w+)(?:\/(\d+))?$/ ? ($1 => [ $2, ($3 // 0) / 1000 ]) : () } split /,/, $ENV{FAKE_W} // '';
    my ($what, $delay) = @{ $plan{$w} || [ 'hang', 0 ] };
    $SIG{TERM} = sub { logl('term', $$, $w); exit 0 };
    logl('w', $$, sprintf('%.3f', $t0), $w, $what);
    if (($ENV{FAKE_MUX} // '') eq 'nofd') { print STDERR "mux_client_request_stdio_fwd: send fds failed\n"; exit 255 }
    sleep $delay;
    if ($what eq 'open') {
        print STDERR "debug1: mux_client_request_stdio_fwd: master session id: 2\n";
        $| = 1; print "SSH-2.0-Fake\r\n";
        sleep 30; exit 0;
    }
    if ($what eq 'fail') { print STDERR "Stdio forwarding request failed: Session open refused by peer\n"; exit 255 }
    sleep 30; exit 0;
}
print "SSH @ARGV\n";
exit 0;
EOS
    close $fs;
    open my $fk, '>', "$dir/ssh-keygen" or die;
    print $fk "#!/bin/sh\n[ \"\$1\" = -F ] || exit 2\nawk -v k=\"\$2\" '\$1 == k { print; f = 1 } END { exit f ? 0 : 1 }' \"\$4\"\n";
    close $fk;
    open my $fn, '>', "$dir/net-lookup" or die;
    print $fn "#!$^X\n" . <<'EOS';
use strict; use warnings;
open my $l, '>>', "$ENV{FAKE_SSH_DIR}/nl.log"; print $l "@ARGV\n"; close $l;
exit 9 if grep { $_ eq '--record-key' } @ARGV;
my ($i) = grep { $ARGV[$_] eq '--exact' } 0 .. $#ARGV;
my $h = defined $i ? $ARGV[$i + 1] : '';
my %db = map { my ($k, $v) = split /=/, $_, 2; ($k => [ split /,/, $v ]) } split /;/, $ENV{FAKE_NL} // '';
exit 1 unless $db{$h};
print "#rank\tip\tfamily\tmac\tkind\ttrust\tlive\tscore\tobserved\tsource\tnames\n";
my $r = 0;
print join("\t", ++$r, $_, 'v4', '-', 'ethernet', 2, 'live', 3, '-', "$h:self", $h), "\n" for @{ $db{$h} };
print "#meta\tcluster_master=jumphost\tcluster_member=x\tcluster_role=follower\tdaemon=127.0.0.1:1\town_dropped=\n";
EOS
    close $fn;
    chmod 0755, map { "$dir/$_" } qw(ssh ssh-keygen net-lookup);
    symlink("$FindBin::Bin/../bin/net-run-app", "$dir/$_") or skip 'no symlinks', 1 for qw(net-ssh net-vnc);
    my $lst = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp', Listen => 16, ReuseAddr => 1);
    my $tmp = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Proto => 'tcp', Listen => 1, ReuseAddr => 1);
    skip 'cannot listen on 127.0.0.1', 1 unless $lst && $tmp;
    my ($jp, $cp) = ($lst->sockport, $tmp->sockport);
    close $tmp;
    mkdir "$dir/home";
    local $ENV{HOME} = "$dir/home";
    local $ENV{FAKE_SSH_DIR} = $dir;
    local $ENV{PATH} = "$dir:$ENV{PATH}";
    local $ENV{NET_RUN_APP_NO_RECORD} = 1;
    local $ENV{FAKE_SSH_PORT} = $cp;                 # the targets: a closed port, refused at once
    local $ENV{FAKE_PORT_jumphost} = $jp;            # the jump host: our listener
    local $ENV{FAKE_NL} = 'farhost=127.0.0.2,127.0.0.3,127.0.0.4,127.0.0.5;jumphost=127.0.0.1';
    local $ENV{NET_VNC_VIEWER} = 'echo';
    my $log = sub { my $f = "$dir/ssh.log"; my @l = -e $f ? do { local @ARGV = ($f); <> } : (); chomp @l;
                    return map { [ split /\x1f/ ] } @l };
    my $sh = sub { my $cmd = shift; unlink "$dir/ssh.log"; my $out = `$cmd 2>"$dir/err" </dev/null`; my $rc = $? >> 8;
                   my $err = do { local (@ARGV, $/) = ("$dir/err"); <> } // ''; return ($out, $err, $rc) };

    # rank 1 refused through the jump, ranks 2 and 3 open (3 sooner), rank 4 hangs.
    local $ENV{NET_RUN_APP_HOP_MUX} = 1;
    local $ENV{FAKE_W} = "127.0.0.2:$cp=fail/40,127.0.0.3:$cp=open/200,127.0.0.4:$cp=open/10";
    my $hires = \&Time::HiRes::time;
    my $t0 = $hires->();
    my ($out, $err, $rc) = $sh->("$dir/net-ssh --probe-ms 300 farhost uptime");
    my $took = $hires->() - $t0;
    my @l = $log->();
    my ($master) = grep { $_->[0] eq 'call' && grep { $_ eq '-fNM' } @$_ } @l;
    my ($sock) = map { $master->[$_ + 1] } grep { $master->[$_] eq '-S' } 0 .. $#$master;
    like($sock, qr{/j\d+-1\z}, 'fake: a control socket in a private directory');
    is((stat((split m{/j\d+-1\z}, $sock)[0]))[2] & 0777, 0700, 'fake: ... which is 0700');
    is_deeply([ @$master[3 .. $#$master] ],
              [ '-fNM', '-S', $sock, '-o', 'ControlPersist=60', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3',
                '-o', 'ConnectTimeout=5', '-o', 'BatchMode=yes',
                '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no', '-o', 'Tunnel=no',
                '-o', 'PermitLocalCommand=no', '-o', 'HostName=127.0.0.1', '-o', 'HostKeyAlias=jumphost', 'jumphost' ],
              'fake: the master: ssh -fNM -S SOCK -o ControlPersist=60 ... BatchMode=yes (no terminal), none of the '
              . 'config\'s forwards/tunnels/local commands, HostName=probed address, the jump by name');
    my @w = grep { $_->[0] eq 'w' } @l;
    is(scalar @w, 4, 'fake: one -W channel per candidate');
    my @starts = sort { $a <=> $b } map { $_->[2] } @w;
    ok($starts[-1] - $starts[0] < 0.5, 'fake: ... all started at once (parallel), not one after another');
    is($rc, 0, 'fake: exit 0');
    is($out, "SSH -o Port=$cp -o ProxyCommand=ssh -S $sock -o ControlMaster=no -o HostName=127.0.0.1 -o HostKeyAlias=jumphost -W '[%h]:%p' jumphost tester\@127.0.0.3 uptime\n",
       'fake: the app: rank 2 (rank 1 failed through the jump; rank 3 answered sooner but ranks lower), through the master');
    is($err, "net-ssh: farhost: no direct path from here; going through jumphost to 127.0.0.3\n", 'fake: the one line');
    my %ended = map { ($_->[1] => 1) } grep { $_->[0] eq 'term' } @l;
    my @alive = grep { !$ended{ $_->[1] } && kill(0, $_->[1]) } @w;
    ok(!@alive, 'fake: no -W channel left running (stragglers killed)');
    ok($ended{ (grep { $_->[3] eq "127.0.0.5:$cp" } @w)[0][1] }, 'fake: ... the hanging rank 4 among them');
    ok($took < 3, "fake: decided within the budget (${\ sprintf '%.1f', $took} s)");
    my $nl = do { local (@ARGV, $/) = ("$dir/nl.log"); <> };
    unlike($nl, qr/--record-key/, 'fake: no --record-key, ever');
    unlink $sock;

    # scp -3 with both ends behind the jump: ONE master, one ProxyCommand for both.
    {
        open my $fc, '>', "$dir/scp" or die; print $fc "#!/bin/sh\necho SCP \"\$@\"\n"; close $fc; chmod 0755, "$dir/scp";
        symlink("$FindBin::Bin/../bin/net-run-app", "$dir/net-scp");
        local $ENV{FAKE_NL} = "$ENV{FAKE_NL};farhost2=127.0.0.6";
        local $ENV{FAKE_W} = "127.0.0.2:$cp=open/10,127.0.0.6:$cp=open/10";
        ($out, $err, $rc) = $sh->("$dir/net-scp --probe-ms 300 -3 farhost:/a farhost2:/b");
        my @m = grep { $_->[0] eq 'master' } $log->();
        is(scalar @m, 1, 'fake scp -3, both ends through the jump: one control master for both');
        like($out, qr{^SCP -o Port=$cp -o ProxyCommand=ssh -S \S+ -o ControlMaster=no .* -W '\[%h\]:%p' jumphost -3 tester\@127\.0\.0\.2:/a tester\@127\.0\.0\.6:/b\n\z},
             'fake scp -3: both rewritten, one ProxyCommand');
        unlink $_ for grep { -S } glob("$dir/home/.cache/net-mgr/hop/*");
    }

    # --list: the plan; no app, no forward, the master told to exit.
    ($out, $err, $rc) = $sh->("$dir/net-vnc --list --probe-ms 300 farhost:1");
    is("$rc/$out", '0/', 'fake --list: exit 0, nothing run');
    like($err, qr/farhost \(through jumphost\): 4 candidates, probed on tcp\/5901 through jumphost/, 'fake --list: the through-jump table');
    @l = $log->();
    ok((grep { $_->[0] eq 'exit' } @l) && !(grep { $_->[0] eq 'forward' } @l), 'fake --list: master closed (-O exit), no forward');

    # VNC: a forward through the master, the viewer at 127.0.0.1::PORT.
    local $ENV{FAKE_W} = "127.0.0.2:5901=open/20";
    ($out, $err, $rc) = $sh->("$dir/net-vnc --probe-ms 300 farhost:1");
    @l = $log->();
    my ($fw) = grep { $_->[0] eq 'forward' } @l;
    like($fw->[2] // '', qr/^127\.0\.0\.1:(\d+):127\.0\.0\.2:5901\z/, 'fake vnc: -O forward -L 127.0.0.1:PORT:127.0.0.2:5901');
    my ($lp) = ($fw->[2] // '') =~ /^127\.0\.0\.1:(\d+):/;
    is($out, "127.0.0.1::$lp\n", 'fake vnc: the viewer gets 127.0.0.1::PORT');
    my ($fc) = grep { $_->[0] eq 'call' && grep({ $_ eq 'forward' } @$_) } @l;
    like(join(' ', @$fc[3 .. $#$fc]), qr{^-F /dev/null -S \S+ -O forward -L },
         'fake vnc: the control request reads no ssh_config (its Host block\'s own forwards stay out)');
    my ($m2) = grep { $_->[0] eq 'call' && grep { $_ eq '-fNM' } @$_ } @l;
    my ($s2) = map { $m2->[$_ + 1] } grep { $m2->[$_] eq '-S' } 0 .. $#$m2;
    unlink $s2 if $s2;

    # known_hosts has the jump only under its address (net-ssh records by address): no HostKeyAlias.
    open my $kh, '>', "$dir/known_hosts" or die; print $kh "[127.0.0.1]:$jp ssh-ed25519 AAAAfake\n"; close $kh;
    local $ENV{FAKE_W} = "127.0.0.2:$cp=open/10";
    ($out) = $sh->("$dir/net-ssh --probe-ms 300 farhost");
    @l = $log->();
    my ($m3) = grep { $_->[0] eq 'master' } @l;
    is($m3->[4], '-', 'fake: known_hosts holds the jump under its address only: no HostKeyAlias');
    unlike($out, qr/HostKeyAlias/, 'fake: ... nor in the ProxyCommand');
    unlink "$dir/known_hosts";
    unlink $_ for grep { -S } glob("$dir/home/.cache/net-mgr/hop/* /tmp/net-run-app-$</j*");

    # The master refuses: exit 255, why, the key requirement.
    {
        local $ENV{FAKE_MASTER} = 'deny';
        ($out, $err, $rc) = $sh->("$dir/net-ssh --probe-ms 300 farhost");
        is("$rc/$out", '255/', 'fake, master refused: exit 255, nothing run');
        like($err, qr/Permission denied \(publickey,password\); going through jumphost needs an ssh login there/, 'fake, master refused: said');
        like($err, qr/^net-ssh: farhost: 4 candidates/m, 'fake, master refused: with the candidate table');
    }
    # A master that never comes back (no terminal): given up after $MASTER_TIMEOUT.
    {
        local $ENV{FAKE_MASTER} = 'hang';
        no warnings 'once';
        local $main::MASTER_TIMEOUT = 1;
        my $t1 = $hires->();
        my ($ok, $why) = main::_jump_master({ name => 'jumphost', dest => 'jumphost', jip => '127.0.0.1', port => $jp, args => [] });
        ok(!$ok && $hires->() - $t1 < 4, 'fake: a hanging master setup is killed after MASTER_TIMEOUT, not waited for');
        like($why // '', qr/no answer within 1 s/, 'fake: ... said');
    }
    # _jump_probe on its own: rank order wins, refusals and hangs classified.
    {
        my $j = { name => 'jumphost', dest => 'jumphost', jip => '127.0.0.1', port => $jp, args => [] };
        local $ENV{FAKE_MASTER} = 'ok';
        my ($ok) = main::_jump_master($j);
        ok($ok && -S $j->{sock}, 'fake: _jump_master: up');
        local $ENV{FAKE_W} = '10.0.0.1:22=fail/50,10.0.0.2:22=open/400,10.0.0.3:22=open/10';
        my @t = map { { ip => "10.0.0.$_", port => 22, rank => $_ } } 1 .. 4;
        my $t2 = $hires->();
        my $res = main::_jump_probe($j, \@t, timeout_ms => 1500, grace_ms => 300, all => 1);
        is_deeply({ map { ($_ => $res->{"$_:22"}{state}) } map { "10.0.0.$_" } 1 .. 4 },
                  { '10.0.0.1' => 'failed', '10.0.0.2' => 'open', '10.0.0.3' => 'open', '10.0.0.4' => 'timeout' },
                  '_jump_probe: failed / open / open / timeout');
        is($res->{'10.0.0.3:22'}{banner}, 'SSH-2.0-Fake', '_jump_probe: the banner read');
        my $el = $hires->() - $t2;
        ok($el >= 1.4 && $el < 2.5, "_jump_probe all => 1: ends with the budget (${\ sprintf '%.1f', $el} s), not 4 x it");
        $res = main::_jump_probe($j, \@t, timeout_ms => 1500, grace_ms => 100);
        is($res->{'10.0.0.2:22'}{state}, 'timeout', '_jump_probe: rank 3 open at 10 ms, rank 2 not within the grace: stopped');
        is(NetMgr::Reach::pick(\@t, $res)->{ip}, '10.0.0.3', '_jump_probe: ... so rank 3');
        $res = main::_jump_probe($j, \@t, timeout_ms => 1500, grace_ms => 600);
        is(NetMgr::Reach::pick(\@t, $res)->{ip}, '10.0.0.2', '_jump_probe: a grace long enough: the better-ranked rank 2');
        main::_jump_close($j);
        ok(!-e $j->{sock}, '_jump_close: -O exit, socket gone');
    }

    # No connection sharing (as on Cygwin): no master, each probe its own login,
    # rank 1 alone until it is logged in; the app logs in to the jump itself.
    {
        local $ENV{NET_RUN_APP_HOP_MUX} = 0;
        local $ENV{FAKE_W} = "127.0.0.2:$cp=fail/40,127.0.0.3:$cp=open/200,127.0.0.4:$cp=open/10";
        ($out, $err, $rc) = $sh->("$dir/net-ssh --probe-ms 300 farhost uptime");
        @l = $log->();
        ok(!(grep { $_->[0] eq 'master' } @l), 'fake plain: no control master');
        my @pw = grep { $_->[0] eq 'pw' } @l;
        ok(@pw >= 3, 'fake plain: a login per candidate (' . scalar(@pw) . ')');
        is($pw[0][3], "127.0.0.2:$cp", 'fake plain: rank 1 first ...');
        is(scalar(grep { $_->[2] > $pw[0][2] + 0.1 } @pw[1 .. $#pw]), $#pw, 'fake plain: ... alone until it was logged in');
        is($rc, 0, 'fake plain: exit 0');
        is($out, "SSH -o Port=$cp -o ProxyCommand=ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none "
               . "-o HostName=127.0.0.1 -o HostKeyAlias=jumphost -W '[%h]:%p' jumphost tester\@127.0.0.3 uptime\n",
           'fake plain: rank 2 again; the ProxyCommand logs in to the jump itself');
        is($err, "net-ssh: farhost: no direct path from here; going through jumphost to 127.0.0.3\n", 'fake plain: the one line');
        my %ended = map { ($_->[1] => 1) } grep { $_->[0] eq 'term' } @l;
        ok(!(grep { !$ended{ $_->[1] } && kill(0, $_->[1]) } @pw), 'fake plain: no probe left running');

        local $ENV{FAKE_W} = "127.0.0.2:5901=open/20";
        ($out, $err, $rc) = $sh->("$dir/net-vnc --probe-ms 300 farhost:1");
        @l = $log->();
        my ($bg) = grep { $_->[0] eq 'bgfwd' } @l;
        like($bg->[2] // '', qr/^127\.0\.0\.1:\d+:127\.0\.0\.2:5901\z/, 'fake plain vnc: an ssh -f -L of its own');
        is($bg->[3] // '', 'sleep 60', 'fake plain vnc: ... JUMP sleep 60, so it ends with the viewer');
        my ($lp2) = ($bg->[2] // '') =~ /^127\.0\.0\.1:(\d+):/;
        is($out, "127.0.0.1::$lp2\n", 'fake plain vnc: the viewer gets 127.0.0.1::PORT');
        my ($bc) = grep { $_->[0] eq 'call' && grep({ $_ eq '-L' } @$_) } @l;
        ok((grep { $_ eq 'ExitOnForwardFailure=yes' } @$bc), 'fake plain vnc: ExitOnForwardFailure=yes');

        local $ENV{FAKE_JUMP} = 'deny';
        local $ENV{FAKE_W} = "127.0.0.2:$cp=open/10";
        ($out, $err, $rc) = $sh->("$dir/net-ssh --probe-ms 300 farhost");
        @l = $log->();
        is(scalar(grep { $_->[0] eq 'pw' } @l), 1, 'fake plain, key refused: ONE failed login, not one per candidate');
        is("$rc/$out", '255/', 'fake plain, key refused: exit 255, nothing run');
        like($err, qr/no login to the jump host jumphost \(127\.0\.0\.1\): tester\@jumphost: Permission denied \(publickey,password\); going through jumphost needs an ssh login there/,
             'fake plain, key refused: said');
    }

    # A master that carries no channels (Cygwin's: "send fds failed"), found
    # out by the probes: closed, then plain logins; the app goes plain too.
    {
        local $ENV{NET_RUN_APP_HOP_MUX} = '';
        local $ENV{FAKE_MUX} = 'nofd';
        local $ENV{FAKE_W} = "127.0.0.2:$cp=open/10";
        ($out, $err, $rc) = $sh->("$dir/net-ssh --probe-ms 300 farhost");
        @l = $log->();
        ok((grep { $_->[0] eq 'master' } @l), 'fake, mux broken: the master came up');
        ok((grep { $_->[0] eq 'exit' } @l), 'fake, mux broken: ... and was told to exit');
        ok((grep { $_->[0] eq 'pw' } @l), 'fake, mux broken: then plain logins');
        is($rc, 0, 'fake, mux broken: exit 0');
        like($out, qr/ProxyCommand=ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none .* tester\@127\.0\.0\.2\n\z/,
             'fake, mux broken: the app logs in to the jump itself');
        unlink $_ for grep { -S } glob("$dir/home/.cache/net-mgr/hop/*");
    }
}

done_testing;
