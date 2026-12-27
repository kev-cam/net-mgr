#!/usr/bin/perl
# net-wifi-speed: parsers, ranking, and whole runs against stub nmcli / netsh /
# iperf3 programs. Never touches a real radio or the network.
use strict;
use warnings;
no warnings 'once';
use FindBin;
use Test::More;
use File::Temp qw(tempdir);
use JSON::PP ();

require "$FindBin::Bin/../bin/net-wifi-speed";

# ---- pure helpers ------------------------------------------------------------
ok  main::glob_match('scorpius5', 'scorpius*'), 'glob matches';
ok  main::glob_match('scorpius', 'scorpius*'), 'glob star may be empty';
ok !main::glob_match('xscorpius', 'scorpius*'), 'glob is anchored';
ok !main::glob_match('scorpiusX', 'scorpius.'), 'glob dot is literal';
is_deeply [main::nm_split('*:AA\:BB:a\\\\b::x')], ['*', 'AA:BB', 'a\\b', '', 'x'], 'nm_split unescapes';
is main::pick_addr('192.168.15.219', 24, '192.168.223.221', '192.168.15.104'), '192.168.15.104',
    'server leg on the WiFi subnet wins';
is main::pick_addr('10.0.0.5', 24, '192.168.223.221', '192.168.15.104'), '192.168.223.221', 'else the first';
is_deeply [map { $_->{n} } main::rank('total', { n => 1, down => 5, up => 5 }, { n => 2, down => 9, up => 9 },
                                      { n => 3, error => 'x' })], [2, 1], 'rank drops failures';
is main::parse_iperf('garbage')->{error}, 'no usable output from iperf3', 'bad iperf output';
is main::parse_iperf('{"error":"the server is busy"}')->{error}, 'the server is busy', 'iperf error kept';

is_deeply {main::plan_priorities({ a => 0, b => 0, c => 5 }, qw(c a b))}, { c => 2, a => 1, b => 0 }, 'priorities';
is_deeply {main::plan_priorities({ a => 1, b => 0, c => 2 }, qw(c a b))}, { c => 2, a => 1, b => 0 }, '... stable on rerun';
is_deeply {main::plan_priorities({ a => 999, b => 999 }, qw(a b))}, { a => 999, b => 998 }, '... capped at 999';

my $mr = main::merge_rounds('total', { down => 1, up => 2 }, { down => 30, up => 50 }, { error => 'x' });
is $mr->{down}, 30, 'best round kept despite a dip and a failure';
is $mr->{unsteady}, 1, '... but flagged as unsteady';
is main::merge_rounds('total', { up => 5 }, { up => 6 })->{up}, 6, '... upload-only works';
is main::merge_rounds('total', { error => 'x' })->{error}, 'x', '... all failed stays failed';
is_deeply main::parse_iperf2(<<'EOT'), { bytes => 12582912, mbps => 38.252088 }, 'iperf 2.2.1 -R -P 2: streams added, SUM ignored';
20261226161727,192.168.15.104,5001,192.168.15.135,45804,1,0.0-2.6,5636096,17567214
20261226161727,192.168.15.104,5001,192.168.15.135,45808,2,0.0-2.7,6946816,20684874
20261226161727,192.168.15.104,5001,192.168.15.135,0,-1,0.0-2.7,12582912,37465143
EOT
is main::iperf2_modern('iperf version 2.0.5 (08 Jul 2010) pthreads'), 0, '2.0.5 has no -R';
is main::iperf2_modern('iperf version 2.2.1 (4 Nov 2024) pthreads'), 1, '2.2.1 has';
like main::parse_iperf2("connect failed: Connection refused\n")->{error}, qr/refused/, '... failure text kept';

my @if = main::parse_netsh_interfaces(<<'EOT');

There is 1 interface on the system:

    Name                   : Wi-Fi 2
    Physical address       : 00:14:d1:65:19:9d
    State                  : connected
    SSID                   : scorpius
    AP BSSID               : 3c:37:86:b2:fe:41
    Channel                : 6
    Signal                 : 81%
    Profile                : scorpius
EOT
is $if[0]{bssid}, '3c:37:86:b2:fe:41', 'netsh interface BSSID (Windows 11 label)';
is $if[0]{name}, 'Wi-Fi 2', 'netsh interface name';

my $networks = <<'EOT';

Interface name : Wi-Fi 2
There are 3 networks currently visible.

SSID 1 : scorpius
    Network type            : Infrastructure
    BSSID 1                 : 3c:37:86:b2:fe:41
         Signal             : 81%
         Channel            : 6
    BSSID 2                 : A0:63:91:D5:14:48
         Signal             : 90%
         Channel            : 11

SSID 2 :
    BSSID 1                 : 00:11:22:33:44:55
         Signal             : 50%

SSID 3 : scorpius2tq
    BSSID 1                 : a0:63:91:d5:14:49
         Signal             : 60%
         Channel            : 11
EOT
my @n = main::parse_netsh_networks($networks);
is scalar(@n), 3, 'hidden SSID dropped, both scorpius APs kept';
is $n[1]{bssid}, 'a0:63:91:d5:14:48', 'BSSID lowercased';

# ---- whole runs --------------------------------------------------------------
my $dir = tempdir(CLEANUP => 1);
$ENV{NWS_T} = $dir;
sub put { my ($f, $t) = @_; open my $h, '>', "$dir/$f" or die $!; print $h $t; close $h }
sub get { my ($f) = @_; open my $h, '<', "$dir/$f" or return ''; local $/; my $x = <$h>; return $x // '' }
sub stub { my ($f, $t) = @_; put($f, $t); chmod 0755, "$dir/$f" or die $! }

# State file `on` holds "ssid bssid"; `route` says which interface traffic uses.
stub('nmcli', <<'EOT');
#!/bin/sh
echo "$*" >>"$NWS_T/log"
on=$(cat "$NWS_T/on")
line() { m=' '; [ "$on" = "$1 $2" ] && m='*'; echo "$m:$(echo "$2" | sed 's/:/\\:/g'):$1:$3:$4 MHz"; }
case "$*" in
*"-g connection.autoconnect-priority"*) echo 0 ;;
*"general permissions"*) echo "org.freedesktop.NetworkManager.network-control:$(cat "$NWS_T/perm" 2>/dev/null || echo yes)" ;;
*"device status"*) echo 'eth0:ethernet:connected'; echo 'wlan0:wifi:connected' ;;
*"-f UUID,TYPE,DEVICE,TIMESTAMP connection show"*)
    echo 'u-home:802-11-wireless:wlan0:9'; echo 'u-stale:802-11-wireless::5'; echo 'u-sc:802-11-wireless::7'; echo 'u-sc5:802-11-wireless::0'; echo 'u-b:802-11-wireless::0' ;;
*"connection show uuid u-home") echo home; echo ;;
*"connection show uuid u-sc"|*"connection show uuid u-stale") echo scorpius; echo ;;
*"connection show uuid u-b") echo scorpiusB; echo wlan9 ;;
*"connection show uuid u-sc5") echo scorpius5; echo ;;
*"device wifi list"*)
    line home 00:00:00:00:00:01 99 2412; line scorpius 00:00:00:00:00:0A 90 2437
    line scorpius 00:00:00:00:00:0B 40 2462; line scorpius5 00:00:00:00:00:0C 60 5180
    line scorpiusB 00:00:00:00:00:0E 60 5180
    line scorpiusX 00:00:00:00:00:0D 60 5180 ;;
*"up uuid u-home"*) echo 'home 00:00:00:00:00:01' >"$NWS_T/on" ;;
*"-f UUID,TYPE,NAME,AUTOCONNECT-PRIORITY connection show"*)
    echo 'u-home:802-11-wireless:home:7'; echo 'u-old:802-11-wireless:net-wifi-speed best:8'; echo 'u-e:802-3-ethernet:e:50' ;;
*"clone uuid"*) [ "$6" = u-sc ] || exit 9 ;;
*"modify id net-wifi-speed-new-"*802-11-wireless.bssid*) echo "$8" >"$NWS_T/pin" ;;
*"up id net-wifi-speed-new-"*) [ -e "$NWS_T/miss" ] && { rm "$NWS_T/miss"; echo "Error: Timeout expired"; exit 3; }; echo "scorpius $(cat "$NWS_T/pin")" >"$NWS_T/on" ;;
*"clone --temporary uuid"*) echo "$7" >"$NWS_T/tmp" ;;
*"modify --temporary id"*) [ "$8" = 802-11-wireless.bssid ] && echo "$9" >"$NWS_T/pin" ;;
*"up id net-wifi-speed-"*) case "$(cat "$NWS_T/tmp")" in
  u-sc) echo "scorpius $(cat "$NWS_T/pin")" >"$NWS_T/on" ;;
  u-sc5) [ -e "$NWS_T/sc5ok" ] && { echo 'scorpius5 00:00:00:00:00:0C' >"$NWS_T/on"; exit; }; echo 'Error: no secrets'; exit 4 ;;
  esac ;;
esac
EOT
# The weak-signal AP :0B is the fast one, so ranking by signal would be wrong.
stub('iperf3', <<'EOT');
#!/bin/sh
case "$*" in *--help*) echo '--bind-dev'; exit;; esac
echo "$*" >>"$NWS_T/iperflog"
if [ -e "$NWS_T/busy" ]; then rm "$NWS_T/busy"; echo '{"error":"the server is busy running a test"}'; exit 1; fi
b=1000000; grep -q 0B "$NWS_T/on" && b=9000000
[ -e "$NWS_T/wired" ] || echo $(( $(cat "$NWS_T/ctr") + b )) >"$NWS_T/ctr"
echo "{\"end\":{\"sum_received\":{\"bytes\":$b,\"bits_per_second\":$((b*2))}}}"
EOT

stub('iperf', <<'EOT');
#!/bin/sh
v=2.2.1; [ -e "$NWS_T/old" ] && v=2.0.5
[ "$1" = -v ] && { echo "iperf version $v (x) pthreads"; exit 1; }
echo "$*" >>"$NWS_T/iperflog"
b=1000000; grep -q 0B "$NWS_T/on" && b=9000000
echo $(( $(cat "$NWS_T/ctr") + b )) >"$NWS_T/ctr"
m=2; case "$*" in *-R*) m=3; esac
echo "20261226161442,192.168.15.50,49534,192.168.15.104,5001,3,0.0-4.0,$b,$((b*m))"
EOT

my $be_kind;
{
    no warnings qw(redefine prototype);
    *main::pick_backend = sub { $be_kind->new(dev => $main::opt{device}) };
    *main::resolve      = sub { ('192.168.223.221', '192.168.15.104') };
    *main::wait_server  = sub { 1 };
    *main::sleep        = sub { 0 };
    *Backend::Nmcli::ipv4     = sub { ('192.168.15.50', 24) };
    *Backend::Nmcli::counters = sub { my $c = get('ctr'); ($c, $c) };
}
my %defaults = (%main::opt, rounds => 1);

sub go {
    my (@args) = @_;
    local $ENV{PATH} = "$dir:$ENV{PATH}";
    local @ARGV = @args;
    delete local $ENV{SSH_CONNECTION} unless $ENV{NWS_KEEP_SSH};
    %main::opt = %defaults;
    unlink map { "$dir/$_" } qw(log iperflog);
    my ($out, $err) = ('', '');
    open my $so, '>&', \*STDOUT; open my $se, '>&', \*STDERR;
    close STDOUT; close STDERR;
    open STDOUT, '>', "$dir/out"; open STDERR, '>', "$dir/err";
    my $rc = eval { main::main() };
    my $died = $@;
    close STDOUT; close STDERR;
    open STDOUT, '>&', $so; open STDERR, '>&', $se;
    die $died if $died;
    return ($rc, get('out'), get('err'));
}

$be_kind = 'Backend::Nmcli';
put('on', "home 00:00:00:00:00:01\n"); put('ctr', 0);

my ($rc, $out, $err) = go('--list');
is $rc, 0, '--list succeeds';
unlike get('log'), qr/ up /, '--list switches nothing';
like $err, qr/scorpiusX: in range, but no saved profile/, 'unknown network reported';
like $err, qr/scorpiusB: in range, but its profile is tied to wlan9, not wlan0/, 'profile for another card explained';
unlike $out, qr/home/, 'non-matching SSID not listed';

put('busy', '');
($rc, $out, $err) = go('--json');
is $rc, 0, 'run succeeds' or diag $err;
my $j = JSON::PP::decode_json($out);
is_deeply [map { $_->{bssid} } @{ $j->{ranked} }], ['00:00:00:00:00:0b', '00:00:00:00:00:0a'],
    'each AP tested; ranked by throughput, not signal';
like $j->{failed}[0]{error}, qr/no secrets/, 'failed join reported, run went on';
is get('on'), "home 00:00:00:00:00:01\n", 'original connection restored';
like get('iperflog'), qr/-B 192\.168\.15\.50 --bind-dev wlan0 -c 192\.168\.15\.104 /, 'bound to the WiFi, right leg';
is scalar(() = get('iperflog') =~ /\n/g), 5, 'busy server retried once (4 tests + 1)';

unlike get('log'), qr/ modify uuid /, 'saved profiles untouched unless asked';

($rc, $out, $err) = go('--engine', 'iperf', '--json');
$j = JSON::PP::decode_json($out);
is_deeply [map { [@$_{qw(bssid down up)}] } @{ $j->{ranked} }],
    [['00:00:00:00:00:0b', 27, 18], ['00:00:00:00:00:0a', 3, 2]], 'classic iperf measures both directions';
like get('iperflog'), qr/-c 192\.168\.15\.104%wlan0 -p 5001 /, '... on its own port, pinned to the WiFi';
put('old', '');
($rc, $out, $err) = go('--engine', 'iperf');
is $rc, 0, 'old iperf: still ranked';
like $err, qr/Ranking by upload instead/, '... by upload, and says so';
like $out, qr/fastest \(up\): scorpius via 00:00:00:00:00:0b, Mbit\/s down n\/a up 18\.0/, '... without inventing a download';
($rc) = go('--engine', 'iperf', '--by', 'down');
is $rc, 1, '... and --by down has nothing to rank';
unlink "$dir/old";

put('sc5ok', '');
($rc, $out, $err) = go('--prioritize');
is_deeply [get('log') =~ /^(connection modify uuid .*)$/mg],
    ['connection modify uuid u-sc connection.autoconnect-priority 1'],
    '--prioritize raises the fastest SSID, once, and leaves the slowest';
like $err, qr/priority scorpius: 0 -> 1/, '... showing old and new values';

($rc, $out, $err) = go('--rounds', '2', '--json');
is scalar(() = get('log') =~ /clone --temporary uuid u-sc /g), 4, 'two rounds visit each AP twice';
is scalar(() = get('log') =~ /clone /g), scalar(() = get('log') =~ /delete id /g), '... every temporary profile deleted';
is scalar(() = get('log') =~ /up uuid u-home /g), 1, '... and restore once';

($rc, $out, $err) = go('--stay');
is $rc, 0, '--stay runs';
is get('on'), "scorpius 00:00:00:00:00:0B\n", '... and ends on the fastest AP';
like $err, qr/now on scorpius, and staying there/, '... saying so';
unlike $err, qr/restored/, '... not claiming a restore';
like get('log'), qr/bssid 00:00:00:00:00:0B .*autoconnect yes connection.autoconnect-priority 8$/m, '... pinned, above all other WiFi profiles';
like get('log'), qr/delete uuid u-old\n.*connection\.id net-wifi-speed best/, '... replacing the previous best';
unlike get('log'), qr/ modify uuid /, '... leaving saved profiles alone';
put('on', "home 00:00:00:00:00:01\n");
{
    no warnings 'redefine';
    my $calls = 0;
    local *main::wait_server = sub { ++$calls <= 2 };
    ($rc, $out, $err) = go('--stay');
    is get('on'), "home 00:00:00:00:00:01\n", '--stay: winner no longer works, back to the original';
    like $err, qr/could not stay.*\n.*original connection restored/, '... and says so';
    unlike get('log'), qr/delete uuid u-old/, '... keeping the previous best';
    like get('log'), qr/up uuid u-home.*delete id net-wifi-speed-new-/s, '... dropping the new profile after restoring';
}
put('miss', '');
($rc, $out, $err) = go('--stay');
is get('on'), "scorpius 00:00:00:00:00:0B\n", '--stay: one missed join is tried again';
put('on', "home 00:00:00:00:00:01\n");
($rc) = go('--stay', '--prioritize');
is $rc, 2, '--stay and --prioritize exclude each other';

put('wired', '');
($rc, $out, $err) = go();
is $rc, 1, 'nothing counted when the bytes went over the wire';
like $err, qr/did not go over the WiFi/, '... and it says so';
is get('on'), "home 00:00:00:00:00:01\n", '... and still restores';
unlink "$dir/wired";

{
    no warnings 'redefine';
    local *main::test_link = sub { kill INT => $$; select undef, undef, undef, 0.2; {} };
    ($rc, $out, $err) = go();
    is $rc, 130, '^C exits 130';
    like $err, qr/original connection restored/, '^C restores';
}
{
    local $ENV{NWS_KEEP_SSH} = 1;
    local $ENV{SSH_CONNECTION} = '10.0.0.1 1 192.168.15.50 22';
    ($rc, $out, $err) = go();
    is $rc, 2, 'refuses to cut its own ssh session';
    unlike get('log'), qr/ up /, '... before switching anything';
}

put('perm', 'auth');
($rc, $out, $err) = go();
is $rc, 2, 'no rights: stops at once';
like $err, qr/run it with sudo/, '... and says how to go on';
unlike get('log'), qr/ up /, '... without switching';

# ---- Windows -----------------------------------------------------------------
put('networks', $networks);
stub('netsh.exe', <<'EOT');
#!/bin/sh
echo "$*" >>"$NWS_T/log"
[ -e "$NWS_T/denied" ] && { echo 'Network shell commands need location permission to access WLAN information.'; exit 1; }
on=$(cat "$NWS_T/on")
case "$*" in
*"show interfaces") printf '    Name : Wi-Fi 2\r\n    State : connected\r\n    SSID : %s\r\n    AP BSSID : 3c:37:86:b2:fe:41\r\n    Channel : 6\r\n    Signal : 81%%\r\n    Profile : %s\r\n' "$on" "$on" ;;
*"show profiles"*) printf '    All User Profile     : scorpius\r\n    All User Profile     : scorpius2tq\r\n    All User Profile     : my home\r\n' ;;
*"show networks"*) cat "$NWS_T/networks" ;;
*"connect name="*) n=${3#name=}; printf %s "$n" >"$NWS_T/on" ;;
esac
EOT
stub('powershell.exe', <<'EOT');
#!/bin/sh
c=$(cat "$NWS_T/ctr"); printf 'bytes %s %s\r\ninet 192.168.15.219/24\r\n' "$c" "$c"
EOT
$be_kind = 'Backend::Netsh';
put('on', 'my home'); put('ctr', 0);
($rc, $out, $err) = go('--json');
is $rc, 0, 'netsh run succeeds' or diag $err;
$j = JSON::PP::decode_json($out);
is_deeply [sort map { $_->{ssid} } @{ $j->{ranked} }], [qw(scorpius scorpius2tq)], 'one test per SSID';
is $j->{ranked}[0]{bssid}, '3c:37:86:b2:fe:41', 'reports the AP Windows chose';
is get('on'), 'my home', 'profile name with a space restored';

($rc, $out, $err) = go('--prioritize');
is $rc, 2, '--prioritize refused on Windows';

($rc, $out, $err) = go('--stay');
isnt get('on'), 'my home', '--stay moves on Windows too';
like get('log'), qr/set profileorder name=\Q@{[get('on')]}\E interface=Wi-Fi 2 priority=1/, '... and puts it first';
put('on', 'my home');

put('denied', '');
($rc, $out, $err) = go();
is $rc, 2, 'refuses when Windows hides the SSID';
like $err, qr/elevated/, '... and says what to do';
unlike get('log'), qr/ connect /, '... without switching';

done_testing;
