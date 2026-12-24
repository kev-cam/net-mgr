#!/usr/bin/perl
# net-vpn start / watch / status / stop end to end, against stand-ins for
# nmcli, ip, nft, systemd-run, systemctl, journalctl, ss and curl that keep
# their state in files. Run as root in a user namespace (unshare -r), so the
# real system is never touched; skipped where that is not allowed.
#
# The stand-ins: config london (NM backend, kill switch, one --direct range)
# is "active" while $FAKE/state/active exists; the default route goes through
# as0t0 (any tun device of this host, so /sys/class/net/as0t0/tun_flags must
# exist) when the tunnel is up and through enp0s3 when not; `nmcli up` does
# what $FAKE/state/up_result says (ok, auth = the server refuses the login,
# anything else = it fails otherwise).
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin;

my $NETVPN = "$FindBin::Bin/../bin/net-vpn";
plan skip_all => 'no user namespaces here (unshare -r)'
    unless system('unshare -r true >/dev/null 2>&1') == 0;
my ($tundev) = map { m{/sys/class/net/([^/]+)/tun_flags\z} ? $1 : () } glob '/sys/class/net/*/tun_flags';
plan skip_all => 'no tun device on this host to stand in for the tunnel' unless $tundev;

my $S = tempdir('vpn_flow.XXXXXX', TMPDIR => 1, CLEANUP => 1);
mkdir "$S/$_" for qw(bin etc run secrets nm state home);

sub put {
    my ($p, $c, $mode) = @_;
    open my $fh, '>', $p or die "$p: $!";
    print $fh $c;
    close $fh;
    chmod $mode // 0644, $p;
}
sub get { my ($p) = @_; open my $fh, '<', $p or return undef; local $/; <$fh> }

my $KF = "$S/nm/net-vpn-london.nmconnection";
put("$S/bin/nmcli", <<"EOF", 0755);
#!/bin/sh
F=\$FAKE/state; echo "nmcli \$*" >> \$F/log
case "\$*" in
  "-t -f NAME,UUID,TYPE,FILENAME connection show --active")
     [ -e \$F/active ] && echo "net-vpn-london:uuid-1:vpn:$KF"; exit 0 ;;
  "-t -f NAME,UUID,TYPE,FILENAME connection show") echo "net-vpn-london:uuid-1:vpn:$KF"; exit 0 ;;
  "-t -f NAME,STATE connection show --active")
     [ -e \$F/active ] && { [ -e \$F/activating ] && echo "net-vpn-london:activating" || echo "net-vpn-london:activated"; }; exit 0 ;;
  "--wait 90 connection up id net-vpn-london")
     r=\$(cat \$F/up_result 2>/dev/null || echo ok)
     if [ "\$r" = ok ]; then touch \$F/active; echo $tundev > \$F/route; exit 0; fi
     echo "\$r" > \$F/last_fail; echo "Error: Connection activation failed: No valid secrets"; exit 4 ;;
  "connection down id net-vpn-london") rm -f \$F/active; echo enp0s3 > \$F/route; exit 0 ;;
  "connection load "*) exit 0 ;;
  *) echo "fake nmcli: unhandled: \$*" >&2; exit 9 ;;
esac
EOF
put("$S/bin/ip", <<'EOF', 0755);
#!/bin/sh
F=$FAKE/state; echo "ip $*" >> $F/log
case "$*" in
  "-4 route get 1.1.1.1") d=$(cat $F/route)
     if [ "$d" = enp0s3 ]; then echo "1.1.1.1 via 10.0.2.2 dev enp0s3 src 10.0.2.15"
     else echo "1.1.1.1 via 172.21.94.1 dev $d src 172.21.94.9"; fi ;;
  "-4 route get "*) echo "$4 via 10.0.2.2 dev enp0s3 src 10.0.2.15" ;;
esac
exit 0
EOF
put("$S/bin/nft", <<'EOF', 0755);
#!/bin/sh
F=$FAKE/state; echo "nft $*" >> $F/log
case "$1 $2" in
  "-f "*) cp "$2" $F/nft.table ;;
  "list table") [ -e $F/nft.table ] ;;
  "delete table") rm -f $F/nft.table ;;
esac
EOF
put("$S/bin/systemd-run", <<'EOF', 0755);
#!/bin/sh
F=$FAKE/state; echo "systemd-run $*" >> $F/log
[ -e $F/timer ] && { echo "Unit net-vpn-watch.timer already exists" >&2; exit 1; }
echo "$*" > $F/timer
EOF
put("$S/bin/systemctl", <<'EOF', 0755);
#!/bin/sh
F=$FAKE/state; echo "systemctl $*" >> $F/log
case "$1 $2" in
  "stop "*) rm -f $F/timer ;;
  "is-active net-vpn-watch.timer") [ -e $F/timer ] && { echo active; exit 0; }; echo inactive; exit 3 ;;
  "is-active "*) echo inactive; exit 3 ;;
esac
exit 0
EOF
put("$S/bin/journalctl", <<'EOF', 0755);
#!/bin/sh
[ "$(cat $FAKE/state/last_fail 2>/dev/null)" = auth ] && echo "AUTH: Received control message: AUTH_FAILED"
exit 0
EOF
put("$S/bin/ss", "#!/bin/sh\nexit 0\n", 0755);
# The tunnel's gateway answers unless $FAKE/state/stall exists.
put("$S/bin/ping", "#!/bin/sh\necho \"ping \$*\" >> \$FAKE/state/log\n[ ! -e \$FAKE/state/stall ]\n", 0755);
put("$S/bin/curl", "#!/bin/sh\ngrep -q enp0s3 \$FAKE/state/route && echo 24.6.37.247 || echo 185.91.123.40\n", 0755);
put("$S/etc/london.conf", "provider=namecheap\nlocation=UK-London\nproto=udp\nbackend=nm\n"
                        . "secret=vpn-namecheap\nkill_switch=1\ndirect=203.0.113.0/24\n");
put($KF, "[connection]\nid=net-vpn-london\ntype=vpn\nautoconnect=false\n\n[vpn]\n"
       . "remote=192.0.2.10:1194, 192.0.2.11:1194\nusername=u1\npassword-flags=0\n"
       . "service-type=org.freedesktop.NetworkManager.openvpn\n\n[vpn-secrets]\npassword=p1\n", 0600);
put("$S/secrets/netrc", "machine vpn-london login u1 password p1\n", 0600);

sub reset_state {
    my (%st) = @_;
    unlink glob("$S/state/*"), glob("$S/run/*");
    put("$S/state/route", $st{up} ? "$tundev\n" : "enp0s3\n");
    put("$S/state/active", '') if $st{up};
}
sub nv {
    my @args = @_;
    local $ENV{PATH} = "$S/bin:/usr/bin:/bin";
    # NET_VPN_PROBE: the TCP fallback probe goes nowhere (a closed local port).
    local @ENV{qw(FAKE NET_VPN_ETC NET_VPN_RUN NET_MGR_SECRETS_DIR HOME TMPDIR NET_VPN_PROBE)}
        = ($S, "$S/etc", "$S/run", "$S/secrets", "$S/home", $S, '127.0.0.1:1');
    my $cmd = join ' ', 'unshare -r', 'perl', $NETVPN, map { quotemeta } @args;
    my $out = `$cmd 2>&1`;
    return wantarray ? ($out, $? >> 8) : $out;
}
sub mode { my $t = get("$S/run/mode") // return {}; return { map { /\A([a-z_0-9]+)=(.*)\z/ ? ($1, $2) : () } split /\n/, $t } }
sub set_mode { my (%kv) = @_; my $m = mode(); @$m{ keys %kv } = values %kv;
               put("$S/run/mode", join('', map { "$_=$m->{$_}\n" } sort keys %$m)) }
sub calls { my ($re) = @_; scalar grep { /$re/ } split /\n/, get("$S/state/log") // '' }

# ---- start
reset_state();
my ($out, $rc) = nv('start', 'london', '--no-ip');
is($rc, 0, 'start: exit 0');
like($out, qr/traffic leaves via \Q$tundev\E.*\n  kill switch on: .*\n  watchdog on/,
     'start: the first start puts the kill switch up once the tunnel is (servers via its DNS), then the watchdog');
is(get("$S/run/london.servers"), "192.0.2.10 1194 udp\n192.0.2.11 1194 udp\n", 'start: the servers are kept for next time');
is(mode()->{name}, 'london', 'start: mode names the config');
like(get("$S/state/timer") // '', qr/--unit=net-vpn-watch .*--on-active=20s --on-unit-active=20s .*net-vpn watch$/m,
     'start: the transient timer runs this net-vpn watch every 20 s');
like(get("$S/state/nft.table") // '', qr/elements = \{ 192\.0\.2\.10 \. 1194, 192\.0\.2\.11 \. 1194 \}/,
     'start: the config\'s servers are let through');
like(get("$S/state/nft.table") // '', qr/203\.0\.113\.0\/24/, 'start: the --direct range is open');
like(get($KF), qr/^persistent=true$/m, 'start: an older profile is made persistent before it comes up');

# ---- watch
is(nv('watch'), '', 'watch while healthy: silent');
unlink "$S/state/active"; put("$S/state/route", "enp0s3\n");
$out = nv('watch');
like($out, qr/the tunnel is down\n.*bringing it back up\n.*up again/s, 'watch: a dropped tunnel is brought back');
is(mode()->{restarts}, 1, '...and counted');
is(calls(qr/^nft -f/), 3, '...the kill switch redone before it (pins) and after it (servers)');

put("$S/state/route", "enp0s3\n"); put("$S/state/activating", '');   # active, no tunnel: NM reconnecting
like(nv('watch'), qr/down \(NetworkManager is reconnecting\)/, 'watch: NM reconnecting is noticed');
is(nv('watch'), '', '...and left alone within the grace');
set_mode(down_since => time - 100);
like(nv('watch'), qr/down for 1\d\d s; restarting it.*up again/s, '...bounced after 90 s');
is(calls(qr/connection down id/), 1, '...with a down first');
unlink "$S/state/activating";

# NM says connected, but nothing is routed through the tunnel (openvpn
# reopened it by itself after a wake, and NM did not route it): 40 s.
put("$S/state/route", "enp0s3\n");
like(nv('watch'), qr/says it is up, but nothing is routed/, 'watch: connected but unrouted is noticed');
set_mode(down_since => time - 45);
like(nv('watch'), qr/restarting it.*up again/s, '...restarted after 40 s');

# The first round after a wake from sleep restarts a broken tunnel at once.
set_mode(slept => -100);
put("$S/state/route", "enp0s3\n");
like(nv('watch'), qr/woke from sleep\n.*down for 0 s, after a wake from sleep; restarting it.*up again/s,
     'watch: just after a wake, a broken tunnel is restarted at once');
set_mode(woke => time - 1000);                       # long ago: the usual graces again

# A server that stops answering: route still through the tunnel, no packets.
put("$S/state/stall", '');
like(nv('watch'), qr/passes no traffic/, 'watch: a tunnel that passes nothing is noticed');
is(nv('watch'), '', '...and given the grace');
set_mode(down_since => time - 45);
my $downs = calls(qr/connection down id/);
like(nv('watch'), qr/restarting it.*up again/s, '...then restarted');
is(calls(qr/connection down id/), $downs + 1, '...down first');
unlink "$S/state/stall";
is(nv('watch'), '', '...and healthy once packets pass');

unlink "$S/state/active"; put("$S/state/route", "enp0s3\n"); put("$S/state/up_result", "net\n");
like(nv('watch'), qr/try 1 failed \(.*\); next in 20 s/, 'watch: a failed try backs off 20 s');
is(nv('watch'), '', '...and waits');
set_mode(next_try => time - 1);
like(nv('watch'), qr/try 2 failed .*next in 40 s/, '...then 40 s');
put("$S/state/up_result", "auth\n"); set_mode(next_try => time - 1);
like(nv('watch'), qr/refused the login 'u1' .*not trying again/, 'watch: a refused login ends the tries');
is(mode()->{gave_up}, 1, '...recorded');
my $ups = calls(qr/connection up/);
is(nv('watch'), '', '...silent after that');
is(calls(qr/connection up/), $ups, '...and no more logins');

$out = nv('status', '--no-ip');
like($out, qr/VPN mode: ON \(london\) — tunnel DOWN: the VPN server refused the login/, 'status: says it gave up');
like($out, qr/^kill switch: on/m, 'status: kill switch still on (nothing leaks while it is down)');

# ---- stop
($out, $rc) = nv('stop');
like($out, qr/london was down; the watchdog no longer brings it back\n  kill switch off/, 'stop while down: ends VPN mode');
ok(!-e "$S/run/mode" && !-e "$S/state/timer" && !-e "$S/state/nft.table", '...no mode, timer or table left');
like(nv('stop'), qr/VPN mode is not on/, 'stop again: nothing on');

# ---- a start the server refuses leaves nothing behind
reset_state(); put("$S/state/up_result", "auth\n");
($out, $rc) = nv('start', 'london', '--no-ip');
is($rc, 1, 'refused start: exit 1');
ok(!-e "$S/run/mode" && !-e "$S/state/timer" && !-e "$S/state/nft.table", '...no mode, timer or table');

# ---- with saved servers, a later start puts the kill switch up before the tunnel
reset_state(); put("$S/run/london.servers", "192.0.2.10 1194 udp\n");
put("$S/bin/nmcli.real", get("$S/bin/nmcli"), 0755);
put("$S/bin/nmcli", "#!/bin/sh\ncase \"\$*\" in *'connection up'*) [ -e \$FAKE/state/nft.table ] && echo table-before-up >> \$FAKE/state/order;; esac\nexec \$FAKE/bin/nmcli.real \"\$@\"\n", 0755);
($out, $rc) = nv('start', 'london', '--no-ip');
is(get("$S/state/order"), "table-before-up\n", 'saved servers: the table is up before the tunnel is asked for');
rename "$S/bin/nmcli.real", "$S/bin/nmcli";
nv('stop');

# ---- a config already up (an older net-vpn, the desktop menu) is taken over as it is
reset_state(up => 1);
$out = nv('start', 'london');
like($out, qr/already up .*\n  kill switch on\n  watchdog on/, 'already up: kill switch and watchdog added');
is(calls(qr/connection (up|down)/), 0, '...without touching the connection');
like(nv('stop', 'paris'), qr/no config 'paris'/, 'stop of an unknown config');
like(nv('stop'), qr/london stopped\n  kill switch off/, 'stop');

done_testing;
