#!/usr/bin/perl
# NetMgr::Wol pure parts: ethtool parsing, the Wake-on mode net-suspend sets,
# wake paths and ACPI, logind inhibitors, MythTV status and schedule,
# durations/clock times, RTC alarm arithmetic, what-woke-us from
# /sys/class/wakeup snapshots (fixtures taken from mediapc), and the decision
# whether to sleep at all. The system side (ethtool -s, sysfs writes,
# systemctl suspend) needs root and hardware; the CLI's argument guard is
# exercised at the end.
use strict;
use warnings;
use Test::More;
use POSIX qw(tzset);
use JSON::PP ();
use FindBin;
use NetMgr::Wol;

# ---- ethtool
my $eth = <<'EOT';
Settings for enp4s0:
	Supported ports: [ TP	 MII ]
	Speed: 1000Mb/s
	Duplex: Full
	Supports Wake-on: pumbg
	Wake-on: d
	Link detected: yes
EOT
is_deeply(NetMgr::Wol::parse_ethtool($eth),
          { supports => 'pumbg', wol => 'd', link => 1, speed => '1000Mb/s' }, 'parse ethtool');
is_deeply(NetMgr::Wol::parse_ethtool("Settings for x:\n\tLink detected: no\n"), { link => 0 },
          'no Wake-on lines (driver without WOL, or not root)');

is(NetMgr::Wol::wol_target('pumbg', 'd'), 'g', 'disabled -> g');
is(NetMgr::Wol::wol_target('pg', ''), 'g', 'nothing -> g');
is(NetMgr::Wol::wol_target('pumbg', 'g'), 'g', 'already g');
is(NetMgr::Wol::wol_target('pumbg', 'pg'), 'pg', 'existing choice kept, g already there');
is(NetMgr::Wol::wol_target('pumbg', 'p'), 'pg', 'g added to existing choice');
is(NetMgr::Wol::wol_target('pumbg', 'gb'), 'bg', "written back in ethtool's order");
is(NetMgr::Wol::wol_target('pg', 'pumbg'), 'pg', 'unsupported letters dropped');
is(NetMgr::Wol::wol_target('pumb', 'd'), undef, 'no magic-packet support');
is(NetMgr::Wol::wol_target('', 'd'), undef, 'no support at all');
is(NetMgr::Wol::wol_target(undef, undef), undef, 'nothing known');
is_deeply([ NetMgr::Wol::wol_extras('bg') ], ['broadcast'], 'kept letters spelled out');
is_deeply([ NetMgr::Wol::wol_extras('g') ], [], 'g alone: nothing extra');

# ---- wake paths, USB, ACPI
my $USBNIC = '/sys/devices/pci0000:00/0000:00:10.0/usb6/6-1/6-1:1.0';
my $PCINIC = '/sys/devices/pci0000:00/0000:00:15.2/0000:04:00.0';
is_deeply([ NetMgr::Wol::wake_chain($USBNIC) ],
          [ $USBNIC,
            '/sys/devices/pci0000:00/0000:00:10.0/usb6/6-1',
            '/sys/devices/pci0000:00/0000:00:10.0/usb6',
            '/sys/devices/pci0000:00/0000:00:10.0',
            '/sys/devices/pci0000:00' ], 'USB NIC wake chain');
is_deeply([ NetMgr::Wol::wake_chain("$PCINIC/") ],
          [ $PCINIC, '/sys/devices/pci0000:00/0000:00:15.2', '/sys/devices/pci0000:00' ],
          'PCI NIC wake chain, trailing slash');
is_deeply([ NetMgr::Wol::wake_chain('/etc/passwd') ], [], 'outside /sys/devices');
ok(NetMgr::Wol::is_usb_dev($USBNIC), 'USB NIC is USB');
ok(!NetMgr::Wol::is_usb_dev($PCINIC), 'PCI NIC is not');

my $acpi = NetMgr::Wol::parse_acpi_wakeup(<<'EOT');
Device	S-state	  Status   Sysfs node
PB22	  S4	*disabled
RLAN	  S4	*enabled   pci:0000:04:00.0
XHC0	  S4	*enabled   pci:0000:00:10.0
SBAZ	  S4	*disabled  pci:0000:00:14.2
EOT
is_deeply($acpi->{'pci:0000:04:00.0'}, { name => 'RLAN', sstate => 'S4', state => 'enabled' }, 'acpi entry');
is($acpi->{'pci:0000:00:14.2'}{state}, 'disabled', 'disabled entry');
is(scalar keys %$acpi, 3, 'entries without a sysfs node skipped');
is(NetMgr::Wol::acpi_entry_for($acpi, $PCINIC)->{name}, 'RLAN', 'PCI NIC: its own entry');
is(NetMgr::Wol::acpi_entry_for($acpi, $USBNIC)->{name}, 'XHC0', 'USB NIC: its controller');
is(NetMgr::Wol::acpi_entry_for($acpi, '/sys/devices/platform/x'), undef, 'no entry');

# ---- logind inhibitors (busctl --json=short ... ListInhibitors on mediapc)
my $inh = { type => 'a(ssssuu)', data => [ [
    [ 'sleep', 'NetworkManager', 'NetworkManager needs to turn off networks', 'delay', 0, 972 ],
    [ 'shutdown:sleep', 'MythTV', '', 'delay', 114, 1195 ],
    [ 'handle-power-key:handle-suspend-key:handle-lid-switch', 'pvr', 'Mate power manager handles these events', 'block', 1000, 2133 ],
    [ 'sleep', 'pvr', 'Lock screen before sleep', 'delay', 1000, 2906 ],
    [ 'shutdown', 'Some Updater', 'installing', 'block', 0, 77 ],
    [ 'idle:sleep', 'player', 'playing a movie', 'block', 1000, 88 ],
] ] };
my @inh = NetMgr::Wol::parse_inhibitors($inh);
is(scalar @inh, 6, 'inhibitors parsed');
is($inh[4]{who}, 'Some Updater', 'WHO with a space survives');
is_deeply([ map { $_->{who} } NetMgr::Wol::blocking_inhibitors('sleep', @inh) ], ['player'],
          "sleep: only block-mode entries whose WHAT includes sleep (not 'handle-suspend-key', not 'sleep' in WHY)");
is_deeply([ map { $_->{who} } NetMgr::Wol::blocking_inhibitors('shutdown', @inh) ], ['Some Updater'],
          'poweroff checks shutdown inhibitors');
is_deeply([ NetMgr::Wol::parse_inhibitors({}) ], [], 'nothing');

# ---- MythTV: mythshutdown --status 1
is_deeply([ NetMgr::Wol::myth_status_reasons(0, 0, '') ], [ [], [] ], 'MythTV idle');
is_deeply([ NetMgr::Wol::myth_status_reasons(8, 0, '') ], [ ['recording'], [] ], 'recording');
is_deeply([ NetMgr::Wol::myth_status_reasons(64, 0, '') ], [ [], ['inside a daily wake period'] ],
          'daily wake period is a note');
is_deeply([ NetMgr::Wol::myth_status_reasons(1 | 32, 0, '') ],
          [ [ 'transcoding', 'jobs queued or pending' ], [] ], 'several bits');
is_deeply([ NetMgr::Wol::myth_status_reasons(128 | 8, 0, "Recording in progress\nAbout to start daily wakeup period\n") ],
          [ ['recording'], ['a daily wake period starts within 15 minutes'] ], '128 with its message is a bit');
is_deeply([ NetMgr::Wol::myth_status_reasons(255, 0, '') ], [ ['mythtv-setup is running'], [] ], '255 is setup');
my ($b, $n) = NetMgr::Wol::myth_status_reasons(130, 0, "2026-12-23 C  Could not initialize MythContext. Exiting.\n");
like($b->[0], qr/\Amythshutdown --status failed \(exit 130\): .*Could not initialize MythContext/, 'no context: a failure');
is_deeply($n, [], '... not decoded into bits');
($b) = NetMgr::Wol::myth_status_reasons(128, 0, "Error: database is down\n");
like($b->[0], qr/failed \(exit 128\): Error: database is down/, 'Error: line is a failure');
($b) = NetMgr::Wol::myth_status_reasons(132, 0, "something odd\n");
like($b->[0], qr/failed \(exit 132\): something odd/, '128+ without the daily-period message is a failure');
($b) = NetMgr::Wol::myth_status_reasons(0, 11, '');
like($b->[0], qr/died on signal 11/, 'a crash is not idle');

# ---- MythTV: schedule
is(NetMgr::Wol::iso_utc_epoch('2026-12-27T08:05:00Z'), 1798358700, 'ISO UTC');
is(NetMgr::Wol::iso_utc_epoch('2026-12-27T08:05:00.000Z'), 1798358700, 'fractional seconds');
is(NetMgr::Wol::iso_utc_epoch('garbage'), undef, 'bad time');

my $now = 1798021464;      # 2026-12-23T10:24:24Z
my $progs = [
    { StartTime => '2026-12-27T08:05:00Z', EndTime => '2026-12-27T09:05:00Z', Title => 'Blue Bloods',
      SubTitle => 'By Hook or by Crook',
      Recording => { Status => -1, StartTs => '2026-12-27T08:05:00Z', EndTs => '2026-12-27T09:05:00Z' } },
    { StartTime => '2026-12-23T10:00:00Z', EndTime => '2026-12-23T11:00:00Z', Title => 'News',
      Recording => { Status => -2, StartTs => '2026-12-23T10:00:00Z', EndTs => '2026-12-23T11:00:00Z' } },
    { StartTime => '2026-12-23T10:15:00Z', EndTime => '2026-12-23T11:15:00Z', Title => 'Clash',
      Recording => { Status => 7, StartTs => '2026-12-23T10:15:00Z', EndTs => '2026-12-23T11:15:00Z' } },
    { StartTime => '2026-12-23T09:30:00Z', EndTime => '2026-12-23T10:45:00Z', Title => 'Broken',
      Recording => { Status => -9, StartTs => '2026-12-23T09:30:00Z', EndTs => '2026-12-23T10:45:00Z' } },
    { StartTime => '2026-12-24T02:00:00Z', EndTime => '2026-12-24T03:00:00Z', Title => 'Later Show',
      Recording => { Status => -1, StartTs => '2026-12-24T01:45:00Z', EndTs => '2026-12-24T03:00:00Z' } },
    { StartTime => '2026-12-23T20:00:00Z', EndTime => '2026-12-23T21:00:00Z', Title => 'Conflicted',
      Recording => { Status => 7, StartTs => '2026-12-23T20:00:00Z', EndTs => '2026-12-23T21:00:00Z' } },
    { StartTime => 'bogus', Title => 'Bad' },
];
my ($rec, $next) = NetMgr::Wol::myth_upcoming($progs, $now);
is_deeply([ map { $_->{title} } @$rec ], ['News'], 'recording now: only Recording/Tuning, not Conflict or Failed');
is($next->{title}, 'Later Show', 'next: earliest WillRecord, a conflict does not count');
is($next->{start}, 1798076700, 'next uses Recording.StartTs (start early), not StartTime');
my ($r2, $n2) = NetMgr::Wol::myth_upcoming([], $now);
is_deeply([ $r2, $n2 ], [ [], undef ], 'empty schedule');
my (undef, $n3) = NetMgr::Wol::myth_upcoming([
    { StartTime => '2026-12-27T08:05:00Z', EndTime => '2026-12-27T09:05:00Z', Title => 'A', SubTitle => '' } ], $now);
is($n3->{title}, 'A', 'no Recording block: StartTime, assumed to record; empty subtitle not joined');

is(NetMgr::Wol::myth_programs({ ProgramList => { Programs => [1] } }, undef)->[0], 1, 'programs from GetUpcomingList');
is(NetMgr::Wol::myth_programs(undef, { BackendStatus => { Scheduled => { Programs => [2] } } })->[0], 2,
   '... else from GetBackendStatus Scheduled');
is(NetMgr::Wol::myth_programs(undef, {}), undef, 'neither');

my ($busy, $encn) = NetMgr::Wol::myth_encoders({ BackendStatus => { Encoders => [
    { Id => 1, State => 0, Connected => JSON::PP::true() }, { Id => 2, State => 7, Connected => 1 },
    { Id => 3, State => 1 }, { Id => 4, State => -1, Connected => 0 } ] } });
is_deeply($busy, [ 'encoder 2 is recording', 'encoder 3 is watching LiveTV' ], 'busy encoders, named');
is_deeply($encn, ['encoder 4 is disconnected'], 'a disconnected encoder is a note, not busy');
is_deeply([ NetMgr::Wol::myth_encoders(undef) ], [ [], [] ], 'no status');

# ---- durations and clock times
is(NetMgr::Wol::parse_duration('90m'), 5400, '90m');
is(NetMgr::Wol::parse_duration('2h'), 7200, '2h');
is(NetMgr::Wol::parse_duration('1h30m'), 5400, '1h30m');
is(NetMgr::Wol::parse_duration('45s'), 45, '45s');
is(NetMgr::Wol::parse_duration('1d'), 86400, '1d');
is(NetMgr::Wol::parse_duration('30'), 1800, 'bare number is minutes');
is(NetMgr::Wol::parse_duration('1H 5M'), 3900, 'case and spaces');
is(NetMgr::Wol::parse_duration('soon'), undef, 'junk');
is(NetMgr::Wol::parse_duration('5x'), undef, 'bad unit');
is(NetMgr::Wol::parse_duration('0m'), undef, 'zero');
is(NetMgr::Wol::parse_duration('0'), undef, 'bare zero');

{
    local $ENV{TZ} = 'America/Los_Angeles';
    tzset();
    my $t0 = 1798021464;   # Wed 2026-12-23 02:24:24 PST
    is(NetMgr::Wol::parse_clock('07:00', $t0), 1798038000, 'HH:MM later today');
    is(NetMgr::Wol::parse_clock('01:00', $t0), 1798102800, 'HH:MM already past -> tomorrow');
    is(NetMgr::Wol::parse_clock('2026-12-24 07:00', $t0), 1798124400, 'date and time');
    is(NetMgr::Wol::parse_clock('25:00', $t0), undef, 'bad hour');
    is(NetMgr::Wol::parse_clock('7am', $t0), undef, 'not a clock time');
    is(NetMgr::Wol::parse_clock('2026-02-30 07:00', $t0), undef, 'Feb 30 does not exist');
    is(NetMgr::Wol::parse_clock('2026-13-01 07:00', $t0), undef, 'month 13');
    is(NetMgr::Wol::parse_clock('2027-03-14 02:30', $t0), undef, 'inside the spring-forward gap');
    my $before_gap = 1804989600;   # Sat 2027-03-13 18:00 PST
    is(NetMgr::Wol::parse_clock('02:30', $before_gap), 1805103000, 'HH:MM landing in a DST gap skips to the next day it exists');
}
tzset();

is(NetMgr::Wol::rtc_alarm_value(1000, 500, 500), 1000, 'RTC on UTC');
is(NetMgr::Wol::rtc_alarm_value(1000, 500 - 8 * 3600, 500), 1000 - 8 * 3600, 'RTC on local time (PST)');
is(NetMgr::Wol::rtc_alarm_time(1000 - 8 * 3600, 500 - 8 * 3600, 500), 1000, 'and back');
is_deeply(NetMgr::Wol::earliest([ undef, 'x' ], [ 50, 'b' ], [ 20, 'a' ]), [ 20, 'a' ], 'earliest alarm');
is(NetMgr::Wol::earliest(), undef, 'no alarms');
{
    my ($x, $y);
    is(NetMgr::Wol::earliest($x, $y), undef, 'undef candidates');
    ok(!defined $x && !defined $y, '... are not autovivified into [] (which would read as an alarm)');
}
is_deeply([ NetMgr::Wol::alarm_attempts(1000 + 3600, 1000) ], [4600], 'alarm within range: just the target');
is_deeply([ NetMgr::Wol::alarm_attempts(1000 + 40 * 86400, 1000) ],
          [ 1000 + 40 * 86400, 1000 + 28 * 86400, 1000 + 86400 - 600 ], 'far alarm: clamped fallbacks');
is_deeply([ NetMgr::Wol::alarm_attempts(1000 + 3 * 86400, 1000) ], [ 1000 + 3 * 86400, 1000 + 86400 - 600 ],
          'a few days out: one-day fallback');

# ---- what woke us (fixtures from mediapc's /sys/class/wakeup)
my $snap = join '',
    "device:24\t1\t0\t/sys/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0A03:00/device:23/device:24\t$PCINIC\n",
    "device:23\t0\t0\t/sys/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0A03:00/device:23\t/sys/devices/pci0000:00/0000:00:15.2\n",
    "0000:04:00.0\t1\t0\t$PCINIC\t\n",
    "0000:00:15.2\t0\t0\t/sys/devices/pci0000:00/0000:00:15.2\t\n",
    "0000:00:10.0\t0\t0\t/sys/devices/pci0000:00/0000:00:10.0\t\n",
    "6-1\t0\t0\t/sys/devices/pci0000:00/0000:00:10.0/usb6/6-1\t\n",
    "3-2\t0\t0\t/sys/devices/pci0000:00/0000:00:10.0/usb3/3-2\t\n",
    "00:04\t0\t0\t/sys/devices/pnp0/00:04\t\n",
    "alarmtimer.0.auto\t0\t0\t/sys/devices/pnp0/00:04/rtc/rtc0/alarmtimer.0.auto\t\n",
    "LNXPWRBN:00\t2\t0\t/sys/devices/LNXSYSTM:00/LNXPWRBN:00\t\n";
my $pre = NetMgr::Wol::parse_wakeup_snapshot($snap);
is($pre->{'device:24'}{physical}, $PCINIC, 'snapshot keeps the physical node');
is_deeply(NetMgr::Wol::parse_wakeup_snapshot(NetMgr::Wol::format_wakeup_snapshot($pre)), $pre, 'round trip');
is_deeply(NetMgr::Wol::parse_wakeup_snapshot("a\t1\t2\t/sys/devices/x\n")->{a},
          { event => 1, wakeup => 2, device => '/sys/devices/x', physical => '' }, 'old 4-column lines still read');

my %ifs = (enp4s0 => $PCINIC, enx3c8cf8ea88e1 => $USBNIC);
my $RTCDEV = '/sys/devices/pnp0/00:04';
sub fire { my %p = map { $_ => { %{ $pre->{$_} } } } keys %$pre; $p{$_}{event}++ for @_; \%p }
sub why  { [ NetMgr::Wol::explain_wake([ NetMgr::Wol::woke_sources($pre, fire(@{ $_[0] })) ], \%ifs, $RTCDEV, $_[1]) ] }

is_deeply([ NetMgr::Wol::woke_sources($pre, fire()) ], [], 'nothing fired');
is_deeply(why(['0000:04:00.0']), ['Wake-on-LAN packet on enp4s0'], 'PCI NIC');
is_deeply(why([ 'device:24', '0000:04:00.0', 'device:23', '0000:00:15.2' ]), [
    'Wake-on-LAN packet on enp4s0', '+2 other wakeup sources at the same time' ],
    'NIC via its ACPI companion, deduplicated; the bridge is not credited to it');
is_deeply(why(['6-1']), ['Wake-on-LAN packet on enx3c8cf8ea88e1'], 'USB device directly above the NIC interface');
is_deeply(why(['0000:00:10.0']), ['1 other wakeup source (0000:00:10.0)'], 'the USB controller alone is not the NIC');
is_deeply(why([ '0000:00:10.0', '3-2' ]), ['2 other wakeup sources (0000:00:10.0, 3-2)'],
          'a USB keyboard on the same controller is not the NIC');
my %usb = ('/sys/devices/pci0000:00/0000:00:10.0/usb3/3-2' => 'Logitech G413 Silver Mechanical Gaming Keyboard (USB 3-2)');
is_deeply([ NetMgr::Wol::explain_wake([ NetMgr::Wol::woke_sources($pre, fire('0000:00:10.0', '3-2')) ],
                                      \%ifs, $RTCDEV, 0, \%usb) ],
          [ 'Logitech G413 Silver Mechanical Gaming Keyboard (USB 3-2)', '+1 other wakeup source at the same time' ],
          'a named USB keyboard is the cause; its controller is counted');
is_deeply([ NetMgr::Wol::explain_wake([ NetMgr::Wol::woke_sources($pre, fire('6-1')) ],
                                      \%ifs, $RTCDEV, 0, { '/sys/devices/pci0000:00/0000:00:10.0/usb6/6-1' => 'AX88179 (USB 6-1)' }) ],
          ['Wake-on-LAN packet on enx3c8cf8ea88e1'], 'the USB NIC is still a Wake-on-LAN wake, not a USB device');
is(NetMgr::Wol::usb_label('4-1', { manufacturer => 'Logitech', product => 'G413 Silver Mechanical Gaming Keyboard',
                                   idVendor => '046d', idProduct => 'c33a', bDeviceClass => '00' }),
   'Logitech G413 Silver Mechanical Gaming Keyboard (USB 4-1)', 'usb_label: manufacturer + product');
is(NetMgr::Wol::usb_label('5-1', { manufacturer => 'Logitech', product => 'Logitech USB Receiver', idVendor => '046d' }),
   'Logitech USB Receiver (USB 5-1)', 'usb_label: product already names the maker');
is(NetMgr::Wol::usb_label('7-2', { idVendor => '15c2', idProduct => '0038' }),
   '15c2:0038 (USB 7-2)', 'usb_label: no strings, vendor:product id');
is(NetMgr::Wol::usb_label('7-2', { product => 'USB2.0 Hub', idVendor => '05e3', bDeviceClass => '09' }), undef,
   'usb_label: hubs are not causes');
is(NetMgr::Wol::usb_label('0-1', {}), undef, 'usb_label: no idVendor, no USB device');
is(NetMgr::Wol::usb_label('3-2', { manufacturer => "Ac\x1b[31mme", product => "Key\nslept_at=1\r", idVendor => '1234' }),
   'Ac [31mme Key slept_at=1 (USB 3-2)', 'usb_label: control characters in device strings are blanked');
is(NetMgr::Wol::usb_label('3-2', { product => "\n\t", idVendor => '1234', idProduct => '5678' }),
   '1234:5678 (USB 3-2)', 'usb_label: an all-control product falls back to the ids');
my %usbpath = (
    '/sys/devices/pci0000:00/0000:00:12.0/usb4/4-1'              => '4-1',
    '/sys/devices/pci0000:00/0000:00:13.2/usb7/7-2/7-2.3'        => '7-2.3',
    '/sys/devices/pci0000:00/0000:00:12.0/usb4'                  => undef,
    '/sys/devices/pci0000:00/0000:00:12.0/usb4/4-1/4-1:1.0'      => undef,
    '/sys/devices/pci0000:00/0000:00:0d.2/domain0/0-0'           => undef,
    '/sys/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1'       => undef,
    '/sys/devices/pci0000:00/0000:00:12.0/usb3/3-1/3-1:1.0/i2c-5/5-0038' => undef,
);
is(NetMgr::Wol::usb_dev_name($_), $usbpath{$_}, 'usb_dev_name ' . ($_ =~ s{.*/}{}r)) for sort keys %usbpath;
is_deeply(why(['00:04']), ['RTC alarm'], "the RTC's own device");
is_deeply(why([ '00:04', 'alarmtimer.0.auto' ], 1), ['RTC alarm'], 'RTC, deduplicated with rtc_fired');
is_deeply(why(['LNXPWRBN:00']), ['power button'], 'power button');
is_deeply(why([]), [], 'unknown');
my %post = %{ fire() };
$post{'new-src'} = { event => 1, wakeup => 1, device => '', physical => '' };
is_deeply([ map { $_->[0] } NetMgr::Wol::woke_sources($pre, \%post) ], ['new-src'],
          'a source that appeared during sleep counts');

# ---- the decision
my %base = (mode => 'suspend', can => 'yes', wakeable => 1, myth => [], blockers => [], alarm_errors => []);
is_deeply([ NetMgr::Wol::sleep_refusals(%base) ], [ [], [] ], 'all clear');
my ($h, $s) = NetMgr::Wol::sleep_refusals(%base, wakeable => 0);
like($h->[0], qr/nothing could wake/, 'not wakeable: hard, --force cannot pass it');
($h) = NetMgr::Wol::sleep_refusals(%base, wakeable => 0, allow_no_wake => 1);
is_deeply($h, [], '--allow-no-wake');
($h, $s) = NetMgr::Wol::sleep_refusals(%base, mode => 'hibernate', can => 'na');
like($h->[0], qr/cannot hibernate \(logind: na\)/, 'logind na: hard');
($h, $s) = NetMgr::Wol::sleep_refusals(%base, can => 'no');
is_deeply([ scalar @$h, scalar @$s ], [ 0, 1 ], 'logind no: soft');
($h, $s) = NetMgr::Wol::sleep_refusals(%base, can => 'challenge');
is_deeply([ $h, $s ], [ [], [] ], 'logind challenge: fine as root');
($h, $s) = NetMgr::Wol::sleep_refusals(%base, can => undef);
is_deeply([ $h, $s ], [ [], [] ], 'logind unknown: not a refusal');
($h, $s) = NetMgr::Wol::sleep_refusals(%base, myth => ['MythTV: recording now: News'],
    blockers => ['player (playing a movie)'], alarm_errors => ['no wakealarm']);
is_deeply($h, [], 'MythTV/inhibitors/alarm errors are not hard');
is_deeply($s, [ 'MythTV: recording now: News', 'no wakealarm', 'inhibited by player (playing a movie)' ],
          'soft reasons, returned for --force to report');

# ---- state
my $kv = { mode => 'suspend', ifaces => 'enp4s0=g enx3c8cf8ea88e1=g', alarm => undef,
           'dev.enp4s0' => '/sys/devices/x' };
is_deeply(NetMgr::Wol::parse_kv(NetMgr::Wol::format_kv($kv)),
          { mode => 'suspend', ifaces => 'enp4s0=g enx3c8cf8ea88e1=g', 'dev.enp4s0' => '/sys/devices/x' },
          'state round trip, undef dropped');

# ---- the CLI refuses stray words before anything else (no root needed)
my $cli = "$FindBin::Bin/../bin/net-suspend";
for my $word (qw(check last status)) {
    my $out = `$^X -I$FindBin::Bin/../lib $cli $word 2>&1`;
    is($? >> 8, 2, "'net-suspend $word' is a usage error, not a suspend");
    like($out, qr/unexpected argument '$word'/, '... and says why');
}

done_testing;
