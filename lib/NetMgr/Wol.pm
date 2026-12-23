package NetMgr::Wol;
# Pure parts of net-suspend: ethtool Wake-on parsing, which Wake-on mode to set,
# the sysfs wake path of a NIC, /proc/acpi/wakeup, logind's inhibitor list,
# MythTV's view of whether the machine may sleep and when it must wake, clock
# times and RTC alarm arithmetic, the before/after comparison of
# /sys/class/wakeup that says what woke the machine, and the decision whether
# to sleep at all. No system calls — bin/net-suspend does those — so t/wol.t
# covers all of it.

use strict;
use warnings;
use Exporter 'import';
use POSIX qw(mktime);
use Time::Local qw(timegm);

our @EXPORT_OK = qw(parse_ethtool wol_target);

# ethtool's own letter order, used when writing a mode back.
my $ORDER = 'pumbagsf';

# What each Wake-on letter other than g wakes on — kept modes are announced,
# because b and p in particular wake a machine almost at once on a busy LAN.
our %WOL_LETTER = (p => 'PHY activity', u => 'unicast', m => 'multicast',
                   b => 'broadcast', a => 'ARP', s => 'SecureOn magic', f => 'filters');

# `ethtool IF` -> { supports => 'pumbg', wol => 'g', link => 1|0|undef, speed }
sub parse_ethtool {
    my ($out) = @_;
    my %e;
    $e{supports} = $1 if $out =~ /^\s*Supports Wake-on:\s*(\S+)/m;
    $e{wol}      = $1 if $out =~ /^\s*Wake-on:\s*(\S+)/m;
    $e{link}     = ($1 eq 'yes' ? 1 : 0) if $out =~ /^\s*Link detected:\s*(\w+)/m;
    $e{speed}    = $1 if $out =~ /^\s*Speed:\s*(\S+)/m;
    return \%e;
}

# The Wake-on mode to set: whatever is on now with 'd' dropped and 'g' (magic
# packet) added. On current kernels a driver comes up at 'd', so any other
# letter is someone's deliberate setting (NM, a .link file, ethtool) and is
# kept. undef when the NIC cannot wake on a magic packet at all.
sub wol_target {
    my ($supports, $current) = @_;
    return undef unless defined $supports && $supports =~ /g/;
    my %on = map { $_ => 1 } grep { index($supports, $_) >= 0 && $_ ne 'd' }
             split //, ($current // '');
    $on{g} = 1;
    return join '', grep { $on{$_} } split //, $ORDER;
}

# Letters of a target mode other than g, spelled out: 'b' -> ('broadcast').
sub wol_extras { return map { $WOL_LETTER{$_} // $_ } grep { $_ ne 'g' } split //, $_[0] // '' }

# sysfs directories from a NIC's device up to (not including) /sys/devices:
# every one with a power/wakeup file has to say 'enabled' for the NIC's wake
# signal to get through (the USB device, its hub, the controller; the PCI
# function, its bridge).
sub wake_chain {
    my ($dev) = @_;
    my @chain;
    $dev =~ s{/+\z}{};
    while ($dev =~ m{\A/sys/devices/.+}) {
        push @chain, $dev;
        $dev =~ s{/[^/]+\z}{};
    }
    return @chain;
}

# A NIC behind USB. Its wake depends on USB remote wakeup, which Linux arms on
# suspend and hibernate but not on poweroff (xhci halts, the dongle's driver
# has no shutdown hook), so it cannot wake a powered-off machine.
sub is_usb_dev { return $_[0] =~ m{/usb\d+/} ? 1 : 0 }

# /proc/acpi/wakeup ->
#   { 'pci:0000:04:00.0' => { name => 'RLAN', sstate => 'S4', state => 'enabled' } }
# Informational: the kernel arms ACPI wake from the sysfs power/wakeup flags
# (writing /proc/acpi/wakeup toggles rather than sets), but the S-state column
# is the deepest state ACPI says the device can wake from.
sub parse_acpi_wakeup {
    my ($text) = @_;
    my %m;
    for (split /\n/, $text // '') {
        next unless /\A(\S+)\s+(S\d)\s+\*?(enabled|disabled)\s+(\S+)/;
        $m{$4} = { name => $1, sstate => $2, state => $3 };
    }
    return \%m;
}

# The /proc/acpi/wakeup entry covering a NIC: its own PCI function, else the
# nearest PCI ancestor (a USB NIC's controller).
sub acpi_entry_for {
    my ($acpi, $dev) = @_;
    for my $d (wake_chain($dev)) {
        (my $b = $d) =~ s{\A.*/}{};
        return $acpi->{"pci:$b"} if $acpi->{"pci:$b"};
    }
    return undef;
}

# --------------------------------------------------------------- logind

# `busctl --json=short call ... ListInhibitors` -> ({what, who, why, mode, uid, pid}, ...)
sub parse_inhibitors {
    my ($data) = @_;
    my $rows = eval { $data->{data}[0] } || [];
    return map { { what => $_->[0], who => $_->[1], why => $_->[2], mode => $_->[3],
                   uid => $_->[4], pid => $_->[5] } } grep { ref $_ eq 'ARRAY' } @$rows;
}

# Inhibitors that would make logind refuse WANT ('sleep' or 'shutdown').
sub blocking_inhibitors {
    my ($want, @inh) = @_;
    return grep { ($_->{mode} // '') eq 'block'
                  && grep { $_ eq $want } split /:/, ($_->{what} // '') } @inh;
}

# --------------------------------------------------------------- MythTV

# `mythshutdown --status 1` exit code: a bit set of reasons not to sleep.
# [bit, words, blocks?]. 64 and 128 concern the daily wake periods, which
# net-suspend turns into an RTC alarm instead of a refusal.
our @MYTH_BITS = (
    [   1, 'transcoding',                                  1 ],
    [   2, 'commercial flagging',                          1 ],
    [   4, 'grabbing guide data',                          1 ],
    [   8, 'recording',                                    1 ],
    [  16, 'shutdown locked (mythshutdown --unlock)',      1 ],
    [  32, 'jobs queued or pending',                       1 ],
    [  64, 'inside a daily wake period',                   0 ],
    [ 128, 'a daily wake period starts within 15 minutes', 0 ],
);

# -> (\@blocking, \@notes). RC is the exit code, SIG the signal that killed it
# (0 if none), OUT what it printed. MythTV's own error exits (128 "not OK",
# 130 "no MythContext", ...) overlap the bit values, so a failure is
# recognised by what it printed, and then reported as a failure — never
# decoded as reasons, and never taken for "idle".
sub myth_status_reasons {
    my ($rc, $sig, $out) = @_;
    $out //= '';
    return (["mythshutdown --status died on signal $sig; cannot tell whether MythTV is busy"], [])
        if $sig;
    my ($err) = $out =~ /^\s*((?:Error\b|.*Could not initialize MythContext).*)$/mi;
    if (defined $err || ($rc && $rc & 128 && $rc != 255 && $out !~ /daily wakeup period/i)) {
        $err //= (grep { /\S/ } split /\n/, $out)[-1] // 'no output';
        $err =~ s/^\s+|\s+$//g;
        return (["mythshutdown --status failed (exit $rc): $err"], []);
    }
    return ([], []) unless $rc;
    return (['mythtv-setup is running'], []) if $rc == 255;
    my (@block, @note);
    for my $b (@MYTH_BITS) {
        next unless $rc & $b->[0];
        push @{ $b->[2] ? \@block : \@note }, $b->[1];
    }
    return (\@block, \@note);
}

# "2026-12-27T08:05:00Z" (UTC, as the Services API gives it) -> epoch.
sub iso_utc_epoch {
    my ($s) = @_;
    return undef unless defined $s
        && $s =~ /\A(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?Z?\z/;
    return timegm($6 // 0, $5, $4, $3, $2 - 1, $1);
}

# Recording statuses (libmythbase/recordingstatus.h) that matter here.
our %REC_NOW  = map { $_ => 1 } (-2, -10, -14, -15);   # Recording, Tuning, Failing, Pending
our %REC_NEXT = map { $_ => 1 } (-1, -15);             # WillRecord, Pending

# Decoded /Dvr/GetUpcomingList (or the Scheduled list of
# /Status/GetBackendStatus) -> (\@recording_now, $next): { start, end, title }.
# Times are the recording's own (Recording.StartTs/EndTs, which include the
# rule's start-early/end-late), not the programme's; conflicts, failures and
# anything else that will not record are ignored.
sub myth_upcoming {
    my ($progs, $now) = @_;
    my (@now, $next);
    for my $p (@{ $progs || [] }) {
        my $r = ref $p->{Recording} eq 'HASH' ? $p->{Recording} : {};
        my $s = iso_utc_epoch($r->{StartTs} // $p->{StartTime}) // next;
        my $e = iso_utc_epoch($r->{EndTs} // $p->{EndTime}) // $s;
        my $st = $r->{Status};
        my $title = join ' — ', grep { defined && length } $p->{Title}, $p->{SubTitle};
        my $x = { start => $s, end => $e, title => $title };
        if ($s <= $now && $e > $now) {
            push @now, $x if !defined $st || $REC_NOW{$st};
            next;
        }
        next unless $s > $now && (!defined $st || $REC_NEXT{$st});
        $next = $x if !$next || $s < $next->{start};
    }
    return (\@now, $next);
}

sub myth_programs {
    my ($upcoming, $status) = @_;
    my $p = eval { $upcoming->{ProgramList}{Programs} };
    return $p if ref $p eq 'ARRAY';
    $p = eval { $status->{BackendStatus}{Scheduled}{Programs} };
    return ref $p eq 'ARRAY' ? $p : undef;
}

our %ENC_STATE = (1 => 'watching LiveTV', 2 => 'watching a recording', 3 => 'watching a video',
                  4 => 'watching DVD', 5 => 'watching Blu-ray', 6 => 'watching recording',
                  7 => 'recording', 8 => 'changing state');

# (\@busy, \@notes) for the backend's encoders. A disconnected encoder
# (State -1) is a note, not a reason to stay awake forever.
sub myth_encoders {
    my ($status) = @_;
    my $enc = eval { $status->{BackendStatus}{Encoders} } || [];
    my (@busy, @note);
    for my $e (@$enc) {
        my $s = $e->{State} // 0;
        my $conn = !defined $e->{Connected} || $e->{Connected} && $e->{Connected} ne 'false';
        if (!$conn || $s < 0) { push @note, "encoder $e->{Id} is disconnected"; next }
        push @busy, "encoder $e->{Id} is " . ($ENC_STATE{$s} // "busy (state $s)") if $s > 0;
    }
    return (\@busy, \@note);
}

# --------------------------------------------------------------- time and the RTC

# '90m', '2h', '1h30m', '45s', '1d', or a bare number of minutes -> seconds.
# Zero is not a duration.
sub parse_duration {
    my ($v) = @_;
    return undef unless defined $v;
    $v =~ s/\s+//g;
    return ($v > 0 ? $v * 60 : undef) if $v =~ /\A\d+\z/;
    my %mult = (s => 1, m => 60, h => 3600, d => 86400, w => 604800);
    my $total = 0;
    my $rest = lc $v;
    while ($rest =~ s/\A(\d+)([smhdw])//) { $total += $1 * $mult{$2} }
    return length $rest || !$total ? undef : $total;
}

# Local Y-M-D h:m -> epoch, or undef when that time does not exist (Feb 30,
# the hour skipped at a DST change) — mktime would quietly normalise it.
sub _local {
    my ($y, $mo, $d, $h, $mi) = @_;
    return undef if $mo < 1 || $mo > 12 || $d < 1 || $d > 31 || $h > 23 || $mi > 59;
    my $t = mktime(0, $mi, $h, $d, $mo - 1, $y - 1900, 0, 0, -1);
    return undef unless defined $t;
    my @b = localtime $t;
    return undef unless $b[5] + 1900 == $y && $b[4] + 1 == $mo && $b[3] == $d
                     && $b[2] == $h && $b[1] == $mi;
    return $t;
}

# 'HH:MM' (next occurrence) or 'YYYY-MM-DD HH:MM', local time -> epoch.
sub parse_clock {
    my ($v, $now) = @_;
    return undef unless defined $v;
    return _local($1, $2, $3, $4, $5)
        if $v =~ /\A\s*(\d{4})-(\d\d)-(\d\d)[ T](\d{1,2}):(\d\d)\s*\z/;
    return undef unless $v =~ /\A\s*(\d{1,2}):(\d\d)\s*\z/;
    my ($h, $m) = ($1, $2);
    for my $day (0 .. 2) {          # today, tomorrow, or past a DST gap
        my @t = localtime($now + $day * 86400);
        my $at = _local($t[5] + 1900, $t[4] + 1, $t[3], $h, $m) // next;
        return $at if $at > $now;
    }
    return undef;
}

# The value to write to /sys/class/rtc/rtcN/wakealarm for system time TARGET,
# and back. The kernel reads it in the RTC's own time base, which is local time
# on a machine that dual-boots Windows; RTC_NOW - SYS_NOW is that offset (plus
# any drift), so this is right either way.
sub rtc_alarm_value { my ($target, $rtc_now, $sys_now) = @_; return $target + ($rtc_now - $sys_now) }
sub rtc_alarm_time  { my ($value,  $rtc_now, $sys_now) = @_; return $value - ($rtc_now - $sys_now) }

# Earliest of several [epoch, reason] candidates (undef ones, and undef
# epochs, ignored — and never autovivified into [] in the caller).
sub earliest {
    my @c = sort { $a->[0] <=> $b->[0] } grep { ref $_ eq 'ARRAY' && defined $_->[0] } @_;
    return $c[0];
}

# Times to try for an RTC alarm meant for TARGET, latest first: the target,
# then just inside the one-month and one-day limits RTCs commonly have. Waking
# early is safe for MythTV with idle shutdown off: the box just stays up.
sub alarm_attempts {
    my ($target, $now) = @_;
    my @t = ($target);
    for my $lim (28 * 86400, 86400 - 600) {
        push @t, $now + $lim if $target > $now + $lim;
    }
    return @t;
}

# --------------------------------------------------------------- what woke us

# Lines "name<TAB>event_count<TAB>wakeup_count<TAB>device[<TAB>physical]" ->
# { name => {event, wakeup, device, physical} }. physical is the PCI device an
# ACPI companion (device:24) stands for, when it has one.
sub parse_wakeup_snapshot {
    my ($text) = @_;
    my %s;
    for (split /\n/, $text // '') {
        my ($n, $ev, $wk, $dev, $phys) = split /\t/;
        next unless defined $wk;
        $s{$n} = { event => $ev + 0, wakeup => $wk + 0, device => $dev // '', physical => $phys // '' };
    }
    return \%s;
}

sub format_wakeup_snapshot {
    my ($s) = @_;
    return join '', map {
        "$_\t$s->{$_}{event}\t$s->{$_}{wakeup}\t$s->{$_}{device}\t" . ($s->{$_}{physical} // '') . "\n"
    } sort keys %$s;
}

# The USB device name (3-2, 7-2.3) of sysfs device PATH, or undef when PATH
# is not a USB device: a root hub (usbN), an interface (3-2:1.0), or
# something else named N-M, such as a Thunderbolt router (domain0/0-0) or
# an I2C client behind a USB bridge (.../3-1:1.0/i2c-5/5-0038).
sub usb_dev_name {
    my ($path) = @_;
    return ($path // '') =~ m{/usb(\d+)(?:/\1-[\d.]+)*/(\1-[\d.]+)\z} ? $2 : undef;
}

# How to name USB device NAME in a wake report, from its sysfs attributes
# (manufacturer, product, idVendor, idProduct, bDeviceClass). undef for a
# hub, which signals for whatever is plugged into it, and for a device
# without idVendor, which is no USB device. The strings come from the
# device itself, so control characters are blanked: the label goes into the
# key=value LAST file and the journal.
sub usb_label {
    my ($name, $a) = @_;
    return undef if !defined $a->{idVendor} || ($a->{bDeviceClass} // '') eq '09';
    my ($mf, $pr) = map { (my $s = $_ // '') =~ s/[\x00-\x1f\x7f]+/ /g; $s =~ s/\A\s+|\s+\z//g; $s }
                    @$a{qw(manufacturer product)};
    my $what = !length $pr ? join(':', map { $_ // '?' } @$a{qw(idVendor idProduct)})
             : length $mf && index($pr, $mf) != 0 ? "$mf $pr" : $pr;
    return "$what (USB $name)";
}

# Wakeup sources that fired between PRE and POST: [name, device, physical].
sub woke_sources {
    my ($pre, $post) = @_;
    my @w;
    for my $n (sort keys %$post) {
        my $a = $pre->{$n} // { event => 0, wakeup => 0 };
        my $b = $post->{$n};
        push @w, [ $n, $b->{device}, $b->{physical} // '' ]
            if $b->{event} > $a->{event} || $b->{wakeup} > $a->{wakeup};
    }
    return @w;
}

# Turn fired sources into words, causes first. IFACES maps interface name ->
# its device path; RTC_DEV is the RTC's device (/sys/devices/pnp0/00:04).
# A source is a NIC's only when it is the NIC's own device (directly or as an
# ACPI companion's physical node), or the USB device directly above a USB
# NIC's interface — never a bridge, hub or controller, which a shared wake
# event lights up along with everything else behind it. USB maps a USB
# device's path -> its usb_label(): a keyboard, mouse or remote receiver
# that signalled is named. Sources that are none of these are summed up at
# the end rather than named as causes.
sub explain_wake {
    my ($fired, $ifaces, $rtc_dev, $rtc_fired, $usb) = @_;
    my (@cause, @other, %seen);
    if ($rtc_fired) { push @cause, 'RTC alarm'; $seen{'RTC alarm'} = 1 }
    for my $f (@$fired) {
        my ($n, $dev, $phys) = @$f;
        my $eff = length($phys // '') ? $phys : ($dev // '');
        my $w;
        for my $if (sort keys %$ifaces) {
            my $d = $ifaces->{$if};
            (my $parent = $d) =~ s{/[^/]+\z}{};
            if (length $eff && ($eff eq $d || ($d =~ m{/\d+-[\d.]+:\d+\.\d+\z} && $eff eq $parent))) {
                $w = "Wake-on-LAN packet on $if";
                last;
            }
        }
        $w //= 'RTC alarm' if $n =~ /\Aalarmtimer/
            || (length($rtc_dev // '') && length $eff && ($eff eq $rtc_dev || index($eff, "$rtc_dev/") == 0));
        $w //= 'power button' if $n =~ /\A(?:LNXPWRBN|PNP0C0C)/;
        $w //= 'sleep button' if $n =~ /\APNP0C0E/;
        $w //= 'lid'          if $n =~ /\APNP0C0D/;
        $w //= $usb->{$dev}   if $usb && length($dev // '');
        if (defined $w) { push @cause, $w unless $seen{$w}++ }
        else            { push @other, $n }
    }
    # A shared wake event lights up every controller and bridge behind it, so
    # beside a real cause the rest are only counted (--last lists them all).
    push @cause, @cause
        ? '+' . scalar(@other) . ' other wakeup source' . (@other == 1 ? '' : 's') . ' at the same time'
        : scalar(@other) . ' other wakeup source' . (@other == 1 ? '' : 's') . ' (' . join(', ', @other) . ')'
        if @other;
    return @cause;
}

# --------------------------------------------------------------- the decision

# Whether to sleep. Takes what main() found:
#   wakeable      a linked NIC with Wake-on-LAN armed, or an RTC alarm set
#   allow_no_wake --allow-no-wake: sleeping with nothing to wake it is wanted
#   can           logind's Can<Mode> answer: yes, challenge, no, na (undef: unknown)
#   mode          suspend, hibernate, hybrid, poweroff
#   myth, blockers, alarm_errors   lists of reasons (MythTV, inhibitors, RTC)
# Returns (\@hard, \@soft): hard reasons stop it even with --force (logind
# cannot do it at all; it would strand the machine), soft ones unless --force
# — they are returned either way, so a forced run can say what it overrode.
sub sleep_refusals {
    my (%a) = @_;
    my (@hard, @soft);
    my $can = $a{can} // 'yes';
    push @hard, "this machine cannot $a{mode} (logind: $can)" if $can eq 'na';
    push @soft, "logind says $a{mode} is not allowed now (logind: no)" if $can eq 'no';
    push @hard, 'nothing could wake this machine: no linked NIC with Wake-on-LAN and no RTC alarm'
        . ' (--allow-no-wake to sleep anyway)'
        if !$a{wakeable} && !$a{allow_no_wake};
    push @soft, @{ $a{myth} || [] }, @{ $a{alarm_errors} || [] },
                map { "inhibited by $_" } @{ $a{blockers} || [] };
    return (\@hard, \@soft);
}

# --------------------------------------------------------------- state

sub parse_kv {
    my ($text) = @_;
    my %m;
    for (split /\n/, $text // '') {
        next if /\A\s*(#|\z)/;
        $m{$1} = $2 if /\A([a-z_0-9.]+)=(.*)\z/;
    }
    return \%m;
}

sub format_kv {
    my ($m) = @_;
    return join '', map { "$_=$m->{$_}\n" } grep { defined $m->{$_} } sort keys %$m;
}

1;
