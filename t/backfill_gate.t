#!/usr/bin/perl
# [manager] backfill_reservation_machines: the startup backfill is skipped for
# 0/off/no/false (any case) and runs otherwise. A plain truth test once took
# the documented "=false" for true, so nas3 kept renaming its own machine on
# every restart. Driven with a stand-in database that only counts the scan.
use strict;
use warnings;
use Test::More;
use NetMgr::Manager;

my $scans = 0;
package FakeDbh { sub selectall_arrayref { $scans++; return [] } }
package FakeDb  { sub new { bless {}, $_[0] } sub dbh { bless {}, 'FakeDbh' } }

sub runs_with {
    my (@cfg) = @_;
    $scans = 0;
    my $m = bless { db => FakeDb->new, config => { manager => { @cfg } } }, 'NetMgr::Manager';
    $m->_backfill_reservation_machines;
    return $scans;
}

is(runs_with(), 1, 'unset: on (the default)');
is(runs_with(backfill_reservation_machines => $_), 0, "'$_': off")
    for qw(false FALSE False 0 off no Off NO), ' false ';
is(runs_with(backfill_reservation_machines => $_), 1, "'$_': on")
    for qw(true 1 yes on), '';

done_testing;
