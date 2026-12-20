#!/usr/bin/perl
# AutoDiscover::discover must give each mesh member the address it was seen
# on most recently, not whichever of its old peers rows the DB returns first.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use Test::More;
use NetMgr::DB;
use NetMgr::AutoDiscover;
use NetMgrTest;
my $mycnf = NetMgrTest::db_defaults_or_skip();

my $db = NetMgr::DB->new(defaults_file => $mycnf, section => 'net-mgr',
                         db => $NetMgrTest::DB, schema_dir => "$FindBin::Bin/../sql");
$db->connect;
my $dbh = $db->dbh;
my $PORT = 7599;   # a port no real row uses, so discover sees only ours
my $clean = sub { $dbh->do("DELETE FROM peers WHERE port = ?", undef, $PORT) };
$clean->();

my $ins = $dbh->prepare(
    "INSERT INTO peers (host, port, cluster_member, last_seen) VALUES (?,?,?,?)");
# The stale addresses sort first by host, as they do on nas3.
$ins->execute('10.9.0.184', $PORT, 'gw', '2026-09-27 10:48:04');
$ins->execute('10.9.0.251', $PORT, 'gw', '2026-12-19 23:30:14');
$ins->execute('10.9.0.49',  $PORT, 'gw', '2026-09-18 22:30:19');
$ins->execute('10.9.1.20',  $PORT, 'zm.example', '2026-12-19 23:26:18');
$ins->execute('10.9.0.222', $PORT, 'zm', '2026-10-05 18:26:09');
$ins->execute('10.9.0.5',   $PORT, 'me', '2026-12-19 23:00:00');

my ($names, $ip_for) = NetMgr::AutoDiscover::discover(
    db => $db, spec => {}, self_name => 'me', port => $PORT);

is_deeply([sort @$names], [qw(gw zm)], 'one entry per member, self left out');
is($ip_for->{gw}, "10.9.0.251:$PORT", 'gw dialled at its newest address');
is($ip_for->{zm}, "10.9.1.20:$PORT",  'zm dialled at its newest address (FQDN member folded)');

$clean->();
done_testing;
