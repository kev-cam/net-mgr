#!/usr/bin/perl
# A machine whose network card was replaced: the master corrects its DHCP
# reservation from the inventory the machine publishes, and only when there is
# one possible reading. Run with a writable netmgr DB (skips otherwise).
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use Test::More;
use NetMgr::Config;
use NetMgr::DB;
use NetMgr::Manager;
use NetMgrTest;
my $mycnf = NetMgrTest::db_defaults_or_skip();

my $cfg = NetMgr::Config->load('/no/such');
my $db  = NetMgr::DB->new(defaults_file => $mycnf, section => 'net-mgr',
                          db => $NetMgrTest::DB, schema_dir => "$FindBin::Bin/../sql");
$db->connect; $db->bootstrap_schema;
my $dbh = $db->dbh;

my $CIDR = '198.51.100.0/24';
my $OLD  = '00:11:22:00:00:01';
my $NEW  = '00:11:22:00:00:02';
my $OTH  = '00:11:22:00:00:03';

my (@log, @emit, $regen);
{ no warnings 'redefine';
  *NetMgr::Manager::_log = sub { push @log, $_[1] };
  *NetMgr::Manager::_emit_change = sub { my ($s, %a) = @_;
      push @emit, "$a{op} $a{row}{ip}" if $a{table} eq 'dhcp_reservations' };
  *NetMgr::Manager::_broadcast_regen_dnsmasq = sub { $regen++ }; }
my $mgr;

sub wipe {
    $dbh->do("DELETE FROM dhcp_reservations WHERE subnet_cidr = ?", undef, $CIDR);
    $dbh->do("DELETE FROM dhcp_ranges WHERE subnet_cidr = ?", undef, $CIDR);
    $dbh->do("DELETE FROM interfaces WHERE mac LIKE '00:11:22:00:00:%'");
    $dbh->do("DELETE FROM machines WHERE primary_name LIKE 'zztest%'");
}
sub resv {
    my ($ip, $mac, $name, $age) = @_;
    $db->upsert_dhcp_reservation(ip => $ip, mac => $mac, name => $name,
        subnet_cidr => $CIDR, grp => 'g1', notes => 'n1', updated_by => 'unit');
    $dbh->do("UPDATE dhcp_reservations SET updated_at = NOW() - INTERVAL ? DAY WHERE ip = ?",
             undef, $age // 30, $ip);
}
sub seen {      # card last seen alive $days ago; known as machine $m
    my ($mac, $days, $m) = @_;
    my $mid;
    $mid = $db->upsert_machine(primary_name => $m, online => 1)->{now}{id} if $m;
    $db->upsert_interface(mac => $mac, kind => 'ethernet', live => 1,
                          ($mid ? (machine_id => $mid) : ()));
    $dbh->do("UPDATE interfaces SET last_observed = NOW() - INTERVAL ? DAY WHERE mac = ?",
             undef, $days, $mac);
}
sub fresh {
    wipe(); @log = @emit = (); $regen = 0;
    $mgr = NetMgr::Manager->new(config => NetMgr::Config->load('/no/such'), db => $db, log_fh => undef);
    $mgr->{cluster_runtime} = { role => 'master' };
    $db->upsert_dhcp_range(subnet_cidr => $CIDR, start_ip => '198.51.100.10',
                           end_ip => '198.51.100.99');
    resv('198.51.100.250', $OLD, 'zztest-lx');
    seen($OLD, 60);
    @emit = ();
}
sub card { my ($mac, $addrs, %o) = @_;
    return { name => 'e0', mac => $mac, kind => 'ethernet', online => 1, addrs => $addrs, %o } }
sub report { $mgr->_repair_own_reservations({ host => 'zztest-lx', ifaces => [@_] }) }
sub at { my $r = $db->get_dhcp_reservation("198.51.100.$_[0]"); $r ? $r->{mac} : undef }
sub unchanged {
    my ($why) = @_;
    is(at(250), $OLD, "$why: left alone");
    is(scalar @emit, 0, "$why: nothing sent out");
}

# ---- repairs ----------------------------------------------------------------
fresh(); report(card($NEW, ['198.51.100.117']));
is(at(117), $NEW, 'address outside the pools: reservation moves to it');
is(at(250), undef, '... and the old one is gone');
my $r = $db->get_dhcp_reservation('198.51.100.117');
is_deeply([ @$r{qw(name grp notes updated_by)} ],
          ['zztest-lx', 'g1', 'n1', 'zztest-lx:self-repair'], '... name, group, notes kept');
is_deeply(\@emit, ['delete 198.51.100.250', 'insert 198.51.100.117'], '... both changes replicate');
is($regen, 1, '... dnsmasq is told');
@emit = (); report(card($NEW, ['198.51.100.117']));
is(scalar @emit, 0, '... a second report changes nothing');

fresh(); report(card($NEW, ['198.51.100.50']));
is(at(250), $NEW, 'address from a pool: reserved address kept, new card bound');
is(at(50), undef, '... no reservation inside the pool');
is_deeply(\@emit, ['update 198.51.100.250'], '... replicates as an update');

fresh(); resv('198.51.100.230', $OTH, 'zztest-air'); seen($OTH, 60, 'zztest-lx'); @emit = ();
report(card($OLD, []), card($NEW, ['198.51.100.60'], kind => 'wifi'));
is(at(230), $NEW, 'WiFi: the "-air" reservation follows the new WiFi card');
is(at(250), $OLD, '... the wired one is untouched');

# ---- left alone -------------------------------------------------------------
fresh(); report(card($OLD, [], online => 0), card($NEW, ['198.51.100.117']));
unchanged('old card still in the machine, unplugged');

fresh(); seen($OLD, 0); report(card($NEW, ['198.51.100.117']));
unchanged('old card seen today');
is(scalar @log, 1, '... said why'); report(card($NEW, ['198.51.100.117']));
is(scalar @log, 1, '... once');

fresh(); resv('198.51.100.250', $OLD, 'zztest-lx', 0); @emit = ();
report(card($NEW, ['198.51.100.117']));
unchanged('reservation edited today');

fresh(); resv('198.51.100.117', $OTH, 'zzother'); @emit = ();
report(card($NEW, ['198.51.100.117']));
unchanged('address reserved for another machine');

fresh(); resv('198.51.100.112', $NEW, 'zzdongle'); @emit = ();
report(card($NEW, ['198.51.100.117']));
unchanged('card reserved under another name');

fresh(); report(card($NEW, ['198.51.100.117']), card($OTH, ['198.51.100.118']));
unchanged('two cards fit');

fresh(); report(card($NEW, ['203.0.113.5']));
unchanged('machine is on another network');

fresh(); report(card($NEW, ['198.51.100.117'], kind => 'wifi'));
unchanged('only WiFi there, reservation is for the wired name');

fresh(); report(card('02:11:22:00:00:02', ['198.51.100.117']));
unchanged('made-up MAC');

fresh(); resv('198.51.100.230', $OTH, 'zztest-air'); seen($OTH, 60, 'zztest-other'); @emit = ();
report(card($OLD, []), card($NEW, ['198.51.100.60'], kind => 'wifi'));
is(at(230), $OTH, '"-air" name of what was another machine: left alone');

fresh(); $mgr->{cluster_runtime}{role} = 'follower'; report(card($NEW, ['198.51.100.117']));
unchanged('not the master');

fresh(); $mgr->{config}{dhcp}{self_repair} = 'off'; report(card($NEW, ['198.51.100.117']));
unchanged('[dhcp] self_repair = off');

fresh(); $mgr->_repair_own_reservations({ host => 'zztest-lx', ifaces =>
    [ 'junk', { mac => 'x' }, card($NEW, "198.51.100.117"), card($NEW, [undef, "1';--"]) ] });
unchanged('malformed inventory');

# ---- through the real entry points --------------------------------------------
fresh();
{
    require JSON::PP; require MIME::Base64;
    open my $fh, '<', '/dev/null' or die $!;
    my $cli = { sock => $fh, auth => { key_id => 'u@unit', verified => 1 } };
    $mgr->_obs_publish_self($cli, { inv_b64 => MIME::Base64::encode_base64(
        JSON::PP->new->encode({ host => 'zztest-lx', ifaces => [ card($NEW, ['198.51.100.117']) ] }), '') });
}
is(at(117), $NEW, 'publish_self from a machine triggers the repair');
$mgr->_backfill_reservation_machines;
is($dbh->selectrow_array("SELECT m.primary_name FROM interfaces i JOIN machines m
    ON m.id = i.machine_id WHERE i.mac = ?", undef, $NEW), 'zztest-lx',
   'the startup backfill keeps the machine name');

fresh();
{ no warnings 'redefine';
  local *NetMgr::Manager::_collect_self_inventory =
      sub { { host => 'zztest-lx', ifaces => [ card($NEW, ['198.51.100.117']) ] } };
  $mgr->_register_self_interfaces; }
is(at(117), $NEW, "the master repairs its own too");

wipe();
done_testing;
