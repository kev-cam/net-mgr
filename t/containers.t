#!/usr/bin/perl
# The pod-mail containers of a machine: read from the quadlets, published
# with its inventory, kept in the containers table.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use NetMgr::Containers;

my $q = sub { my ($what, $name, @l) = @_;
    join("\n", "# pod-mail $what (written by deploy/install.sh)", '[Unit]', 'Description=x', '[Container]',
         "Image=localhost/mailhub-$what:latest", "ContainerName=$name", @l, '[Service]', 'Restart=always', '') };
my $c = NetMgr::Containers::parse_quadlet($q->('desktop', 'mailhub-desktop', 'PublishPort=127.0.0.1:2222:22'));
is_deeply([ @$c{qw(hub role ssh_addr ssh_port ssh_user display)} ], [ 'mailhub', 'desktop', '127.0.0.1', 2222, 'tb', 100 ],
          'a desktop: where its ssh is');
$c = NetMgr::Containers::parse_quadlet($q->('store', 'my-hub-admin', 'PublishPort=192.0.2.5:10180:8080'));
is_deeply([ @$c{qw(hub role url)} ], [ 'my-hub', 'admin', 'http://192.0.2.5:10180/' ], 'an admin UI: its page');
is(NetMgr::Containers::parse_quadlet("[Container]\nContainerName=db-desktop\nPublishPort=2222:22\n"), undef, 'not pod-mail: left out');
is_deeply([ NetMgr::Containers::_publish('2222:22') ],            [ '0.0.0.0', 2222, 22 ], 'PORT:PORT');
is_deeply([ NetMgr::Containers::_publish('[::1]:2222:22/tcp') ],  [ '::1', 2222, 22 ],     'an IPv6 address');
is_deeply([ NetMgr::Containers::_publish('127.0.0.1::22') ],      [],                      "a port of Podman's choice");

my $T = tempdir(CLEANUP => 1);
my $dir = "$T/home/.config/containers/systemd";
make_path($dir, "$T/proc/77", "$T/proc/78");
my %f = ("$dir/mailhub-desktop.container" => $q->('desktop', 'mailhub-desktop', 'PublishPort=127.0.0.1:2222:22'),
         "$dir/mailhub-store.container"   => $q->('store', 'mailhub-store'), "$dir/other.container" => "[Container]\nImage=x\n",
         "$T/proc/77/cmdline" => join("\0", '/usr/bin/conmon', '-c', 'abc', '-n', 'mailhub-desktop', '--full'),
         "$T/proc/78/cmdline" => join("\0", 'vi', '-n', 'mailhub-store', 'x'));
for (keys %f) { open my $fh, '>', $_ or die; print $fh $f{$_}; close $fh }
my $uid = $< || 12345;          # (root's quadlets are elsewhere: as root, those of another user)
chown $uid, -1, "$T/proc/77", "$T/proc/78" unless $<;
my @got = NetMgr::Containers::collect(users => [ [ 'me', $uid, "$T/home" ] ], proc => "$T/proc");
is_deeply([ map { "$_->{owner} $_->{name} $_->{state}" } @got ], [ 'me mailhub-desktop running', 'me mailhub-store stopped' ],
          'collected, with what runs');
is(scalar @got, 2, 'two of three files are pod-mail\'s');

my $ok = { owner => 'me', name => 'h-desktop', ssh_addr => '127.0.0.1', ssh_port => 2222, ssh_user => 'tb', state => 'running' };
ok(NetMgr::Containers::clean_entry($ok), 'a good entry passes');
is(NetMgr::Containers::clean_entry({ %$ok, name => '-oProxyCommand=x' }), undef, 'a name that is an option is refused');
my $bad = NetMgr::Containers::clean_entry({ %$ok, ssh_user => '-l x', ssh_addr => 'a b', ssh_port => '99999', url => 'javascript:x', junk => 1 });
is_deeply([ sort keys %$bad ], [ qw(kind name owner state) ], 'fields of the wrong shape are dropped');

SKIP: {
    require NetMgrTest;
    my $mycnf;
    { no warnings 'redefine'; local *Test::More::plan = sub { die "skip\n" };
      $mycnf = eval { NetMgrTest::db_defaults_or_skip() }; }
    skip 'no database (run as root?)', 1 unless $mycnf;
    require NetMgr::Config; require NetMgr::DB; require NetMgr::Manager; require NetMgr::Relay;
    my $db = NetMgr::DB->new(defaults_file => $mycnf, section => 'net-mgr', db => ($NetMgrTest::DB // die),
                             schema_dir => "$FindBin::Bin/../sql");
    $db->connect; $db->bootstrap_schema;
    my $wipe = sub { $db->dbh->do("DELETE FROM containers WHERE host LIKE 'zztest%'");
                     $db->dbh->do("DELETE FROM machines WHERE primary_name LIKE 'zztest%'") };
    $wipe->();
    my @emit;
    no warnings 'redefine';
    local *NetMgr::Manager::_log = sub { diag $_[1] if $_[1] =~ /containers/ };
    local *NetMgr::Manager::_emit_change = sub { my ($s, %a) = @_; push @emit, "$a{op} $a{row}{name}" if $a{table} eq 'containers' };
    my $mgr = bless { db => $db, config => NetMgr::Config->load('/no/such'), clients => {} }, 'NetMgr::Manager';
    my $pub = sub { @emit = (); $mgr->_apply_self_inventory({ host => 'zztest-1', ifaces => [], @_ });
                    join ' ', map { "$_->{name}=$_->{state}" } @{ $db->list_containers('zztest-1') } };
    is($pub->(containers => \@got), 'mailhub-desktop=running mailhub-store=stopped', 'an inventory fills the table');
    is_deeply([ sort @emit ], [ 'insert mailhub-desktop', 'insert mailhub-store' ], '... and is told to subscribers');
    $pub->(containers => \@got);
    is_deeply(\@emit, [], 'the same again: nothing to tell');
    is($pub->(), 'mailhub-desktop=running mailhub-store=stopped', 'an older publisher, with no list, changes nothing');
    is($pub->(containers => [ { %{ $got[0] }, state => 'stopped' } ]), 'mailhub-desktop=stopped', 'one gone, one stopped');
    is_deeply(\@emit, [ 'update mailhub-desktop', 'delete mailhub-store' ], '... both told');
    is(scalar @{ $db->query_table('containers') } > 0, 1, 'the table can be asked for');
    my %row = (%{ $got[0] }, host => 'zztest-2', url => '');
    NetMgr::Relay::_apply_containers($db, \%row, {}, 'zzmaster');
    is($db->list_containers('zztest-2')->[0]{replicated_from}, 'zzmaster', 'a follower takes the row');
    NetMgr::Relay::_delete_containers($db, \%row);
    is(scalar @{ $db->list_containers('zztest-2') }, 0, '... and its deletion');
    require Sys::Hostname; (my $me = Sys::Hostname::hostname()) =~ s/\..*//;
    my $n = @{ $db->list_containers($me) };
    NetMgr::Relay::_apply_containers($db, { %row, host => $me, name => 'zz-desktop' }, {}, 'zzmaster');
    is(scalar @{ $db->list_containers($me) }, $n, "the master's copy of our own is not taken");
    $wipe->();
}
done_testing;
