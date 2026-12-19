#!/usr/bin/perl
# Manager's WireGuard VLAN logic with an in-memory mesh_tunnels table: the hub
# publishes its key, a member joins from config, the master stores only what
# accept_entry allows, and _wg_sync plans the right interfaces on each side.
# NetMgr::Wg::apply is stubbed (t/wg-netns.sh runs the real one as root).
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use NetMgr::Wg;
use NetMgr::Manager;

plan skip_all => 'needs wg (wireguard-tools) for key generation' unless NetMgr::Wg::have_wg();

package FakeDB {
    sub new { bless { rows => {} }, shift }
    sub list_mesh_tunnels { [ map { { %$_ } } sort { $a->{owner_node} cmp $b->{owner_node} } values %{ $_[0]{rows} } ] }
    sub get_mesh_tunnel { my $r = $_[0]{rows}{"$_[1]\t$_[2]"}; $r ? { %$r } : undef }
    sub upsert_mesh_tunnel {
        my ($self, %f) = @_;
        my $k = "$f{owner_node}\t$f{kind}";
        my $was = $self->{rows}{$k};
        my %n = $was ? %$was : ();
        $n{$_} = $f{$_} for grep { defined $f{$_} } keys %f;
        $self->{rows}{$k} = \%n;
        return { op => $was ? 'update' : 'insert', now => { %n } };
    }
}

my $P = 'fd62:7b17:c4a8::/64';
my @applied;
{ no warnings 'redefine'; *NetMgr::Wg::apply = sub { push @applied, { @_ }; return ('stub') }; }

sub node {
    my (%a) = @_;
    my $m = bless {
        db => $a{db}, config => { ipv6_vlan => $a{vlans} || {} },
        cluster => { self_name => $a{name} },
        cluster_runtime => { role => $a{role} || 'follower' },
        log => [],
    }, 'NetMgr::Manager';
    return $m;
}
no warnings 'redefine';
*NetMgr::Manager::_log = sub { push @{ $_[0]{log} }, $_[1] };
*NetMgr::Manager::_emit_change = sub { };
my %published;          # node name => inventory the node would send
*NetMgr::Manager::_register_self_interfaces = sub {
    my ($self) = @_;
    my @wg = $self->_wg_local_entries;
    $published{ $self->{cluster}{self_name} } = { host => $self->{cluster}{self_name}, ifaces => [], wg => \@wg };
};
use warnings;

my $db = FakeDB->new;
$NetMgr::Wg::KEYDIR = tempdir(CLEANUP => 1);   # both "nodes" share it here; names differ per vlan only

# An updater creates the hub row.
$db->upsert_mesh_tunnel(owner_node => 'nas3', kind => 'wg:podnet', server_v4 => '192.168.223.221',
                        tunnel_prefix => $P, notes => 'hub port=51820');

my $hub = node(db => $db, name => 'nas3', role => 'master');
my $mem = node(db => $db, name => 'p620a', vlans => { podnet => { type => 'wireguard' } });
my $other = node(db => $db, name => 'gateway3');

# 1. a node that is neither hub nor member does nothing
@applied = ();
$other->_wg_sync;
is(scalar @applied, 0, 'uninvolved node configures nothing');
ok(!exists $published{gateway3}, 'and publishes nothing');

# 2. hub: publishes its key; the master (itself) stores it
$hub->_wg_sync;
ok($published{nas3}, 'hub published');
$hub->_wg_apply_entries($published{nas3});
my $hr = $db->get_mesh_tunnel('nas3', 'wg:podnet');
ok(NetMgr::Wg::valid_pub($hr->{provider_id}), 'hub key stored');
is($hr->{routed_prefix}, 'fd62:7b17:c4a8::1/128', 'hub address stored');
is($hr->{notes}, 'hub port=51820', 'hub notes untouched');
is($hr->{server_v4}, '192.168.223.221', 'endpoint untouched');

# 3. member: publishes; master stores it as a member
$mem->{wg_last_publish} = 0;
$mem->_wg_sync;
ok($published{p620a}, 'member published');
$hub->_wg_apply_entries($published{p620a});
my $mr = $db->get_mesh_tunnel('p620a', 'wg:podnet');
is($mr->{notes}, 'member', 'member row stored');
is($mr->{routed_prefix}, NetMgr::Wg::member_addr($P, 'p620a') . '/128', 'member address');

# 4. a follower does not write, even with a valid entry
my $follower = node(db => $db, name => 'bigsony');
my $before = scalar keys %{ $db->{rows} };
$follower->_wg_apply_entries({ host => 'x', wg => [ { %{ $published{p620a}{wg}[0] }, node => 'zz' } ] });
is(scalar keys %{ $db->{rows} }, $before, 'only the master stores entries');

# 5. spoof: someone publishes a member entry claiming to be the hub
$hub->_wg_apply_entries({ host => 'evil', wg => [ { %{ $published{p620a}{wg}[0] }, node => 'nas3' } ] });
$hub->_wg_apply_entries({ host => 'nas3', wg => [ { %{ $published{p620a}{wg}[0] }, node => 'nas3' } ] });
is($db->get_mesh_tunnel('nas3', 'wg:podnet')->{notes}, 'hub port=51820', 'hub row not overwritten even when host matches');
$hub->_wg_apply_entries({ host => 'zmc1', wg => [ { %{ $published{p620a}{wg}[0] }, provider_id => 'A' x 43 . '=' } ] });
is($db->get_mesh_tunnel('p620a', 'wg:podnet')->{provider_id}, $mr->{provider_id}, 'one node cannot replace another member key');
is($db->get_mesh_tunnel('nas3', 'wg:podnet')->{notes}, 'hub port=51820', 'hub row not overwritten by a member entry');
ok(grep(/refused entry from 'evil'/, @{ $hub->{log} }), 'refusal logged');

# 6. interface plans
@applied = ();
$hub->_wg_sync;
my ($ha) = @applied;
is($ha->{if}, 'wg-podnet', 'hub interface');
is($ha->{addr}, 'fd62:7b17:c4a8::1/64', 'hub address on the interface');
is($ha->{listen_port}, 51820, 'hub listens');
is(scalar @{ $ha->{peers} }, 1, 'hub has one peer');
is($ha->{peers}[0]{allowed}[0], $mr->{routed_prefix}, 'peer = the member address');

@applied = ();
$mem->_wg_sync;
my ($ma) = @applied;
is($ma->{addr}, $mr->{routed_prefix}, 'member address on the interface');
is($ma->{peers}[0]{endpoint}, '192.168.223.221:51820', 'member dials the hub');
is($ma->{peers}[0]{allowed}[0], $P, 'member routes the whole prefix to the hub');
is($ma->{peers}[0]{keepalive}, 25, 'keepalive for NAT');
is_deeply($ma->{routes}, [ $P ], 'route for the prefix');

# 7. member leaves the VLAN: its interface is taken down
my @removed;
{ no warnings 'redefine'; *NetMgr::Wg::remove = sub { push @removed, $_[0]; () }; }
delete $mem->{config}{ipv6_vlan}{podnet};
$mem->_wg_sync;
is_deeply(\@removed, ['wg-podnet'], 'interface removed when the member leaves');

# 8. joined in config but no hub row: a clear warning, no interface
my $lost = node(db => $db, name => 'zmc1', vlans => { nowhere => { type => 'wireguard' } });
@applied = ();
$lost->_wg_sync;
is(scalar @applied, 0, 'no hub row, no interface');
ok(grep(/no hub row/, @{ $lost->{log} }), 'warned about the missing hub row');

done_testing;
