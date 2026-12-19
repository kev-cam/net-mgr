#!/usr/bin/perl
# NetMgr::Wg pure parts: addresses, names, and what the master accepts from a
# publish_self 'wg' entry. The system side is exercised by t/wg-netns.sh (root).
use strict;
use warnings;
use Test::More;
use NetMgr::Wg;

my $P = 'fd62:7b17:c4a8::/64';

is(NetMgr::Wg::hub_addr($P), 'fd62:7b17:c4a8::1', 'hub address is prefix::1');
my $m = NetMgr::Wg::member_addr($P, 'p620a');
like($m, qr/\Afd62:7b17:c4a8:0:[0-9a-f:]+\z/, "member address inside the /64 ($m)");
is(NetMgr::Wg::member_addr($P, 'p620a'), $m, 'member address is stable');
isnt(NetMgr::Wg::member_addr($P, 'bigsony'), $m, 'different nodes, different addresses');
is(NetMgr::Wg::member_addr('fd00::/72', 'x'), undef, 'prefix longer than /64 refused');
is(NetMgr::Wg::hub_addr('not-a-prefix'), undef, 'garbage prefix refused');

is(NetMgr::Wg::ifname('podnet'), 'wg-podnet', 'short interface name');
ok(length(NetMgr::Wg::ifname('a-very-long-vlan-name')) <= 15, 'long name hashed to fit IFNAMSIZ');
is(NetMgr::Wg::vlan_of('wg:podnet'), 'podnet', 'kind -> vlan');
is(NetMgr::Wg::vlan_of('he6in4'), undef, 'non-wg kind');
ok(!NetMgr::Wg::valid_vlan('Pod Net'), 'vlan names are restricted');

my $pub  = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=';
my $pub2 = 'HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=';
ok(NetMgr::Wg::valid_pub($pub), 'real-shaped public key accepted');
ok(!NetMgr::Wg::valid_pub('xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dh='), 'non-canonical last char refused');
ok(!NetMgr::Wg::valid_pub("$pub\n"), 'trailing newline refused');

my $hub_row = { owner_node => 'nas3', kind => 'wg:podnet', tunnel_prefix => $P,
                server_v4 => '192.168.223.221', notes => 'hub port=51820' };
is(NetMgr::Wg::hub_port($hub_row), 51820, 'hub port from notes');
is(NetMgr::Wg::hub_port({ notes => 'hub' }), 51820, 'default port');

my %member = (node => 'p620a', kind => 'wg:podnet', provider_id => $pub,
              routed_prefix => "$m/128", tunnel_prefix => $P, role => 'member');
my ($row, $why) = NetMgr::Wg::accept_entry({ %member }, undef);
ok($row, 'member entry accepted') or diag $why;
is($row->{notes}, 'member', 'stored as a member');
is($row->{owner_node}, 'p620a', 'owner is the publishing node');

($row, $why) = NetMgr::Wg::accept_entry({ %member, routed_prefix => 'fd62:7b17:c4a8::1/128' }, undef);
ok(!$row, "member cannot take the hub's address ($why)");
($row, $why) = NetMgr::Wg::accept_entry({ %member, node => 'bigsony' }, undef);
ok(!$row, "address must match the member's name ($why)");
($row, $why) = NetMgr::Wg::accept_entry({ %member, role => 'hub' }, undef);
ok(!$row, "no hub row -> a hub claim is refused ($why)");
($row, $why) = NetMgr::Wg::accept_entry({ %member }, $hub_row);
ok(!$row, "a member entry cannot overwrite a hub row ($why)");
($row, $why) = NetMgr::Wg::accept_entry({ %member, kind => 'he6in4' }, undef);
ok(!$row, "only wg: kinds ($why)");
($row, $why) = NetMgr::Wg::accept_entry({ %member, provider_id => 'nope' }, undef);
ok(!$row, "bad key refused ($why)");

my %hub = (node => 'nas3', kind => 'wg:podnet', provider_id => $pub2,
           routed_prefix => 'fd62:7b17:c4a8::1/128', role => 'hub');
($row, $why) = NetMgr::Wg::accept_entry({ %hub }, $hub_row);
ok($row, 'hub fills in its key and address') or diag $why;
ok(!exists $row->{notes} && !exists $row->{tunnel_prefix} && !exists $row->{server_v4},
   'hub entry cannot change the updater-set columns');
($row, $why) = NetMgr::Wg::accept_entry({ %hub, routed_prefix => "$m/128" }, $hub_row);
ok(!$row, "hub address must be prefix::1 ($why)");

done_testing;
