#!/usr/bin/perl
# NetMgr::Vpn pure parts: location matching, the two .ovpn renderings, NM
# keyfile edits, and the route/ss parsers net-vpn start relies on. The system
# side (nmcli, openvpn-client@, ip route) needs root and a real account.
use strict;
use warnings;
use Test::More;
use NetMgr::Vpn;

ok(NetMgr::Vpn::valid_name('seattle'), 'plain name');
ok(NetMgr::Vpn::valid_name('us-nyc.tcp_2'), 'dots, dashes, underscores');
ok(!NetMgr::Vpn::valid_name('../x'), 'path refused');
ok(!NetMgr::Vpn::valid_name('-x'), 'leading dash refused');
ok(!NetMgr::Vpn::valid_name('a b'), 'space refused');
is(NetMgr::Vpn::nm_id('seattle'), 'net-vpn-seattle', 'NM profile id');
is(NetMgr::Vpn::unit_of('seattle'), 'openvpn-client@net-vpn-seattle.service', 'unit');

is_deeply([ NetMgr::Vpn::bundle_member('namecheap', 'udp/NCVPN-US-St. Louis - Virtual-UDP.ovpn') ],
          [ 'udp', 'NCVPN-US-St. Louis - Virtual-UDP.ovpn', 'US-St. Louis - Virtual' ],
          'bundle member with spaces and dots');
is_deeply([ NetMgr::Vpn::bundle_member('namecheap', 'tcp/NCVPN-UK-London-TCP.ovpn') ],
          [ 'tcp', 'NCVPN-UK-London-TCP.ovpn', 'UK-London' ], 'tcp member');
is_deeply([ NetMgr::Vpn::bundle_member('namecheap', 'udp/../evil.ovpn') ], [], 'non-server member ignored');
is_deeply([ NetMgr::Vpn::bundle_member('namecheap', 'udp/') ], [], 'directory entry ignored');
is_deeply([ NetMgr::Vpn::bundle_member('nope', 'udp/NCVPN-UK-London-UDP.ovpn') ], [], 'unknown provider');

my @locs = ('US-Seattle', 'US-New York', 'US-New Orleans', 'UK-London',
            'US-St. Louis - Virtual', 'AU-Sydney', 'BE-Brussels', 'CA-Toronto');
is_deeply([ NetMgr::Vpn::match_location('us-new-york', @locs) ], ['US-New York'], 'whole name');
is_deeply([ NetMgr::Vpn::match_location('Seattle', @locs) ], ['US-Seattle'], 'city');
is_deeply([ NetMgr::Vpn::match_location('st louis', @locs) ], ['US-St. Louis - Virtual'], 'city without Virtual');
is_deeply([ NetMgr::Vpn::match_location('york', @locs) ], ['US-New York'], 'city substring');
is_deeply([ NetMgr::Vpn::match_location('new', @locs) ], ['US-New York', 'US-New Orleans'], 'ambiguous');
is_deeply([ NetMgr::Vpn::match_location('us', @locs) ],
          [ 'US-Seattle', 'US-New York', 'US-New Orleans', 'US-St. Louis - Virtual' ],
          'country code, not a substring of AU-Sydney / BE-Brussels');
is_deeply([ NetMgr::Vpn::match_location('ca', @locs) ], ['CA-Toronto'], 'country code');
is_deeply([ NetMgr::Vpn::match_location('', @locs) ], [], 'empty query');
is_deeply([ NetMgr::Vpn::match_location('mars', @locs) ], [], 'no match');

my $ovpn = <<'EOT';
client
dev tun
proto udp
remote sea-a01.vpn.wlvpn.com 1194
remote sea-a02.vpn.wlvpn.com 1194
remote-random
resolv-retry infinite
nobind
persist-key
persist-tun
persist-remote-ip
<ca>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUQ
-----END CERTIFICATE-----
</ca>
verify-x509-name sea- name-prefix
remote-cert-tls server
auth-user-pass
verb 3
auth SHA256
EOT

my ($t, $pem) = NetMgr::Vpn::split_ca($ovpn, '/etc/net-mgr/vpn/s.ca.pem');
like($pem, qr/\A-----BEGIN CERTIFICATE-----\nMIIB.*-----END CERTIFICATE-----\n\z/s, 'CA extracted');
like($t, qr{^ca /etc/net-mgr/vpn/s\.ca\.pem$}m, 'CA referenced by path');
unlike($t, qr/<ca>|BEGIN CERT/, 'no inline CA left');
my (undef, $none) = NetMgr::Vpn::split_ca("client\n", '/x');
is($none, undef, 'no CA block -> undef');

my $nm = NetMgr::Vpn::render_nm_import($ovpn, '/etc/net-mgr/vpn/s.ca.pem');
like($nm, qr/^auth-user-pass$/m, 'NM import keeps bare auth-user-pass (password connection)');
like($nm, qr/^remote sea-a02\.vpn\.wlvpn\.com 1194$/m, 'remotes kept');
like($nm, qr/^remote-random$/m, 'remote-random kept (not caught by "remote")');
unlike($nm, qr/^persist-remote-ip$/m, 'persist-remote-ip dropped');
unlike($nm, qr/^(verb|persist-key|persist-tun|nobind|resolv-retry)\b/m, 'standalone-only directives dropped');
like($nm, qr/^verify-x509-name sea- name-prefix$/m, 'verify-x509-name kept');

my %o = (name => 's', source => 'NameCheap FastVPN US-Seattle (udp)',
         auth_file => '/etc/net-mgr/secrets/vpn-namecheap');
my $ov = NetMgr::Vpn::render_openvpn($ovpn, %o);
my @aup = $ov =~ /^auth-user-pass.*$/mg;
is_deeply(\@aup, ['auth-user-pass /etc/net-mgr/secrets/vpn-namecheap'], 'one auth-user-pass, from the file');
like($ov, qr/<ca>/, 'openvpn config keeps the inline CA');
unlike($ov, qr/script-security/, 'no DNS hook -> no scripts');
my $ovr = NetMgr::Vpn::render_openvpn($ovpn, %o, dns => 'resolved',
                                      dns_hook => '/etc/openvpn/update-systemd-resolved');
like($ovr, qr/^script-security 2$/m, 'resolved: scripts allowed');
like($ovr, qr{^up /etc/openvpn/update-systemd-resolved$}m, 'resolved: up hook');
like($ovr, qr/^down-pre$/m, 'resolved: down-pre');
like($ovr, qr/^dhcp-option DOMAIN-ROUTE \.$/m, 'resolved: every lookup through the tunnel');
my $ovc = NetMgr::Vpn::render_openvpn("$ovpn\nscript-security 3\nup /evil\n", %o, dns => 'resolvconf',
                                      dns_hook => '/etc/openvpn/update-resolv-conf');
my @ss = $ovc =~ /^script-security.*$/mg;
is_deeply(\@ss, ['script-security 2'], "provider's own script-security dropped");
unlike($ovc, qr{^up /evil}m, "provider's own up script dropped");
like(NetMgr::Vpn::render_openvpn("client\r\nremote a 1\r\nauth-user-pass\r\n", %o),
     qr/^client\nremote a 1\n\n# --- net-vpn ---\n/m, 'CRLF normalised');

my $kf = <<'EOT';
[connection]
id=net-vpn-s
uuid=0b9c
type=vpn
autoconnect=true

[vpn]
connection-type=password
password-flags=1
remote=sea-a01.vpn.wlvpn.com:1194, sea-a02.vpn.wlvpn.com:1194
service-type=org.freedesktop.NetworkManager.openvpn

[ipv4]
method=auto
EOT
my $k = NetMgr::Vpn::keyfile_set($kf, 'connection', [ autoconnect => 'false' ]);
$k = NetMgr::Vpn::keyfile_set($k, 'vpn', [ username => 'u123', 'password-flags' => '0' ]);
$k = NetMgr::Vpn::keyfile_set($k, 'vpn-secrets', [ password => " p\\a\ns" ]);
$k = NetMgr::Vpn::keyfile_set($k, 'ipv4', [ 'dns-priority' => '-50' ]);
like($k, qr/^autoconnect=false$/m, 'autoconnect replaced');
unlike($k, qr/^autoconnect=true$/m, 'old autoconnect gone');
my @pf = $k =~ /^password-flags=.*$/mg;
is_deeply(\@pf, ['password-flags=0'], 'password-flags replaced, not duplicated');
like($k, qr/^\[vpn\]\nusername=u123\npassword-flags=0\nconnection-type=password$/m, 'set right after the header');
like($k, qr/^remote=sea-a01.*sea-a02.*$/m, 'other vpn keys untouched');
like($k, qr/^\[vpn-secrets\]\npassword=\\sp\\\\a\\ns\n\z/m, 'missing section appended, value escaped');
like($k, qr/^\[ipv4\]\ndns-priority=-50\nmethod=auto$/m, 'ipv4 dns-priority');
is(NetMgr::Vpn::keyfile_set($k, 'vpn', [ username => 'u123', 'password-flags' => '0' ]), $k, 'idempotent');
is(NetMgr::Vpn::keyfile_get($k, 'vpn-secrets', 'password'), " p\\a\ns", 'keyfile_get undoes the escaping');
is(NetMgr::Vpn::keyfile_get($k, 'vpn', 'username'), 'u123', 'keyfile_get: plain value');
is(NetMgr::Vpn::keyfile_get($k, 'vpn', 'password'), undef, 'keyfile_get: key in another section is not found');
is(NetMgr::Vpn::keyfile_get("[vpn]\nusername = spaced\n", 'vpn', 'username'), 'spaced',
   'keyfile_get: blanks around = are not part of the value');

my $m = NetMgr::Vpn::parse_meta("# c\nprovider=namecheap\nlocation=US-New York\n proto = tcp \njunk\n");
is_deeply($m, { provider => 'namecheap', location => 'US-New York', proto => 'tcp' }, 'parse_meta');
is_deeply(NetMgr::Vpn::parse_meta(NetMgr::Vpn::format_meta({ %$m, backend => 'nm', block_ipv6 => 0, direct => '' })),
          { %$m, backend => 'nm', block_ipv6 => 0 }, 'format/parse round trip, empty values left out');

is_deeply([ NetMgr::Vpn::parse_auth("u\np\n") ], [ 'u', 'p' ], 'auth file');
is_deeply([ NetMgr::Vpn::parse_auth("u\r\np w:x\n") ], [ 'u', 'p w:x' ], 'auth file, CRLF, odd password');
is_deeply([ NetMgr::Vpn::parse_auth("only\n") ], [], 'one line is not an auth file');

ok(NetMgr::Vpn::auth_refused('AUTH: Received control message: AUTH_FAILED'), 'AUTH_FAILED is a refused login');
ok(NetMgr::Vpn::auth_refused('SIGUSR1[soft,auth-failure] received, process restarting'), 'auth-failure restart');
ok(NetMgr::Vpn::auth_refused('Error: Connection activation failed: Secrets were required, but not provided'),
   'NM had no secrets');
ok(!NetMgr::Vpn::auth_refused('TLS Error: incoming packet authentication failed from [AF_INET]1.2.3.4:1194'),
   'tls-auth key mismatch is not a refused login');
ok(!NetMgr::Vpn::auth_refused('Authenticate/Decrypt packet error: packet HMAC authentication failed'), 'HMAC error neither');
ok(!NetMgr::Vpn::auth_refused('TLS-CRYPT ERROR: packet authentication failed'), 'tls-crypt error neither');
ok(!NetMgr::Vpn::auth_refused('Error: Connection activation failed: No valid secrets'), "nmcli's own text says nothing");

is_deeply(NetMgr::Vpn::parse_route_get("1.1.1.1 via 10.0.2.2 dev enp0s3 src 10.0.2.15 uid 1002 \n    cache \n"),
          { via => '10.0.2.2', dev => 'enp0s3', src => '10.0.2.15' }, 'route get via gateway');
is_deeply(NetMgr::Vpn::parse_route_get("192.168.1.5 dev eth0 src 192.168.1.2 uid 0\n"),
          { dev => 'eth0', src => '192.168.1.2' }, 'route get on-link');

my $ss = join "\n",
    '0      0      192.168.1.2:22      203.0.113.9:51514  users:(("sshd",pid=900,fd=4),("sshd",pid=880,fd=4))',
    '0      0      192.168.1.2:2222    198.51.100.7:40000 users:(("sshd-session",pid=901,fd=4))',
    '0      0      [::ffff:192.168.1.2]:22 [::ffff:198.51.100.8]:40001 users:(("sshd-session",pid=902,fd=4))',
    '0      0      [2001:db8::2]:22    [2001:db8::9]:40002 users:(("sshd-session",pid=903,fd=4))',
    '0      0      192.168.1.2:41000   203.0.113.50:22    users:(("ssh",pid=904,fd=3))',
    '0      0      192.168.1.2:22      203.0.113.9:51600  users:(("sshd",pid=905,fd=4))';
is_deeply([ NetMgr::Vpn::sshd_peers($ss) ], [ '203.0.113.9', '198.51.100.7', '198.51.100.8' ],
          'inbound ssh peers: any port, v4-mapped, deduped; outbound ssh and v6 skipped');

ok(NetMgr::Vpn::valid_cidr4('203.0.113.0/24'), 'cidr');
ok(NetMgr::Vpn::valid_cidr4('203.0.113.9'), 'bare address');
ok(!NetMgr::Vpn::valid_cidr4('203.0.113.0/33'), 'bad length');
ok(!NetMgr::Vpn::valid_cidr4('256.0.0.1'), 'bad octet');
ok(!NetMgr::Vpn::valid_cidr4('2001:db8::/32'), 'IPv6 refused');

done_testing;
