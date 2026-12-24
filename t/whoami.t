#!/usr/bin/perl
# WHOAMI: the pure helpers in NetMgr::WhoAmI, the daemon handler against a
# stub database (no MySQL, no root), the shared capability predicates, and
# the client's fallback for daemons that predate the verb.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use File::Temp qw(tempdir);
use MIME::Base64 ();
use NetMgr::WhoAmI;
use NetMgr::Manager;
use NetMgr::Client;
use NetMgr::Protocol qw(parse_line);

my $W = 'NetMgr::WhoAmI';

# ---- hints -------------------------------------------------------------------
{
    my $h = NetMgr::WhoAmI::normalize_hints(
        hostname => 'Lenny.grfx.com.',
        macs     => 'B0-3C-DC-3E-F0-99, 00:e0:4c:68:00:b4,junk,00:00:00:00:00:00,b0:3c:dc:3e:f0:99',
        ips      => '192.168.15.237/24,999.1.1.1,fd17::5,nonsense');
    is($h->{hostname}, 'lenny', 'hostname lowercased, domain stripped');
    is($h->{fqdn}, 'lenny.grfx.com', 'fqdn kept');
    is_deeply($h->{macs}, ['b0:3c:dc:3e:f0:99', '00:e0:4c:68:00:b4'],
        'MACs normalised (dashes, case), invalid/zero/duplicate dropped');
    is_deeply($h->{ips}, ['192.168.15.237', 'fd17::5'], 'IPs: prefix stripped, invalid dropped');
    my $many = NetMgr::WhoAmI::normalize_hints(ips => join(',', map { "10.0.0.$_" } 1 .. 40));
    is(scalar @{ $many->{ips} }, $NetMgr::WhoAmI::MAX_HINTS, 'hint list capped');
    my %kv = NetMgr::WhoAmI::hints_kv($h);
    is($kv{macs}, 'b0:3c:dc:3e:f0:99,00:e0:4c:68:00:b4', 'hints_kv joins lists');
    ok(!exists NetMgr::WhoAmI::normalize_hints(hostname => 'bad name;rm')->{hostname},
       'hostname with shell junk refused');
}

# ---- fingerprints ------------------------------------------------------------
SKIP: {
    my $ssh = grep { -x "$_/ssh-keygen" } split /:/, $ENV{PATH};
    skip 'ssh-keygen not available', 4 unless $ssh;
    my $d = tempdir(CLEANUP => 1);
    system('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'tester@box', '-f', "$d/k") == 0
        or skip 'ssh-keygen keygen failed', 4;
    my $lf = `ssh-keygen -lf $d/k.pub`;
    my ($want) = $lf =~ /(SHA256:\S+)/;
    open my $ph, '<', "$d/k.pub" or die; my $pub = <$ph>; close $ph;
    my ($fp, $type) = NetMgr::WhoAmI::pubkey_fingerprint($pub);
    is($fp, $want, 'pubkey_fingerprint matches ssh-keygen -lf');
    is($type, 'ssh-ed25519', 'key type from the blob');
    open my $nf, '>', "$d/nonce" or die; print $nf "abc"; close $nf;
    system("ssh-keygen -q -Y sign -n net-mgr -f $d/k < $d/nonce > $d/sig 2>/dev/null") == 0
        or skip 'ssh-keygen -Y sign unsupported', 2;
    open my $sf, '<', "$d/sig" or die; local $/; my $armored = <$sf>; close $sf;
    is(scalar NetMgr::WhoAmI::sshsig_fingerprint(MIME::Base64::encode_base64($armored, '')), $want,
       'sshsig_fingerprint of the base64 AUTH_RESPONSE sig');
    is(scalar NetMgr::WhoAmI::sshsig_fingerprint($armored), $want, '... and of the armored text');
}
ok(!defined NetMgr::WhoAmI::sshsig_fingerprint('bm90IGEgc2ln'), 'garbage sig gives undef');
ok(!defined NetMgr::WhoAmI::pubkey_fingerprint('hello'), 'garbage pubkey gives undef');

# ---- loopback transport ------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/net"; mkdir "$d/4242"; mkdir "$d/4242/fd"; mkdir "$d/77"; mkdir "$d/77/fd";
    # Daemon side: 127.0.0.1:7531 <- 127.0.0.1:51000 ; client side the reverse.
    open my $t, '>', "$d/net/tcp" or die;
    print $t "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    print $t "   0: 0100007F:1D6B 0100007F:C738 01 00000000:00000000 00:00000000 00000000     0        0 111 1 0000000000000000 20 4 30 10 -1\n";
    print $t "   1: 0100007F:C738 0100007F:1D6B 01 00000000:00000000 00:00000000 00000000  1002        0 999 1 0000000000000000 20 4 30 10 -1\n";
    close $t;
    open my $t6, '>', "$d/net/tcp6" or die; print $t6 "  sl  local_address\n"; close $t6;
    symlink 'socket:[999]', "$d/4242/fd/5" or die;
    symlink 'socket:[111]', "$d/77/fd/9" or die;
    open my $c, '>', "$d/4242/comm" or die; print $c "sshd\n"; close $c;
    my @rows = NetMgr::WhoAmI::parse_proc_net_tcp(do { local (@ARGV, $/) = ("$d/net/tcp"); <> });
    is(scalar @rows, 2, 'parse_proc_net_tcp rows');
    is($rows[1]{local_port}, 51000, 'port decoded from hex');
    my $p = NetMgr::WhoAmI::loopback_peer_process(proc => $d, peer_port => 51000, local_port => 7531,
                                                 user_of => sub { "u$_[0]" });
    is($p->{pid}, 4242, 'owning pid found through the socket inode');
    is($p->{comm}, 'sshd', 'comm read');
    is($p->{user}, 'u1002', 'uid from /proc/net/tcp');
    is(NetMgr::WhoAmI::classify_loopback_process($p), 'forward', 'sshd = a forward');
    is(NetMgr::WhoAmI::classify_loopback_process({ comm => 'net-whoami' }), 'local', 'a tool = local');
    is(NetMgr::WhoAmI::classify_loopback_process(undef), 'unknown', 'nothing found = unknown');
    ok(!defined NetMgr::WhoAmI::loopback_peer_process(proc => $d, peer_port => 1, local_port => 7531),
       'no matching connection');
    ok(NetMgr::WhoAmI::_proc_addr_is_loopback('0000000000000000FFFF00000100007F'), 'v4-mapped loopback');
}

# ---- permissions ---------------------------------------------------------------
{
    my %base = (loopback => 0, verified => 0, ok_update => 0, ok_internet => 0, ok_full => 0,
                ok_forward => 0, ok_publish => 0, ok_reserve => 0, reserve_unverified_ok => 1,
                debug_refusal => undef, debug_allowlist => 0, repair_refusal => undef,
                repair_prohibit_all => 0, repair_prohibited => [], diag_refusal => undef,
                mesh_member => '');
    my $perm = sub { my %p = map { ($_->{name} => $_) } @{ NetMgr::WhoAmI::permissions({ %base, @_ }) }; \%p };

    my $anon = $perm->();
    ok( $anon->{observe}{allowed},  'anon: observe open');
    ok(!$anon->{update}{allowed},   'anon: no update');
    like($anon->{update}{why}, qr/allowed_updaters/, 'anon: update says which list');
    ok( $anon->{identity_only}{allowed},  'anon: reservations pass with an unverified as=NAME');
    like($anon->{identity_only}{why}, qr/unverified/, '... and it says so');
    ok( $anon->{debug}{allowed},    'anon: POLL open without allowlist');
    like($anon->{debug}{why}, qr/does not exist/, '... because the allowlist is absent');
    ok(!$anon->{control}{allowed},  'anon: no loopback-only control verbs');
    ok(!$anon->{chat}{allowed},     'anon: no chat identity');

    my $lb = $perm->(loopback => 1, ok_update => 1, ok_internet => 1, ok_full => 1,
                     ok_forward => 1, ok_publish => 1, ok_reserve => 1, chat_kind => 'human', chat_who => 'local');
    ok($lb->{$_}{allowed}, "loopback: $_") for qw(update full forward internet publish_self control chat identity_only);
    like($lb->{update}{why}, qr/loopback/, 'loopback: why = loopback');

    my $key = $perm->(verified => 1, key_id => 'claude@x', scope => 'chat', ok_update => 1,
                      ok_reserve => 1, ok_publish => 1, chat_kind => 'agent', chat_who => 'claude@x');
    ok($key->{update}{allowed}, 'key on allowed_updaters: update');
    like($key->{update}{why}, qr/claude\@x is on/, '... names the key');
    ok(!$key->{full}{allowed}, 'chat-scope key: not full');
    like($key->{full}{why}, qr/scope 'chat'/, '... says its scope');

    my $mesh = $perm->(ok_publish => 1, mesh_member => 'nas3');
    ok($mesh->{publish_self}{allowed}, 'mesh member address: publish_self');
    like($mesh->{publish_self}{why}, qr/'nas3'/, '... names the member');

    my $off = $perm->(debug_refusal => 'disabled', repair_refusal => 'remote callers refused by [repair] prohibit_remote',
                      diag_refusal => 'prohibited by [diag] prohibit_traceroute');
    ok(!$off->{debug}{allowed}, 'debug disabled');
    like($off->{debug}{why}, qr/enabled=off/, '... why');
    ok(!$off->{repair}{allowed}, 'repair refused');
    like($off->{repair}{why}, qr/prohibit_remote/, '... why');
    ok(!$off->{traceroute}{allowed}, 'traceroute refused');
}

# ---- SQL / WHERE builders --------------------------------------------------------
{
    my ($sql, @b) = NetMgr::WhoAmI::select_sql(table => 'addresses', cols => [qw(mac addr)],
        any => { addr => ['1.2.3.4', '5.6.7.8'], mac => ['aa:bb:cc:dd:ee:ff'] },
        ages => ['last_observed'], order => 'last_observed DESC', limit => 7);
    is($sql, 'SELECT mac, addr, TIMESTAMPDIFF(SECOND, last_observed, NOW()) AS last_observed_age_s'
           . ' FROM addresses WHERE addr IN (?,?) OR mac IN (?) ORDER BY last_observed DESC LIMIT 7',
       'select_sql text');
    is_deeply(\@b, ['1.2.3.4', '5.6.7.8', 'aa:bb:cc:dd:ee:ff'], 'select_sql binds');
    ok(!eval { NetMgr::WhoAmI::select_sql(table => 'x; drop', any => { a => [1] }); 1 }, 'bad table refused');
    ok(!eval { NetMgr::WhoAmI::select_sql(table => 'x', any => { 'a)' => [1] }); 1 }, 'bad column refused');
    ok(!eval { NetMgr::WhoAmI::select_sql(table => 'x', any => { a => [] }); 1 }, 'empty WHERE refused');
    is(NetMgr::WhoAmI::where_clause(any => { name => ["o'brien"], id => [30, 48] }),
       "id IN (30, 48) OR name IN ('o''brien')", 'where_clause quoting');
}

# ---- the lenny fixture: one laptop, two machine records ----------------------------
my %DB = (
    machines => [
        { id => 30, primary_name => 'lenny-air', online => 1, first_seen => '2026-01-01 00:00:00', last_seen => '2026-12-23 10:00:00' },
        { id => 48, primary_name => 'lenny',     online => 0, first_seen => '2026-01-01 00:00:00', last_seen => '2026-10-11 09:00:00' },
        { id => 99, primary_name => 'nas3',      online => 1, first_seen => '2026-01-01 00:00:00', last_seen => '2026-12-23 10:00:00' },
    ],
    hostnames => [
        { machine_id => 30, name => 'lenny-air', source => 'reservation', last_seen => '2026-12-23 10:00:00' },
        { machine_id => 48, name => 'lenny',     source => 'reservation', last_seen => '2026-10-11 09:00:00' },
        { machine_id => 99, name => 'nas3',      source => 'self',        last_seen => '2026-12-23 10:00:00' },
    ],
    interfaces => [
        { mac => 'b0:3c:dc:3e:f0:99', machine_id => 30, vendor => 'Intel', kind => 'wifi',     last_seen => 'x', last_observed => '2026-12-23 10:22:00', online => 1 },
        { mac => '00:e0:4c:68:00:b4', machine_id => 48, vendor => 'Realtek', kind => 'ethernet', last_seen => 'x', last_observed => '2026-10-11 09:00:00', online => 0 },
        { mac => 'de:ad:00:00:00:01', machine_id => undef, vendor => undef, kind => 'unknown', last_seen => 'x', last_observed => undef, online => 0 },
        { mac => '11:22:33:44:55:66', machine_id => 99, vendor => 'x', kind => 'ethernet', last_seen => 'x', last_observed => 'x', online => 1 },
    ],
    addresses => [
        { mac => 'b0:3c:dc:3e:f0:99', family => 'v4', addr => '192.168.15.237', source => 'nas3:arp', last_seen => 'x', last_observed => '2026-12-23 10:22:00', last_observed_age_s => 60 },
        { mac => '00:e0:4c:68:00:b4', family => 'v4', addr => '192.168.223.205', source => 'dhcp', last_seen => 'x', last_observed => '2026-10-11 09:00:00', last_observed_age_s => 6000000 },
        { mac => 'de:ad:00:00:00:01', family => 'v4', addr => '192.168.15.237', source => 'old', last_seen => 'x', last_observed => '2026-05-01 00:00:00' },
        { mac => '11:22:33:44:55:66', family => 'v4', addr => '192.168.15.104', source => 'nas3:self', last_seen => 'x', last_observed => 'x' },
    ],
    dhcp_leases => [
        { mac => 'b0:3c:dc:3e:f0:99', ip => '192.168.15.237', hostname => 'LENNY', expires => '2026-12-24 00:00:00', last_seen => 'x' },
    ],
    dhcp_reservations => [
        { ip => '192.168.223.205', mac => '00:e0:4c:68:00:b4', name => 'lenny', subnet_cidr => '192.168.223.0/24', grp => undef, updated_by => 'local', updated_at => 'x' },
    ],
    aliases        => [],
    friendly_names => [],
    peers => [
        { host => '192.168.15.237', port => 7531, cluster_member => 'nas3', last_seen => '2026-12-23 10:22:00', last_status => 'reachable' },
    ],
);

# In-memory stand-in for the select callback (same query shape as the SQL).
my @queries;
my $select = sub {
    my (%q) = @_;
    push @queries, $q{table};
    my @rows = grep {
        my $r = $_;
        grep { my $c = $_; my $v = $r->{$c}; defined $v && grep { $_ eq $v } @{ $q{any}{$c} } } keys %{ $q{any} }
    } @{ $DB{ $q{table} } || die "no table $q{table}" };
    return [ map { +{ %$_ } } @rows ];
};

my $hints = NetMgr::WhoAmI::normalize_hints(hostname => 'lenny',
    macs => 'b0:3c:dc:3e:f0:99,00:e0:4c:68:00:b4,ab:cd:ef:00:00:01', ips => '192.168.15.237');
my $rec = NetMgr::WhoAmI::collect_records($select, peer_ips => ['192.168.15.237', '127.0.0.1'], hints => $hints);
cmp_ok(scalar @queries, '<=', 16, 'bounded number of queries (' . scalar(@queries) . ')');
is_deeply([ sort map { $_->{id} } @{ $rec->{machines} } ], [30, 48], 'both lenny records, nothing else');
ok(!grep({ $_->{id} == 99 } @{ $rec->{machines} }), 'other hosts (nas3) not reported');
my ($m30) = grep { $_->{id} == 30 } @{ $rec->{machines} };
like(join(' ', @{ $m30->{linked_by} }), qr/address 192\.168\.15\.237/, 'm30 tied by the peer address');
is($m30->{interfaces}[0]{kind}, 'wifi', 'interfaces carry kind');
is($m30->{interfaces}[0]{yours}, 1, 'interface marked yours');
is_deeply([ map { $_->{name} } @{ $m30->{hostnames} } ], ['lenny-air'], 'hostnames with sources');
is(scalar @{ $rec->{leases} }, 1, 'lease at your address');
is($rec->{reservations}[0]{name}, 'lenny', 'reservation of your MAC');
is_deeply($rec->{orphan_interfaces}, ['de:ad:00:00:00:01'], 'interface without a machine noted');
my ($unk) = grep { $_->{mac} eq 'ab:cd:ef:00:00:01' } @{ $rec->{hint_macs} };
is($unk->{known}, 0, 'unknown hinted MAC flagged');

my $mm = NetMgr::WhoAmI::mismatches($rec, hints => $hints, peer_addr => '192.168.15.237', is_loopback => 0);
my %code = map { ($_->{code} => $_->{text}) } @$mm;
like($code{multi_machine}, qr/2 machine records for your MACs: b0:3c:dc:3e:f0:99 is m30 lenny-air; 00:e0:4c:68:00:b4 is m48 lenny/,
     'two records for one laptop');
like($code{name_mismatch}, qr/you say lenny, but here address 192\.168\.15\.237 is m30 lenny-air/,
     'name mismatch names the address and the record');
like($code{unknown_mac}, qr/ab:cd:ef:00:00:01 is not known/, 'unknown MAC');
like($code{peer_ip_other_mac}, qr/de:ad:00:00:00:01/, 'another MAC recorded at your address');
ok(!$code{peer_not_yours}, 'peer address is one you listed');
my $mm2 = NetMgr::WhoAmI::mismatches($rec, hints => NetMgr::WhoAmI::normalize_hints(ips => '10.0.2.15'),
                                     peer_addr => '192.168.15.237', is_loopback => 0);
ok(grep({ $_->{code} eq 'peer_not_yours' } @$mm2), 'NAT/forward: daemon sees an address you did not list');

# select errors are reported, not fatal
my $bad = NetMgr::WhoAmI::collect_records(sub { die "Table 'x' doesn't exist\n" },
    peer_ips => ['1.2.3.4'], hints => $hints);
ok($bad->{errors} && @{ $bad->{errors} }, 'query errors collected');
is_deeply($bad->{machines}, [], '... and the result is still well-formed');

# ---- the daemon handler with a stub DB --------------------------------------------
package StubDBH {
    sub new { bless { db => $_[1], log => [] }, $_[0] }
    sub selectall_arrayref {
        my ($self, $sql, $attr, @bind) = @_;
        push @{ $self->{log} }, $sql;
        $sql =~ /\ASELECT (.*?) FROM (\w+) WHERE (.*?)(?: ORDER BY (\w+)(?: (ASC|DESC))?)? LIMIT (\d+)\z/
            or die "stub: unexpected SQL: $sql\n";
        my ($cols, $table, $where, $lim) = ($1, $2, $3, $6);
        my @conds;
        if ($where =~ /\Ahost = \? AND cluster_member IS NOT NULL\z/) {
            my $h = shift @bind;
            @conds = (sub { ($_[0]{host} // '') eq $h && defined $_[0]{cluster_member} });
        } else {
            my @or;
            for my $part (split / OR /, $where) {
                $part =~ /\A(\w+) IN \(([?,]+)\)\z/ or die "stub: bad where part $part\n";
                my ($c, $qs) = ($1, $2);
                my $n = () = $qs =~ /\?/g;
                my @v = splice @bind, 0, $n;
                push @or, sub { my $x = $_[0]{$c}; defined $x && grep { $_ eq $x } @v };
            }
            @conds = (sub { my $r = shift; grep { $_->($r) } @or });
        }
        my @rows = grep { my $r = $_; !grep { !$_->($r) } @conds } @{ $self->{db}{$table} || [] };
        splice @rows, $lim if @rows > $lim;
        my @want = map { /AS (\w+)\z/ ? $1 : $_ } split /, (?![^(]*\))/, $cols;
        return [ map { my $r = $_; +{ map { ($_ => $r->{$_}) } @want } } @rows ];
    }
}
package StubDB { sub new { bless { dbh => StubDBH->new($_[1]) }, $_[0] } sub dbh { $_[0]{dbh} } }
package FakeSock {
    sub new { my ($c, %a) = @_; bless {%a}, $c }
    sub peerhost { $_[0]{peerhost} } sub peerport { $_[0]{peerport} }
    sub sockhost { $_[0]{sockhost} } sub sockport { $_[0]{sockport} }
}
package TestMgr {
    our @ISA = ('NetMgr::Manager');
    sub _send { push @{ $_[0]{sent} }, $_[2] }
    sub _log  { }
}
package main;

sub mgr {
    return bless {
        config          => { forward => { allow_peers => '' }, repair => {}, diag => {}, debug => {} },
        db              => StubDB->new(\%DB),
        cluster         => { self_name => 'nas3', role => 'master', name => 'grfx.com' },
        cluster_runtime => { role => 'master', master_member => 'nas3' },
        version         => 'test-1',
        started_at      => 1797797561,
        clients         => {},
        sent            => [],
    }, 'TestMgr';
}
sub whoami_reply {
    my ($m, $cli, $line) = @_;
    @{ $m->{sent} } = ();
    $m->_handle_line($cli, $line);
    my $r = parse_line($m->{sent}[-1]);
    return $r;
}

{
    my $m = mgr();
    my $cli = { sock => FakeSock->new(peerhost => '192.168.15.237', peerport => 50123,
                                      sockhost => '192.168.15.104', sockport => 7531),
                peer => '192.168.15.237:50123', via => '192.168.15.104:7531',
                kind => 'consumer', ident => 'net-whoami.1', hop => 0, auth => undef };
    my $r = whoami_reply($m, $cli,
        'WHOAMI hostname=lenny macs=b0:3c:dc:3e:f0:99,00:e0:4c:68:00:b4 ips=192.168.15.237');
    is($r->{verb}, 'OK', 'WHOAMI parses and dispatches');
    my $kv = $r->{kv};
    is($kv->{daemon_member}, 'nas3', 'daemon identity');
    is($kv->{daemon_role}, 'master', 'live role');
    is($kv->{peer_addr}, '192.168.15.237', 'peer address as seen');
    is($kv->{via}, '192.168.15.104:7531', 'listener it arrived on');
    is($kv->{is_loopback}, 0, 'not loopback');
    is($kv->{mesh_member}, 'nas3', 'address recorded as a mesh member (the forward case)');
    is($kv->{hello_ident}, 'net-whoami.1', 'HELLO identity');
    is($kv->{auth}, 'none', 'not authenticated');
    is($kv->{machines}, '30,48', 'machine ids tied to the caller');
    like($kv->{allowed}, qr/\bpublish_self\b/, 'mesh member may publish_self without a key');
    like($kv->{denied},  qr/\bupdate\b/, 'but may not update');
    my $perms = NetMgr::WhoAmI::decode_blob($kv->{perms_b64});
    my ($ps) = grep { $_->{name} eq 'publish_self' } @$perms;
    like($ps->{why}, qr/mesh member/, 'perms blob explains');
    my $rec = NetMgr::WhoAmI::decode_blob($kv->{records_b64});
    is_deeply([ sort map { $_->{id} } @{ $rec->{machines} } ], [30, 48], 'records blob: machines');
    is($rec->{mesh_rows}[0]{cluster_member}, 'nas3', 'records blob: the peers row');
    ok(scalar(grep { $_->{code} eq 'multi_machine' } @{ $rec->{mismatches} }), 'records blob: mismatches');
    ok(!defined $kv->{db_error}, 'no db_error');
    is($kv->{mismatch_count}, scalar @{ $rec->{mismatches} }, 'mismatch_count');
    my $sqls = $m->{db}{dbh}{log};
    ok(!grep({ !/ LIMIT \d+\z/ } @$sqls), 'every query is LIMITed');
    unlike($r->{kv}{records_b64} . join('', values %$kv), qr/BEGIN|PRIVATE|ssh-rsa AAAA/, 'no key material in the reply');

    # Failed AUTH is remembered with its reason and fingerprint.
    $cli->{auth_failed} = { key_id => 'claude@spectre-vbox', fingerprint => 'SHA256:abc', at => 1,
        reason => 'no chat-key match',
        tiers => [ 'allowed_signers+authorized_keys: ssh-keygen rc=255: Could not verify signature.',
                   'allowed_chat: ssh-keygen rc=255: Could not verify signature.',
                   'chat_authorized_keys: no chat-key match' ] };
    $kv = whoami_reply($m, $cli, 'WHOAMI')->{kv};
    is($kv->{auth}, 'failed', 'auth failed state');
    is($kv->{auth_failed_fingerprint}, 'SHA256:abc', 'fingerprint of the refused key');
    like($kv->{auth_failed_reason},
         qr/allowed_signers\+authorized_keys, allowed_chat \(Could not verify signature\.\); chat_authorized_keys \(no chat-key match\)/,
         'reason groups the lists that refused it');

    # Verified key with may_update.
    delete $cli->{auth_failed};
    $cli->{auth} = { key_id => 'claude@x', verified => 1, scope => 'full', fingerprint => 'SHA256:def',
                     may_update => 1, may_internet => 0, may_debug => 0, may_repair => 0 };
    $kv = whoami_reply($m, $cli, 'WHOAMI')->{kv};
    is($kv->{auth}, 'verified', 'verified');
    is($kv->{auth_scope}, 'full', 'scope');
    is($kv->{may_update}, 1, 'may_update flag');
    like($kv->{allowed}, qr/\bupdate\b.*\bfull\b.*\bforward\b/, 'full key: update, full, forward');
    ok($kv->{allowed} !~ /\binternet\b/, '... but not internet');

    # No database: still answers, says so.
    my $m2 = mgr(); delete $m2->{db};
    $kv = whoami_reply($m2, { %$cli, auth => undef }, 'WHOAMI')->{kv};
    is($kv->{db_error}, 'no database', 'db_error without a DB');
    is($kv->{whoami}, 1, '... and the rest of the reply is there');
}

{   # loopback caller: full trust, whatever is behind it
    my $m = mgr();
    my $cli = { sock => FakeSock->new(peerhost => '127.0.0.1', peerport => 1, sockhost => '127.0.0.1', sockport => 7531),
                peer => '127.0.0.1:1', via => '127.0.0.1:7531', kind => undef, ident => undef, auth => undef };
    my $kv = whoami_reply($m, $cli, 'WHOAMI')->{kv};
    is($kv->{is_loopback}, 1, 'loopback');
    is($kv->{loopback_trust}, 'full', 'loopback = full trust');
    ok(defined $kv->{loopback_origin}, 'origin reported (' . $kv->{loopback_origin} . ')');
    like($kv->{allowed}, qr/\bupdate\b/, 'loopback may update');
    like($kv->{allowed}, qr/\bcontrol\b/, 'loopback may use control verbs');
    ok(!exists $kv->{hello_kind}, 'WHOAMI works before HELLO (no HELLO: hello_kind left out)');
}

# ---- shared predicates == the handlers' old inline checks ---------------------------
{
    my $m = mgr();
    my $lb   = { sock => FakeSock->new(peerhost => '127.0.0.1') };
    my $anon = { sock => FakeSock->new(peerhost => '192.168.15.9') };
    my $upd  = { sock => FakeSock->new(peerhost => '192.168.15.9'), auth => { verified => 1, may_update => 1 } };
    my $inet = { sock => FakeSock->new(peerhost => '192.168.15.9'), auth => { verified => 1, may_internet => 1 } };
    is($m->_cli_may_update($lb), 1,   'update: loopback');
    is($m->_cli_may_update($anon), 0, 'update: anon refused');
    is($m->_cli_may_update($upd), 1,  'update: may_update key');
    is($m->_cli_may_internet($upd), 0, 'internet: update key refused');
    is($m->_cli_may_internet($inet), 1, 'internet: may_internet key');
    is($m->_cli_may_publish_self($anon), 0, 'publish_self: unknown address refused');
    my $meshc = { sock => FakeSock->new(peerhost => '192.168.15.237') };
    is($m->_cli_may_publish_self($meshc), 1, 'publish_self: mesh-member address');
    is($m->_repair_refusal($anon), undef, 'repair: default allow');
    $m->{config}{repair}{prohibit_unauth} = 'on';
    like($m->_repair_refusal($anon), qr/prohibit_unauth/, 'repair: prohibit_unauth refuses anon');
    is($m->_repair_refusal($upd), undef, '... not a verified key');
    is($m->_repair_refusal($lb), undef, '... not loopback');
    $m->{config}{diag}{prohibit_traceroute} = 'yes';
    like($m->_diag_refusal($lb), qr/prohibit_traceroute/, 'diag: prohibit_traceroute applies to loopback too');
    $m->{config}{debug}{enabled} = 'off';
    is($m->_debug_refusal($lb), 'disabled', 'debug: enabled=off refuses even loopback');

    # The handlers use them: REPAIR's refusal text is unchanged.
    $m->_handle_repair($anon, { kv => { action => 'wifi_cycle' } });
    is($m->{sent}[-1], 'ERR REPAIR: unauthenticated remote callers refused by [repair] prohibit_unauth',
       'REPAIR refusal text unchanged');
    $m->_handle_traceroute($lb, { kv => { target => '1.1.1.1' } });
    is($m->{sent}[-1], 'ERR TRACEROUTE: prohibited by [diag] prohibit_traceroute', 'TRACEROUTE refusal text unchanged');
    $m->_handle_poll($lb, { name => 'x', kv => {} });
    is($m->{sent}[-1], 'ERR POLL disabled ([debug] enabled=off)', 'POLL refusal text unchanged');
}

# ---- client: WHOAMI against old and new daemons ----------------------------------------
package FakeClient {
    our @ISA = ('NetMgr::Client');
    sub new { bless { reply => $_[1], sent => [] }, $_[0] }
    sub send_recv { push @{ $_[0]{sent} }, $_[1]; return $_[0]{reply} }
}
package main;
{
    my $c = FakeClient->new("ERR parse: unknown verb 'WHOAMI' at /usr/local/share/perl5/NetMgr/Manager.pm line 1841. ");
    my $w = $c->whoami(hostname => 'lenny', macs => ['b0:3c:dc:3e:f0:99'], ips => '192.168.15.237');
    is($w->{supported}, 0, 'old daemon: not supported, no croak');
    like($w->{error}, qr/unknown verb/, '... with the daemon text');
    is($c->{sent}[0], 'WHOAMI hostname=lenny ips=192.168.15.237 macs=b0:3c:dc:3e:f0:99', 'hints sent as kv');
    is(FakeClient->new('ERR verb WHOAMI not handled')->whoami->{supported}, 0, 'parser-only daemon: not supported');
    ok(!eval { FakeClient->new('ERR something broke')->whoami; 1 }, 'other ERR croaks');
    ok(!eval { FakeClient->new(undef)->whoami; 1 }, 'no reply croaks');
    my $ok = 'OK whoami=1 peer_addr=1.2.3.4 perms_b64=' . NetMgr::WhoAmI::encode_blob([{ name => 'observe', allowed => 1 }])
           . ' records_b64=' . NetMgr::WhoAmI::encode_blob({ machines => [{ id => 5 }] });
    my $w2 = FakeClient->new($ok)->whoami;
    is($w2->{supported}, 1, 'new daemon: supported');
    is($w2->{kv}{peer_addr}, '1.2.3.4', 'flat kv');
    is($w2->{perms}[0]{name}, 'observe', 'perms decoded');
    is($w2->{records}{machines}[0]{id}, 5, 'records decoded');
}

# ---- local inventory parsers --------------------------------------------------------------
{
    my $link = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
             . "2: enp0s3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\\    link/ether 08:00:27:01:4a:74 brd ff:ff:ff:ff:ff:ff\n"
             . "11: as0t0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1420 qdisc fq_codel state UNKNOWN mode DEFAULT group default qlen 200\\    link/none \n"
             . "5: wlan0\@phy0: <BROADCAST> mtu 1500\\    link/ether AA:BB:CC:DD:EE:01 brd ff:ff:ff:ff:ff:ff\n";
    my $addr = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
             . "2: enp0s3    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic noprefixroute enp0s3\\       valid_lft 1sec\n"
             . "2: enp0s3    inet6 fe80::7de:6836:1fac:8e3e/64 scope link noprefixroute \\       valid_lft forever\n"
             . "11: as0t0    inet 172.27.224.1/22 brd 172.27.227.255 scope global as0t0\\       valid_lft forever\n";
    my $macs = NetMgr::WhoAmI::parse_ip_link($link);
    is_deeply($macs, { enp0s3 => '08:00:27:01:4a:74', wlan0 => 'aa:bb:cc:dd:ee:01' }, 'ip -o link: MACs, loopback dropped');
    my $nics = NetMgr::WhoAmI::parse_ip_addr($addr, $macs);
    my %n = map { ($_->{iface} => $_) } @$nics;
    is_deeply($n{enp0s3}{ips}, ['10.0.2.15', 'fe80::7de:6836:1fac:8e3e'], 'ip -o addr: addresses per NIC');
    is($n{as0t0}{mac}, undef, 'tunnel: no MAC, still listed');
    ok($n{wlan0}, 'NIC without addresses kept');
    my $h = NetMgr::WhoAmI::hints_from_local({ hostname => 'spectre-vbox', nics => $nics });
    is_deeply($h->{ips}, ['10.0.2.15', '172.27.224.1'], 'hints skip loopback and link-local');
    is_deeply([ sort @{ $h->{macs} } ], ['08:00:27:01:4a:74', 'aa:bb:cc:dd:ee:01'], 'hints carry MACs');

    my $ifc = "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.168.15.9  netmask 255.255.255.0\n"
            . "        ether 00:11:22:33:44:55  txqueuelen 1000  (Ethernet)\n"
            . "em0: flags=8843<UP> metric 0 mtu 1500\n\tether 00:aa:bb:cc:dd:ee\n\tinet 10.1.1.2 netmask 0xffffff00\n";
    my %i = map { ($_->{iface} => $_) } @{ NetMgr::WhoAmI::parse_ifconfig($ifc) };
    is($i{eth0}{mac}, '00:11:22:33:44:55', 'ifconfig (net-tools): MAC');
    is_deeply($i{em0}{ips}, ['10.1.1.2'], 'ifconfig (BSD): address');

    my $ipc = "Windows IP Configuration\r\n\r\n   Host Name . . . . . . . . . . . . : LENNY\r\n\r\n"
            . "Wireless LAN adapter Wi-Fi:\r\n\r\n   Physical Address. . . . . . . . . : B0-3C-DC-3E-F0-99\r\n"
            . "   IPv4 Address. . . . . . . . . . . : 192.168.15.237(Preferred) \r\n\r\n"
            . "Ethernet adapter Ethernet 2:\r\n\r\n   Media State . . . . . . . . . . . : Media disconnected\r\n"
            . "   Physical Address. . . . . . . . . : 00-E0-4C-68-00-B4\r\n";
    my %w = map { ($_->{iface} => $_) } @{ NetMgr::WhoAmI::parse_ipconfig($ipc) };
    is($w{'Wi-Fi'}{mac}, 'b0:3c:dc:3e:f0:99', 'ipconfig: MAC, dashes to colons');
    is_deeply($w{'Wi-Fi'}{ips}, ['192.168.15.237'], 'ipconfig: (Preferred) stripped');
    is($w{'Ethernet 2'}{mac}, '00:e0:4c:68:00:b4', 'ipconfig: disconnected adapter keeps its MAC');
}

# ---- warnings / rendering / comparison ---------------------------------------------------------
{
    my $local = { hostname => 'spectre-vbox', hints => { ips => ['10.0.2.15'], macs => [] }, nics => [],
                  key => { key_id => 'claude@spectre-vbox', file => '/k', fingerprint => 'SHA256:x' } };
    my $fwd = { endpoint => '10.0.2.2:7531', supported => 1, local => $local, status => {},
        kv => { daemon_member => 'nas3', peer_addr => '127.0.0.1', peer_port => 4, via => '127.0.0.1:7531',
                is_loopback => 1, loopback_origin => 'forward', peer_process => 'sshd', peer_pid => 9,
                auth => 'none', daemon_addrs => '192.168.15.104' },
        perms => [], records => {} };
    my $w = join "\n", @{ NetMgr::WhoAmI::warnings($fwd) };
    like($w, qr/sees you as 127\.0\.0\.1 over TCP from sshd \(pid 9\): you are coming through a forward or tunnel and get loopback \(full\) trust/,
         'forward warning');
    like($w, qr/you dialed 10\.0\.2\.2, but nas3 accepted the connection on 127\.0\.0\.1:7531/, 'dialed address is not where the daemon accepted it');

    my $nat = { endpoint => '192.168.15.104:7531', supported => 1, local => $local, status => {},
        kv => { daemon_member => 'nas3', peer_addr => '192.168.15.237', is_loopback => 0, auth => 'failed',
                auth_failed_key_id => 'claude@spectre-vbox', auth_failed_fingerprint => 'SHA256:x',
                auth_failed_reason => 'refused by every list', mesh_member => 'nas3',
                mesh_row => '192.168.15.237:7531', daemon_addrs => '192.168.15.104' },
        perms => [], records => {}, mismatches => [{ code => 'multi_machine', text => 'two machine records for your MACs' }] };
    $w = join "\n", @{ NetMgr::WhoAmI::warnings($nat) };
    like($w, qr/sees you as 192\.168\.15\.237, which is none of this host's addresses/, 'NAT warning');
    like($w, qr/records your address 192\.168\.15\.237 as itself \(nas3\)/, 'address recorded as the daemon itself');
    like($w, qr/your key claude\@spectre-vbox \(SHA256:x\) is not accepted here/, 'key refused');
    like($w, qr/two machine records/, 'mismatches carried into warnings');
    unlike($w, qr/you dialed/, 'dialed the daemon\'s own address: no warning');

    my $old = { endpoint => '127.0.0.1:7531', supported => 0, reconstructed => 1, local => $local,
        unsupported_reason => "parse: unknown verb 'WHOAMI' at /x line 1.", sock_local => '127.0.0.1:5',
        status => { cluster_member => 'nas3', cluster_role => 'master', started_at => 7 },
        records => { machines => [] }, mismatches => [] };
    like(join("\n", @{ NetMgr::WhoAmI::warnings($old) }), qr/127\.0\.0\.1:7531 is answered by nas3, not this host/,
         'reconstruction: loopback port answered by another host');

    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    my $t1 = NetMgr::WhoAmI::render_text($fwd);
    my $t2 = NetMgr::WhoAmI::render_text($old);
    my $t3 = NetMgr::WhoAmI::render_text({ endpoint => '1.2.3.4:7531', error => 'connect: timeout' });
    my $t4 = NetMgr::WhoAmI::render_local($local);
    like($t1, qr/loopback: full trust/, 'render: loopback trust shown');
    like($t2, qr/RECONSTRUCTION/, 'render: reconstruction labelled');
    unlike($t2, qr/ at \/x line/, 'render: perl location stripped from the daemon error');
    like($t3, qr/unreachable: connect: timeout/, 'render: unreachable');
    like($t4, qr/signs as claude\@spectre-vbox/, 'render: local key');

    my $old2 = { %$old, endpoint => '10.0.2.2:7531' };
    my $cmp = NetMgr::WhoAmI::compare_views([$old, $old2, $nat, { endpoint => '9.9.9.9:7531', error => 'x' }]);
    like($cmp, qr/one daemon \(nas3, same started_at\) answers at 127\.0\.0\.1:7531 and 10\.0\.2\.2:7531/,
         'compare: same daemon at two endpoints');
    like($cmp, qr/your key fares differently/, 'compare: auth differs');
    like($cmp, qr/unreachable/, 'compare: unreachable row');
    is(scalar(@warn), 0, 'no perl warnings while rendering') or diag(join '', @warn);
}

# ==== review fixes ===========================================================================

# (2) The permission report covers every verb and OBSERVE kind the daemon dispatches.
{
    my $src = do { local (@ARGV, $/) = ("$FindBin::Bin/../lib/NetMgr/Manager.pm"); <> };
    my ($obs)  = $src =~ /^sub _handle_observe \{(.*?)^\}/ms;
    my ($line) = $src =~ /^sub _handle_line \{(.*?)^\}/ms;
    my @kinds = NetMgr::WhoAmI::_uniq($obs =~ /\$kind eq '([a-z0-9_]+)'/g);
    my @verbs = NetMgr::WhoAmI::_uniq(($line =~ /\$verb eq '([A-Z_]+)'/g),
                                      ($line =~ m{\$line =~ /\^\\s\*([A-Z_]+)\\s}g));
    cmp_ok(scalar @kinds, '>', 40, 'OBSERVE kinds extracted from _handle_observe (' . scalar(@kinds) . ')');
    cmp_ok(scalar @verbs, '>', 40, 'verbs extracted from _handle_line (' . scalar(@verbs) . ')');
    ok((grep { $_ eq 'FORWARD_TO' } @verbs), '... including the FORWARD_TO intercept');
    my $perms = NetMgr::WhoAmI::permissions({ loopback => 0, verified => 0 });
    my (%ck, %cv);
    for my $p (@$perms) {
        my $c = NetMgr::WhoAmI::parse_covers($p->{covers});
        $ck{$_} = $p->{name} for @{ $c->{kinds} };
        $cv{$_} = $p->{name} for @{ $c->{verbs} };
    }
    my @nok = grep { !$ck{$_} } @kinds;
    my @nov = grep { !$cv{$_} } @verbs;
    is_deeply(\@nok, [], 'every OBSERVE kind is in some permission covers list') or diag("missing kinds: @nok");
    is_deeply(\@nov, [], 'every verb is in some permission covers list') or diag("missing verbs: @nov");
    my %k = map { $_ => 1 } @kinds; my %vb = map { $_ => 1 } @verbs;
    is_deeply([ grep { !$k{$_} } sort keys %ck ], [], 'no covers list names a kind the daemon lacks');
    is_deeply([ grep { !$vb{$_} } sort keys %cv ], [], 'no covers list names a verb the daemon lacks');
    is($ck{$_}, 'open_writes', "ungated OBSERVE $_ reported as open_writes")
        for qw(isp_link isp_link_delete lost_device_delete ap_exclude regen_dnsmasq regen_hosts forward ap_self);
    is($cv{$_}, 'open_writes', "ungated verb $_ reported as open_writes") for qw(GONE TRIGGER HEARTBEAT FORWARD_TO);
    is($ck{$_}, 'identity_only', "as=NAME-only OBSERVE $_ reported as identity_only")
        for qw(dhcp_range_delete sms_contact sms_service sms_contact_delete dhcp_reservation);
    my ($ow) = grep { $_->{name} eq 'open_writes' } @$perms;
    ok($ow->{allowed}, 'open_writes: allowed for an anonymous remote caller');
    like($ow->{why}, qr/isp_link_delete.*regen_dnsmasq.*GONE, TRIGGER, HEARTBEAT/, '... and the text names them');
    my ($io) = grep { $_->{name} eq 'identity_only' } @{ NetMgr::WhoAmI::permissions({ reserve_unverified_ok => 1 }) };
    like($io->{why}, qr/SMS alarm contacts/, 'identity_only text names the SMS writes');
    is_deeply(NetMgr::WhoAmI::parse_covers('OBSERVE kind=a,b; FOO BAR(x y) SUBSCRIBE(t1, t2)'),
              { kinds => ['a', 'b'], verbs => ['OBSERVE', 'FOO', 'BAR', 'SUBSCRIBE'] }, 'parse_covers');
}

# (3) Shared private addresses (docker0, virbr0, VirtualBox NAT) do not tie other hosts' machines.
{
    my %D = (
        machines   => [ { id => 1, primary_name => 'spectre-vbox' }, { id => 99, primary_name => 'nas3' } ],
        hostnames  => [ { machine_id => 1, name => 'spectre-vbox', source => 'self', last_seen => 'x' },
                        { machine_id => 99, name => 'nas3', source => 'self', last_seen => 'x' } ],
        interfaces => [ { mac => '08:00:27:01:4a:74', machine_id => 1,  kind => 'ethernet' },
                        { mac => '02:42:11:22:33:44', machine_id => 99, kind => 'ethernet' } ],
        addresses  => [ { mac => '08:00:27:01:4a:74', family => 'v4', addr => '10.0.2.15',      source => 'spectre-vbox:self' },
                        { mac => '02:42:11:22:33:44', family => 'v4', addr => '172.17.0.1',     source => 'nas3:self' },
                        { mac => '02:42:11:22:33:44', family => 'v4', addr => '192.168.15.250', source => 'nas3:arp' } ],
        dhcp_leases => [ { mac => '02:42:11:22:33:44', ip => '192.168.15.99', hostname => 'nas3-docker' } ],
        dhcp_reservations => [], aliases => [], friendly_names => [],
    );
    my $sel = sub {
        my (%q) = @_;
        [ map { +{ %$_ } } grep { my $r = $_;
            grep { my $c = $_; defined $r->{$c} && grep { $_ eq $r->{$c} } @{ $q{any}{$c} } } keys %{ $q{any} } }
          @{ $D{ $q{table} } } ];
    };
    my $h = NetMgr::WhoAmI::normalize_hints(hostname => 'spectre-vbox', macs => '08:00:27:01:4a:74',
                                            ips => '10.0.2.15,172.17.0.1');
    my $r = NetMgr::WhoAmI::collect_records($sel, peer_ips => [], hints => $h);
    is_deeply([ map { $_->{id} } @{ $r->{machines} } ], [1], 'a shared hint address does not pull in nas3');
    my ($dock) = grep { $_->{addr} eq '172.17.0.1' } @{ $r->{ip_addresses} };
    is($dock->{other_mac}, 1, '... the row is listed as another MAC');
    ok(!grep({ $_->{mac} eq '02:42:11:22:33:44' } @{ $r->{leases} }), '... and its leases are not yours');
    my $mm = NetMgr::WhoAmI::mismatches($r, hints => $h, peer_addr => undef);
    ok(!grep({ $_->{code} eq 'name_mismatch' } @$mm), 'no false name_mismatch through 172.17.0.1');
    # The observed peer address still ties whatever MAC holds it.
    my $r2 = NetMgr::WhoAmI::collect_records($sel, peer_ips => ['192.168.15.250'], hints => $h);
    ok(grep({ $_->{id} == 99 } @{ $r2->{machines} }), 'the peer address itself is still followed');
    # A local caller: the daemon's own addresses count like hints, its MACs like hinted MACs.
    my $r3 = NetMgr::WhoAmI::collect_records($sel, peer_ips => [], hints => { macs => [], ips => [] },
                 self_ips => ['10.0.2.15', '172.17.0.1'], self_macs => ['08:00:27:01:4a:74']);
    is_deeply([ map { $_->{id} } @{ $r3->{machines} } ], [1], 'local caller: own MACs link, a shared bridge address does not');
    my $nics = [ { iface => 'enp0s3',  mac => '08:00:27:01:4a:74', ips => ['10.0.2.15'] },
                 { iface => 'docker0', mac => '02:42:aa:bb:cc:dd', ips => ['172.17.0.1'] },
                 { iface => 'virbr0',  mac => '52:54:00:00:00:01', ips => ['192.168.122.1'] },
                 { iface => 'lxcbr0',  mac => '00:16:3e:00:00:00', ips => ['10.0.3.1'] },
                 { iface => 'VirtualBox Host-Only Network', mac => '0a:00:27:00:00:0c', ips => ['192.168.56.1'] } ];
    my $hh = NetMgr::WhoAmI::hints_from_local({ hostname => 'x', nics => $nics });
    is_deeply($hh->{ips},  ['10.0.2.15'], 'hints leave out virtual bridge addresses');
    is_deeply($hh->{macs}, ['08:00:27:01:4a:74'], '... and their MACs (lxcbr0 00:16:3e:00:00:00 is on every LXC host)');
}

# (4) --skip matches addresses, endpoints, resolved names and member names.
{
    my %dns = ('mediapc' => ['192.168.15.236', '192.168.223.236'], 'mediapc.grfx.com' => ['192.168.15.236']);
    my $res = sub { my $c = NetMgr::WhoAmI::canon_ip($_[0]); defined $c ? ($c) : @{ $dns{ lc $_[0] } || [] } };
    my $s = NetMgr::WhoAmI::skip_matcher(['mediapc', '10.0.2.2:7531,fd00::1'], resolve => $res);
    ok($s->('192.168.223.236', 7531), 'a name skips every address it resolves to');
    ok($s->('mediapc.grfx.com', 7531), '... and other names for those addresses');
    ok($s->('192.168.15.250', 7531, 'mediapc'), '... and the member of that name at any address');
    ok($s->('10.9.9.9', 7531, 'MediaPC.grfx.com'), '... short and case-insensitive');
    ok($s->('10.0.2.2', 7531), 'host:port token');
    ok(!$s->('10.0.2.2', 7532), '... only on that port');
    ok($s->('FD00:0::1', 7531), 'v6 literal, any spelling');
    ok(!$s->('192.168.15.104', 7531, 'nas3'), 'others pass');
    ok(!NetMgr::WhoAmI::skip_matcher([])->('1.2.3.4', 7531), 'no --skip: nothing skipped');
    my @views = ({ endpoint => '192.168.15.104:7531', status => { cluster_member => 'nas3', cluster_mesh => 'nas3:up mediapc:up zmc1:up' },
                   peers => [ { cluster_member => 'mediapc', host => '192.168.15.250', port => 7531, last_seen => 'b' },
                              { cluster_member => 'zmc1', host => '192.168.15.20', port => 7531, last_seen => 'a' } ] });
    my @t = NetMgr::WhoAmI::mesh_targets(\@views, skip => $s);
    is_deeply([ map { $_->{member} } @t ], ['zmc1'], 'mesh fan-out: mediapc skipped by name at an address --skip never named');
}

# (5) A WHOAMI read that gets some other OK (a late STATUS reply) is a desync, not an answer.
{
    ok(!eval { FakeClient->new('OK version=1.2 started_at=1797797561 cluster_member=nas3')->whoami; 1 },
       'OK without whoami=1 croaks');
    like($@, qr/out of sync/, '... as out of sync');
}

# (6) The fallback matches names case-insensitively, like the daemon's SQL.
{
    require NetMgr::Where;
    my %D = (
        hostnames  => [ { machine_id => 7, name => 'LENNY', source => 'dhcp', last_seen => 'x' },
                        { machine_id => 8, name => 'myxpc', source => 'dhcp', last_seen => 'x' } ],
        machines   => [ { id => 7, primary_name => 'Lenny-Air' }, { id => 8, primary_name => 'myxpc' } ],
        aliases => [], friendly_names => [ { machine_id => 7, name => 'Lenny' } ],
        addresses => [], interfaces => [], dhcp_leases => [], dhcp_reservations => [],
    );
    my @wheres;
    my $snap = sub {     # what an old daemon's SUBSCRIBE snapshot does with the WHERE
        my ($table, $where) = @_;
        push @wheres, $where;
        my $ast = NetMgr::Where::parse($where);
        return [ map { +{ %$_ } } grep { NetMgr::Where::eval_ast($ast, $_) } @{ $D{$table} } ];
    };
    is(NetMgr::WhoAmI::where_clause(any => { name => ['lenny', 'x'] }, nocase => ['name']),
       "name LIKE 'lenny' OR name LIKE 'x'", 'nocase columns become LIKE');
    my $h = NetMgr::WhoAmI::normalize_hints(hostname => 'Lenny');
    my $r = NetMgr::WhoAmI::collect_records(NetMgr::WhoAmI::snapshot_select($snap), peer_ips => [], hints => $h);
    is_deeply([ sort map { $_->{via} } @{ $r->{hostname_matches} } ],
              ['friendly name Lenny', 'hostname LENNY (dhcp)'], 'stored LENNY / Lenny found for the hint lenny');
    my $mm = NetMgr::WhoAmI::mismatches($r, hints => $h);
    ok(!grep({ $_->{code} eq 'name_unknown' } @$mm), 'no false "no machine here is called lenny"');
    my $r2 = NetMgr::WhoAmI::collect_records(NetMgr::WhoAmI::snapshot_select($snap), peer_ips => [],
                 hints => NetMgr::WhoAmI::normalize_hints(hostname => 'my_pc'));
    is_deeply($r2->{hostname_matches}, [], "LIKE's '_' wildcard over-match (myxpc for my_pc) is filtered out");
    is_deeply(NetMgr::WhoAmI::filter_rows({ any => { name => ['ab'], id => [3] }, nocase => ['name'] },
                  [ { name => 'AB' }, { name => 'abc' }, { id => 3 }, { id => 4 } ]),
              [ { name => 'AB' }, { id => 3 } ], 'filter_rows');
}

# (7) --all-daemons does not re-ask an answered member; the comparison does not invent forwards.
{
    my @views = (
        { endpoint => 'localhost:7531', sock_peer => '127.0.0.1:7531', supported => 1,
          status => { cluster_member => 'spectre-vbox', started_at => 5, cluster_mesh => 'spectre-vbox:up nas3:up zmc1:up' },
          kv => { daemon_member => 'spectre-vbox', via => '127.0.0.1:7531', peer_addr => '127.0.0.1', is_loopback => 1 },
          peers => [ { cluster_member => 'nas3', host => '192.168.15.104', port => 7531, last_seen => 'x' },
                     { cluster_member => 'zmc1', host => '192.168.15.20', port => 7531, last_seen => 'x' } ] },
        { endpoint => 'nas3:7531', sock_peer => '192.168.15.104:7531', supported => 1,
          status => { cluster_member => 'nas3', started_at => 9 },
          kv => { daemon_member => 'nas3', via => '192.168.15.104:7531', peer_addr => '192.168.15.9' } },
    );
    my @t = NetMgr::WhoAmI::mesh_targets(\@views);
    is_deeply([ map { $_->{member} } @t ], ['zmc1'], 'nas3 answered (as nas3:7531): not asked again at 192.168.15.104');
    is_deeply([ NetMgr::WhoAmI::mesh_targets(\@views, asked => { '192.168.15.20:7531' => 1 }) ], [], 'asked endpoints skipped');

    my $same = { %{ $views[0] }, endpoint => '127.0.0.1:7531' };
    my $cmp = NetMgr::WhoAmI::compare_views([ $views[0], $same ]);
    unlike($cmp, qr/forward/, 'same daemon at localhost:7531 and 127.0.0.1:7531, both direct: no forward claim');
    my @blind = map { +{ endpoint => $_, supported => 0, status => {} } } qw(1.1.1.1:7531 2.2.2.2:7531);
    unlike(NetMgr::WhoAmI::compare_views(\@blind), qr/one daemon/, "views without member/started_at ('?') are not grouped");
    my $nat = { endpoint => '10.0.2.2:7531', sock_peer => '10.0.2.2:7531', supported => 1,
                status => { cluster_member => 'nas3', started_at => 9 },
                kv => { daemon_member => 'nas3', via => '127.0.0.1:7531', peer_addr => '127.0.0.1', is_loopback => 1 } };
    like(NetMgr::WhoAmI::compare_views([ $views[1], $nat ]),
         qr/one daemon \(nas3, same started_at\) answers at nas3:7531 and 10\.0\.2\.2:7531: 10\.0\.2\.2:7531 \(arrives on 127\.0\.0\.1:7531\) reaches it through a forward/,
         'a real forward is named, the direct endpoint is not');
}

# (8) The dialed-address check uses the exact listener (via), not a capped address list.
{
    my @many = (map({ "192.168.$_.1" } 1 .. 4), map({ sprintf '2607:fb91:ac6:4634::%x', $_ } 1 .. 14));
    my $v = { endpoint => '[fd00:192:168:15:251::1]:7531', sock_peer => '[fd00:192:168:15:251::1]:7531', supported => 1,
              local => { hostname => 'x', addrs => ['fd00:192:168:15::9'] }, status => {},
              kv => { daemon_member => 'gateway2', peer_addr => 'fd00:192:168:15::9', is_loopback => 0,
                      via => 'fd00:192:168:15:251::1:7531', daemon_addrs => join(',', @many[0 .. 15]) } };
    unlike(join("\n", @{ NetMgr::WhoAmI::warnings($v) }), qr/you dialed/, 'direct dial past the 16th address: no forward warning');
    my $v2 = { %$v, endpoint => '[FD00:192:168:15:251:0:0:1]:7531', sock_peer => undef };
    unlike(join("\n", @{ NetMgr::WhoAmI::warnings($v2) }), qr/you dialed/, '... whatever the v6 spelling');
    my $v3 = { %$v, kv => { %{ $v->{kv} }, via => '192.168.15.251:7531' } };
    like(join("\n", @{ NetMgr::WhoAmI::warnings($v3) }),
         qr/you dialed fd00:192:168:15:251::1, but gateway2 accepted the connection on 192\.168\.15\.251:7531/,
         'a different listener is a forward/NAT');
    my $v4 = { %$v, endpoint => 'localhost:7531', sock_peer => '127.0.0.1:7531',
               kv => { %{ $v->{kv} }, via => '127.0.0.1:7531', is_loopback => 1, loopback_origin => 'local', daemon_member => 'x' } };
    unlike(join("\n", @{ NetMgr::WhoAmI::warnings($v4) }), qr/you dialed/, 'a name is judged by the address the socket reached');
    is(NetMgr::WhoAmI::canon_ip('::FFFF:10.0.0.1'), '10.0.0.1', 'canon_ip: v4-mapped');
}

# (9) Forwarders are recognised by exe/argv[0], and by comm cut to 15 characters.
{
    is(NetMgr::WhoAmI::classify_loopback_process({ comm => 'systemd-socket-' }), 'forward',
       'comm truncated to 15 chars (systemd-socket-proxyd)');
    is(NetMgr::WhoAmI::classify_loopback_process({ comm => 'systemd-journal' }), 'local', '... not every 15-char comm');
    is(NetMgr::WhoAmI::classify_loopback_process({ comm => 'worker', exe => 'socat' }), 'forward', 'exe basename');
    is(NetMgr::WhoAmI::classify_loopback_process({ comm => 'net-whoami', exe => 'perl' }), 'local', 'a script under perl is local');
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/net"; mkdir "$d/31"; mkdir "$d/31/fd";
    open my $t, '>', "$d/net/tcp" or die;
    print $t "  sl  local_address rem_address   st\n",
             "   1: 0100007F:C738 0100007F:1D6B 01 00000000:00000000 00:00000000 00000000     0        0 555 1 0000000000000000 20 4 30 10 -1\n";
    close $t;
    symlink 'socket:[555]', "$d/31/fd/3" or die;
    symlink '/lib/systemd/systemd-socket-proxyd', "$d/31/exe" or die;
    open my $c, '>', "$d/31/comm" or die; print $c "systemd-socket-\n"; close $c;
    open my $a, '>', "$d/31/cmdline" or die; print $a "/lib/systemd/systemd-socket-proxyd\x00127.0.0.1:7531\x00"; close $a;
    my $p = NetMgr::WhoAmI::loopback_peer_process(proc => $d, peer_port => 51000, local_port => 7531, user_of => sub { 'root' });
    is($p->{exe}, 'systemd-socket-proxyd', 'exe link read');
    is($p->{argv0}, 'systemd-socket-proxyd', 'argv[0] read');
    is(NetMgr::WhoAmI::classify_loopback_process($p), 'forward', 'systemd-socket-proxyd = a forward');
    is(NetMgr::WhoAmI::process_name($p), 'systemd-socket-proxyd', 'shown under its full name');
}

# (10) One representation: UTF-8 bytes on both paths; terminal and --json output are valid UTF-8.
{
    my $blob = NetMgr::WhoAmI::encode_blob({ machines => [ { id => 5, primary_name => "Caf\x{e9}",
        friendly_name => "Kev\x{2019}s Mac", hostnames => [], aliases => [], interfaces => [], linked_by => ['your MAC aa:bb:cc:dd:ee:ff'] } ] });
    my $rec = NetMgr::WhoAmI::decode_blob($blob);
    my $m = $rec->{machines}[0];
    is($m->{primary_name}, "Caf\xc3\xa9", 'decode_blob: text comes back as UTF-8 bytes');
    is($m->{friendly_name}, "Kev\xe2\x80\x99s Mac", '... above U+00FF too');
    is($m->{id}, 5, '... numbers stay numbers');
    my $view = { endpoint => '1.2.3.4:7531', supported => 1, status => {}, perms => [], records => $rec,
                 kv => { daemon_member => 'nas3', peer_addr => '9.9.9.9', peer_port => 1, via => '1.2.3.4:7531', auth => 'none' },
                 local => { hostname => 'h', hints => { ips => [], macs => [] } } };
    my $old  = { endpoint => '1.2.3.4:7531', supported => 0, reconstructed => 1, status => { cluster_member => 'nas3' },
                 records => { machines => [ { %$m, primary_name => "Caf\xc3\xa9", friendly_name => "Kev\xe2\x80\x99s Mac" } ] },
                 local => { hostname => 'h' } };
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    for my $case ([ 'WHOAMI path', NetMgr::WhoAmI::render_text($view) ],
                  [ 'reconstruction', NetMgr::WhoAmI::render_text($old) ],
                  [ '--json', NetMgr::WhoAmI::report_json({ hostname => 'h' }, [ $view, $old ], compare => 1) ]) {
        my ($what, $text) = @$case;
        open my $fh, '>', \my $buf or die;
        print $fh $text;
        close $fh;
        my $copy = $buf;
        ok(utf8::decode($copy), "$what: printed output is valid UTF-8");
        like($copy, qr/Caf\x{e9}/, "$what: Cafe (e-acute) intact");
        like($copy, qr/Kev\x{2019}s Mac/, "$what: Kev's (U+2019) intact");
    }
    is(scalar(@warn), 0, 'no "Wide character" warnings') or diag(join '', @warn);
    require JSON::PP;
    my $j = JSON::PP->new->utf8->decode(NetMgr::WhoAmI::report_json({}, [ $view ]));
    is($j->{views}[0]{records}{machines}[0]{friendly_name}, "Kev\x{2019}s Mac", '--json decodes as UTF-8 to the right text');
}

# (11) A local signing failure is shown, whatever AUTH state the daemon reports.
{
    my $err = "ssh-keygen sign timed out (8s). Is the key '/k' passphrase-protected?";
    my $pend = { endpoint => '1.2.3.4:7531', supported => 1, status => {}, perms => [], records => {},
                 local => { hostname => 'h' },
                 kv => { daemon_member => 'nas3', peer_addr => '9.9.9.9', peer_port => 1, via => '1.2.3.4:7531',
                         auth => 'pending', auth_key_id => 'me@h' },
                 auth_attempt => { ok => 0, key_id => 'me@h', error => $err } };
    my $t = NetMgr::WhoAmI::render_text($pend);
    like($t, qr/pending    AUTH started for me\@h.*\n  local      sign-in did not finish: ssh-keygen sign timed out/,
         'auth=pending: the local signing error is shown next to it');
    like(join("\n", @{ NetMgr::WhoAmI::warnings($pend) }), qr/sign-in did not finish \(the daemon shows AUTH pending\): ssh-keygen/,
         '... and warned');
    my $none = { %$pend, kv => { %{ $pend->{kv} }, auth => 'none' }, auth_attempt => { ok => 0, error => 'no key_file' } };
    like(NetMgr::WhoAmI::render_text($none), qr/none       not authenticated\n  local      sign-in did not finish: no key_file/,
         'auth=none after --auth: the reason is shown');
    my $old = { endpoint => '1.2.3.4:7531', supported => 0, status => {}, local => { hostname => 'h' }, records => {},
                auth_attempt => { ok => 0, key_id => 'me@h', error => $err } };
    unlike(join("\n", @{ NetMgr::WhoAmI::warnings($old) }), qr/not accepted here/, 'old daemon: a local failure is not "not accepted"');
    like(NetMgr::WhoAmI::render_text($old), qr/not done   sign-in did not finish/, '... rendered as not done');
    my $ref = { %$old, auth_attempt => { ok => 0, key_id => 'me@h', error => 'AUTH failed: no match' } };
    like(join("\n", @{ NetMgr::WhoAmI::warnings($ref) }), qr/your key me\@h is not accepted here: AUTH failed/,
         '... a daemon refusal still is');
    like(NetMgr::WhoAmI::compare_views([ $pend, $ref ]), qr/pending \(sign-in did not finish\)/, 'comparison says so too');
}

# (12) Empty fields are left out of the WHOAMI reply; 0 flags stay.
{
    my $m = mgr();
    my $cli = { sock => FakeSock->new(peerhost => '192.168.15.9', peerport => 5, sockhost => '192.168.15.104', sockport => 7531),
                peer => '192.168.15.9:5', via => '192.168.15.104:7531', kind => undef, ident => undef, auth => undef };
    my $r = whoami_reply($m, $cli, 'WHOAMI');
    my $kv = $r->{kv};
    is_deeply([ grep { $kv->{$_} eq '' } sort keys %$kv ], [], 'no field is sent as ""');
    ok(!exists $kv->{$_}, "$_ left out when empty") for qw(hello_kind hello_ident hint_macs hint_ips machines);
    is($kv->{$_}, 0, "$_=0 still sent") for qw(is_loopback hop);
    unlike($m->{sent}[-1], qr/=""/, 'raw line has no k=""');
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    my $t = NetMgr::WhoAmI::render_text({ endpoint => '192.168.15.104:7531', supported => 1, kv => { whoami => 1 },
                                          status => {}, perms => [], records => {}, local => {} });
    like($t, qr/from       \? via|from       \?/, 'render copes with every optional field missing');
    is(scalar(@warn), 0, '... without perl warnings') or diag(join '', @warn);
}

# ---- bin/net-whoami against fake daemons on 127.0.0.1 (never the real one) ------------------
# Each fake forks per connection and logs every line it receives. Every run
# passes --skip 127.0.0.1:7531, so the local daemon is never dialed.
use IO::Socket::INET ();
use POSIX ();
my @FAKES;
END { kill 'TERM', @FAKES if @FAKES }
sub fake_daemon {
    my (%c) = @_;
    my $srv = IO::Socket::INET->new(Listen => 8, LocalAddr => '127.0.0.1', LocalPort => 0,
                                    Proto => 'tcp', ReuseAddr => 1) or die "fake listen: $!";
    my $port = $srv->sockport;
    my $pid = fork // die "fork: $!";
    if (!$pid) {
        $SIG{PIPE} = 'IGNORE';
        $SIG{CHLD} = 'IGNORE';
        while (1) {
            my $s = $srv->accept or next;
            my $k = fork;
            if (!defined $k || $k) { close $s; next }
            close $srv;
            fake_serve($s, $port, %c);
            POSIX::_exit(0);
        }
    }
    close $srv;
    push @FAKES, $pid;
    return $port;
}
sub fake_serve {
    my ($s, $port, %c) = @_;
    $s->autoflush(1);
    my $log = sub { open my $l, '>>', $c{log} or return; print $l "$port $_[0]\n"; close $l };
    $log->('CONNECT');
    my $auth = 'none';
    my $peers = ref $c{peers} eq 'CODE' ? $c{peers}->() : ($c{peers} || []);
    while (defined(my $line = <$s>)) {
        $line =~ s/\r?\n\z//;
        $log->($line);
        my ($verb) = $line =~ /\A(\S+)/;
        $verb //= '';
        if ($verb eq 'HELLO') { print $s "OK\n" }
        elsif ($verb eq 'STATUS') {
            if ($c{slow_status_once} && !-e $c{slow_status_once}) {
                open my $mk, '>', $c{slow_status_once}; close $mk;
                sleep 3;
            }
            print $s NetMgr::Protocol::format_ok(version => 'fake', started_at => $c{started} // 1,
                cluster_member => $c{member}, cluster_role => 'master', cluster_mesh => $c{mesh} // ''), "\n";
        }
        elsif ($verb eq 'AUTH')          { $auth = 'pending';  print $s "READY nonce=abc123\n" }
        elsif ($verb eq 'AUTH_RESPONSE') { $auth = 'verified'; print $s "OK scope=full\n" }
        elsif ($verb eq 'WHOAMI') {
            print $s NetMgr::Protocol::format_ok(whoami => 1, daemon_member => $c{member},
                daemon_started_at => $c{started} // 1, peer_addr => '127.0.0.1', peer_port => $s->peerport,
                via => "127.0.0.1:$port", is_loopback => 1, loopback_origin => 'local', auth => $auth,
                ($auth eq 'verified' ? (auth_key_id => 'tester@box', auth_scope => 'full') : ()),
                ($auth eq 'pending'  ? (auth_key_id => 'tester@box') : ()),
                perms_b64 => NetMgr::WhoAmI::encode_blob([]),
                records_b64 => NetMgr::WhoAmI::encode_blob({ machines => [] })), "\n";
        }
        elsif ($verb eq 'SUBSCRIBE') {
            my ($sub) = $line =~ /\bsub=(\d+)/;
            if ($line =~ /FROM peers/) {
                print $s NetMgr::Protocol::format_row($sub, 'peers', 'snapshot', %$_), "\n" for @$peers;
            }
            print $s NetMgr::Protocol::format_eos($sub), "\n", "OK sub=$sub\n";
        }
        elsif ($verb eq 'BYE') { print $s "OK\n"; last }
        else { print $s "ERR verb $verb not handled\n" }
    }
    close $s;
}
sub fake_log {
    my ($f, $port) = @_;
    open my $l, '<', $f or return [];
    [ map { chomp; s/\A\Q$port\E //r } grep { /\A\Q$port\E / } <$l> ];
}
sub run_whoami {
    my ($env, @args) = @_;
    my $pid = open(my $fh, '-|') // die "fork: $!";
    if (!$pid) {
        delete $ENV{NET_MGR_LISTEN};
        $ENV{$_} = $env->{$_} for keys %$env;
        open STDERR, '>', File::Spec->devnull;
        exec($^X, "-I$FindBin::Bin/../lib", "$FindBin::Bin/../bin/net-whoami",
             '--skip', '127.0.0.1:7531', '--no-local', '--hostname', 'testhost', @args)
            or POSIX::_exit(127);
    }
    my $out = do { local $/; <$fh> };
    close $fh;
    return ($? >> 8, $out);
}
require File::Spec;

SKIP: {
    my $have = grep { -x "$_/ssh-keygen" } split /:/, $ENV{PATH};
    skip 'ssh-keygen not available', 1 unless $have;
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/home"; mkdir "$d/cfg"; mkdir "$d/cache";
    system('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'tester@box', '-f', "$d/k") == 0
        or skip 'ssh-keygen keygen failed', 1;
    open my $nf, '>', "$d/n" or die; print $nf 'x'; close $nf;
    system("ssh-keygen -q -Y sign -n net-mgr -f $d/k < $d/n > $d/n.sig 2>/dev/null") == 0
        or skip 'ssh-keygen -Y sign unsupported', 1;
    my $log = "$d/fake.log";
    my $p2 = fake_daemon(member => 'm2', mesh => 'm1:up m2:up', started => 22, log => $log);
    my $p1 = fake_daemon(member => 'm1', mesh => 'm1:up m2:up', started => 11, log => $log,
        peers => [ { host => '127.0.0.1', port => $p2, cluster_member => 'm2', last_seen => '2026-12-23 10:00:00' } ]);
    open my $cf, '>', "$d/config" or die; print $cf "[servers]\n"; close $cf;
    my %env = (HOME => "$d/home", XDG_CONFIG_HOME => "$d/cfg", XDG_CACHE_HOME => "$d/cache", NET_MGR_CONF => "$d/config");
    require JSON::PP;

    # (1) --all-daemons --auth: AUTH and hints only to the first daemon.
    my ($rc, $out) = run_whoami(\%env, '--listen', "127.0.0.1:$p1", '--all-daemons', '--auth',
                                '--key-file', "$d/k", '--key-id', 'tester@box', '--json', '--timeout', '5');
    is($rc, 0, 'net-whoami --all-daemons --auth against fakes: exit 0');
    my $j = eval { JSON::PP->new->utf8->decode($out) } || {};
    my %v = map { ($_->{endpoint} => $_) } @{ $j->{views} || [] };
    is($v{'127.0.0.1:7531'}{error}, 'skipped (--skip)', 'the real local daemon is skipped, not dialed');
    my $l1 = join "\n", @{ fake_log($log, $p1) };
    my $l2 = join "\n", @{ fake_log($log, $p2) };
    like($l1, qr/^AUTH key_id=tester\@box$/m, 'first daemon: AUTH sent');
    like($l1, qr/^WHOAMI .*hostname=testhost/m, 'first daemon: hints sent');
    like($l2, qr/^WHOAMI/m, 'mesh member (from a peers row) asked');
    unlike($l2, qr/^AUTH/m, '... but never sent AUTH');
    unlike($l2, qr/^WHOAMI .*(?:hostname|macs|ips)=/m, '... nor hints');
    my $mv = $v{"127.0.0.1:$p2"} || {};
    like($mv->{auth_skipped} // '', qr/--auth signs in only to the first daemon/, 'the view says why AUTH was not tried');
    is($mv->{hints_sent}, 0, '... and that hints were not sent');
    is($v{"127.0.0.1:$p1"}{kv}{auth}, 'verified', 'first daemon: signed in');
    unlike($j->{comparison} // '', qr/your key fares differently/, 'a member not offered the key is not a "fares differently"');

    # --auth-mesh: only for [servers] hosts.
    open $cf, '>', "$d/config" or die; print $cf "[servers]\nm2 = 127.0.0.1:$p2\n"; close $cf;
    unlink $log;
    ($rc, $out) = run_whoami(\%env, '--listen', "127.0.0.1:$p1", '--all-daemons', '--auth', '--auth-mesh',
                             '--key-file', "$d/k", '--key-id', 'tester@box', '--json', '--timeout', '5');
    $l2 = join "\n", @{ fake_log($log, $p2) };
    like($l2, qr/^AUTH key_id=tester\@box$/m, '--auth-mesh: a [servers] member gets AUTH');
    unlike($l2, qr/^WHOAMI .*(?:hostname|macs|ips)=/m, '... still no hints');
    open $cf, '>', "$d/config" or die; print $cf "[servers]\nother = 127.0.0.1:1\n"; close $cf;
    unlink $log;
    run_whoami(\%env, '--listen', "127.0.0.1:$p1", '--all-daemons', '--auth', '--auth-mesh',
               '--key-file', "$d/k", '--key-id', 'tester@box', '--json', '--timeout', '5');
    unlike(join("\n", @{ fake_log($log, $p2) }), qr/^AUTH/m, '--auth-mesh: a member not in [servers] gets none');
    open $cf, '>', "$d/config" or die; print $cf "[servers]\n"; close $cf;

    # (4) --skip applies to discovery: a skipped candidate is never dialed.
    unlink $log;
    ($rc, $out) = run_whoami({ %env, NET_MGR_LISTEN => "127.0.0.1:$p1" }, '--skip', "127.0.0.1:$p1", '--json', '--timeout', '3');
    is($rc, 1, 'discovery with the only candidate skipped: no daemon');
    is_deeply(fake_log($log, $p1), [], '... and the skipped daemon was never contacted');
    $j = eval { JSON::PP->new->utf8->decode($out) } || {};
    like($j->{views}[0]{error} // '', qr/skipped \(--skip\)/, '... the error says it was skipped');
    ok(!-e "$d/cache/net-mgr/last-daemon", '... and nothing was cached as the last daemon');
    ($rc, $out) = run_whoami({ %env, NET_MGR_LISTEN => "127.0.0.1:$p1" }, '--json', '--timeout', '3');
    $j = eval { JSON::PP->new->utf8->decode($out) } || {};
    is($j->{views}[0]{endpoint}, "127.0.0.1:$p1", 'not skipped: discovery finds it');

    # (5) A STATUS reply that misses the timeout does not become the WHOAMI answer.
    my $slow = "$d/slow.mark";
    my $p3 = fake_daemon(member => 'm3', started => 33, log => $log, slow_status_once => $slow);
    unlink $log;
    ($rc, $out) = run_whoami(\%env, '--listen', "127.0.0.1:$p3", '--json', '--timeout', '2');
    $j = eval { JSON::PP->new->utf8->decode($out) } || {};
    my $sv = $j->{views}[0] || {};
    like($sv->{status_error} // '', qr/no STATUS reply within 2s/, 'slow STATUS: reported');
    is($sv->{supported}, 1, '... WHOAMI still answered');
    is($sv->{kv}{whoami}, 1, '... by a real WHOAMI reply, not the late STATUS line');
    is(scalar(grep { $_ eq 'CONNECT' } @{ fake_log($log, $p3) }), 2, '... on a new connection');
}

done_testing;
