package NetMgr::Wg;
# NetMgr::Wg — IPv6 VLANs carried over WireGuard ([ipv6_vlan "<name>"] type =
# wireguard). For members that cannot be reached by an 802.1Q tag or a 6in4
# tunnel: anything behind NAT (a WSL2 VM, a laptop on another network). The
# member dials the hub over UDP, which NAT lets through, and gets an address
# in the VLAN's prefix.
#
# Topology lives in mesh_tunnels, one row per node, kind "wg:<vlan>":
#
#   hub     owner_node = the terminating node; written by an updater with
#           net-tunnel set ... --kind=wg:<vlan> --notes='hub port=51820'
#           server_v4     = address members dial
#           tunnel_prefix = the VLAN prefix (a ULA /64 unless you mean it)
#           provider_id   = the hub's public key   (filled in by the hub)
#           routed_prefix = the hub's VLAN address (prefix::1/128, by the hub)
#   member  owner_node = the member; published by the member itself through
#           publish_self: provider_id = its public key, routed_prefix = its
#           VLAN address (/128, derived from its name), notes = 'member'.
#
# A node joins as a member only when its own config says so
# ([ipv6_vlan "<name>"] type = wireguard); the hub row in the DB is the hub's
# opt-in. Private keys never leave the node (/etc/net-mgr/secrets/wg-<vlan>.key).
#
# Needs the kernel WireGuard module and the `wg` tool (wireguard-tools).
use strict;
use warnings;
use Digest::SHA qw(sha256);
use Socket qw(inet_pton inet_ntop AF_INET6);

our $KEYDIR = '/etc/net-mgr/secrets';
our $DEFAULT_PORT = 51820;
our $KEEPALIVE = 25;

sub valid_vlan { my ($v) = @_; return defined $v && $v =~ /\A[a-z0-9][a-z0-9_-]{0,28}\z/ }
sub kind       { return "wg:$_[0]" }
sub vlan_of    { my ($k) = @_; return (defined $k && $k =~ /\Awg:([a-z0-9][a-z0-9_-]{0,28})\z/) ? $1 : undef }
sub valid_pub  { my ($k) = @_; return defined $k && $k =~ m{\A[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\z} }

# Interface name: wg-<vlan>, or a hashed name when that exceeds IFNAMSIZ.
sub ifname {
    my ($vlan) = @_;
    my $n = "wg-$vlan";
    return length($n) <= 15 ? $n : 'wg-' . substr(unpack('H*', sha256($vlan)), 0, 12);
}

sub is_hub_row { my ($r) = @_; return $r && ($r->{notes} // '') =~ /\bhub\b/ }

sub hub_port {
    my ($r) = @_;
    return (($r->{notes} // '') =~ /\bport=(\d{1,5})\b/ && $1 > 0 && $1 < 65536) ? $1 + 0 : $DEFAULT_PORT;
}

# The top 64 bits of a prefix "fd..::/NN" (NN <= 64), as 8 packed bytes.
sub _net64 {
    my ($cidr) = @_;
    return undef unless defined $cidr && $cidr =~ m{\A([0-9A-Fa-f:]+)/(\d{1,3})\z};
    my ($net, $len) = ($1, $2);
    return undef if $len > 64 || $len < 8;
    my $p = inet_pton(AF_INET6, $net) or return undef;
    return substr($p, 0, 8);
}

sub valid_prefix { return defined _net64($_[0]) }

sub _join { my ($n64, $iid) = @_; return lc inet_ntop(AF_INET6, $n64 . $iid) }

# Hub: prefix::1. Member: interface id from a hash of the node name, so it is
# stable across restarts and re-keys and needs no allocation table.
sub hub_addr {
    my ($prefix) = @_;
    my $n = _net64($prefix) or return undef;
    return _join($n, "\0" x 7 . "\1");
}

sub member_addr {
    my ($prefix, $node) = @_;
    my $n = _net64($prefix) or return undef;
    my $iid = substr(sha256("net-mgr wireguard member $node"), 0, 8);
    $iid = substr(sha256("net-mgr wireguard member $node 2"), 0, 8)
        if unpack('Q>', $iid) <= 1;            # never ::0 or the hub's ::1
    return _join($n, $iid);
}

# What the master accepts from a publish_self 'wg' entry. $old is the current
# row for (node, kind) or undef. Returns (\%row_for_upsert) or (undef, reason).
# A member may set only its own key and address. Nobody can make itself a
# hub this way: a hub row is created by an updater; the hub only fills in its
# key and address.
sub accept_entry {
    my ($e, $old) = @_;
    return (undef, 'not a hash') unless ref $e eq 'HASH';
    my $node = $e->{node};
    return (undef, 'bad node') unless defined $node && $node =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/;
    my $vlan = vlan_of($e->{kind}) or return (undef, 'bad kind');
    return (undef, 'bad public key') unless valid_pub($e->{provider_id});
    my $addr = $e->{routed_prefix} // '';
    return (undef, 'bad address') unless $addr =~ m{\A([0-9a-f:]+)/128\z} && inet_pton(AF_INET6, $1);
    my $role = $e->{role} // 'member';
    if ($role eq 'hub') {
        return (undef, 'hub entry without a hub row') unless is_hub_row($old);
        return (undef, 'hub address does not match prefix')
            unless $addr eq hub_addr($old->{tunnel_prefix} // '') . '/128';
        return ({ owner_node => $node, kind => $e->{kind},
                  provider_id => $e->{provider_id}, routed_prefix => $addr });
    }
    return (undef, 'member entry for a hub row') if is_hub_row($old);
    return (undef, 'bad prefix') unless valid_prefix($e->{tunnel_prefix});
    return (undef, 'member address does not match its name')
        unless $addr eq member_addr($e->{tunnel_prefix}, $node) . '/128';
    return ({ owner_node => $node, kind => $e->{kind}, provider_id => $e->{provider_id},
              routed_prefix => $addr, tunnel_prefix => $e->{tunnel_prefix}, notes => 'member' });
}

# ---- system side (root) -------------------------------------------------

# Run a command (list form, no shell); returns (ok, combined output).
sub run {
    my @cmd = @_;
    my $pid = open(my $fh, '-|');
    return (0, "fork: $!") unless defined $pid;
    if (!$pid) {
        open STDERR, '>&', \*STDOUT;
        exec { $cmd[0] } @cmd or do { print "exec $cmd[0]: $!\n"; exit 127 };
    }
    local $/;
    my $out = <$fh> // '';
    close $fh;
    $out =~ s/\s+\z//;      # not chomp: $/ is undef here
    return ($? == 0 ? 1 : 0, $out);
}

sub have_wg {
    for my $d (split /:/, ($ENV{PATH} || '') . ':/usr/bin:/usr/sbin:/bin:/sbin') {
        return "$d/wg" if length $d && -x "$d/wg";
    }
    return undef;
}

# Load or create this node's key for a VLAN. Returns (public key) or
# (undef, error). The private key file is 0600 and never read into a log.
sub keypair {
    my ($vlan, $dir) = @_;
    $dir //= $KEYDIR;
    my $wg = have_wg() or return (undef, 'wg not installed (wireguard-tools)');
    my $path = "$dir/wg-$vlan.key";
    unless (-s $path) {
        unless (-d $dir) { mkdir $dir, 0700 or return (undef, "mkdir $dir: $!") }
        my ($ok, $key) = run($wg, 'genkey');
        return (undef, "wg genkey failed" . ($ok ? " (unexpected output)" : "")) unless $ok && $key =~ m{\A[A-Za-z0-9+/]{43}=\z};
        my $old = umask 077;
        my $okw = open(my $fh, '>', "$path.new");
        umask $old;
        return (undef, "write $path: $!") unless $okw;
        print $fh "$key\n";
        close $fh or return (undef, "write $path: $!");
        rename "$path.new", $path or return (undef, "rename $path: $!");
    }
    my $pid = open(my $fh, '-|');
    return (undef, "fork: $!") unless defined $pid;
    if (!$pid) {
        open STDIN, '<', $path or exit 1;
        open STDERR, '>', '/dev/null';
        exec $wg, 'pubkey' or exit 127;
    }
    my $pub = do { local $/; <$fh> } // '';
    close $fh;
    $pub =~ s/\s+\z//;
    return valid_pub($pub) ? ($pub) : (undef, 'wg pubkey failed');
}

# Current peers on an interface: { pubkey => { allowed => 'a,b', endpoint => } }
sub peers {
    my ($if) = @_;
    my ($ok, $out) = run(have_wg() || 'wg', 'show', $if, 'dump');
    return undef unless $ok;
    my @l = split /\n/, $out;
    shift @l;                                   # the interface's own line
    my %p;
    for (@l) {
        my ($pub, undef, $ep, $allowed) = split /\t/;
        $p{$pub} = { endpoint => $ep, allowed => $allowed } if defined $pub;
    }
    return \%p;
}

# Bring an interface to the wanted state, idempotently. Arguments:
#   if, key_path, addr (cidr), listen_port (optional),
#   peers => [ { pub, allowed => [cidr...], endpoint, keepalive } ],
#   routes => [cidr...]
# Peers not listed are removed. Returns a list of change descriptions; dies
# with a message on failure.
sub apply {
    my (%a) = @_;
    my $wg = have_wg() or die "wg not installed (wireguard-tools)\n";
    my $if = $a{if};
    my @did;
    my ($exists) = run('ip', 'link', 'show', 'dev', $if);
    unless ($exists) {
        my ($ok, $out) = run('ip', 'link', 'add', 'dev', $if, 'type', 'wireguard');
        die "ip link add $if: $out\n" unless $ok;
        push @did, "created $if";
    }
    my $p = "/proc/sys/net/ipv6/conf/$if/disable_ipv6";
    if (-w $p && open my $fh, '>', $p) { print $fh "0\n"; close $fh }

    my @set = ($wg, 'set', $if, 'private-key', $a{key_path});
    push @set, 'listen-port', $a{listen_port} if $a{listen_port};
    my ($ok, $out) = run(@set);
    die "wg set $if: $out\n" unless $ok;

    my $have = peers($if) || {};
    my %want = map { $_->{pub} => $_ } @{ $a{peers} || [] };
    for my $pub (sort keys %$have) {
        next if $want{$pub};
        run($wg, 'set', $if, 'peer', $pub, 'remove');
        push @did, "removed peer " . substr($pub, 0, 8);
    }
    for my $pub (sort keys %want) {
        my $w = $want{$pub};
        my $allowed = join(',', @{ $w->{allowed} || [] });
        my $cur = $have->{$pub};
        my $same = $cur && join(',', sort split /,/, $cur->{allowed} // '')
                           eq join(',', sort @{ $w->{allowed} || [] })
                 && (!$w->{endpoint} || ($cur->{endpoint} // '') eq $w->{endpoint});
        next if $same;
        my @c = ($wg, 'set', $if, 'peer', $pub, 'allowed-ips', $allowed);
        push @c, 'endpoint', $w->{endpoint} if $w->{endpoint};
        push @c, 'persistent-keepalive', $w->{keepalive} if $w->{keepalive};
        ($ok, $out) = run(@c);
        die "wg set $if peer: $out\n" unless $ok;
        push @did, ($cur ? 'updated' : 'added') . " peer " . substr($pub, 0, 8) . " ($allowed)";
    }

    my (undef, $addrs) = run('ip', '-6', '-o', 'addr', 'show', 'dev', $if);
    (my $bare = $a{addr}) =~ s{/\d+\z}{};
    unless ($addrs =~ /\binet6 \Q$bare\E\//) {
        ($ok, $out) = run('ip', '-6', 'addr', 'add', $a{addr}, 'dev', $if, 'nodad');
        ($ok, $out) = run('ip', '-6', 'addr', 'add', $a{addr}, 'dev', $if) if !$ok && $out =~ /nodad/i;
        die "ip addr add $a{addr} dev $if: $out\n" unless $ok;
        push @did, "address $a{addr}";
    }
    my (undef, $link) = run('ip', '-o', 'link', 'show', 'dev', $if);
    unless ($link =~ /[<,]UP[,>]/) {
        ($ok, $out) = run('ip', 'link', 'set', 'dev', $if, 'up');
        die "ip link set $if up: $out\n" unless $ok;
        push @did, "up";
    }
    for my $r (@{ $a{routes} || [] }) {
        my (undef, $rt) = run('ip', '-6', 'route', 'show', $r, 'dev', $if);
        next if length $rt;
        ($ok, $out) = run('ip', '-6', 'route', 'replace', $r, 'dev', $if);
        die "ip route $r dev $if: $out\n" unless $ok;
        push @did, "route $r";
    }
    return @did;
}

sub remove {
    my ($if) = @_;
    my ($ok, $out) = run('ip', 'link', 'del', 'dev', $if);
    return $ok ? () : ($out);
}

1;
