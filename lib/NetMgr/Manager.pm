package NetMgr::Manager;
# Main net-mgr daemon. Listens on a TCP socket, accepts producer
# observations + subscriber connections, applies UPSERTs to MySQL,
# detects state transitions, and (in stage-2) streams matching rows
# to subscribers.
#
# Stage 1 (this module): producer side only.
#   - HELLO/OBSERVE/GONE/BYE handling
#   - DB upsert + event-logging based on change-info
#   - ERR/OK replies
#
# Stage 2 will add SUBSCRIBE/UNSUB/TRIGGER and streaming.

use strict;
use warnings;
use Carp qw(croak);
use IO::Socket::INET;
use IO::Socket::IP;     # IPv6-capable listener (control plane); INET kept for dnsmasq event listeners
use NetMgr::Addr qw(split_hostport join_hostport local_addrs addr_in_prefix);
use NetMgr::Vlan ();
use NetMgr::Wg ();
use NetMgr::Tunnel ();
use NetMgr::Ddns ();
use NetMgr::Caps ();
use IO::Select;
use Time::HiRes qw(time);
use FindBin ();
use POSIX ();
use NetMgr::Protocol qw(parse_line format_ok format_err format_row format_eos format_ready);
use NetMgr::Where    qw(parse eval_ast);
use NetMgr::ChatArchive ();
use NetMgr::Auth     ();
use NetMgr::Mesh     ();
use NetMgr::Election ();
use NetMgr::AutoDiscover ();
use NetMgr::WhoAmI ();

# Logical tables a SUBSCRIBE may target.
# NOTE: this is a qw() list — '#' does NOT start a comment inside it, so any
# prose added between the parens silently becomes an allowed table name.
# Keep commentary out here, above the list.
#
# bitchat_locations is position HISTORY, the most sensitive data this daemon
# carries, and it sits in this OPEN list rather than %SUBSCRIBABLE_AUTH for a
# structural reason rather than a judgement that it is harmless: no
# SUBSCRIBABLE_AUTH table has a Relay _apply_ handler, so AUTH-gated tables do
# not replicate at all, and gating this one would confine every claim to the
# bridge that happened to hear it. Revisit alongside an authenticating relay;
# until then the protection is that the fleet is private and nas3 is not
# Internet-reachable (see IPV6-TRANSPORT-SPEC.md, "Exposure model").
# pending_tasks is the fleet's outstanding-work queue. It is readable here
# rather than in %SUBSCRIBABLE_AUTH because the AUTH list demands FULL scope,
# which would put the queue out of reach of exactly the debug-capable operator
# key that needs to see why a push has not landed. It does not replicate: that
# is decided by @REPLICATED in Relay.pm, not by membership here, and keeping it
# out of there also keeps it clear of the relay's DELETE gap (task_done deletes
# rows, and a table with no _delete_ handler leaves followers holding zombies).
my %SUBSCRIBABLE = map { $_ => 1 } qw(
    machines hostnames interfaces addresses ports aps
    associations dhcp_leases events aliases dhcp_vars
    subnet_routers friendly_names wifi_sockets lost_devices
    peers uplinks isp_links
    forwarding_rules zone_classes interface_zones wifi_zones
    audit_annotations wifi_scan_results wifi_radio_state
    chat_sessions chat_members chat_messages chat_presence
    host_keys dhcp_ranges dhcp_reservations
    mesh_tunnels node_capabilities bitchat_peers
    bitchat_relay_packets
    bitchat_locations
    wan_services wan_service_candidates wan_service_health
    public_dns_servers sms_contacts sms_services
    pending_tasks containers
);

# Tables whose contents are sensitive (credentials etc.); SUBSCRIBE
# is allowed only when the calling connection has completed AUTH.
my %SUBSCRIBABLE_AUTH = map { $_ => 1 } qw(
    isp_secrets
    chat_authorized_keys
);

sub new {
    my ($class, %args) = @_;
    croak "config required" unless $args{config};
    croak "db required"     unless $args{db};
    my $log_fh = $args{log_fh};
    $log_fh = \*STDERR unless defined $log_fh;
    my $self = bless {
        config    => $args{config},
        db        => $args{db},
        log_fh    => $log_fh,
        listeners => {},      # fd → { sock, host, port }
        select    => undef,
        clients   => {},      # fd → { sock, source/consumer, buffer, peer }
        triggers  => {},      # pid → { cli_fd, name, started_at } pending TRIGGER WAITs
        dnsmasq_listeners => {}, # "host:port" → { sock, host, port, buffer }
        started_at => time(),    # for STATUS uptime reporting
        stop      => 0,
        auth_state => NetMgr::Auth::new_state(
            signers_path    => '/etc/net-mgr/allowed_signers',
            authorized_keys => $> == 0 ? '/root/.ssh/authorized_keys'
                                       : ((getpwuid($>))[7] // '') . '/.ssh/authorized_keys',
        ),
        # Chat-only authorization: a dedicated, lower-privilege key list.
        # A key here may use the chat verbs but gets scope='chat' — NO
        # mesh-mutation rights (FORWARD/NAT/SET_GATEWAY) and no access to
        # auth-gated tables. Independent of ~/.ssh/authorized_keys (no
        # fallback) so chat access is decoupled from SSH login, and being on
        # allowed_signers is not required (that grants far more than chat needs).
        chat_auth_state => NetMgr::Auth::new_state(
            signers_path    => '/etc/net-mgr/allowed_chat',
            authorized_keys => undef,
        ),
        # Self-update authorization: a dedicated allowlist of keys permitted to
        # fire `self_update` (git pull --ff-only + reinstall) over the mesh — so
        # an authorized operator can redeploy a node without ssh, but a merely
        # auth'd peer cannot. Strict (no authorized_keys fallback). A key here can
        # AUTH (Tier 3) and is flagged may_update; loopback/local root is exempt.
        update_auth_state => NetMgr::Auth::new_state(
            signers_path    => '/etc/net-mgr/allowed_updaters',
            authorized_keys => undef,
        ),
        # he_net (internet-uplink) authorization: a dedicated allowlist of keys
        # permitted to drive `he_net` (bring the HE 6in4 tunnel up/down) over the
        # mesh. Same model as allowed_updaters — a key here can AUTH (Tier 4) and
        # is flagged may_internet; loopback/local root is exempt. Lets an operator
        # manage a gateway's uplink without full scope or ssh.
        internet_auth_state => NetMgr::Auth::new_state(
            signers_path    => '/etc/net-mgr/allowed_internet',
            authorized_keys => undef,
        ),
        # debug/query authorization: a dedicated allowlist of keys permitted to
        # run POLL (read-only state probes — ipv6/ifaces/routes/fw_state) over the
        # mesh. Same model as above — a key here can AUTH (Tier 5) and is flagged
        # may_debug; loopback/local root is exempt. This allowlist only RESTRICTS
        # when it exists AND [debug] enabled is on; absent file = POLL is open
        # (back-compat), [debug] enabled=off = POLL is refused for everyone.
        debug_auth_state => NetMgr::Auth::new_state(
            signers_path    => '/etc/net-mgr/allowed_debug',
            authorized_keys => undef,
        ),
        # repair authorization: a dedicated allowlist of keys permitted to drive
        # REPAIR (host-maintenance actions: wifi_cycle, ethernet_cycle,
        # dhcp_cycle, conn_up/down) over the mesh. Same model as allowed_updaters
        # — a key here can AUTH (Tier 7) and is flagged may_repair; loopback/local
        # root is exempt. Kept separate from allowed_updaters so a REPAIR-capable
        # operator can bounce a wedged link without also being able to redeploy
        # the tree (scope minimization — one file per cap).
        repair_auth_state => NetMgr::Auth::new_state(
            signers_path    => '/etc/net-mgr/allowed_repairers',
            authorized_keys => undef,
        ),
        version => _read_version(),
        cluster => _load_cluster_state($args{config}),
    }, $class;
    return $self;
}

# The code version reported by STATUS — the git describe string stamped
# into share/net-mgr/version at `make install` (falls back to the source
# tree's .version for from-source runs, else 'unknown').
sub _read_version {
    for my $f ('/usr/local/share/net-mgr/version',
               (__FILE__ =~ m{(.*)/lib/NetMgr/Manager\.pm$} ? "$1/.version" : ())) {
        next unless defined $f && -r $f;
        open my $fh, '<', $f or next;
        chomp(my $v = <$fh> // '');
        close $fh;
        return $v if length $v;
    }
    return 'unknown';
}

# Parse [cluster] config into a normalised state hash. Returns a
# hashref with defaults filled in even when [cluster] is absent —
# absent config means a single-node "cluster" (this host alone),
# which always has quorum and is its own master.
sub _load_cluster_state {
    my ($cfg) = @_;
    my $c = $cfg->{cluster} // {};
    my @members;
    my $auto_spec;
    if (defined $c->{members}) {
        # The directive may be a literal comma-list ("kc-qernel,nas3")
        # or an auto-discovery directive ("auto:DMZ", "auto:Private/lab",
        # bare "auto"). Auto-mode starts with an empty members list;
        # the daemon fills it in periodically via NetMgr::AutoDiscover.
        my $raw = $c->{members};
        $raw =~ s/^\s+|\s+$//g;
        if (my $spec = NetMgr::AutoDiscover::parse_spec($raw)) {
            $auto_spec = $spec;
        } else {
            @members = grep { length }
                       map  { s/^\s+|\s+$//gr }
                       split /,/, $raw;
        }
    }
    # Default membership: auto-discover / follow. A node joins the cluster
    # automatically — no [cluster] section required — finding the other net-mgr
    # instances itself instead of a hand-maintained roster. role=excluded opts
    # back out; role=master (set explicitly, e.g. on nas3) makes a node the
    # authority. Everyone else defaults to follower (see role default below).
    if (!defined $c->{members} && ($c->{role} // 'follower') ne 'excluded') {
        $auto_spec = NetMgr::AutoDiscover::parse_spec('auto');
    }
    # Cluster identity: [cluster] name, else [cluster] domain, else the DNS
    # domain ([dns] domain). The cluster name defaults to the domain.
    my $domain = $c->{domain};
    $domain //= $cfg->{dns}{domain} if ref $cfg->{dns} eq 'HASH';
    $domain =~ s/^\s+|\s+$//g if defined $domain;
    $domain = undef unless defined $domain && length $domain;
    my $cluster_name = $c->{name};
    $cluster_name =~ s/^\s+|\s+$//g if defined $cluster_name;
    $cluster_name = $domain unless defined $cluster_name && length $cluster_name;
    my $self_name = _local_member_name();
    my %state = (
        members          => \@members,
        auto_spec        => $auto_spec,        # undef = static members
        name             => $cluster_name,     # cluster identity; defaults to domain
        domain           => $domain,           # defaults to [dns] domain
        role             => $c->{role}        // 'follower',  # auto|master|follower|excluded; default follow
        master           => $c->{master},     # config override: NAME == self → claim; else follow NAME
        priority         => $c->{priority}    // 100,
        prefer_lan       => exists $c->{prefer_lan} ? ($c->{prefer_lan} ? 1 : 0) : 1,
        internet_facing  => $c->{internet_facing},        # 0|1|undef (=auto)
        election_interval=> $c->{election_interval} // 60,
        self_name        => $self_name,
        is_member        => (!@members || grep { $_ eq $self_name } @members) ? 1 : 0,
        # Self-declared capabilities — this daemon's claim of what
        # it can do. Comma-separated tag list. Treated as advisory
        # by peers (each peer's local %peer_caps is authoritative
        # for what THEY grant — see _load_peer_caps).
        capabilities     => _split_caps($c->{capabilities}),
        # Local authority table: peer name → arrayref of capability
        # tags this daemon grants. Source: /etc/net-mgr/peers (or
        # the path given by [cluster] peers_file). This is THIS
        # daemon's opinion of who's allowed to do what; election
        # filters use it. Other daemons may have different opinions
        # — operator's job to keep them in sync.
        peers_file       => $c->{peers_file} // '/etc/net-mgr/peers',
        peer_caps        => _load_peer_caps($c->{peers_file}
                                            // '/etc/net-mgr/peers'),
    );
    return \%state;
}

sub _split_caps {
    my ($s) = @_;
    return [] unless defined $s && length $s;
    return [ grep { length } map { s/^\s+|\s+$//gr } split /[,\s]+/, $s ];
}

# Load /etc/net-mgr/peers (or whatever path was configured).
# Format is one peer per line, "name: cap1, cap2, ...". Lines
# starting with # are comments; blank lines are ignored. An empty
# capability list ("name:") means the peer is recognised but
# granted nothing — useful for explicitly denying all capabilities.
# Missing file = empty table (no peers granted anything; equivalent
# to a one-node deployment).
sub _load_peer_caps {
    my ($path) = @_;
    my %caps;
    return \%caps unless -r $path;
    open my $fh, '<', $path or return \%caps;
    while (my $line = <$fh>) {
        $line =~ s/[\r\n]+\z//;
        $line =~ s/\s*#.*//;
        $line =~ s/^\s+|\s+$//g;
        next unless length $line;
        if ($line =~ /^([\w.-]+)\s*:\s*(.*)$/) {
            my ($name, $rest) = ($1, $2);
            $caps{$name} = _split_caps($rest);
        }
    }
    close $fh;
    return \%caps;
}

# Identity used in cluster rosters. Hostname's first label (so the
# config can reasonably use bare names like 'kc-qernel' rather than
# fully-qualified). Override via env for testing.
sub _local_member_name {
    return $ENV{NET_MGR_CLUSTER_NAME} if defined $ENV{NET_MGR_CLUSTER_NAME};
    require Sys::Hostname;
    my $h = Sys::Hostname::hostname();
    $h =~ s/\..*//;
    return $h;
}

# ---- logging ----------------------------------------------------------
# Method named _log to avoid any collision with the `log` builtin.

sub _log {
    my ($self, $msg) = @_;
    my $fh = $self->{log_fh};
    return unless defined $fh;
    my $ts = _ts();
    print {$fh} "$ts $msg\n";
}

sub _ts {
    my @t = localtime;
    return sprintf "%04d-%02d-%02d %02d:%02d:%02d",
        $t[5]+1900, $t[4]+1, $t[3], $t[2], $t[1], $t[0];
}

# ---- listener / loop --------------------------------------------------

# A host:port the daemon's own forked children (and local tools) can connect()
# to in order to reach us. Derived from the actual bound listeners, never the
# raw bind spec: a wildcard bind (0.0.0.0 / ::, or 'auto' which resolves to it)
# is reachable on loopback, so prefer 127.0.0.1:<port>; otherwise hand back a
# concrete bound address.
sub _self_connect_addr {
    my ($self) = @_;
    my @l = values %{ $self->{listeners} || {} };
    return '127.0.0.1:7531' unless @l;
    for my $b (@l) {
        return "127.0.0.1:$b->{port}"
            if $b->{host} eq '0.0.0.0' || $b->{host} eq '::'
            || $b->{host} eq '::1' || $b->{host} =~ /^127\./;
    }
    my $b = $l[0];
    return join_hostport($b->{host}, $b->{port});   # brackets a v6 host
}

sub start_listener {
    my ($self) = @_;
    # Attach our IPv6 networks first (control VLAN + any he6in4 uplink). A vlan
    # sets control_prefix as a side effect, so its address exists before the v6
    # 'auto' enumeration below picks it up.
    $self->_attach_ipv6_vlans;
    my $spec = $self->{config}{manager}{listen} || 'all';
    my @binds = _resolve_listen_spec($spec, $self->{config}{cluster}{control_prefix},
                                     $self->{config}{manager}{listen_exclude});
    croak "no listen addresses resolved from '$spec'" unless @binds;

    $self->{select} = IO::Select->new;
    for my $b (@binds) {
        # IO::Socket::IP binds either family; V6Only on v6 binds so a v6 listener
        # doesn't shadow the matching v4 one (we bind them as separate sockets).
        my $is_v6 = ($b->{host} // '') =~ /:/;
        my $sock = IO::Socket::IP->new(
            LocalAddr => $b->{host},
            LocalPort => $b->{port},
            Listen    => 16,
            ReuseAddr => 1,
            Proto     => 'tcp',
            ($is_v6 ? (V6Only => 1) : ()),
        );
        if (!$sock) {
            $self->_log("WARN: bind $b->{host}:$b->{port} failed: $!");
            next;
        }
        my $fd = fileno($sock);
        $self->{listeners}{$fd} = { sock => $sock, host => $b->{host}, port => $b->{port} };
        $self->{select}->add($sock);
        $self->_log("listening on $b->{host}:$b->{port}");
    }
    croak "no listeners could be bound from '$spec'" unless %{ $self->{listeners} };
    $self->_start_mesh;
    # One-shot: propagate reservation-time names of hosts that predate the
    # OBSERVE→machines/hostnames wiring into the identity tables. Runs after
    # _start_mesh so replication is up, but before the main loop begins
    # serving OBSERVE traffic. Opt-out via [manager] backfill_reservation_machines=false.
    $self->_backfill_reservation_machines;
    return [ map { $_->{sock} } values %{ $self->{listeners} } ];
}

# Re-evaluate an 'all'/'auto' listen spec against the CURRENT interfaces and
# adjust the bound listeners — bind addresses that appeared (WiFi associated, a
# USB NIC was plugged in) and drop ones whose interface went away. This is what
# keeps a daemon that started before its WiFi was up from staying stuck on
# loopback. Runs from the periodic 'netif' trigger and on SIGHUP (so an
# if-up/down or NetworkManager-dispatcher hook can poke it for an instant
# update). Additive against the LIVE IO::Select — never resets it, so client and
# mesh fds are untouched. A no-op for an explicit address list (static by intent).
sub _recheck_listeners {
    my ($self) = @_;
    my $spec = $self->{config}{manager}{listen} || 'all';
    return unless grep { lc($_) eq 'all' || lc($_) eq 'auto' }
                  map { s/^\s+|\s+$//gr } split /,/, $spec;
    my @want = _resolve_listen_spec($spec, $self->{config}{cluster}{control_prefix},
                                    $self->{config}{manager}{listen_exclude});
    my %want = map { ("$_->{host}|$_->{port}" => $_) } @want;
    my %have;
    for my $fd (keys %{ $self->{listeners} }) {
        my $l = $self->{listeners}{$fd};
        $have{"$l->{host}|$l->{port}"} = $fd;
    }
    # Bind newly-appeared addresses.
    for my $key (sort keys %want) {
        next if $have{$key};
        my $b = $want{$key};
        my $is_v6 = ($b->{host} // '') =~ /:/;
        my $sock = IO::Socket::IP->new(
            LocalAddr => $b->{host}, LocalPort => $b->{port},
            Listen    => 16, ReuseAddr => 1, Proto => 'tcp',
            ($is_v6 ? (V6Only => 1) : ()),
        );
        if (!$sock) { $self->_log("WARN: rebind $b->{host}:$b->{port} failed: $!"); next; }
        my $fd = fileno($sock);
        $self->{listeners}{$fd} = { sock => $sock, host => $b->{host}, port => $b->{port} };
        $self->{select}->add($sock);
        $self->_log("listening on $b->{host}:$b->{port} (interface appeared)");
    }
    # Drop listeners whose address vanished — but never loopback or a wildcard
    # bind, which don't ride a transient interface.
    for my $key (sort keys %have) {
        next if $want{$key};
        my ($host) = split /\|/, $key, 2;
        next if $host eq '127.0.0.1' || $host eq '0.0.0.0'
             || $host eq '::'        || $host eq '::1';
        my $fd = $have{$key};
        my $l  = delete $self->{listeners}{$fd};
        $self->{select}->remove($l->{sock});
        eval { $l->{sock}->close };
        $self->_log("stopped listening on $host:$l->{port} (interface gone)");
    }
    # The set of local interfaces just changed (or might have). Re-publish our
    # interface inventory to the cluster DB so other nodes see our current
    # addresses immediately — without this a WiFi association / USB-NIC plug
    # waits for the next 5-min find-peers sweep to surface us, and the GUI
    # shows our IPs as 'free' until then.
    $self->_register_self_interfaces;
}

# Publish THIS host's machine row + every non-loopback interface (mac, kind,
# and v4 addresses) into the cluster DB. Cluster replication then makes the
# rows visible everywhere — without this, an interface we just brought up is
# unknown to the mesh until another producer (net-discover, ARP, dnsmasq lease)
# happens to notice us. Called on startup (sbin/net-mgr's register_self
# delegates here) and on every netif rescan (_recheck_listeners, above).
# Idempotent: every upsert is keyed by mac / (mac,addr) so re-runs just bump
# last_seen. WiFi interfaces are tagged kind=wifi via /sys/class/net/<n>/wireless.
sub _register_self_interfaces {
    my ($self) = @_;
    my $inv = $self->_collect_self_inventory or return;
    $self->_apply_self_inventory($inv);
    eval { $self->_repair_own_reservations($inv); 1 }
        or $self->_log("reservation self-repair failed: $@");
    # Replication only flows master → followers, so a follower's "self" rows
    # would otherwise stay local — invisible to anyone viewing this host's
    # subnets from another node. Forward to the master so it upserts the same
    # rows and replication carries them back out to the whole cluster.
    $self->_publish_self_to_master($inv);
}

# Snapshot the host's interface inventory — `ip -o link show` for (iface, mac)
# and `ip -br -4 addr show` for the v4 addresses each iface carries. Returns a
# hashref { host, ifaces => [{ name, mac, kind, online, addrs => [v4...] }] }
# or undef when the hostname is empty. Pure (one fork+exec per `ip` call).
# Locally-observed listening TCP sockets: what this host is actually SERVING.
#
# A host knows its own listeners exactly and instantly; a remote port scan only
# guesses, goes stale, and cannot see a service at all when the device does not
# answer probes. That gap is why net-connect's target list has been driven by
# scan data that was weeks old. Self-declaration fixes it at the source.
#
# Loopback-only listeners are skipped deliberately: nothing else can reach them,
# so publishing them would advertise targets that cannot be attached to.
sub _collect_self_ports {
    my ($self) = @_;
    my @out;
    my $ss = eval { `ss -H -ltn 2>/dev/null` } // '';
    for my $line (split /
/, $ss) {
        my @f = split /\s+/, $line;
        my $local = $f[3] // next;                 # e.g. 0.0.0.0:22, [::]:7531
        my ($addr, $port) = $local =~ /^(.*):(\d+)$/ or next;
        $addr =~ s/^\[|\]$//g;
        next if $addr eq '127.0.0.1' || $addr eq '::1';
        next unless $port =~ /^\d+$/ && $port > 0;
        push @out, { port => $port + 0, proto => 'tcp' };
    }
    my %seen;
    return [ grep { !$seen{ $_->{port} }++ } @out ];
}

sub _collect_self_inventory {
    my ($self) = @_;
    require Sys::Hostname;
    my $host = Sys::Hostname::hostname();
    $host =~ s/\..*$//;
    return undef unless length $host;
    # iface -> mac. Strip @parent suffix VLANs add ("enp19s0.10@enp19s0"); the
    # MAC and v4 address rows we care about live on the same key regardless of
    # the VLAN sub-iface.
    my %iface_mac;
    if (open my $lh, '-|', 'ip', '-o', 'link', 'show') {
        while (<$lh>) {
            next unless /^\d+:\s+(\S+?):\s+/;
            my $name = $1;
            $name =~ s/\@.*//;
            next if $name eq 'lo';
            if (m{link/ether\s+([0-9a-f:]+)}i) {
                $iface_mac{$name} = lc $1;
            }
        }
        close $lh;
    }
    my (%iface_addrs, %iface_addrs6, %iface_state);
    if (open my $ah, '-|', 'ip', '-br', '-4', 'addr', 'show') {
        while (<$ah>) {
            chomp;
            my ($iface, $state, @addrs) = split ' ';
            next unless $iface && $iface ne 'lo';
            $iface =~ s/\@.*//;
            $iface_state{$iface} = $state;
            for my $a (@addrs) {
                $a =~ s|/.*||;
                next if $a =~ /^127\./ || $a =~ /^169\.254\./;
                push @{ $iface_addrs{$iface} }, $a;
            }
        }
        close $ah;
    }
    # Same enumeration for v6: skip link-local (fe80::/10) and loopback (::1).
    # ULA (fd00::/8) is included — control-VLAN addresses live there. State is
    # taken from the v4 pass when available; iface-only-on-v6 keeps that pass's
    # state.
    if (open my $ah6, '-|', 'ip', '-br', '-6', 'addr', 'show') {
        while (<$ah6>) {
            chomp;
            my ($iface, $state, @addrs) = split ' ';
            next unless $iface && $iface ne 'lo';
            $iface =~ s/\@.*//;
            $iface_state{$iface} //= $state;
            for my $a (@addrs) {
                $a =~ s|/.*||;
                next if $a =~ /^fe80:/i || $a eq '::1';
                push @{ $iface_addrs6{$iface} }, $a;
            }
        }
        close $ah6;
    }
    my @ifaces;
    for my $name (sort keys %iface_mac) {
        push @ifaces, {
            name      => $name,
            mac       => $iface_mac{$name},
            kind      => ((-d "/sys/class/net/$name/wireless") ? 'wifi' : 'ethernet'),
            online    => (($iface_state{$name} // '') eq 'UP' ? 1 : 0),
            addrs     => $iface_addrs{$name}  // [],   # v4 (back-compat field)
            addrs_v6  => $iface_addrs6{$name} // [],   # v6 (new in this rev)
        };
    }
    # Ports ride the same blob so one publish carries identity, reachability
    # and services together - a consumer never has to correlate three
    # separately-timed sources to answer "what is here and how do I attach".
    my @wg = $self->_wg_local_entries;
    # (an empty list says there are none left; no list, that it is not known)
    require NetMgr::Containers;
    my $containers = eval { [ NetMgr::Containers::collect() ] };
    $self->_log("register_self: containers: $@") if $@;
    return { host => $host, ifaces => \@ifaces,
             ports => $self->_collect_self_ports,
             ($containers ? (containers => $containers) : ()),
             (@wg ? (wg => \@wg) : ()) };
}

# Write the inventory to the local DB: machines + hostnames + interfaces +
# addresses, each upsert wrapped in eval (so a single bad row doesn't poison
# the rest). Called locally on every node, AND on the master when a follower
# OBSERVE-publishes its inventory (so the data lands in the master's DB and
# replicates back out cluster-wide).
sub _apply_self_inventory {
    my ($self, $inv) = @_;
    my $db = $self->{db} or return;
    my $host = $inv->{host};
    return unless defined $host && length $host;
    $self->_wg_apply_entries($inv);
    # One machine row per host, keyed by primary_name (matches the historical
    # convention; the user manages -lx / -air / -vm via /etc/hostname).
    my ($mid) = $db->dbh->selectrow_array(
        "SELECT id FROM machines WHERE primary_name = ?", undef, $host);
    if ($mid) {
        $db->upsert_machine(id => $mid, primary_name => $host, online => 1);
    } else {
        my $r = $db->upsert_machine(primary_name => $host, online => 1);
        $mid = $r->{now}{id} if $r && $r->{now};
    }
    return unless $mid;
    # Route through _upsert so subscribers (followers' net-mgr-relay) actually
    # receive the row via the replication stream. Without this, the row is
    # only in the local DB and won't propagate downstream — the dedup-on-apply
    # in Relay::_apply_hostnames never fires on the follower.
    $self->_upsert('hostnames', 'upsert_hostname',
        machine_id => $mid, name => $host, source => 'self');
    eval { $self->_apply_self_containers($inv); 1 }
        or $self->_log("register_self: containers of $host failed: $@");

    # Self-declared services. Attributed to the host's FIRST non-loopback mac
    # purely because the ports table is keyed that way; the authority for the
    # row is the publishing host itself, which is why source says so. A machine
    # that renumbers its NIC re-publishes and the rows follow, since identity
    # here is the hostname, not the hardware address.
    if (ref($inv->{ports}) eq 'ARRAY' && @{ $inv->{ports} }) {
        my ($anchor_if) = grep { defined $_->{mac} && length $_->{mac} }
                          @{ $inv->{ifaces} || [] };
        if ($anchor_if) {
            my $anchor = $anchor_if->{mac};
            # ports.mac is a FOREIGN KEY onto interfaces.mac, and the interface
            # loop further down is what creates that row — so on a FRESH node
            # the parent does not exist yet and this INSERT dies with
            #   Cannot add or update a child row: a foreign key constraint
            #   fails (`netmgr`.`ports`, CONSTRAINT `fk_ports_iface` ...)
            # killing the daemon at startup, every time, unrecoverably. An
            # established node never hits it because an earlier scan already
            # recorded the interface — which is why it only shows up on a new
            # install (found on spectre-vbox). Create the parent row first.
            eval {
                $db->upsert_interface(
                    mac => $anchor, machine_id => $mid,
                    kind => ($anchor_if->{kind} // 'ethernet'),
                    online => ($anchor_if->{online} ? 1 : 0), live => 1,
                );
            };
            $self->_log("register_self: anchor upsert_interface $anchor failed: $@") if $@;
            # ports.service holds the service NAME (ssh, domain, smtp). It is
            # NOT a provenance field, and writing 'self' into it here was a
            # double fault: every self-registered port rendered as "self" in
            # the report instead of its service, and upsert_port overwrites
            # service whenever it differs — so a port a scan had correctly
            # identified as ssh got clobbered to 'self' the next time its own
            # node registered. Provenance already lives in the source column.
            #
            # getservbyport gives the same name a scanner would. Where
            # /etc/services has no entry (7531, 14500) the column is left
            # NULL and the report falls back to showing the port number,
            # which is honest rather than wrong.
            for my $p (@{ $inv->{ports} }) {
                next unless defined $p->{port} && $p->{port} =~ /^\d+$/;
                my $proto = $p->{proto} // 'tcp';
                my $svc   = $p->{service};
                $svc = getservbyport($p->{port} + 0, $proto)
                    unless defined $svc && length $svc;
                # Guarded for the same reason the interface loop below is: a
                # self-inventory row is a convenience and is never worth
                # aborting startup over.
                eval {
                    $self->_upsert('ports', 'upsert_port',
                        mac     => $anchor,
                        port    => $p->{port} + 0,
                        proto   => $proto,
                        service => $svc);
                };
                $self->_log("register_self: upsert_port $anchor/$p->{port} failed: $@") if $@;
            }

            # Repair what the old code wrote. The loop above only revisits
            # ports that are still open, so anything since closed would keep
            # the bogus value for ever. Scoped to this node's own anchor MAC:
            # every node clears its own on restart, and replication carries
            # the correction to the master.
            eval {
                my $n = $db->dbh->do(
                    "UPDATE ports SET service = NULL
                      WHERE mac = ? AND service = 'self'",
                    undef, $anchor);
                $self->_log("register_self: cleared bogus service='self' on "
                          . ($n + 0) . " port row(s) for $anchor")
                    if $n && $n ne '0E0';
            };
            $self->_log("register_self: service='self' cleanup failed: $@") if $@;
        }
    }
    # Local dedup: a self-registration is authoritative for this machine's
    # name, so make it the SOLE attestation:
    #   (1) drop other-mid bindings for $host (clevo-lx accidentally bound
    #       to clevo-air's machine_id from a prior DHCP correlation)
    #   (2) drop same-mid OTHER-SOURCE bindings (the dhcp source row that
    #       just attests the same fact — redundant once self has spoken,
    #       and the user-visible reason their GUI showed clevo-lx twice)
    # Both cleanups also run cluster-wide via Relay::_apply_hostnames when
    # the self-row above replicates downstream, so leaves (gateways etc.)
    # self-clean too. We don't emit per-row delete events for these — Relay
    # translates AUTHORITY-OF-NAME via the self-source row, not per-row
    # deletes (machine_id translation across nodes is unreliable).
    my $other_mids = $db->dbh->selectall_arrayref(
        "SELECT DISTINCT machine_id FROM hostnames
          WHERE name = ? AND machine_id <> ?",
        { Slice => {} }, $host, $mid);
    my $orphans = 0;
    for my $r (@{ $other_mids || [] }) {
        my @gone = $db->delete_hostname($r->{machine_id}, $host);
        $orphans += scalar @gone;
    }
    my $same_mid_extra = $db->dbh->do(
        "DELETE FROM hostnames
          WHERE machine_id = ? AND name = ? AND source <> 'self'",
        undef, $mid, $host);
    $same_mid_extra = 0 unless $same_mid_extra && $same_mid_extra > 0;
    $orphans += $same_mid_extra;
    $self->_log("register_self: cleared $orphans local stale hostname binding(s) for '$host'")
        if $orphans;
    my $stamp_source = "$host:self";
    my $addr_orphans = 0;
    for my $i (@{ $inv->{ifaces} || [] }) {
        my $mac = $i->{mac};
        next unless defined $mac && length $mac;
        eval {
            $db->upsert_interface(
                mac => $mac, machine_id => $mid,
                kind => ($i->{kind} // 'ethernet'),
                online => ($i->{online} ? 1 : 0), live => 1,
            );
        };
        $self->_log("register_self: upsert_interface $i->{name}/$mac failed: $@") if $@;
        my @live_addrs;
        for my $addr (@{ $i->{addrs} || [] }) {
            eval {
                $db->upsert_address(
                    mac => $mac, family => 'v4', addr => $addr,
                    source => $stamp_source, live => 1,
                );
            };
            if ($@) {
                $self->_log("register_self: upsert_address $mac $addr failed: $@");
            } else {
                push @live_addrs, $addr;
            }
        }
        # Same for v6 (publish_self started carrying addrs_v6 in this rev; older
        # producers omit the key, which leaves the loop empty — safe).
        my @live_addrs6;
        for my $addr (@{ $i->{addrs_v6} || [] }) {
            eval {
                $db->upsert_address(
                    mac => $mac, family => 'v6', addr => $addr,
                    source => $stamp_source, live => 1,
                );
            };
            if ($@) {
                $self->_log("register_self: upsert_address $mac $addr (v6) failed: $@");
            } else {
                push @live_addrs6, $addr;
            }
        }
        # Self-wins for addresses: this MAC's current v4 addresses are the
        # ground truth. Retire observation-sourced rows (arp/nmap/DHCP) for
        # the same MAC that name a DIFFERENT addr — they're describing IPs
        # this NIC no longer holds. Preserves :self, :net-reserve, audit:*,
        # and unrecognized sources. Mirror-cleanup runs on every follower
        # via Relay::_apply_addresses when the self row above replicates.
        my $placeholders = @live_addrs ? join(',', ('?') x @live_addrs) : '';
        my $exclude_sql  = @live_addrs ? "AND addr NOT IN ($placeholders)" : '';
        my $n = eval {
            $db->dbh->do(
                "DELETE FROM addresses
                  WHERE mac = ? AND family = 'v4' $exclude_sql
                    AND ( source LIKE '%:arp'
                       OR source LIKE '%:nmap'
                       OR source LIKE '%:DHCP'
                       OR source LIKE '%:dhcp'
                       OR source LIKE '%:dhcp.master' )",
                undef, lc($mac), @live_addrs);
        };
        $addr_orphans += $n if $n && $n > 0;
    }
    $self->_log("register_self: retired $addr_orphans local stale address row(s) for '$host'")
        if $addr_orphans;
}

# The pod-mail containers in an inventory (NetMgr::Containers): the host's list
# is the whole truth about the host, so rows it no longer has go. An older
# publisher sends no list, and its host's rows stay as they are.
sub _apply_self_containers {
    my ($self, $inv) = @_;
    my $list = $inv->{containers};
    return unless ref $list eq 'ARRAY';
    require NetMgr::Containers;
    my $db   = $self->{db};
    my $host = $inv->{host};
    my %have;
    for my $e (@$list) {
        my $c = NetMgr::Containers::clean_entry($e) or next;
        last if keys %have >= 200;
        $have{"$c->{owner} $c->{name}"} = 1;
        $self->_upsert('containers', 'upsert_container', %$c, host => $host);
    }
    for my $r (@{ $db->list_containers($host) }) {
        next if $have{"$r->{owner} $r->{name}"};
        my $gone = $db->delete_container($host, $r->{owner}, $r->{name}) or next;
        $self->_emit_change(table => 'containers', op => 'delete', row => $gone);
    }
}

# ---- self-repair of a machine's own DHCP reservation -----------------------
#
# A reservation names a network CARD. Replace the machine or its card and the
# reservation - and so the DNS answer - keeps pointing at the old one for ever,
# while the machine itself reports its real cards and addresses every five
# minutes. This compares the two and corrects the reservation.
#
# Runs on the master only (the one place reservations are written), for the
# inventory a machine has just published about itself. It acts only when there
# is one possible reading:
#   * the reservation carries this machine's name - its own hostname for a wired
#     card, its "-air" name for WiFi - and its card is not in the machine;
#   * that card has not been seen alive for [dhcp] self_repair_after days
#     (last_observed, which imports and replication do not touch), and nobody
#     has edited the reservation in that time, so a dock left at the office or
#     a reservation made ahead of a new card is left alone;
#   * exactly one card of the machine is up in that subnet with one address
#     there and has no reservation of its own.
# Which address it ends up with:
#   * now on an address from a dynamic pool: the machine is on DHCP and got a
#     stranger's lease. Keep the reserved address, bind it to the new card; the
#     machine moves there when it renews.
#   * now on an address outside the pools: it is set on the machine itself, or
#     was handed out on purpose. Move the reservation to where the machine is.
# Anything else is logged (once per distinct finding) and left for a person.
# [dhcp] self_repair = off disables it.
sub _repair_own_reservations {
    my ($self, $inv) = @_;
    my $db = $self->{db} or return;
    return unless (($self->{cluster_runtime} || {})->{role} // '') eq 'master';
    my $cfg = $self->{config}{dhcp} || {};
    return if ($cfg->{self_repair} // 'on') =~ /\A\s*(?:0|off|no|false)\s*\z/i;
    my $days = $cfg->{self_repair_after} // 1;
    $days = 1 unless $days =~ /\A\d+(?:\.\d+)?\z/;

    # The inventory is another machine's JSON: take nothing from it unchecked.
    my $host = lc($inv->{host} // '');
    return unless $host =~ /\A[a-z0-9](?:[a-z0-9-]{0,62})\z/;
    my (%mine, @cards);
    for my $i (@{ $inv->{ifaces} || [] }) {
        next unless ref $i eq 'HASH';
        my $mac = lc($i->{mac} // '');
        next unless $mac =~ /\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z/;
        $mine{$mac} = 1;
        next unless $i->{online};
        next if hex(substr $mac, 0, 2) & 2;      # made up: container, randomised
        push @cards, { mac => $mac, wifi => (($i->{kind} // '') eq 'wifi' ? 1 : 0),
                       addrs => [ grep { defined && _dhcp_subnet_of($_) }
                                  @{ ref $i->{addrs} eq 'ARRAY' ? $i->{addrs} : [] } ] };
    }
    return unless @cards;

    (my $base = $host) =~ s/-lx\z//;
    my %wifi_name = ("$host-air" => 1, "$base-air" => 1);
    for my $r (@{ $db->get_dhcp_reservations }) {
        my $name = lc($r->{name} // '');
        my $wifi = $wifi_name{$name} ? 1 : 0;
        next unless $wifi || $name eq $host;
        my $old = lc($r->{mac} // '');
        next if $mine{$old};
        my $net = _dhcp_subnet_of($r->{ip}) or next;

        my @fit;
        for my $c (grep { $_->{wifi} == $wifi } @cards) {
            push @fit, map { [ $c->{mac}, $_ ] }
                       grep { _dhcp_subnet_of($_) eq $net } @{ $c->{addrs} };
        }
        next unless @fit;            # not on that network now: nothing to compare
        my $what = "$r->{name} $r->{ip} is reserved for $old, which is not in $host";
        if (@fit > 1) {
            $self->_resv_note($r, "$what; it has " . scalar(@fit)
                . " addresses in $net, so not changed");
            next;
        }
        my ($mac, $ip) = @{ $fit[0] };
        if (my $has = $db->dhcp_reservation_for_mac($mac)) {
            $self->_resv_note($r, "$what; its card $mac is already reserved as "
                . ($has->{name} // '?') . " at $has->{ip}, so not changed");
            next;
        }
        # "-lx" dropped is a guess at the name; the old card must also have
        # been known as this machine's.
        if ($wifi && $name ne "$host-air") {
            my ($known) = $db->dbh->selectrow_array(
                "SELECT 1 FROM interfaces i JOIN machines m ON m.id = i.machine_id
                  WHERE i.mac = ? AND m.primary_name = ?", undef, $old, $host);
            next unless $known;
        }
        my $secs = int($days * 86400);
        my ($seen) = $db->dbh->selectrow_array(
            "SELECT last_observed FROM interfaces
              WHERE mac = ? AND last_observed > NOW() - INTERVAL $secs SECOND",
            undef, $old);
        my ($edited) = $db->dbh->selectrow_array(
            "SELECT updated_at FROM dhcp_reservations
              WHERE ip = ? AND updated_at > NOW() - INTERVAL $secs SECOND",
            undef, $r->{ip});
        if ($seen || $edited) {
            $self->_resv_note($r, "$what; waiting, "
                . ($seen ? 'that card was seen' : 'the reservation was edited')
                . " within $days day(s)");
            next;
        }
        my $to = $self->_in_dhcp_pool($ip) ? $r->{ip} : $ip;
        if ($to ne $r->{ip} and my $at = $db->get_dhcp_reservation($to)) {
            $self->_resv_note($r, "$what; it is at $to, which is reserved for "
                . ($at->{name} // $at->{mac}) . ", so not changed");
            next;
        }

        my ($gone, $res);
        my $dbh = $db->dbh;
        eval {
            $dbh->begin_work;
            $gone = $db->delete_dhcp_reservation($r->{ip}) if $to ne $r->{ip};
            $res = $db->upsert_dhcp_reservation(
                ip => $to, mac => $mac, name => $r->{name}, subnet_cidr => $net,
                grp => $r->{grp}, notes => $r->{notes},
                updated_by => "$host:self-repair");
            $dbh->commit;
            1;
        } or do {
            my $e = $@ || 'unknown error';
            eval { $dbh->rollback };
            $self->_log("reservation self-repair: $what; change failed: $e");
            next;
        };
        $self->_emit_change(table => 'dhcp_reservations', op => 'delete', row => $gone)
            if $gone;
        $self->_emit_change(table => 'dhcp_reservations', op => $res->{op}, row => $res->{now});
        $self->_log("reservation self-repair: $r->{name} was $r->{ip} -> $old, "
                  . "now $to -> $mac (reported by $host at $ip)");
        delete $self->{resv_noted}{ $r->{ip} };
        $self->_broadcast_regen_dnsmasq;
    }
}

# Log a reservation finding once, not every five minutes.
sub _resv_note {
    my ($self, $r, $msg) = @_;
    return if ($self->{resv_noted}{ $r->{ip} } // '') eq $msg;
    $self->{resv_noted}{ $r->{ip} } = $msg;
    $self->_log("reservation check: $msg");
}

# Is $ip inside a range some DHCP server hands out by itself?
sub _in_dhcp_pool {
    my ($self, $ip) = @_;
    my $num = sub { my $n = 0; $n = $n * 256 + $_ for split /\./, $_[0]; $n };
    my $n = $num->($ip);
    for my $p (@{ $self->{db}->get_dhcp_ranges(_dhcp_subnet_of($ip)) }) {
        return 1 if $n >= $num->($p->{start_ip}) && $n <= $num->($p->{end_ip});
    }
    return 0;
}

# Forward our inventory to the cluster master so it can write the same rows
# and replication propagates them cluster-wide. No-op when we ARE the master
# (rows are already local and will replicate), or when we have no master
# (single-node deploy / mid-election). Best-effort: a failure just means the
# row is local-only until the next retry (Manager retries on every netif
# rescan / startup).
sub _publish_self_to_master {
    my ($self, $inv) = @_;
    my $cs = $self->{cluster} || {};
    my $self_name = $cs->{self_name} // '';
    my $cr = $self->{cluster_runtime} || {};
    my $master = $cr->{master_member};
    return if !defined $master || !length $master;
    return if $master eq $self_name;            # we ARE master — already local
    my $addr = $self->{mesh} ? $self->{mesh}->address_for($master) : '';
    return unless $addr;
    require MIME::Base64;
    require JSON::PP;
    my $payload = eval { JSON::PP->new->canonical(1)->encode($inv) };
    return if $@ || !defined $payload;
    my $b64 = MIME::Base64::encode_base64($payload, '');
    my $ok = $self->_forward_observe_to_master($addr,
        kind => 'publish_self', inv_b64 => $b64);
    $self->_log("publish_self: forwarded inventory to master '$master' ("
              . scalar(@{ $inv->{ifaces} || [] }) . " ifaces) " . ($ok ? "OK" : "FAILED"));
}

# Attach this node to the "network_management" control VLAN: create the 802.1Q
# sub-interface and address it (NetMgr::Vlan). On by default; [cluster]
# control_attach=off opts out. control_prefix defaults to a ULA derived from the
# dmz subnet. Requires control_vlan_id (must match the switch trunk) — without it
# we log and skip rather than create a mis-tagged interface. Sets control_prefix
# so the listener's v6 'auto' binds the new address.
sub _attach_ipv6_vlans {
    my ($self) = @_;
    my $nets = $self->_ipv6_vlan_networks;
    for my $name ($self->_ipv6_vlan_order($nets)) {
        my $e = $nets->{$name};
        my $type = lc($e->{type} // 'he6in4');
        if    ($type eq 'vlan')   { $self->_attach_vlan_network($name, $e) }
        elsif ($type eq 'he6in4') { $self->_he_net_startup_net($name, $e) }
        elsif ($type eq 'relay')  { $self->_attach_relay_network($name, $e) }
        elsif ($type eq 'wireguard') { }      # all wireguard VLANs: _wg_sync below
        else { $self->_log("ipv6_vlan '$name': unknown type '$type'") }
    }
    # A hub needs no config section (its mesh_tunnels row is the opt-in), so
    # this runs whether or not any section above was type=wireguard.
    $self->_wg_sync;
}

# Effective IPv6 networks: the config's [ipv6_vlan "name"] entries, plus the
# default-on network_management VLAN, with per-type defaults filled and the
# legacy [cluster] control_* mapped in for back-compat. Explicit config wins
# over both, so the config file carries only overrides.
sub _ipv6_vlan_networks {
    my ($self) = @_;
    my $cfg  = $self->{config};
    my %nets = %{ $cfg->{ipv6_vlan} || {} };       # named sections from config

    my $cl = $cfg->{cluster} || {};
    my %nm;
    $nm{id}     = $cl->{control_vlan_id} if defined $cl->{control_vlan_id} && length $cl->{control_vlan_id};
    $nm{prefix} = $cl->{control_prefix}  if defined $cl->{control_prefix}  && length $cl->{control_prefix};
    $nm{addr}   = $cl->{control_addr}    if defined $cl->{control_addr}    && length $cl->{control_addr};
    $nm{attach} = $cl->{control_attach}  if defined $cl->{control_attach}  && length $cl->{control_attach};
    $nets{network_management} = { type => 'vlan', %nm, %{ $nets{network_management} || {} } };

    for my $name (keys %nets) {
        my $e = $nets{$name};
        my $type = lc($e->{type} // 'he6in4');
        my %defs = $type eq 'vlan'   ? (attach => 'on', addr => 'ipv4', prefix => 'auto')
                 : $type eq 'he6in4' ? (mode => 'off', local_suffix => '2', forwarding => 1)
                 : ();
        $nets{$name} = { type => $type, %defs, %$e };
    }
    return \%nets;
}

# Network names in attach order: vlan (control plane) first, then he6in4, then
# relay (which rides the control VLAN, so it must come after it). Ties broken by
# name for determinism.
sub _ipv6_vlan_order {
    my ($self, $nets) = @_;
    my %pri = (vlan => 0, he6in4 => 1, relay => 2, wireguard => 3);
    return sort {
        (($pri{ lc($nets->{$a}{type} // 'he6in4') } // 9)
         <=> ($pri{ lc($nets->{$b}{type} // 'he6in4') } // 9)) || $a cmp $b
    } keys %$nets;
}

# Attach a type=vlan IPv6 network (the control plane) — create the 802.1Q
# sub-interface and address it (NetMgr::Vlan). Reads the network's
# id/prefix/addr/attach; prefix=auto derives from the dmz subnet.
sub _attach_vlan_network {
    my ($self, $name, $e) = @_;
    my $attach = lc($e->{attach} // 'on');
    return if $attach =~ /^(off|no|0|false|disabled)$/;

    my $prefix = $e->{prefix} // 'auto';
    if (!length $prefix || lc($prefix) eq 'auto') {
        my $dmz_net = $self->_dmz_subnet_net;       # e.g. 192.168.15.0
        $prefix = $dmz_net && NetMgr::Vlan::derive_prefix($dmz_net);
    }
    unless ($prefix) {
        $self->_log("ipv6_vlan '$name': no prefix and no dmz subnet to derive one; skipping");
        return;
    }
    my $id = $e->{id};
    unless (defined $id && $id ne '' && $id =~ /^\d+$/) {
        $self->_log("ipv6_vlan '$name': id (802.1Q tag) not set; not creating the VLAN. Set [ipv6_vlan \"$name\"] id = <tag>.");
        return;
    }
    my $parent = NetMgr::Vlan::parent_for_subnet();
    unless ($parent) {
        $self->_log("ipv6_vlan '$name': no parent interface (no 192.168.* address); skipping");
        return;
    }
    my $mode = $e->{addr} // 'ipv4';
    my @dmz_ipv4;
    if ($mode eq 'ipv4') {
        my $p24 = NetMgr::Vlan::prefix_ipv4_24($prefix);
        @dmz_ipv4 = grep { index($_, $p24) == 0 } local_addrs('v4') if $p24;
        unless (@dmz_ipv4) {
            $self->_log("ipv6_vlan '$name': no DMZ IPv4 (" . ($p24 // '?') . "*); skipping");
            return;
        }
    }
    my (undef, undef, $err) = NetMgr::Vlan::attach(
        parent => $parent, id => $id, prefix => $prefix, name => $name,
        addr => $mode, ipv4_addrs => \@dmz_ipv4,
        log => sub { $self->_log($_[0]) },
    );
    $self->_log("ipv6_vlan '$name': $err") if $err;
    # The control plane rides this VLAN — let the listener's v6 'auto' bind it.
    $self->{config}{cluster}{control_prefix} = $prefix;
}

# Bring a type=he6in4 network up at startup if mode=on (NetMgr::Tunnel). The
# OBSERVE handler (_obs_he_net) drives it on demand regardless of mode.
sub _he_net_startup_net {
    my ($self, $name, $e) = @_;
    return unless lc($e->{mode} // 'off') eq 'on';
    # Overlay any missing config keys from mesh_tunnels (the DB is the source of
    # truth for tunnel topology; the config file is for OVERRIDES only). So a
    # node like gateway3 with an empty [ipv6_vlan "he_net"] block but a matching
    # mesh_tunnels row comes up with the right server/prefix.
    $e = $self->_merge_tunnel_from_db($name, $e);
    my (undef, $err) = NetMgr::Tunnel::up(
        name => $name, server => $e->{server}, prefix => $e->{prefix},
        local_suffix => ($e->{local_suffix} // '2'),
        forwarding => (defined $e->{forwarding} ? $e->{forwarding} : 1),
        ext_if => ($e->{ext_if} || undef),
        log => sub { $self->_log($_[0]) },
    );
    if ($err) {
        $self->_log("ipv6_vlan '$name': startup bring-up failed: $err");
        return;
    }
    # Push the current WAN IPv4 to HE so the tunnel keeps routing across Comcast
    # WAN rotations (HE only routes the client IPv4 it has on record). Idempotent
    # — HE returns 'nochg' when the registration is already correct, so it's safe
    # to fire on every bring-up. No-op unless tunnel_id + update_secret are set.
    $self->_he_update_endpoint($name, $e);
}

# Overlay missing fields of an [ipv6_vlan he6in4] config entry from the
# cluster-replicated mesh_tunnels table. Lookup by (owner_node=self_name,
# kind='he6in4'). Config keys WIN: a value explicitly set in [ipv6_vlan "..."]
# is never overridden by the DB. The merge is non-destructive — returns a NEW
# hashref so the caller's config dict isn't mutated. Silent on DB error (the
# tunnel still runs from whatever config has set; this is a fallback, not the
# only source). See sql/schema.sql `mesh_tunnels` for the column reference.
sub _merge_tunnel_from_db {
    my ($self, $name, $e) = @_;
    return $e unless $self->{db};
    my $kind = lc($e->{type} // 'he6in4');
    return $e unless $kind eq 'he6in4';
    my $owner = $self->{cluster}{self_name};
    return $e unless defined $owner && length $owner;
    my $row = eval { $self->{db}->get_mesh_tunnel($owner, $kind) };
    return $e if $@ || !$row;
    # Build a fresh hash so callers' configs don't get mutated.
    my %m = %$e;
    # Map DB columns -> [ipv6_vlan] keys. Config wins; only fill what's empty.
    $m{server}        //= $row->{server_v4}     if !defined $m{server}        || !length $m{server};
    $m{prefix}        //= $row->{tunnel_prefix} if !defined $m{prefix}        || !length $m{prefix};
    $m{tunnel_id}     //= $row->{provider_id}   if !defined $m{tunnel_id}     || !length $m{tunnel_id};
    # The routed prefix isn't directly used by the tunnel itself, but a future
    # relay-on-the-gateway path will want it; the column is also what relay
    # nodes look up when their config has no prefix.
    $m{routed_prefix} //= $row->{routed_prefix} if !defined $m{routed_prefix} || !length $m{routed_prefix};
    # secret_name on the row → update_secret in the [ipv6_vlan] shape consumed
    # by _he_update_endpoint. The actual SECRET file is read locally on the
    # node that has it (the cluster master); other nodes route through master.
    $m{update_secret} //= $row->{secret_name}   if !defined $m{update_secret} || !length $m{update_secret};
    return \%m;
}

# Push gateway3's current WAN IPv4 to HE for one [ipv6_vlan he6in4] entry. Reads
# the per-tunnel update key from /etc/net-mgr/secrets/<update_secret> via
# NetMgr::Secret (never logs the credential). Called from _he_net_startup_net (on
# every tunnel bring-up — idempotent self-heal) and from _check_ddns (on a real
# WAN-IP change — fast convergence). Quiet no-op when tunnel_id/update_secret
# aren't configured.
sub _he_update_endpoint {
    my ($self, $name, $e) = @_;
    # provider_id + secret_name from mesh_tunnels fill the gaps; config wins.
    $e = $self->_merge_tunnel_from_db($name, $e);
    return unless defined $e->{tunnel_id} && length $e->{tunnel_id};
    my $secret_name = $e->{update_secret};
    require NetMgr::HE;
    require NetMgr::Secret;
    # Fast path: this node holds the secret — fire the curl directly. Two ways
    # to "hold": secret_name is set AND the file is readable, OR HE auto-detect
    # works because THIS node IS the tunnel endpoint (source IP = WAN).
    if (defined $secret_name && length $secret_name) {
        my ($val, $err) = NetMgr::Secret::get($secret_name);
        if (defined $val) {
            my ($ok, $msg) = NetMgr::HE::update_endpoint(
                tunnel_id   => $e->{tunnel_id},
                secret_name => $secret_name,
                ip          => $e->{myip},        # optional override
                log         => sub { $self->_log("ipv6_vlan '$name': " . $_[0]) },
            );
            return $ok;
        }
        # Secret not local — fall through to master routing.
    }
    # Slow path: forward to the cluster master (who holds the secret). The
    # master looks up mesh_tunnels for owner_node=<this node> and reads its
    # local secret. We pass myip explicitly so HE registers OUR WAN, not the
    # master's. No-op silently if there's no master, no route to it, or this
    # IS the master (in which case the secret should be local — log so the
    # operator can diagnose).
    my $self_name = $self->{cluster}{self_name};
    my $master    = ($self->{cluster_runtime} || {})->{master_member};
    if (!defined $master || !length $master) {
        $self->_log("ipv6_vlan '$name': no secret locally and no master known — skipping");
        return 0;
    }
    if ($master eq $self_name) {
        $self->_log("ipv6_vlan '$name': I am master but secret '"
                  . ($secret_name // '?')
                  . "' is unreadable on me — place it in /etc/net-mgr/secrets/");
        return 0;
    }
    my $addr = $self->{mesh} ? $self->{mesh}->address_for($master) : '';
    if (!$addr) {
        $self->_log("ipv6_vlan '$name': no address for master '$master' — skipping HE update");
        return 0;
    }
    # Look up our current WAN so the master can pass it as myip=.
    my (undef, $wan_v4) = NetMgr::Tunnel::external_ipv4($e->{ext_if});
    my %kv = (kind => 'he_update', target => $self_name, name => $name);
    $kv{myip} = $wan_v4 if defined $wan_v4 && length $wan_v4;
    my $rc = $self->_forward_observe_to_master($addr, %kv);
    if ($rc) {
        $self->_log("ipv6_vlan '$name': HE update forwarded to master '$master' (myip="
                  . ($wan_v4 // '?') . ")");
    } else {
        $self->_log("ipv6_vlan '$name': HE update forward to master '$master' failed");
    }
    return $rc;
}

# Send an OBSERVE to the master and return its OK/ERR as 1/0. Auth-signed with
# this node's mesh key (the master's may_internet allowlist must include it).
sub _forward_observe_to_master {
    my ($self, $master_addr, %kv) = @_;
    require NetMgr::Client;
    my $cli = eval { NetMgr::Client->new(listen => $master_addr, timeout => 6) };
    return 0 if $@ || !$cli;
    eval { $cli->hello(consumer => "he_update.$$") };
    if ($@) { eval { $cli->bye }; return 0 }
    eval { $cli->auth };
    if ($@) {
        # The daemon has no SSH key (root without ~root/.ssh/id_*), or one the
        # master does not know. Either way let the OBSERVE go unsigned: the
        # master accepts mesh-member peers by IP, and its per-OBSERVE auth gate
        # decides whether to admit it. (A key it does not know used to end it
        # here, so a node with one was worse off than a node with none.)
        (my $err = $@) =~ s/\s+\z//;
        if ($err !~ /no key_file|no signing key/i
                && ($self->{forward_auth_err} // '') ne $err) {
            $self->_log("forward to master: auth failed, going on unsigned: $err");
            $self->{forward_auth_err} = $err;      # (said once, not every time)
        }
    }
    my $r = eval { $cli->observe(%kv) };
    eval { $cli->bye };
    return 0 if $@ || !defined $r;
    return ($r =~ /^OK\b/) ? 1 : 0;
}

# All [ipv6_vlan he6in4] entries with HE update configured. Used by _check_ddns
# so a single WAN-IP change refreshes every tunnel on this node (a future
# multi-tunnel setup — Comcast primary + T-Mobile fallback — fires both).
sub _he_update_endpoints {
    my ($self) = @_;
    my $nets = $self->{config}{ipv6_vlan} || {};
    for my $name (sort keys %$nets) {
        my $e = $nets->{$name};
        next unless ref $e eq 'HASH';
        next unless lc($e->{type} // 'he6in4') eq 'he6in4';
        next unless $e->{tunnel_id} && $e->{update_secret};
        $self->_he_update_endpoint($name, $e);
    }
}

# Periodic DDNS check: if the WAN IP changed, run the /etc/net-mgr/ddns hooks
# (NetMgr::Ddns) AND push the new IP to HE for every he6in4 with tunnel_id set.
# Fired by _check_periodic_triggers at the [ddns] interval.
# Reconcile the HE zone against live state. CHECK ONLY — it never writes.
#
# Deliberately not an auto-updater: determining the "live" value can itself be
# wrong in ways that look plausible (asking "what is my public IP" through a
# SOCKS proxy answers with the proxy's exit, not ours), and a wrong write to a
# zone takes the domain down until someone notices. So the daemon reports drift
# and a human runs `net-ddnx sync --commit`. Event-driven v4 updates belong in
# an /etc/net-mgr/ddns hook, where the new address is handed to us directly.
sub _check_he_dns {
    my ($self) = @_;
    my $cfg  = $self->{config}{he_dns} || {};
    my $map  = $cfg->{map} || '/etc/net-mgr/ddnx.conf';
    return unless -r $map;
    my $acct = $cfg->{account};
    unless (defined $acct && length $acct) {
        $self->_log("he-dns: [he_dns] account not set — skipping");
        return;
    }
    my $bin = '/usr/local/bin/net-ddnx';
    return unless -x $bin;
    my @cmd = ($bin, '--account', $acct, '--map', $map, 'sync');
    push @cmd, '--node',  $cfg->{node}  if defined $cfg->{node}  && length $cfg->{node};
    push @cmd, '--proxy', $cfg->{proxy} if defined $cfg->{proxy} && length $cfg->{proxy};
    my $out = '';
    if (open my $ph, '-|', @cmd) { local $/; $out = <$ph> // ''; close $ph }
    my $rc = $? >> 8;
    # A zone we cannot reach is not drift — admin.he.net only answers from
    # inside HE's network, so a node without the proxy will always fail here.
    # Say so once per run rather than reporting phantom drift.
    if ($out =~ /cannot reach admin\.he\.net/) {
        $self->_log("he-dns: admin.he.net unreachable (SOCKS proxy down?) — no check made");
        return;
    }
    for my $l (grep { /DRIFT|SKIP/ } split /
/, $out) {
        $l =~ s/^\s+//; $l =~ s/\s+$//;
        $self->_log("he-dns: $l");
    }
    my ($ok, $drift, $failed) = $out =~ /(\d+) ok, (\d+) drifted, (\d+) failed/;
    $self->_log(sprintf("he-dns: %s ok, %s drifted, %s failed",
                        $ok // '?', $drift // '?', $failed // '?'))
        if defined $drift && ($drift || $failed);
    return;
}

sub _check_ddns {
    my ($self) = @_;
    my $dc = $self->{config}{ddns} || {};
    my ($changed) = NetMgr::Ddns::check(
        dir       => $dc->{dir}       || '/etc/net-mgr/ddns',
        statefile => $dc->{statefile} || '/var/lib/net-mgr/wan-ip',
        ext_if    => ($dc->{ext_if} || undef),
        log       => sub { $self->_log($_[0]) },
    );
    $self->_he_update_endpoints if $changed;
}

# Attach a type=relay IPv6 network: relay the he_net uplink to this node over the
# control VLAN. This node gets a global address from the HE routed prefix on the
# control-VLAN interface (routed_prefix + its DMZ IPv4, the same derivation as the
# control addresses) and — unless it IS the uplink — routes ::/0 to the uplink's
# routed-prefix address. Idempotent. keys:
#   prefix   the HE routed /64 (global, distinct from the he6in4 tunnel /64)
#   gateway  the uplink's DMZ IPv4 (its routed-prefix address is derived)
sub _attach_relay_network {
    my ($self, $name, $e) = @_;
    my $prefix  = $e->{prefix};
    my $gw_ipv4 = $e->{gateway};
    unless ($prefix && $gw_ipv4) {
        $self->_log("ipv6_vlan '$name' (relay): needs prefix (routed /64) + gateway (uplink DMZ IPv4); skipping");
        return;
    }
    # The LAN segment the uplink is on is the gateway's own /24 — derive it
    # straight from the gateway IPv4. This is robust everywhere: it doesn't
    # depend on a dmz-zoned subnet or a control prefix being known on THIS node
    # (a gateway/leaf may know neither), and the gateway address inherently names
    # the segment the relay clients (and the uplink itself) share.
    my $nets    = $self->_ipv6_vlan_networks;
    my $nm      = $nets->{network_management} || {};
    my ($p24)   = $gw_ipv4 =~ /^(\d+\.\d+\.\d+\.)\d+$/;
    unless ($p24) {
        $self->_log("ipv6_vlan '$name' (relay): gateway '$gw_ipv4' is not a dotted IPv4; skipping");
        return;
    }
    my @my_ipv4 = grep { index($_, $p24) == 0 } local_addrs('v4');
    unless (@my_ipv4) {
        $self->_log("ipv6_vlan '$name' (relay): no IPv4 on the gateway's segment ($p24"."0/24); skipping");
        return;
    }
    # Interface to ride: the control VLAN if attached, else the DMZ LAN interface
    # (the one carrying the dmz /24 — where the uplink is reachable). A gateway has
    # several 192.168.* interfaces, so match the dmz /24 specifically.
    my $parent  = NetMgr::Vlan::parent_for_subnet(qr/^\Q$p24\E/);
    my $vlan_if = ($parent && defined $nm->{id} && $nm->{id} =~ /^\d+$/)
                ? "$parent.$nm->{id}" : undef;
    my $ctrl_if = ($vlan_if && `ip -o link show $vlan_if 2>/dev/null`) ? $vlan_if : $parent;
    unless ($ctrl_if) {
        $self->_log("ipv6_vlan '$name' (relay): no interface to ride; skipping");
        return;
    }
    # Self-assign global addresses from the routed prefix on the control VLAN.
    my $is_gw = grep { $_ eq $gw_ipv4 } @my_ipv4;
    # Enable IPv6 on the interface first — a v6-disabled iface (disable_ipv6=1,
    # common on gateways that default IPv6 off per-port) makes `ip -6 addr add`
    # fail with EPERM ("Permission denied") even as root. Write /proc directly so
    # dotted VLAN ifnames don't trip the sysctl key parser.
    _enable_ipv6_iface($ctrl_if);
    my $have  = `ip -6 -o addr show dev $ctrl_if 2>/dev/null`;
    for my $ip (@my_ipv4) {
        my $addr = NetMgr::Vlan::ipv4_addr($ip, $prefix) or next;
        next if index($have, $addr) >= 0;
        # Add the global address, checking the result — a silent system() here
        # logged "global $addr" even when the add failed (e.g. an iproute2 that
        # rejects 'nodad'), which read as success while nothing landed. Retry
        # without 'nodad' if the flag is what it choked on.
        my $out = `ip -6 addr add $addr/64 dev $ctrl_if nodad 2>&1`;
        if ($? && $out =~ /nodad|invalid|Error:/i) {
            $out = `ip -6 addr add $addr/64 dev $ctrl_if 2>&1`;
        }
        chomp $out;
        if ($?) {
            $self->_log("ipv6_vlan '$name' (relay): FAILED to add $addr on $ctrl_if: $out");
            next;
        }
        # Read back — distinguishes a clean add from one that vanished moments
        # later (something else flushing the interface).
        my $back = `ip -6 -o addr show dev $ctrl_if 2>/dev/null`;
        if (index($back, $addr) >= 0) {
            $self->_log("ipv6_vlan '$name' (relay): $ctrl_if global $addr");
        } else {
            $self->_log("ipv6_vlan '$name' (relay): added $addr on $ctrl_if but it VANISHED (flushed by something else?)");
        }
    }
    # Default route via the uplink, unless we ARE the uplink (he_net set ::/0).
    unless ($is_gw) {
        my $gw_addr = NetMgr::Vlan::ipv4_addr($gw_ipv4, $prefix);
        my $route = `ip -6 route show default 2>/dev/null`;
        if ($gw_addr && $route !~ /\Q$gw_addr\E/) {
            system('ip', '-6', 'route', 'replace', '::/0', 'via', $gw_addr, 'dev', $ctrl_if);
            $self->_log("ipv6_vlan '$name' (relay): ::/0 via $gw_addr dev $ctrl_if");
        }
    }
}

# Enable IPv6 on a single interface (disable_ipv6=0) by writing /proc directly.
# A v6-disabled interface rejects `ip -6 addr add` with EPERM even for root, so
# managed IPv6 (the relay address, the he6in4 tunnel address) must clear this
# first. Surgical — only the named interface's own knob, never conf/all (writing
# 'all' would propagate to every interface). No-op if already enabled / unwritable.
sub _enable_ipv6_iface {
    my ($iface) = @_;
    return unless defined $iface && length $iface;
    my $p = "/proc/sys/net/ipv6/conf/$iface/disable_ipv6";
    return unless -w $p;
    if (open my $fh, '>', $p) { print $fh "0\n"; close $fh; }
}

# ---- WireGuard VLANs ([ipv6_vlan "<name>"] type = wireguard) -------------
# See NetMgr::Wg for the model. In short: mesh_tunnels rows of kind wg:<vlan>;
# the hub row is written by an updater and is the hub's opt-in; a member joins
# only if its own config has the section. Each node publishes its own key and
# address through publish_self (the master checks them with accept_entry), and
# _wg_sync, every 30s, brings the local interface in step with the table.

sub _wg_rows {
    my ($self) = @_;
    return [] unless $self->{db};
    my $all = eval { $self->{db}->list_mesh_tunnels } || [];
    return [ grep { ($_->{kind} // '') =~ /\Awg:/ } @$all ];
}

# VLANs this node's config asks to join, name => section.
sub _wg_joined {
    my ($self) = @_;
    require NetMgr::Wg;
    my $vl = $self->{config}{ipv6_vlan} || {};
    return map { ($_ => $vl->{$_}) }
           grep { ref $vl->{$_} eq 'HASH' && lc($vl->{$_}{type} // '') eq 'wireguard'
                  && NetMgr::Wg::valid_vlan($_) } keys %$vl;
}

# Log a WireGuard problem once per VLAN until it changes (the tick is 30s).
sub _wg_warn {
    my ($self, $vlan, $msg) = @_;
    return if ($self->{wg_warned}{$vlan} // '') eq $msg;
    $self->{wg_warned}{$vlan} = $msg;
    $self->_log("wireguard '$vlan': $msg");
}

# The rows this node should have in mesh_tunnels: as hub of any VLAN whose
# hub row names it, and as member of the VLANs its config joins (once the
# hub row exists). Creates keys on first use.
sub _wg_local_entries {
    my ($self, $rows) = @_;
    require NetMgr::Wg;
    my $me = $self->{cluster}{self_name};
    return () unless defined $me && length $me;
    $rows //= $self->_wg_rows;
    my %joined = $self->_wg_joined;
    my @e;
    for my $r (@$rows) {
        next unless NetMgr::Wg::is_hub_row($r);
        my $vlan   = NetMgr::Wg::vlan_of($r->{kind}) or next;
        my $prefix = $r->{tunnel_prefix};
        my $is_hub = $r->{owner_node} eq $me;
        next unless $is_hub || $joined{$vlan};
        unless (NetMgr::Wg::valid_prefix($prefix)) {
            $self->_wg_warn($vlan, "hub row has no usable tunnel_prefix");
            next;
        }
        my ($pub, $err) = NetMgr::Wg::keypair($vlan);
        unless ($pub) { $self->_wg_warn($vlan, $err); next }
        push @e, $is_hub
            ? { node => $me, kind => $r->{kind}, role => 'hub', provider_id => $pub,
                routed_prefix => NetMgr::Wg::hub_addr($prefix) . '/128' }
            : { node => $me, kind => $r->{kind}, role => 'member', provider_id => $pub,
                routed_prefix => NetMgr::Wg::member_addr($prefix, $me) . '/128',
                tunnel_prefix => $prefix };
    }
    for my $vlan (sort keys %joined) {
        next if grep { NetMgr::Wg::is_hub_row($_) && $_->{kind} eq "wg:$vlan" } @$rows;
        $self->_wg_warn($vlan, "joined in config but there is no hub row (net-tunnel set --kind=wg:$vlan --notes='hub ...')");
    }
    return @e;
}

# Master side of publish_self: store the 'wg' entries that pass accept_entry.
# Only the master writes, so the rows replicate out from one place.
sub _wg_apply_entries {
    my ($self, $inv) = @_;
    return unless ref $inv->{wg} eq 'ARRAY' && @{ $inv->{wg} };
    return unless (($self->{cluster_runtime} || {})->{role} // '') eq 'master';
    require NetMgr::Wg;
    for my $e (@{ $inv->{wg} }) {
        # An inventory speaks only for the host that sent it: no entries for
        # another node, so a member cannot replace someone else's key.
        if (ref $e ne 'HASH' || ($e->{node} // '') ne $inv->{host}) {
            $self->_log("wireguard: refused entry from '$inv->{host}': names another node");
            next;
        }
        my $old = ref $e eq 'HASH'
            ? eval { $self->{db}->get_mesh_tunnel($e->{node} // '', $e->{kind} // '') } : undef;
        my ($row, $why) = NetMgr::Wg::accept_entry($e, $old);
        unless ($row) {
            $self->_log("wireguard: refused entry from '$inv->{host}': $why");
            next;
        }
        next if $old && grep({ ($old->{$_} // '') eq ($row->{$_} // '') } keys %$row) == keys %$row;
        eval { $self->_upsert('mesh_tunnels', 'upsert_mesh_tunnel', %$row) };
        $self->_log($@ ? "wireguard: storing $row->{owner_node} $row->{kind} failed: $@"
                       : "wireguard: $row->{owner_node} $row->{kind} key "
                         . substr($row->{provider_id}, 0, 8) . " at $row->{routed_prefix}");
    }
}

# Bring this node's WireGuard interfaces in step with mesh_tunnels: the hub
# carries one peer per member row, a member one peer (the hub) and a route
# for the prefix. Publishes our own key/address when the table disagrees, and
# takes down interfaces it set up that no longer have a role.
sub _wg_sync {
    my ($self) = @_;
    return unless $self->{db};
    require NetMgr::Wg;
    my $rows   = $self->_wg_rows;
    my %joined = $self->_wg_joined;
    return unless @$rows || %joined || %{ $self->{wg_managed} || {} };
    my $me = $self->{cluster}{self_name} // '';
    my %by = map { ("$_->{owner_node}\t$_->{kind}" => $_) } @$rows;
    my @mine = $self->_wg_local_entries($rows);

    my $stale = grep {
        my $r = $by{"$me\t$_->{kind}"};
        !$r || ($r->{provider_id} // '') ne $_->{provider_id}
            || ($r->{routed_prefix} // '') ne $_->{routed_prefix}
    } @mine;
    if ($stale && time - ($self->{wg_last_publish} // 0) >= 60) {
        $self->{wg_last_publish} = time;
        $self->_register_self_interfaces;      # carries the wg entries
    }

    my %keep;
    for my $e (@mine) {
        my $vlan = NetMgr::Wg::vlan_of($e->{kind});
        my ($hub) = grep { NetMgr::Wg::is_hub_row($_) && $_->{kind} eq $e->{kind} } @$rows;
        next unless $hub;
        my $if = NetMgr::Wg::ifname($vlan);
        $keep{$if} = 1;          # even if apply fails below: never tear down on a blip
        my %a = (if => $if, key_path => "$NetMgr::Wg::KEYDIR/wg-$vlan.key");
        if ($e->{role} eq 'hub') {
            my @peers = map { { pub => $_->{provider_id}, allowed => [ $_->{routed_prefix} ] } }
                grep { $_->{kind} eq $e->{kind} && !NetMgr::Wg::is_hub_row($_)
                       && NetMgr::Wg::valid_pub($_->{provider_id})
                       && ($_->{routed_prefix} // '') =~ m{/128\z} } @$rows;
            %a = (%a, addr => NetMgr::Wg::hub_addr($hub->{tunnel_prefix}) . '/64',
                  listen_port => NetMgr::Wg::hub_port($hub), peers => \@peers);
        } else {
            unless (NetMgr::Wg::valid_pub($hub->{provider_id}) && $hub->{server_v4}) {
                $self->_wg_warn($vlan, "waiting for the hub ($hub->{owner_node}) to publish its key");
                next;
            }
            my $host = $hub->{server_v4} =~ /:/ ? "[$hub->{server_v4}]" : $hub->{server_v4};
            %a = (%a, addr => $e->{routed_prefix},
                  peers  => [ { pub => $hub->{provider_id}, allowed => [ $hub->{tunnel_prefix} ],
                                endpoint => "$host:" . NetMgr::Wg::hub_port($hub),
                                keepalive => $NetMgr::Wg::KEEPALIVE } ],
                  routes => [ $hub->{tunnel_prefix} ]);
        }
        my @did = eval { NetMgr::Wg::apply(%a) };
        if ($@) { (my $err = $@) =~ s/\s+\z//; $self->_wg_warn($vlan, $err); next }
        $self->{wg_managed}{$if} = 1;
        delete $self->{wg_warned}{$vlan};
        $self->_log("wireguard '$vlan' ($e->{role} $e->{routed_prefix}): " . join('; ', @did)) if @did;
    }
    for my $if (sort keys %{ $self->{wg_managed} || {} }) {
        next if $keep{$if};
        my @err = NetMgr::Wg::remove($if);
        $self->_log("wireguard: removed $if (no longer hub or member)" . (@err ? ": $err[0]" : ''));
        delete $self->{wg_managed}{$if};
    }
}

# Periodic ipv6_vlan keep-up: re-establish any managed IPv6 network that should
# be up but isn't — the WAN wasn't ready at boot, the he6in4 tunnel was lost, a
# VLAN sub-interface went away, etc. Re-runs the type-appropriate attach (both
# idempotent), only when the interface lacks LOWER_UP, so it's quiet when
# everything is up. Fired by _check_periodic_triggers at the [scheduling]
# ipv6_vlan cadence (auto-enabled to 60s when there's a network to keep up).
sub _check_ipv6_vlans {
    my ($self) = @_;
    my $nets = $self->_ipv6_vlan_networks;
    for my $name ($self->_ipv6_vlan_order($nets)) {
        my $e = $nets->{$name};
        my $type = lc($e->{type} // 'he6in4');
        # relay has no single interface to test — its attach is idempotent, so
        # just re-run it (re-adds the global address / ::/0 route if they're gone).
        if ($type eq 'relay') { $self->_attach_relay_network($name, $e); next }
        my ($ifname, $want);
        if ($type eq 'vlan') {
            $want = lc($e->{attach} // 'on') !~ /^(off|no|0|false|disabled)$/
                 && defined $e->{id} && $e->{id} =~ /^\d+$/;
            if ($want) {
                my $parent = NetMgr::Vlan::parent_for_subnet();
                $ifname = $parent ? "$parent.$e->{id}" : undef;
            }
        } elsif ($type eq 'he6in4') {
            $want   = lc($e->{mode} // 'off') eq 'on';
            $ifname = $name;
        }
        next unless $want && $ifname;
        my $st = `ip -o link show $ifname 2>/dev/null`;
        next if $st =~ /LOWER_UP/;            # already up
        $self->_log("ipv6_vlan '$name' ($ifname): not up — re-establishing");
        if    ($type eq 'vlan')   { $self->_attach_vlan_network($name, $e) }
        elsif ($type eq 'he6in4') { $self->_he_net_startup_net($name, $e) }
    }
}

# The dmz subnet's network address (e.g. 192.168.15.0), for deriving the
# default control prefix. Returns undef if no dmz subnet is known.
sub _dmz_subnet_net {
    my ($self) = @_;
    require NetMgr::Subnets;
    for my $s (NetMgr::Subnets::all()) {
        return $s->{net}
            if (($s->{zone} // '') eq 'dmz') || (($s->{name} // '') =~ /^dmz$/i);
    }
    return undef;
}

# Bring up the cluster mesh — one persistent outbound TCP connection
# to every other [cluster] member, sharing our IO::Select. No-op when
# the roster is empty (single-node deployment) or just contains self.
sub _start_mesh {
    my ($self) = @_;
    my $cs = $self->{cluster} || {};
    my @others = grep { $_ ne $cs->{self_name} } @{ $cs->{members} // [] };
    if (!@others && !$cs->{auto_spec}) {
        $self->_log("mesh: roster has no peers, mesh disabled");
        return;
    }
    $self->{mesh} = NetMgr::Mesh->new(
        select    => $self->{select},
        self_name => $cs->{self_name},
        members   => $cs->{members},
        log       => sub { $self->_log($_[0]) },
        # State broadcast in every outbound HEARTBEAT — kept tight so
        # peers can score us without a STATUS round-trip. Mirror the
        # CLUSTER_ROLE runtime values when set; else fall back to the
        # static [cluster] config.
        state_fn  => sub {
            my $cr = $self->{cluster_runtime} // {};
            return (
                role         => ($cr->{role}     // $cs->{role}),
                priority     => $cs->{priority},
                master       => ($cr->{master_member} // ''),
                schema_v     => (eval { $self->{db}->current_schema_version } // 0),
                # Advertised capability set — comma-separated so the whole
                # thing fits one HB kv token (Protocol::_parse_kv_only accepts
                # any [A-Za-z_]\w*=(.*), no parser change needed). Cached
                # after the first call so this fires at zero cost per HB.
                capabilities => NetMgr::Caps::as_string(),
            );
        },
    );
    if ($cs->{auto_spec}) {
        $self->_log("mesh: started in auto-discovery mode ("
                  . _auto_spec_desc($cs->{auto_spec}) . ")");
        # Prime immediately so the first mesh tick has peers to dial.
        $self->_auto_discover;
        $self->{next_auto_discover} = time + 300;    # 5 min cadence
    } else {
        $self->_log("mesh: started with " . scalar(@others) . " peer(s): "
                  . join(',', @others));
    }
}

# Pull a fresh members list from NetMgr::AutoDiscover and reconcile
# Mesh's peer table. Best-effort: errors are logged and the
# previously-discovered list stays in effect.
sub _auto_discover {
    my ($self) = @_;
    my $cs = $self->{cluster} or return;
    my $spec = $cs->{auto_spec} or return;
    return unless $self->{mesh};
    my ($names, $ip_for) = eval {
        NetMgr::AutoDiscover::discover(
            db        => $self->{db},
            spec      => $spec,
            self_name => $cs->{self_name},
            log       => sub { $self->_log($_[0]) },
        );
    };
    if ($@) {
        my $e = $@; chomp $e;
        $self->_log("auto-discover failed: $e");
        return;
    }
    # Pass the name -> address map so the mesh can dial by IP — DNS for the
    # cluster name is unreliable (gateway3 has no PTR for nas3, only for
    # gateway2). The address map comes from peers.host on the same row whose
    # cluster_member named the peer.
    $self->{mesh}->set_members($names || [], $ip_for || {});
}

sub _auto_spec_desc {
    my ($s) = @_;
    my $c = $s->{zone_class};
    my $n = $s->{zone_name};
    return 'auto (no zone filter)' unless defined $c;
    return "auto:$c" . (defined $n ? "/$n" : '');
}

# Parse a manager.listen spec into a list of { host, port } entries.
# 'auto'        → every 192.168.*.* address on this host + 127.0.0.1
# 'a:p, b:p, …' → one per entry; missing port defaults to 7531
# 'a, b, …'     → ditto, port 7531 implicit
# 'host'        → single entry, port 7531
sub _resolve_listen_spec {
    my ($spec, $control_prefix, $exclude) = @_;
    my $default_port = 7531;
    my @out;
    my %seen;   # "host|port" — '|' not ':', since v6 hosts contain ':'
    for my $tok (grep { length } map { s/^\s+|\s+$//gr } split /,/, $spec) {
        if (lc $tok eq 'all' || lc $tok eq 'auto') {
            # 'all' (the default): bind every LAN-facing address on the host —
            # any interface, present or future (a periodic rescan tracks WiFi/USB
            # coming and going). Private/ULA only, so the control port is never
            # exposed on a public WAN by default; carve out interfaces/IPs/CIDRs
            # with [manager] listen_exclude, or list a public address explicitly.
            # 'auto' is the older, narrower alias (192.168.* + control_prefix).
            my @autos = lc $tok eq 'all'
                ? _all_listen_ips($exclude, $control_prefix)
                : _local_192_168_ips();
            push @autos, local_addrs('v6', $control_prefix)
                if lc $tok eq 'auto' && $control_prefix;
            for my $ip (@autos) {
                next if $seen{"$ip|$default_port"}++;
                push @out, { host => $ip, port => $default_port };
            }
            push @out, { host => '127.0.0.1', port => $default_port }
                unless $seen{"127.0.0.1|$default_port"}++;
            next;
        }
        my ($host, $port) = split_hostport($tok);   # bracket-aware ([v6]:port)
        $host = $tok unless defined $host && length $host;
        $port //= $default_port;
        next if $seen{"$host|$port"}++;
        push @out, { host => $host, port => $port };
    }
    return @out;
}

# Enumerate every LAN-facing unicast address on the host for `listen = all`:
# all interfaces, both families, MINUS loopback, link-local, public addresses
# (so we never bind the control port on a WAN), and anything matched by
# listen_exclude (interface names, bare IPs, or CIDRs). Addresses inside the
# control_prefix are always kept even if they fall outside the private ranges.
sub _all_listen_ips {
    my ($exclude, $control_prefix) = @_;
    my @ex = _parse_listen_exclusions($exclude);
    my @ips;
    for my $fam ('-4', '-6') {
        for my $line (`ip -br $fam addr show 2>/dev/null`) {
            chomp $line;
            my ($iface, undef, @addrs) = split ' ', $line;
            next unless defined $iface && $iface ne 'lo';
            next if grep { ($_->{iface} // '') eq $iface } @ex;
            for my $a (@addrs) {
                $a =~ s|/.*||;
                next if $a =~ /^fe80:/i || $a =~ /^169\.254\./;   # link-local
                next if $a =~ /^127\./  || $a eq '::1';           # loopback
                next unless _is_private_addr($a)
                         || ($control_prefix && addr_in_prefix($a, $control_prefix));
                next if grep {
                       ($_->{ip}   && $_->{ip} eq $a)
                    || ($_->{cidr} && addr_in_prefix($a, $_->{cidr}))
                } @ex;
                push @ips, $a;
            }
        }
    }
    return @ips;
}

# A private/ULA address (the only ones `all` binds without an explicit listing).
sub _is_private_addr {
    my ($a) = @_;
    return 1 if $a =~ /^10\./ || $a =~ /^192\.168\./
             || $a =~ /^172\.(1[6-9]|2\d|3[01])\./;          # RFC1918 v4
    return 1 if $a =~ /^f[cd][0-9a-f][0-9a-f]:/i;            # fc00::/7 ULA
    return 0;
}

# Parse listen_exclude into { iface | ip | cidr } tokens. A token with '/' is a
# CIDR; a bare IPv4/IPv6 literal is an address; anything else is an interface.
sub _parse_listen_exclusions {
    my ($spec) = @_;
    my @ex;
    for my $tok (grep { length } map { s/^\s+|\s+$//gr } split /[,\s]+/, ($spec // '')) {
        if    ($tok =~ m{/})                       { push @ex, { cidr  => $tok } }
        elsif ($tok =~ /^[\d.]+$/ || $tok =~ /:/)  { push @ex, { ip    => $tok } }
        else                                       { push @ex, { iface => $tok } }
    }
    return @ex;
}

# Pick the address forked producers should connect to. They run on this
# same host, so prefer 127.0.0.1 if we're listening on it (the 'auto'
# default puts loopback in the list). Otherwise fall back to the first
# bound address.
sub _child_connect_addr {
    my ($self) = @_;
    for my $l (values %{ $self->{listeners} }) {
        return "127.0.0.1:$l->{port}" if $l->{host} eq '127.0.0.1';
    }
    my ($l) = values %{ $self->{listeners} };
    return $l ? "$l->{host}:$l->{port}" : '127.0.0.1:7531';
}

# Enumerate IPv4 addresses on this host that fall under 192.168.0.0/16.
# Skips loopback. Best-effort via the `ip` command (already a hard
# dependency for the daemon's other paths).
sub _local_192_168_ips {
    my @ips;
    for my $line (`ip -br -4 addr show 2>/dev/null`) {
        chomp $line;
        my ($iface, $state, @addrs) = split ' ', $line;
        next unless defined $iface;
        next if $iface eq 'lo';
        for my $a (@addrs) {
            $a =~ s|/.*||;
            push @ips, $a if $a =~ /^192\.168\./;
        }
    }
    return @ips;
}

sub stop  { $_[0]->{stop} = 1 }

sub run {
    my ($self) = @_;
    $self->start_listener unless %{ $self->{listeners} };

    # Every connection that was joined to a chat session before the
    # last restart is gone; clear stale presence so the roster starts
    # empty (re-populated as clients CHAT_JOIN again).
    eval { $self->{db}->clear_chat_presence } if $self->{db};

    local $SIG{INT}  = sub { $self->stop };
    local $SIG{TERM} = sub { $self->stop };
    local $SIG{PIPE} = 'IGNORE';
    # SIGHUP = "rescan interfaces now" — an if-up/down or NetworkManager-dispatcher
    # hook sends it when a link changes. Just set a flag; the rebind happens in the
    # loop below (binding sockets inside a signal handler isn't safe).
    local $SIG{HUP}  = sub { $self->{rescan_requested} = 1 };

    while (!$self->{stop}) {
        my @ready = $self->{select}->can_read(1.0);
        for my $fh (@ready) {
            my $fd = fileno($fh);
            if ($self->{listeners}{$fd}) {
                $self->_accept($self->{listeners}{$fd}{sock});
            } elsif ($self->{mesh} && $self->{mesh}->is_mesh_fd($fd)) {
                $self->{mesh}->handle_readable($fh);
            } else {
                $self->_handle_readable($fh);
            }
        }
        $self->{mesh}->tick                if $self->{mesh};
        $self->_run_election               if $self->{mesh};
        if ($self->{next_auto_discover}
            && time >= $self->{next_auto_discover}) {
            $self->_auto_discover;
            $self->{next_auto_discover} = time + 300;
        }
        if ($self->{rescan_requested}) {
            delete $self->{rescan_requested};
            $self->_recheck_listeners;
        }
        $self->_reap_triggers              if %{ $self->{triggers} };
        $self->_check_periodic_triggers;
        $self->_age_out_offline;
        $self->_purge_old_events;
        $self->_scrub_tick;
        $self->_check_dnsmasq_listeners;
    }
    $self->_log("shutting down");
    $self->{mesh}->shutdown if $self->{mesh};
    for my $c (values %{ $self->{clients} }) {
        eval { $c->{sock}->close };
    }
    for my $l (values %{ $self->{listeners} }) {
        eval { $l->{sock}->close };
    }
}

sub _accept {
    my ($self, $listener) = @_;
    my $cli = $listener->accept or return;
    $cli->blocking(0);
    my $peer = sprintf "%s:%d", $cli->peerhost // '?', $cli->peerport // 0;
    # Which of our bound listeners took this connection? Useful for tracing
    # loopback-vs-LAN divergence in HELLO / auth / disconnect flows — the
    # daemon binds distinct sockets per address (V6Only on v6), so sockhost
    # here is the local bind address the peer actually dialed. Cheap to
    # capture at accept; noisy to reconstruct after the fact.
    my $via = sprintf "%s:%d",
        $cli->sockhost // ($listener->sockhost // '?'),
        $cli->sockport // ($listener->sockport // 0);
    my $fd   = fileno($cli);
    $self->{clients}{$fd} = {
        sock     => $cli,
        peer     => $peer,
        via      => $via,     # local bind addr:port that accepted this conn
        buffer   => '',
        kind     => undef,    # 'producer' | 'consumer'
        ident    => undef,    # source=... or consumer=...
        subs     => {},       # id → { table, mode, where_ast }
        forwards => {},       # slot port → { method, target, cookie|pid }
        auth     => undef,    # { key_id, nonce_b64 } once AUTH starts;
                              # { key_id, verified=>1 } once verified
    };
    $self->{select}->add($cli);
    $self->_log("connect $peer via=$via fd=$fd");
}

sub _handle_readable {
    my ($self, $fh) = @_;
    my $fd  = fileno($fh);
    # dnsmasq event-socket listeners: handled inline (no client struct).
    for my $key (keys %{ $self->{dnsmasq_listeners} }) {
        my $L = $self->{dnsmasq_listeners}{$key};
        return $self->_handle_dnsmasq_data($key)
            if fileno($L->{sock}) == $fd;
    }
    my $cli = $self->{clients}{$fd} or return;
    my $n   = sysread($fh, my $buf, 8192);
    if (!defined $n) {
        return if $!{EAGAIN} || $!{EWOULDBLOCK};
        $self->_drop_client($fd, "read error: $!");
        return;
    }
    if ($n == 0) {
        $self->_drop_client($fd, 'eof');
        return;
    }
    $cli->{buffer} .= $buf;
    while ($cli->{buffer} =~ s/^([^\n]*)\n//) {
        my $line = $1;
        $self->_handle_line($cli, $line);
    }
}

sub _drop_client {
    my ($self, $fd, $why) = @_;
    my $cli = delete $self->{clients}{$fd} or return;
    # Drop this connection's chat presence and tell roster subscribers.
    # conn_id is the fd, so any rows this connection left behind go now.
    if ($self->{db}) {
        my $gone = eval { $self->{db}->delete_presence_for_conn($fd) } || [];
        for my $row (@$gone) {
            $self->_emit_change(table => 'chat_presence', op => 'delete', row => $row);
        }
    }
    # Tear down any port forwards this connection still owns. Same
    # rationale as for subscriptions, but FORWARDs leave kernel side-
    # effects (iptables rules, socat children) so we have to do it
    # explicitly rather than relying on hash deletion.
    if ($cli->{forwards} && %{ $cli->{forwards} }) {
        for my $slot (keys %{ $cli->{forwards} }) {
            my $f = $cli->{forwards}{$slot};
            eval { $self->_remove_forward($f) };
            $self->_log("warn: tearing down slot=$slot on disconnect failed: $@")
                if $@;
        }
    }
    $self->{select}->remove($cli->{sock});
    eval { $cli->{sock}->close };
    # Include via= so a HELLO-then-close on one listener is distinguishable
    # from a HELLO-then-close on another. Defensive: HELLO itself never
    # drops the client, so if this log fires right after a hello line the
    # cause is upstream (peer eof, write error) — the via tag makes that
    # visible without re-running an investigation.
    my $via = $cli->{via} // '?';
    $self->_log("disconnect $cli->{peer} via=$via fd=$fd ($why)");
}

sub _send {
    my ($self, $cli, $line) = @_;
    return unless $cli && $cli->{sock};
    my $data = "$line\n";
    # Serialize wide chars to UTF-8 bytes before syswrite. A chat body with
    # non-ASCII (e.g. an em-dash) comes back from the DB as a Perl wide
    # string; syswrite on it not only warns "Wide character" but desyncs the
    # byte-vs-char length/offset arithmetic below and aborts the daemon.
    utf8::encode($data) if utf8::is_utf8($data);
    my $left = length $data;
    my $off  = 0;
    while ($left > 0) {
        my $n = syswrite($cli->{sock}, $data, $left, $off);
        if (!defined $n) {
            if ($!{EAGAIN} || $!{EWOULDBLOCK}) {
                # Send buffer full — happens under a big burst (e.g. a
                # snapshot+stream subscription to every table, esp. when the
                # peer reads slowly because it applies each row to its DB).
                # Do NOT return: that truncates this line mid-write, and the
                # next _send concatenates onto the stump — the peer then sees
                # merged lines (…last_seenROW…) and its parser dies, killing
                # replication. Wait (bounded) for the socket to drain and finish.
                my $wv = ''; vec($wv, fileno($cli->{sock}), 1) = 1;
                my $ready = select(undef, my $w = $wv, undef, 30);
                if (!$ready) {
                    $self->_drop_client(fileno($cli->{sock}), "write stalled");
                    return;
                }
                next;            # retry syswrite from the same offset
            }
            $self->_drop_client(fileno($cli->{sock}), "write error: $!");
            return;
        }
        $left -= $n; $off += $n;
    }
}

sub _handle_line {
    my ($self, $cli, $line) = @_;

    # Intercept FORWARD_TO before parse_line — parse_line croaks on
    # unknown verbs, and this one wraps an inner command we don't want
    # this daemon to parse in its own context. Syntax:
    #   FORWARD_TO peer=NAME <verb> <args ...>
    if ($line =~ /^\s*FORWARD_TO\s+peer=(\S+)\s+(.+)$/i) {
        return $self->_handle_forward_to($cli, $1, $2);
    }

    my $cmd = eval { parse_line($line) };
    if ($@) {
        $self->_send($cli, format_err("parse: $@"));
        $self->_log("err parse from $cli->{peer}: $@");
        return;
    }
    return unless $cmd;

    my $verb = $cmd->{verb};
    if    ($verb eq 'HELLO')     { $self->_handle_hello($cli, $cmd) }
    elsif ($verb eq 'OBSERVE')   { $self->_handle_observe($cli, $cmd) }
    elsif ($verb eq 'GONE')      { $self->_handle_gone($cli, $cmd) }
    elsif ($verb eq 'SUBSCRIBE') { $self->_handle_subscribe($cli, $cmd) }
    elsif ($verb eq 'UNSUB')     { $self->_handle_unsub($cli, $cmd) }
    elsif ($verb eq 'TRIGGER')   { $self->_handle_trigger($cli, $cmd) }
    elsif ($verb eq 'POLL')      { $self->_handle_poll($cli, $cmd) }
    elsif ($verb eq 'BYE')       { $self->_drop_client(fileno($cli->{sock}), 'bye') }
    elsif ($verb eq 'STATUS')    { $self->_handle_status($cli) }
    elsif ($verb eq 'WHOAMI')    { $self->_handle_whoami($cli, $cmd) }
    elsif ($verb eq 'CLUSTER_ROLE') { $self->_handle_cluster_role($cli, $cmd) }
    elsif ($verb eq 'HEARTBEAT') { $self->_handle_heartbeat($cli, $cmd) }
    elsif ($verb eq 'FORWARD')   { $self->_handle_forward($cli, $cmd) }
    elsif ($verb eq 'UNFORWARD') { $self->_handle_unforward($cli, $cmd) }
    elsif ($verb eq 'NAT_MASQUERADE') { $self->_handle_nat_masquerade($cli, $cmd) }
    elsif ($verb eq 'SET_GATEWAY')    { $self->_handle_set_gateway($cli, $cmd) }
    elsif ($verb eq 'AUTH')           { $self->_handle_auth($cli, $cmd) }
    elsif ($verb eq 'AUTH_RESPONSE')  { $self->_handle_auth_response($cli, $cmd) }
    elsif ($verb eq 'CHAT_OPEN')      { $self->_handle_chat_open($cli, $cmd) }
    elsif ($verb eq 'CHAT_SET')       { $self->_handle_chat_set($cli, $cmd) }
    elsif ($verb eq 'CHAT_CLOSE')     { $self->_handle_chat_close($cli, $cmd) }
    elsif ($verb eq 'CHAT_JOIN')      { $self->_handle_chat_join($cli, $cmd) }
    elsif ($verb eq 'CHAT_LEAVE')     { $self->_handle_chat_leave($cli, $cmd) }
    elsif ($verb eq 'CHAT_ALLOW')     { $self->_handle_chat_member_op($cli, $cmd, 'allow') }
    elsif ($verb eq 'CHAT_DENY')      { $self->_handle_chat_member_op($cli, $cmd, 'deny') }
    elsif ($verb eq 'CHAT_APPROVE')   { $self->_handle_chat_member_op($cli, $cmd, 'approve') }
    elsif ($verb eq 'CHAT_REJECT')    { $self->_handle_chat_member_op($cli, $cmd, 'reject') }
    elsif ($verb eq 'CHAT_PROMOTE')       { $self->_handle_chat_role_op($cli, $cmd, 'promote') }
    elsif ($verb eq 'CHAT_DEMOTE')        { $self->_handle_chat_role_op($cli, $cmd, 'demote') }
    elsif ($verb eq 'CHAT_MEMBER_DELETE') { $self->_handle_chat_member_delete($cli, $cmd) }
    elsif ($verb eq 'BITCHAT_PEER_UPSERT') { $self->_handle_bitchat_peer_upsert($cli, $cmd) }
    elsif ($verb eq 'BITCHAT_LOC') { $self->_handle_bitchat_loc($cli, $cmd) }
    elsif ($verb eq 'BITCHAT_PACKET_RELAY') { $self->_handle_bitchat_packet_relay($cli, $cmd) }
    elsif ($verb eq 'REPAIR')     { $self->_handle_repair($cli, $cmd) }
    elsif ($verb eq 'TRACEROUTE') { $self->_handle_traceroute($cli, $cmd) }
    elsif ($verb eq 'CHAT_PUT')       { $self->_handle_chat_put($cli, $cmd) }
    elsif ($verb eq 'CHAT_GET')       { $self->_handle_chat_get($cli, $cmd) }
    elsif ($verb eq 'CHAT_LS')        { $self->_handle_chat_ls($cli, $cmd) }
    elsif ($verb eq 'CHAT_RM')        { $self->_handle_chat_rm($cli, $cmd) }
    elsif ($verb eq 'CHAT_KEYS')      { $self->_handle_chat_keys($cli, $cmd) }
    elsif ($verb eq 'CHAT_DELETE')    { $self->_handle_chat_delete($cli, $cmd) }
    else {
        $self->_send($cli, format_err("verb $verb not handled"));
    }
}

sub _handle_status {
    my ($self, $cli) = @_;
    my @listeners = map { "$_->{host}:$_->{port}" } values %{ $self->{listeners} };
    my ($producers, $consumers, $unknown) = (0, 0, 0);
    for my $c (values %{ $self->{clients} }) {
        my $k = $c->{kind} // '';
        if    ($k eq 'producer') { $producers++ }
        elsif ($k eq 'consumer') { $consumers++ }
        else                     { $unknown++ }
    }
    my $schema_v = eval { $self->{db}->current_schema_version } // 0;
    my $cs = $self->{cluster} // {};
    # Runtime role override pushed by net-mgr-relay's election. When
    # set, it wins over the static [cluster] role in the config — that
    # static value is the *eligibility* declaration (auto/master/
    # follower/excluded), this is what was actually elected.
    my $cr = $self->{cluster_runtime} // {};
    my $live_role = $cr->{role} // $cs->{role};
    my $internet_facing = defined $cs->{internet_facing}
                        ? ($cs->{internet_facing} ? 1 : 0)
                        : _detect_internet_facing();
    # Reachable count: self is always reachable + however many
    # cluster mesh peers have a live connection or recent heartbeat.
    # Falls back to 1 when no mesh (single-node deployment).
    my $roster_n = scalar @{ $cs->{members} // [] };
    my $mesh_reach = $self->{mesh} ? $self->{mesh}->reachable : 0;
    my $reachable = 1 + $mesh_reach;
    my $quorum_ok = ($roster_n <= 1) ? 1
                                     : ($reachable >= int($roster_n / 2) + 1);
    my $mesh_summary = $self->{mesh} ? $self->{mesh}->summary : '';
    $self->_send($cli, format_ok(
        version            => $self->{version} // 'unknown',
        started_at         => $self->{started_at},
        now                => time(),
        listeners          => join(',', sort @listeners),
        clients            => scalar(keys %{ $self->{clients} }),
        producers          => $producers,
        consumers          => $consumers,
        unknown            => $unknown,
        triggers_pending   => scalar(keys %{ $self->{triggers} }),
        schema_version     => $schema_v,
        cluster_member     => $cs->{self_name},
        cluster_name       => $cs->{name}   // '',   # cluster identity (defaults to domain)
        cluster_domain     => $cs->{domain} // '',
        cluster_role       => $live_role,
        cluster_role_config => $cs->{role},
        cluster_role_reason => $cr->{reason} // '',
        cluster_master     => $cr->{master_member} // '',
        cluster_master_addr=> ($cr->{master_member} && $self->{mesh})
                              ? $self->{mesh}->address_for($cr->{master_member})
                              : '',
        cluster_role_since => $cr->{since}         // 0,
        cluster_priority   => $cs->{priority},
        cluster_prefer_lan => $cs->{prefer_lan},
        cluster_internet_facing => $internet_facing,
        # Static config roster (empty in auto mode); see cluster_mesh
        # for the live mesh roster discovered at runtime.
        cluster_members    => join(',', @{ $cs->{members} // [] }),
        # Auto-discovery directive when [cluster] members is auto:…;
        # empty when the operator passed a static comma list.
        cluster_auto_spec  => $cs->{auto_spec} ? _auto_spec_desc($cs->{auto_spec}) : '',
        # Whether THIS daemon's local peer_caps table is gating
        # eligibility (and how many entries it has) — the most
        # frequent reason role stays 'auto' in a healthy mesh.
        cluster_peer_caps_active =>
            scalar(keys %{ $cs->{peer_caps} // {} }) ? 1 : 0,
        cluster_is_member  => $cs->{is_member},
        # Self-declared (advisory; consumers may verify against
        # their own peer_caps table before trusting it).
        cluster_capabilities => join(',', @{ $cs->{capabilities} // [] }),
        # Runtime host capabilities (BLE, IPv6 fwd, gateway, wifi_ap,
        # cargo, ...) — comma-separated. Same set the mesh HB emits,
        # exposed here so a caller without a HB slot (net-cluster
        # --capable=<x>) can filter from STATUS alone. See NetMgr::Caps.
        node_capabilities => NetMgr::Caps::as_string(),
        # Count of entries in this daemon's local /etc/net-mgr/peers
        # table — operators can spot-check that peers agree on roster
        # size and authority spread.
        cluster_peer_auth_count => scalar(keys %{ $cs->{peer_caps} // {} }),
        reachable_members  => $reachable,
        quorum_ok          => $quorum_ok,
        cluster_mesh       => $mesh_summary,
    ));
}

# ---- WHOAMI -----------------------------------------------------------
#
#   WHOAMI [hostname=H] [macs=MAC,MAC] [ips=IP,IP]
#
# Open to every connection (no HELLO or AUTH needed). Tells the caller what
# this daemon knows about it: who is answering, how the connection looks
# from here (peer address, listener, loopback and who holds the other end,
# mesh-member match, HELLO identity), its AUTH state (including why the last
# AUTH failed and the signing key's fingerprint), what it may do here, and
# the DB records tied to its address and to the optional hints (the
# client's own view of its hostname, MACs and IPs).
#
# Reply: OK with flat kv plus two base64-JSON fields (the CHAT_LS/CHAT_KEYS
# convention):
#   perms_b64   [{name, allowed, why, covers}, ...]
#   records_b64 {peer_ips, hints, ip_addresses, machines, leases,
#                reservations, hint_macs, hostname_matches,
#                orphan_interfaces, mesh_rows, mismatches, errors?}
# Only the caller's own state and records tied to its own addresses, MACs
# and claimed name are returned — the same rows any client can already
# SUBSCRIBE to. No key material, allowlist contents or secrets.
sub _handle_whoami {
    my ($self, $cli, $cmd) = @_;
    my $kv    = $cmd->{kv} || {};
    my $hints = NetMgr::WhoAmI::normalize_hints(%$kv);
    my $cs    = $self->{cluster} // {};
    my $cr    = $self->{cluster_runtime} // {};
    my $sock  = $cli->{sock};
    my $peer_addr = (eval { $sock->peerhost }) // '';
    my $peer_port = (eval { $sock->peerport }) // 0;
    my $via_port  = (eval { $sock->sockport }) // 0;
    (my $peer_v4 = $peer_addr) =~ s/\A::ffff://i;     # v4-mapped → the form the DB stores
    my $is_lb = _peer_is_loopback($cli) ? 1 : 0;
    require Sys::Hostname;
    (my $host = (eval { Sys::Hostname::hostname() }) // '') =~ s/\..*//;

    my %out = (
        whoami            => 1,
        daemon_host       => $host,
        daemon_member     => $cs->{self_name} // '',
        daemon_role       => $cr->{role} // $cs->{role} // '',
        daemon_master     => $cr->{master_member} // '',
        daemon_version    => $self->{version} // 'unknown',
        daemon_started_at => $self->{started_at},
        cluster_name      => $cs->{name} // '',
        now               => time(),
        peer_addr         => $peer_addr,
        peer_port         => $peer_port,
        via               => $cli->{via} // '',
        transport         => 'tcp',
        is_loopback       => $is_lb,
        loopback_trust    => $is_lb ? 'full' : 'none',
        hello_kind        => $cli->{kind}  // '',
        hello_ident       => $cli->{ident} // '',
        hop               => $cli->{hop}   // 0,
        # This daemon's own (non-loopback) addresses, so the caller can tell
        # whether the address it dialed is really this host or a forward.
        daemon_addrs      => join(',', grep { defined } (eval { (local_addrs('v4'), local_addrs('v6')) })[0 .. 15]),
        hint_hostname     => $hints->{hostname},
        hint_macs         => join(',', @{ $hints->{macs} }),
        hint_ips          => join(',', @{ $hints->{ips} }),
    );

    # Loopback = full trust, but a forward (ssh -L/-R, socat, a port proxy)
    # makes a remote caller look local. Name whoever holds the other end.
    if ($is_lb) {
        my $p = eval { NetMgr::WhoAmI::loopback_peer_process(
            peer_port => $peer_port, local_port => $via_port) };
        if ($p) {
            $out{peer_pid}     = $p->{pid}  if defined $p->{pid};
            $out{peer_process} = NetMgr::WhoAmI::process_name($p);
            $out{peer_user}    = $p->{user} if defined $p->{user};
        }
        $out{loopback_origin} = NetMgr::WhoAmI::classify_loopback_process($p);
    }

    # The peers row(s) behind _peer_is_known_mesh_member.
    my ($mesh_rows, $mesh_err) = $self->_peer_mesh_rows($peer_addr);
    if (@$mesh_rows) {
        my $r = $mesh_rows->[0];
        $out{mesh_member} = $r->{cluster_member};
        $out{mesh_row}    = "$r->{host}:" . ($r->{port} // '?')
                          . " last_seen=" . ($r->{last_seen} // '?')
                          . " status=" . ($r->{last_status} // '?');
    }
    $out{mesh_error} = $mesh_err if defined $mesh_err;

    my $a = $cli->{auth};
    if ($a && $a->{verified}) {
        $out{auth}             = 'verified';
        $out{auth_key_id}      = $a->{key_id};
        $out{auth_scope}       = $a->{scope} // 'full';
        $out{auth_fingerprint} = $a->{fingerprint} if defined $a->{fingerprint};
        $out{$_} = $a->{$_} ? 1 : 0 for qw(may_update may_debug may_internet may_repair);
        $out{auth_chat_sessions} = scalar keys %{ $a->{chat_sessions} } if $a->{chat_sessions};
    } elsif ($a) {
        $out{auth}        = 'pending';
        $out{auth_key_id} = $a->{key_id};
    } elsif (my $f = $cli->{auth_failed}) {
        $out{auth}                    = 'failed';
        $out{auth_failed_key_id}      = $f->{key_id};
        $out{auth_failed_reason}      = NetMgr::WhoAmI::auth_failure_summary($f);
        $out{auth_failed_fingerprint} = $f->{fingerprint} if defined $f->{fingerprint};
        $out{auth_failed_at}          = $f->{at};
    } else {
        $out{auth} = 'none';
    }

    my $perms = NetMgr::WhoAmI::permissions(
        { %{ $self->_whoami_facts($cli) }, loopback_origin => $out{loopback_origin} });
    $out{allowed}   = join(',', map { $_->{name} } grep {  $_->{allowed} } @$perms);
    $out{denied}    = join(',', map { $_->{name} } grep { !$_->{allowed} } @$perms);
    $out{perms_b64} = NetMgr::WhoAmI::encode_blob($perms);

    # Records: the peer address (not for loopback — 127.0.0.1 says nothing
    # about a machine), the hints, and for a local process this host's own
    # NICs (they are the caller's). Those count like hints: an address only
    # through a row carrying one of the MACs (bridge addresses such as
    # docker0 172.17.0.1 repeat across hosts), virtual bridges left out.
    my @peer_ips = $is_lb ? () : ($peer_v4);
    my $self_nics = { macs => [], ips => [] };
    if ($is_lb && ($out{loopback_origin} // '') eq 'local') {
        my $run = sub {
            open(my $fh, '-|', @_) or return '';
            local $/; my $t = <$fh> // ''; close $fh; return $t;
        };
        $self_nics = eval {
            NetMgr::WhoAmI::hints_from_local({ nics => NetMgr::WhoAmI::parse_ip_addr(
                $run->(qw(ip -o addr show)), NetMgr::WhoAmI::parse_ip_link($run->(qw(ip -o link show)))) });
        } || $self_nics;
    }
    my $rec;
    if ($self->{db}) {
        $rec = eval {
            NetMgr::WhoAmI::collect_records(sub { $self->_whoami_select(@_) },
                peer_ips => \@peer_ips, hints => $hints,
                self_ips => $self_nics->{ips}, self_macs => $self_nics->{macs});
        };
        if (!$rec) {
            my $e = $@ || 'unknown error'; chomp $e;
            $out{db_error} = $e;
            $rec = {};
        } elsif ($rec->{errors}) {
            $out{db_error} = join('; ', @{ $rec->{errors} });
        }
    } else {
        $out{db_error} = 'no database';
        $rec = {};
    }
    $rec->{mesh_rows}  = $mesh_rows;
    $rec->{mismatches} = NetMgr::WhoAmI::mismatches($rec,
        hints => $hints, peer_addr => $peer_v4, is_loopback => $is_lb,
        daemon_member => $out{daemon_member});
    $out{machines}       = join(',', map { $_->{id} } @{ $rec->{machines} || [] });
    $out{mismatch_count} = scalar @{ $rec->{mismatches} };
    $out{records_b64}    = NetMgr::WhoAmI::encode_blob($rec);
    # Fields with no value are left out (man net-whoami); 0 flags stay.
    delete $out{$_} for grep { defined $out{$_} && $out{$_} eq '' } keys %out;
    $self->_send($cli, format_ok(%out));
}

# Inputs for NetMgr::WhoAmI::permissions. Every ok_* / *_refusal value is
# the predicate the corresponding handler calls.
sub _whoami_facts {
    my ($self, $cli) = @_;
    my $a = $cli->{auth} || {};
    my $verified = $a->{verified} ? 1 : 0;
    my $is_lb = _peer_is_loopback($cli) ? 1 : 0;
    my ($who, $kind) = $self->_chat_identity($cli, {});
    my ($as_who)     = $self->_chat_identity($cli, { as => 'whoami' });
    my ($mrows)      = $self->_peer_mesh_rows((eval { $cli->{sock}->peerhost }) // '');
    my $rcfg = $self->{config}{repair} || {};
    my @prohibited = grep { _repair_is_true($rcfg->{"prohibit_$_"}) }
        qw(wifi_cycle ethernet_cycle dhcp_cycle conn_up conn_down add_public_dns);
    return {
        loopback              => $is_lb,
        verified              => $verified,
        scope                 => $verified ? ($a->{scope} // 'full') : undef,
        key_id                => $a->{key_id},
        may_repair            => $a->{may_repair} ? 1 : 0,
        ok_update             => $self->_cli_may_update($cli),
        ok_internet           => $self->_cli_may_internet($cli),
        ok_full               => $self->_auth_is_full($cli) ? 1 : 0,
        ok_forward            => $self->_peer_may_mutate($cli) ? 1 : 0,
        fwd_allow_match       => (!$is_lb && $self->_peer_may_forward($cli)) ? 1 : 0,
        ok_publish            => $self->_cli_may_publish_self($cli),
        mesh_member           => ($mrows && @$mrows) ? $mrows->[0]{cluster_member} : '',
        # dhcp_reservation & co. only require _chat_identity to be defined.
        ok_reserve            => defined $who ? 1 : 0,
        reserve_unverified_ok => defined $as_who ? 1 : 0,
        chat_who              => $who,
        chat_kind             => $kind,
        debug_refusal         => $self->_debug_refusal($cli),
        debug_allowlist       => scalar(my @p = NetMgr::Auth::principals('/etc/net-mgr/allowed_debug')),
        repair_refusal        => $self->_repair_refusal($cli),
        repair_prohibit_all   => _repair_is_true($rcfg->{prohibit_all}) ? 1 : 0,
        repair_prohibited     => \@prohibited,
        diag_refusal          => $self->_diag_refusal($cli),
    };
}

# One bounded, indexed SELECT for NetMgr::WhoAmI::collect_records.
sub _whoami_select {
    my ($self, %q) = @_;
    my ($sql, @bind) = NetMgr::WhoAmI::select_sql(%q);
    return $self->{db}->dbh->selectall_arrayref($sql, { Slice => {} }, @bind) || [];
}

# Re-evaluate who should be master. Called every main-loop iteration
# (cheap: a small in-memory sort + a hash compare). Updates
# $self->{cluster_runtime} whenever the decision changes, and logs.
# This makes the daemon's own election authoritative — the older
# 60s-tick election in net-mgr-relay is now redundant (it still runs
# and pushes CLUSTER_ROLE, but its value gets overwritten almost
# immediately by the next election here).
sub _run_election {
    my ($self) = @_;
    my $cs = $self->{cluster} // {};
    # Eligible to elect when we have either a static roster OR an
    # auto-discovery directive in effect. Without that, this is a
    # single-node deploy with no cluster intent — leave role alone.
    return unless @{ $cs->{members} // [] } || $cs->{auto_spec};

    # Config-driven authoritative override: `[cluster] master = NAME` skips the
    # election entirely. If NAME is us, claim mastership; otherwise follow it.
    # This is the escape hatch for the chicken-and-egg case (a fresh follower
    # whose mesh HBs haven't started flowing yet would self-elect because
    # peers can't vote). Per the design intent: config files are for
    # OVERRIDES — election is the default; this is the override.
    if (my $forced = $cs->{master}) {
        my $self_name = $cs->{self_name} // '';
        my $role = ($forced eq $self_name) ? 'master' : 'follower';
        my $cur = $self->{cluster_runtime} // {};
        my $cur_key = ($cur->{role} // '') . '|' . ($cur->{master_member} // '');
        my $new_key = "$role|$forced";
        return if $cur_key eq $new_key;
        $self->{cluster_runtime} = {
            role          => $role,
            master_member => $forced,
            since         => time(),
            reason        => "config: master=$forced",
        };
        $self->_log("override: config master=$forced → role=$role");
        return;
    }

    # Decide with the configured role AS-IS. A 'follower' is NEVER an election
    # candidate: it follows the elected master, or waits headless if none is
    # reachable yet — it must not self-promote. (This used to coerce a
    # config-follower to 'auto' so it could re-promote if the master vanished.
    # But with auto-discover/follow as the DEFAULT role, that made every node
    # self-elect master the moment it booted isolated: a fresh follower with an
    # empty mesh wins its own election, then advertises master and the real
    # master defers to it — a split brain. For failover, configure role=auto,
    # not follower.)
    my $self_role_for_decide = $cs->{role};
    my $decision = NetMgr::Election::decide(
        self_name  => $cs->{self_name},
        self_state => {
            role            => $self_role_for_decide,
            priority        => $cs->{priority},
            prefer_lan      => $cs->{prefer_lan},
            internet_facing => defined $cs->{internet_facing}
                             ? $cs->{internet_facing}
                             : _detect_internet_facing(),
        },
        mesh_snap => $self->{mesh}->snapshot,
        peer_caps => $cs->{peer_caps},
        # In auto-discovery mode there is no known "expected
        # cluster size" — we only know what's reachable right now.
        # Quorum's job is split-brain detection ("I can see N of
        # M, am I isolated?"), which is meaningless without M.
        # Skip the roster_n arg so decide() defaults to reachable
        # count and quorum trivially passes. Static-list mode
        # still uses the configured size, where split-brain is
        # detectable.
        ($cs->{auto_spec}
            ? ()
            : (roster_n => scalar @{ $cs->{members} })),
    );

    my $cur = $self->{cluster_runtime} // {};
    my $cur_key = ($cur->{role}          // '') . '|'
                . ($cur->{master_member} // '');
    my $new_key = $decision->{role} . '|' . $decision->{master_member};
    return if $cur_key eq $new_key;
    $self->{cluster_runtime} = {
        role          => $decision->{role},
        master_member => $decision->{master_member},
        since         => time(),
        reason        => $decision->{reason},
    };
    $self->_log("election: $decision->{reason} → role=$decision->{role} "
              . "master=" . ($decision->{master_member} || '-')
              . " quorum=$decision->{reachable}/$decision->{roster_n}");
}

# FORWARD_TO peer=NAME <inner verb...>
# — proxy the inner command to NAME's daemon, pump replies back
# verbatim. Single-hop only (the inner request goes out tagged with
# hop=1, and the destination's HELLO handler records that so it
# refuses to FORWARD_TO again).
#
# Synchronous: blocks the daemon's run loop until the inner exchange
# completes (or the per-line timeout fires). Acceptable v1 for
# single-reply verbs and snapshot subscriptions on a LAN. Streaming
# subscriptions through forwarding aren't supported — the destination
# would keep sending ROW lines indefinitely and we'd never know to
# stop reading.
sub _handle_forward_to {
    my ($self, $cli, $peer, $inner) = @_;
    if (($cli->{hop} // 0) > 0) {
        return $self->_send($cli,
            format_err("FORWARD_TO: nested forwarding rejected (hop=$cli->{hop})"));
    }
    # Pick the destination address. Prefer a live mesh socket's
    # peerhost — that's a peer we've already proved we can reach.
    # Fall back to "name:7531" and let the kernel resolve.
    my $addr = '';
    $addr = $self->{mesh}->address_for($peer) if $self->{mesh};
    $addr = "$peer:7531" unless length $addr;
    my ($host, $port) = split /:/, $addr, 2;
    $port = ($port && $port =~ /^\d+$/) ? $port + 0 : 7531;

    my $sock = IO::Socket::INET->new(
        PeerAddr => $host,
        PeerPort => $port,
        Proto    => 'tcp',
        Timeout  => 5,
    );
    if (!$sock) {
        return $self->_send($cli,
            format_err("FORWARD_TO: connect $addr failed: $!"));
    }

    my $orig_ident = $cli->{ident} // 'anon';
    eval {
        syswrite($sock, "HELLO consumer=fwd:$orig_ident hop=1\n");
        my $hello_reply = _read_one_line($sock, 5);
        die "HELLO failed: " . ($hello_reply // 'no reply') . "\n"
            unless $hello_reply && $hello_reply =~ /^OK\b/;

        syswrite($sock, "$inner\n");

        # Pump reply lines. End on OK or ERR at line start — single-
        # reply verbs (STATUS, OBSERVE, POLL, TRIGGER) reply with one
        # such line; snapshot subscriptions emit ROW…ROW…EOS then
        # an OK ack we use as the stop signal.
        while (defined(my $line = _read_one_line($sock, 60))) {
            $self->_send($cli, $line);
            last if $line =~ /^\s*(OK|ERR)\b/;
        }
    };
    if ($@) {
        my $err = $@; chomp $err;
        $self->_send($cli, format_err("FORWARD_TO: $err"));
    }
    eval { close $sock };
    return;
}

# Small synchronous line reader for FORWARD_TO. Returns the next \n-
# terminated line (without the newline) or undef on timeout/eof.
# Uses a per-socket buffer attached to the file handle via Perl's
# fileno-keyed hash so a multi-line reply isn't chopped between
# reads.
my %_fwd_bufs;
sub _read_one_line {
    my ($sock, $timeout) = @_;
    my $fd = fileno($sock);
    $_fwd_bufs{$fd} //= '';
    while (1) {
        if ($_fwd_bufs{$fd} =~ s/^([^\n]*)\n//) {
            my $line = $1;
            return $line;
        }
        my $vec = ''; vec($vec, $fd, 1) = 1;
        my $rv = select(my $r = $vec, undef, undef, $timeout);
        if ($rv <= 0) {
            delete $_fwd_bufs{$fd};
            return undef;
        }
        my $n = sysread($sock, my $chunk, 4096);
        if (!defined $n || $n == 0) {
            delete $_fwd_bufs{$fd};
            return undef;
        }
        $_fwd_bufs{$fd} .= $chunk;
    }
}

# Inbound HEARTBEAT from a peer over its outbound mesh socket — the
# *receiving* daemon's side. We trust the `member=` field as the
# sender's self-identification (cluster member names are how the
# roster is keyed; spoofing requires presence on the bound iface,
# which is a separate threat model). Updates the local mesh state
# table so STATUS can surface "what does X think they are".
#
# No OK reply — heartbeats are fire-and-forget so neither side
# blocks on the other's processing latency. The mesh's own retry
# logic handles drops.
sub _handle_heartbeat {
    my ($self, $cli, $cmd) = @_;
    return unless $self->{mesh};
    my $kv = $cmd->{kv} || {};
    my $member = $kv->{member};
    return unless defined $member && length $member;
    $self->{mesh}->record($member, $kv);

    # Master persists the reporter's capabilities so consumers (net-cluster
    # --capable=X, the bitchat-bridge placement logic, etc.) can query one
    # host instead of round-tripping every peer's STATUS. Only masters
    # write — followers accept HBs the same way but leave the table alone,
    # so a bounced master doesn't briefly overwrite with stale followers'
    # views. New/unknown keys arrive with capabilities= untouched from the
    # peer, so no filtering here (any peer can claim any capability; the
    # trust boundary is the daemon's own probe, not us).
    my $cr = $self->{cluster_runtime} // {};
    if (($cr->{role} // '') eq 'master' && exists $kv->{capabilities}) {
        eval {
            $self->{db}->set_node_capabilities(
                member       => $member,
                capabilities => $kv->{capabilities},
            );
        };
        $self->_log("caps: set_node_capabilities($member) failed: $@") if $@;

        # Also refresh our OWN row while we're at it. The master doesn't
        # receive its own HB, so relying purely on the received-HB path
        # would leave a hole where the master's own line never lands. Any
        # peer's HB fires this, but the write is idempotent (ON DUPLICATE
        # KEY UPDATE) and cheap, so no rate-limit needed. Compared to
        # doing this on CLUSTER_ROLE=master alone, this survives the case
        # where the daemon re-execs mid-mastership (self_update flow)
        # without a re-election firing.
        my $me = $self->{cluster}{self_name};
        if (defined $me && length $me && $me ne $member) {
            eval {
                $self->{db}->set_node_capabilities(
                    member       => $me,
                    capabilities => NetMgr::Caps::as_string(),
                );
            };
        }
    }
}

# Loopback-only control verb. net-mgr-relay calls this after its
# election picks a winner so STATUS starts reporting cluster_role
# accurately to the rest of the cluster.
#
#   CLUSTER_ROLE role=master|follower|auto member=NAME [master=NAME]
#
# 'member' is the role-bearer's own member name (sanity-checked
# against cluster.self_name). 'master' is the elected master's name
# — required on role=follower, ignored on role=master (the role
# bearer is the master), cleared on role=auto.
#
# Restricted to loopback peers; the relay always runs on the same
# host as the daemon. Any other peer trying to assert cluster role
# is ignored.
sub _handle_cluster_role {
    my ($self, $cli, $cmd) = @_;
    unless (_peer_is_loopback($cli)) {
        return $self->_send($cli,
            format_err("CLUSTER_ROLE restricted to loopback peers"));
    }
    my $kv = $cmd->{kv} || {};
    my $role = lc($kv->{role} // '');
    unless ($role =~ /^(master|follower|auto)$/) {
        return $self->_send($cli,
            format_err("CLUSTER_ROLE: role must be master|follower|auto"));
    }
    my $cs = $self->{cluster} // {};
    if (defined $kv->{member} && length $kv->{member}
        && defined $cs->{self_name} && $kv->{member} ne $cs->{self_name}) {
        return $self->_send($cli, format_err(
            "CLUSTER_ROLE: member='$kv->{member}' != self_name='$cs->{self_name}'"));
    }
    my $master = $kv->{master};
    if ($role eq 'master') {
        $master = $cs->{self_name};
    } elsif ($role eq 'auto') {
        $master = '';
    } else {
        return $self->_send($cli,
            format_err("CLUSTER_ROLE role=follower needs master=NAME"))
            unless defined $master && length $master;
    }
    $self->{cluster_runtime} = {
        role          => $role,
        master_member => $master,
        since         => time(),
    };
    $self->_log("cluster_role=$role"
              . ($master ? " master=$master" : '')
              . " (set by $cli->{peer})");
    # When we take the master role, persist our OWN capabilities row
    # immediately: our own HB isn't received back at us, so without this
    # the master's own line never lands in node_capabilities and callers
    # asking "which nodes have BLE?" get the master's peers only.
    if ($role eq 'master') {
        my $me = $self->{cluster}{self_name};
        if (defined $me && length $me) {
            eval {
                $self->{db}->set_node_capabilities(
                    member       => $me,
                    capabilities => NetMgr::Caps::as_string(),
                );
            };
            $self->_log("caps: set_node_capabilities(self=$me) failed: $@") if $@;
        }
    }
    return $self->_send($cli, format_ok(
        role   => $role,
        master => ($master // ''),
        since  => $self->{cluster_runtime}{since},
    ));
}

# Heuristic: this host has an "internet-facing" default route if any
# default route's egress iface name looks like a USB/PCIe NIC the
# operator typically wires to a modem (enxXXXX, enpXsY, eth-USB-ish).
# Returns 1 if internet-facing detected, 0 if not. Operator can
# override via [cluster] internet_facing = 0|1.
sub _detect_internet_facing {
    open my $fh, '-|', 'ip', '-o', '-4', 'route', 'show', 'default'
        or return 0;
    my $internet = 0;
    while (my $line = <$fh>) {
        # default via X.X.X.X dev IFACE ...
        if ($line =~ /\bdev\s+(\S+)/) {
            my $iface = $1;
            # Common patterns for USB-ethernet / NIC-on-PCIe / generic
            # ethernet that operators use to connect to a modem.
            $internet = 1 if $iface =~ /^(enx|enp\d+s|eth\d|wlp)/;
        }
    }
    close $fh;
    return $internet;
}

sub _handle_hello {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    if ($kv->{source}) {
        $cli->{kind} = 'producer'; $cli->{ident} = $kv->{source};
    } elsif ($kv->{consumer}) {
        $cli->{kind} = 'consumer'; $cli->{ident} = $kv->{consumer};
    } else {
        return $self->_send($cli, format_err("HELLO needs source= or consumer="));
    }
    # hop=N marks a forwarded request — block transitive FORWARD_TO.
    # Mesh is single-hop by design.
    $cli->{hop} = ($kv->{hop} // 0) + 0;
    # via= is the local bind addr the peer dialed. This is the ONLY
    # per-listener attribute the daemon has after accept, and downstream
    # auth (loopback = full scope) turns on it, so log it here explicitly
    # — a HELLO that ends up looking rejected on one listener but not
    # another leaves a paper trail without needing to re-instrument.
    my $via = $cli->{via} // '?';
    $self->_log("hello $cli->{peer} via=$via $cli->{kind}=$cli->{ident}"
              . ($cli->{hop} ? " hop=$cli->{hop}" : ''));
    $self->_send($cli, format_ok());
}

# ---- SUBSCRIBE / UNSUB ------------------------------------------------

sub _handle_subscribe {
    my ($self, $cli, $cmd) = @_;
    my $sub   = $cmd->{sub};
    my $mode  = $cmd->{mode};
    my $table = $cmd->{table};
    my $where = $cmd->{where};
    return $self->_send($cli, format_err("unknown table '$table'"))
        unless $SUBSCRIBABLE{$table} || $SUBSCRIBABLE_AUTH{$table};
    if ($SUBSCRIBABLE_AUTH{$table} && !$self->_auth_is_full($cli)) {
        return $self->_send($cli,
            format_err("table '$table' requires full-scope AUTH (or loopback peer)"));
    }

    my $where_ast = eval { NetMgr::Where::parse($where) };
    if ($@) {
        my $err = $@; chomp $err;
        return $self->_send($cli, format_err("WHERE: $err"));
    }

    $cli->{subs}{$sub} = {
        table     => $table,
        mode      => $mode,
        where_ast => $where_ast,
    };
    $self->_log("subscribe $cli->{ident} sub=$sub mode=$mode FROM $table"
              . (defined $where ? " WHERE $where" : ''));

    # Snapshot phase. For tables with a `ts` column (events) we look
    # for a `ts > ago(N)` lower bound in the WHERE clause and push it
    # to SQL, so a windowed snapshot doesn't have to load the entire
    # ping history into Perl just to filter it out.
    if ($mode eq 'snapshot' || $mode eq 'snapshot+stream') {
        my %qopts;
        if (my $bound = _extract_ts_lower_bound($where_ast)) {
            $qopts{since_epoch} = $bound;
        }
        # Guard the DB call so a bug in query_table (missed allowlist
        # entry, etc.) doesn't unwind out of the main loop and kill
        # the daemon. Report as an ERR and drop the subscription;
        # next connection isn't affected.
        my $rows = eval { $self->{db}->query_table($table, %qopts) };
        if ($@) {
            my $e = $@; chomp $e;
            $self->_log("err snapshot $table from $cli->{ident}: $e");
            delete $cli->{subs}{$sub};
            return $self->_send($cli, format_err("snapshot $table: $e"));
        }
        for my $row (@$rows) {
            next if $where_ast && !eval_ast($where_ast, _row_for_match($row));
            $self->_send($cli, format_row($sub, $table, 'snapshot', %$row));
        }
        $self->_send($cli, format_eos($sub));
    }

    # If snapshot-only, drop the subscription so we don't stream.
    if ($mode eq 'snapshot') {
        delete $cli->{subs}{$sub};
    }

    $self->_send($cli, format_ok(sub => $sub));
}

sub _handle_unsub {
    my ($self, $cli, $cmd) = @_;
    my $sub = $cmd->{sub};
    if (delete $cli->{subs}{$sub}) {
        $self->_log("unsub $cli->{ident} sub=$sub");
        $self->_send($cli, format_ok(sub => $sub));
    } else {
        $self->_send($cli, format_err("no such subscription sub=$sub"));
    }
}

# ---- FORWARD / UNFORWARD --------------------------------------------
#
# Wires a local-loopback port (the laptop end of an ssh -L tunnel)
# to a LAN target by installing an iptables OUTPUT-chain DNAT rule
# (or a socat process if iptables is unavailable). Forwards live for
# the duration of the connection that requested them; on disconnect,
# every still-installed forward is torn down.
#
# Authorisation: by default, only loopback peers (127.0.0.1) may
# FORWARD. The laptop usually reaches the daemon by tunnelling an
# extra -L through ssh terminating at the daemon host, so its source
# from sshd's POV is 127.0.0.1.
#
# When the daemon host is NOT the ssh entry-point — e.g., the laptop
# logs into zmc1 but the daemon is on nas3, with the laptop's tunnel
# `-L 7531:nas3.grfx.com:7531` — connections from the daemon's POV
# come from zmc1's LAN IP, not loopback. Set
#   [forward]
#   allow_peers = 192.168.15.0/24, 192.168.223.0/24
# in the daemon config to permit those peers. Loopback is always
# allowed regardless of config.

sub _handle_forward {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};

    return $self->_send($cli, format_err("FORWARD requires HELLO first"))
        unless defined $cli->{kind};
    return $self->_send($cli,
        format_err("FORWARD peer not permitted (need AUTH or loopback; "
                 . "see [forward] allow_peers for IP-based legacy access)"))
        unless $self->_peer_may_mutate($cli);

    my $slot = $kv->{slot};
    my $tgt  = $kv->{target};
    return $self->_send($cli, format_err("FORWARD requires slot=PORT"))
        unless defined $slot && $slot =~ /^\d+$/ && $slot >= 1 && $slot <= 65535;
    return $self->_send($cli, format_err("FORWARD requires target=IP:PORT"))
        unless defined $tgt && $tgt =~ /^(\d+\.\d+\.\d+\.\d+):(\d+)$/;
    my ($tip, $tport) = ($1, $2);
    return $self->_send($cli, format_err("bad target port $tport"))
        unless $tport >= 1 && $tport <= 65535;

    # Replace any existing forward on the same slot for this connection.
    if (my $old = delete $cli->{forwards}{$slot}) {
        eval { $self->_remove_forward($old) };
        $self->_log("warn: replacing slot=$slot remove-old failed: $@") if $@;
    }

    my $f = eval {
        $self->_install_forward(
            slot   => $slot + 0,
            target => "$tip:$tport",
            owner  => $cli->{ident} // 'anon',
            fd     => fileno($cli->{sock}),
        );
    };
    if ($@ || !$f) {
        my $msg = $@ // 'install failed';
        $msg =~ s/\s+at\s+\S+\s+line\s+\d+\.?$//;
        return $self->_send($cli, format_err("FORWARD failed: $msg"));
    }

    $cli->{forwards}{$slot} = $f;
    $self->_log("forward $cli->{ident} slot=$slot → $tip:$tport via $f->{method}");
    $self->_send($cli, format_ok(slot => $slot, method => $f->{method}));
}

sub _handle_unforward {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my $slot = $kv->{slot};
    return $self->_send($cli, format_err("UNFORWARD requires slot=PORT"))
        unless defined $slot && $slot =~ /^\d+$/;
    my $f = delete $cli->{forwards}{$slot}
        or return $self->_send($cli, format_err("no such forward slot=$slot"));
    eval { $self->_remove_forward($f) };
    if ($@) {
        my $msg = $@; $msg =~ s/\s+at\s+\S+\s+line\s+\d+\.?$//;
        return $self->_send($cli, format_err("UNFORWARD: $msg"));
    }
    $self->_log("unforward $cli->{ident} slot=$slot");
    $self->_send($cli, format_ok(slot => $slot));
}

# ---- NAT_MASQUERADE -------------------------------------------------
#
# Install or remove an iptables MASQUERADE rule on the daemon host's
# nat POSTROUTING chain, scoped to the named egress interface. Used
# by net-set to make a candidate gateway routing-ready before we flip
# clients onto it.
#
#   NAT_MASQUERADE iface=enp4s0 state=on  [boot=1]
#   NAT_MASQUERADE iface=enp4s0 state=off
#
# Idempotent: state=on with the rule already present is a no-op
# (returns OK). state=off with no marked rule for that iface is also
# a no-op. boot=1 also writes through to /etc/iptables/rules.v4 (or
# netfilter-persistent save) so the rule survives reboot; OK reply
# notes which mechanism was used.
#
# Authorisation: same as FORWARD (loopback always allowed; off-host
# peers gated by [forward] allow_peers). MASQUERADE on an outbound
# interface doesn't expose anything inbound, so persistence is the
# default (no per-connection cleanup).

sub _handle_nat_masquerade {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};

    return $self->_send($cli, format_err("NAT_MASQUERADE requires HELLO first"))
        unless defined $cli->{kind};
    return $self->_send($cli,
        format_err("NAT_MASQUERADE peer not permitted (need AUTH or loopback; "
                 . "see [forward] allow_peers for IP-based legacy access)"))
        unless $self->_peer_may_mutate($cli);

    my $iface = $kv->{iface};
    my $state = lc($kv->{state} // '');
    my $boot  = $kv->{boot} ? 1 : 0;
    return $self->_send($cli, format_err("NAT_MASQUERADE requires iface=NAME"))
        unless defined $iface && $iface =~ /^[A-Za-z0-9._-]+$/;
    return $self->_send($cli, format_err("NAT_MASQUERADE state must be 'on' or 'off'"))
        unless $state eq 'on' || $state eq 'off';

    return $self->_send($cli, format_err("iptables not available on this host"))
        unless _have_cmd('iptables');

    my $cookie = "net-mgr:masq:$iface";
    my $present = _masq_rule_present($iface, $cookie);

    my $boot_msg;
    if ($state eq 'on') {
        unless ($present) {
            my @cmd = ('iptables', '-t', 'nat', '-A', 'POSTROUTING',
                       '-o', $iface,
                       '-m', 'comment', '--comment', $cookie,
                       '-j', 'MASQUERADE');
            my $rc = system(@cmd);
            if ($rc != 0) {
                return $self->_send($cli,
                    format_err("iptables install rc=" . ($rc >> 8)));
            }
            $self->_log("nat_masquerade $cli->{ident} iface=$iface ON");
        }
        $boot_msg = $self->_persist_iptables if $boot;
    } else {
        # state=off — remove every rule with our marker for this iface.
        my $removed = 0;
        while (_masq_rule_present($iface, $cookie)) {
            my @cmd = ('iptables', '-t', 'nat', '-D', 'POSTROUTING',
                       '-o', $iface,
                       '-m', 'comment', '--comment', $cookie,
                       '-j', 'MASQUERADE');
            my $rc = system(@cmd);
            last if $rc != 0;
            $removed++;
        }
        $self->_log("nat_masquerade $cli->{ident} iface=$iface OFF removed=$removed")
            if $removed;
        $boot_msg = $self->_persist_iptables if $boot;
    }

    my %ok = (iface => $iface, state => $state);
    $ok{boot} = $boot_msg if defined $boot_msg;
    $self->_send($cli, format_ok(%ok));
}

# Returns 1 if a POSTROUTING rule with our marker for $iface exists.
sub _masq_rule_present {
    my ($iface, $cookie) = @_;
    open my $fh, '-|', 'iptables', '-t', 'nat', '-S', 'POSTROUTING'
        or return 0;
    my $hit = 0;
    while (my $line = <$fh>) {
        if ($line =~ /-o \Q$iface\E\b/
         && $line =~ /\Q$cookie\E/
         && $line =~ /-j MASQUERADE/) {
            $hit = 1; last;
        }
    }
    close $fh;
    return $hit;
}

# Try the common Debian/Ubuntu persistence mechanisms in order.
# Returns a short string describing what was used, suitable for the
# OK reply's boot=... field.
sub _persist_iptables {
    my ($self) = @_;
    if (_have_cmd('netfilter-persistent')) {
        my $rc = system('netfilter-persistent', 'save');
        return $rc == 0 ? 'netfilter-persistent'
                        : 'netfilter-persistent-failed';
    }
    if (-d '/etc/iptables' && _have_cmd('iptables-save')) {
        my $tmp = '/etc/iptables/rules.v4.tmp';
        my $rc  = system("iptables-save > $tmp && mv $tmp /etc/iptables/rules.v4");
        return $rc == 0 ? 'iptables-save->/etc/iptables/rules.v4'
                        : 'iptables-save-failed';
    }
    return 'no-mechanism';
}

# ---- SET_GATEWAY ----------------------------------------------------
#
# Install (or remove) a low-metric default route on the daemon host.
# The strategy is to leave whatever default route DHCP gave us in
# place and add a competing one at metric=1; the kernel always picks
# the lowest-metric default, so traffic switches to ours immediately.
# To revert, remove the metric=1 entry — DHCP's default takes back
# over with no need to touch dhclient/networkd state.
#
#   SET_GATEWAY action=set via=IP [dev=NAME] [metric=1]
#   SET_GATEWAY action=clear         [metric=1]
#
# Idempotent. action=set replaces any prior route at the same metric
# (we own that metric for this purpose). Authorisation is the same
# as FORWARD: loopback always allowed; off-host gated by
# [forward] allow_peers.

sub _handle_set_gateway {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};

    return $self->_send($cli, format_err("SET_GATEWAY requires HELLO first"))
        unless defined $cli->{kind};
    return $self->_send($cli,
        format_err("SET_GATEWAY peer not permitted (need AUTH or loopback; "
                 . "see [forward] allow_peers for IP-based legacy access)"))
        unless $self->_peer_may_mutate($cli);

    return $self->_send($cli, format_err("ip(8) not available on this host"))
        unless _have_cmd('ip');

    my $action = lc($kv->{action} // 'set');
    my $metric = $kv->{metric} // 1;
    return $self->_send($cli, format_err("metric must be 0..4294967295"))
        unless $metric =~ /^\d+$/ && $metric <= 4294967295;

    if ($action eq 'clear') {
        # Remove every default route at this metric (typically just one).
        # Loop because successive `ip route del` may match siblings.
        my $removed = 0;
        for (1..8) {
            my $rc = system('ip', 'route', 'del', 'default',
                            'metric', $metric);
            last if $rc != 0;       # nothing left to delete
            $removed++;
        }
        $self->_log("set_gateway $cli->{ident} CLEAR metric=$metric removed=$removed");
        return $self->_send($cli, format_ok(action => 'clear',
                                            metric => $metric,
                                            removed => $removed));
    }

    if ($action ne 'set') {
        return $self->_send($cli,
            format_err("SET_GATEWAY action must be 'set' or 'clear'"));
    }

    my $via = $kv->{via};
    return $self->_send($cli, format_err("SET_GATEWAY action=set requires via=IP"))
        unless defined $via && $via =~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/;
    my $dev = $kv->{dev};
    return $self->_send($cli, format_err("dev must be A-Za-z0-9._-"))
        if defined $dev && $dev !~ /^[A-Za-z0-9._-]+$/;

    # Replace any existing route we own at this metric (idempotent).
    system('ip', 'route', 'del', 'default', 'metric', $metric);   # may fail; OK

    my @cmd = ('ip', 'route', 'add', 'default', 'via', $via,
               'metric', $metric);
    push @cmd, 'dev', $dev if defined $dev;
    my $rc = system(@cmd);
    if ($rc != 0) {
        return $self->_send($cli,
            format_err("ip route add rc=" . ($rc >> 8)));
    }
    $self->_log("set_gateway $cli->{ident} SET via=$via dev="
              . ($dev // 'auto') . " metric=$metric");
    $self->_send($cli, format_ok(
        action => 'set', via => $via,
        dev    => ($dev // 'auto'),
        metric => $metric,
    ));
}

# ---- AUTH / AUTH_RESPONSE -------------------------------------------
#
# SSH-key client authentication via OpenSSH's SSHSIG scheme. See
# NetMgr::Auth for the verification mechanics. Workflow:
#
#   client → AUTH key-id=ID
#   server → READY nonce=base64
#   client → AUTH_RESPONSE sig=base64(armored sshsig)
#   server → OK key-id=ID  (or ERR ...)
#
# After OK, $cli->{auth} = { key_id => ID, verified => 1 } and
# privileged verbs (FORWARD, NAT_MASQUERADE, SET_GATEWAY) accept the
# connection regardless of source IP. Without auth, the legacy
# loopback-or-allow_peers IP check still applies.
#
# The nonce is per-connection and one-shot — once consumed by an
# AUTH_RESPONSE (success or failure), it's cleared. The client must
# AUTH again to retry.

sub _handle_auth {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my $key_id = $kv->{key_id};
    return $self->_send($cli, format_err("AUTH requires key_id="))
        unless defined $key_id && length $key_id;
    return $self->_send($cli, format_err("AUTH requires HELLO first"))
        unless defined $cli->{kind};
    my $nonce = NetMgr::Auth::fresh_nonce();
    $cli->{auth} = { key_id => $key_id, nonce => $nonce, verified => 0 };
    $self->_send($cli, format_ready(nonce => $nonce, key_id => $key_id));
}

sub _handle_auth_response {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my $sig = $kv->{sig};
    my $auth = $cli->{auth};
    unless (defined $auth && defined $auth->{nonce} && !$auth->{verified}) {
        return $self->_send($cli,
            format_err("AUTH_RESPONSE without prior AUTH"));
    }
    return $self->_send($cli, format_err("AUTH_RESPONSE requires sig="))
        unless defined $sig && length $sig;

    # Tier 1: the full allowlist (allowed_signers + authorized_keys) grants
    # scope='full' — mesh mutation + chat + auth-gated reads. Tier 2: the
    # chat-only allowlist (allowed_chat) grants scope='chat'. Tier 3: the
    # updater allowlist (allowed_updaters) grants scope='update' (self_update
    # only). verify() is stateless w.r.t. the nonce, so trying each with the
    # same nonce is safe.
    my ($ok, $err) = NetMgr::Auth::verify(
        $self->{auth_state}, $auth->{key_id}, $auth->{nonce}, $sig);
    my $scope = 'full';
    # Each tier's refusal, kept so WHOAMI can say which lists turned the key
    # down (the ERR below only carries the last tier's message).
    my @tier_errs;
    push @tier_errs, "allowed_signers+authorized_keys: " . ($err // '?') unless $ok;
    if (!$ok) {
        my ($cok, $cerr) = NetMgr::Auth::verify(
            $self->{chat_auth_state}, $auth->{key_id}, $auth->{nonce}, $sig);
        if ($cok) { $ok = 1; $scope = 'chat'; }
        else      { $err = $cerr // $err; push @tier_errs, "allowed_chat: " . ($cerr // '?'); }
    }
    if (!$ok) {
        my ($uok, $uerr) = NetMgr::Auth::verify(
            $self->{update_auth_state}, $auth->{key_id}, $auth->{nonce}, $sig);
        if ($uok) { $ok = 1; $scope = 'update'; }
        else      { $err = $uerr // $err; push @tier_errs, "allowed_updaters: " . ($uerr // '?'); }
    }
    if (!$ok) {
        my ($iok, $ierr) = NetMgr::Auth::verify(
            $self->{internet_auth_state}, $auth->{key_id}, $auth->{nonce}, $sig);
        if ($iok) { $ok = 1; $scope = 'internet'; }
        else      { $err = $ierr // $err; push @tier_errs, "allowed_internet: " . ($ierr // '?'); }
    }
    if (!$ok) {
        my ($dok, $derr) = NetMgr::Auth::verify(
            $self->{debug_auth_state}, $auth->{key_id}, $auth->{nonce}, $sig);
        if ($dok) { $ok = 1; $scope = 'debug'; }
        else      { $err = $derr // $err; push @tier_errs, "allowed_debug: " . ($derr // '?'); }
    }
    if (!$ok) {
        my ($rok, $rerr) = NetMgr::Auth::verify(
            $self->{repair_auth_state}, $auth->{key_id}, $auth->{nonce}, $sig);
        if ($rok) { $ok = 1; $scope = 'repair'; }
        else      { $err = $rerr // $err; push @tier_errs, "allowed_repairers: " . ($rerr // '?'); }
    }
    # Tier 6 — chat-key: keys persisted in chat_authorized_keys from prior
    # see-and-request approvals. The DB is the source of truth here (no static
    # /etc/net-mgr/allowed_* file), so we build a temp signers file from the
    # rows whose pubkey is non-null and verify against it. On success the
    # connection is scope='chat-key', flagged with the chat sessions this key
    # is authorized for; _chat_identity then treats the connection as authed
    # (returns the fingerprint as principal), and _handle_chat_join's
    # chat_authorized_keys lookup auto-admits.
    my $chat_sessions;
    if (!$ok) {
        my ($ckok, $ckerr, $sessions)
            = $self->_chatkey_verify($auth->{key_id}, $auth->{nonce}, $sig);
        if ($ckok) { $ok = 1; $scope = 'chat-key'; $chat_sessions = $sessions }
        else       { $err = $ckerr // $err; push @tier_errs, "chat_authorized_keys: " . ($ckerr // '?'); }
    }
    # Always invalidate the nonce — one-shot regardless of outcome.
    delete $auth->{nonce};
    # The signature blob carries the signer's public key, so its fingerprint
    # is known whether or not a list accepted it (WHOAMI reports it; the key
    # itself is never stored or echoed).
    my $fp = eval { NetMgr::WhoAmI::sshsig_fingerprint($sig) };
    if (!$ok) {
        $cli->{auth} = undef;
        $cli->{auth_failed} = {
            key_id      => $auth->{key_id},
            reason      => $err,
            tiers       => \@tier_errs,
            fingerprint => $fp,
            at          => time(),
        };
        $self->_log("auth FAIL $cli->{peer} key-id=$auth->{key_id}: $err");
        return $self->_send($cli, format_err("AUTH failed: $err"));
    }
    # may_* capabilities are orthogonal to scope: a full-scope operator key
    # listed in allowed_updaters/allowed_internet also gets them.
    my $may_update   = $self->_is_allowed_updater($auth->{key_id});
    my $may_internet = $self->_is_allowed_internet($auth->{key_id});
    my $may_debug    = $self->_is_allowed_debug($auth->{key_id});
    my $may_repair   = $self->_is_allowed_repairer($auth->{key_id});
    delete $cli->{auth_failed};
    $cli->{auth} = { key_id => $auth->{key_id}, verified => 1, scope => $scope,
                     (defined $fp ? (fingerprint => $fp) : ()),
                     may_update => $may_update, may_internet => $may_internet,
                     may_debug => $may_debug, may_repair => $may_repair,
                     ($chat_sessions ? (chat_sessions => $chat_sessions) : ()) };
    $self->_log("auth OK $cli->{peer} key_id=$auth->{key_id} scope=$scope"
              . ($may_update ? " +update" : "") . ($may_internet ? " +internet" : "")
              . ($may_debug ? " +debug" : "") . ($may_repair ? " +repair" : "")
              . ($chat_sessions
                 ? " +chats=" . join(',', sort keys %$chat_sessions) : ""));
    $self->_send($cli, format_ok(key_id => $auth->{key_id}, scope => $scope));
}

# True if this connection is allowed to mutate (FORWARD,
# NAT_MASQUERADE, SET_GATEWAY). Loopback peers always allowed;
# verified-auth connections always allowed regardless of source IP;
# otherwise fall through to the legacy allow_peers IP check.
# True iff the connection holds FULL-scope authority — a loopback peer, or
# an auth'd connection whose key is on allowed_signers/authorized_keys
# (scope='full'). Required for mesh mutation, ISP secrets, and peer-authority
# changes. A chat-only connection (scope='chat', from allowed_chat) is
# verified but NOT full, so it is excluded from every privileged op below.
sub _auth_is_full {
    my ($self, $cli) = @_;
    return 1 if _peer_is_loopback($cli);
    return 1 if $cli->{auth} && $cli->{auth}{verified}
             && ($cli->{auth}{scope} // 'full') eq 'full';
    return 0;
}

sub _peer_may_mutate {
    my ($self, $cli) = @_;
    return 1 if $self->_auth_is_full($cli);
    return $self->_peer_may_forward($cli);
}

# True if $key_id is named in /etc/net-mgr/allowed_updaters — the allowlist of
# keys permitted to fire self_update over the mesh.
sub _is_allowed_updater {
    my ($self, $key_id) = @_;
    return 0 unless defined $key_id && length $key_id;
    return scalar grep { NetMgr::Auth::id_matches_principal($key_id, $_) }
        NetMgr::Auth::principals('/etc/net-mgr/allowed_updaters');
}

# True if $key_id is named in /etc/net-mgr/allowed_internet — the allowlist of
# keys permitted to drive the he_net uplink over the mesh.
sub _is_allowed_internet {
    my ($self, $key_id) = @_;
    return 0 unless defined $key_id && length $key_id;
    return scalar grep { NetMgr::Auth::id_matches_principal($key_id, $_) }
        NetMgr::Auth::principals('/etc/net-mgr/allowed_internet');
}

# True if $key_id is named in /etc/net-mgr/allowed_debug — the allowlist of keys
# permitted to run POLL probes over the mesh when [debug] enabled is on and the
# allowlist exists (an empty/absent allowlist leaves POLL open, per _handle_poll).
# Chat-key auth (Tier 6): a key persisted via the see-and-request approval
# path can re-authenticate without being in any of the static allowed_*
# files. We pull every chat_authorized_keys row with a stored pubkey,
# write them to a temp allowed_signers file (one line per session-key pair),
# then call NetMgr::Auth::verify with a state pointing at it. Returns
# ($ok, $err, \%sessions) where %sessions maps session name -> 1 for every
# row whose pubkey matched $key_id (the rows the user is authorized for).
sub _chatkey_verify {
    my ($self, $key_id, $nonce, $sig) = @_;
    return (0, 'no key_id', undef)
        unless defined $key_id && length $key_id;
    my $matches = $self->{db}->list_chat_authorized_pubkeys($key_id);
    return (0, 'no chat-key match', undef) unless $matches && @$matches;
    my @matches = @$matches;
    require File::Temp;
    my $tmp = File::Temp->new(TEMPLATE => 'netmgr-chatkey-XXXXXX',
                              TMPDIR => 1, UNLINK => 1);
    binmode $tmp;
    # allowed_signers format: "<principals> <pubkey>". We use the fingerprint
    # itself as the principal so ssh-keygen -Y verify -I $key_id matches it.
    for my $r (@matches) {
        my $pk = $r->{pubkey} // ''; next unless length $pk;
        # pubkey may include a comment we don't need — just key_type + blob.
        print $tmp "$key_id $pk\n";
    }
    $tmp->flush;
    my $state = NetMgr::Auth::new_state(
        signers_path    => $tmp->filename,
        authorized_keys => undef,
    );
    my ($ok, $err) = NetMgr::Auth::verify($state, $key_id, $nonce, $sig);
    return ($ok, $err, undef) unless $ok;
    my %sessions = map { $_->{session} => 1 } @matches;
    return (1, undef, \%sessions);
}

sub _is_allowed_debug {
    my ($self, $key_id) = @_;
    return 0 unless defined $key_id && length $key_id;
    return scalar grep { NetMgr::Auth::id_matches_principal($key_id, $_) }
        NetMgr::Auth::principals('/etc/net-mgr/allowed_debug');
}

# True if $key_id is named in /etc/net-mgr/allowed_repairers — the allowlist of
# keys permitted to drive REPAIR (wifi_cycle, ethernet_cycle, dhcp_cycle,
# conn_up/down) over the mesh.
sub _is_allowed_repairer {
    my ($self, $key_id) = @_;
    return 0 unless defined $key_id && length $key_id;
    return scalar grep { NetMgr::Auth::id_matches_principal($key_id, $_) }
        NetMgr::Auth::principals('/etc/net-mgr/allowed_repairers');
}

sub _peer_is_loopback {
    my ($cli) = @_;
    my $sock = $cli->{sock} or return 0;
    my $h = eval { $sock->peerhost } // '';
    return $h eq '127.0.0.1' || $h eq '::1';
}

# Source IP matches a peers row we've already exchanged STATUS with
# (cluster_member populated). Used to admit publish_self from daemons that
# have no SSH key — same trust level as mesh participation itself.
sub _peer_is_known_mesh_member {
    my ($self, $cli) = @_;
    my $sock = $cli->{sock} or return 0;
    my $h = eval { $sock->peerhost } // '';
    return 0 unless length $h;
    my ($rows) = $self->_peer_mesh_rows($h);
    return ($rows && @$rows) ? 1 : 0;
}

# The peers rows that make _peer_is_known_mesh_member true for address $h,
# newest first. Returns (\@rows, $error). WHOAMI shows them to the caller.
sub _peer_mesh_rows {
    my ($self, $h) = @_;
    return ([], undef) unless defined $h && length $h;
    my $db = $self->{db} or return ([], 'no database');
    my $rows = eval {
        $db->dbh->selectall_arrayref(
            "SELECT host, port, cluster_member, last_seen, last_status FROM peers"
          . " WHERE host = ? AND cluster_member IS NOT NULL"
          . " ORDER BY last_seen DESC LIMIT 5",
            { Slice => {} }, $h);
    };
    if ($@) { my $e = $@; chomp $e; return ([], $e) }
    return ($rows || [], undef);
}

# Loopback always allowed; otherwise the peer's IPv4 must fall in one
# of the CIDRs listed in [forward] allow_peers (comma- or whitespace-
# separated). Parsed once and cached.
sub _peer_may_forward {
    my ($self, $cli) = @_;
    return 1 if _peer_is_loopback($cli);
    my $sock = $cli->{sock} or return 0;
    my $h = eval { $sock->peerhost } // '';
    return 0 unless $h =~ /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/;
    my $peer = ($1 << 24) | ($2 << 16) | ($3 << 8) | $4;
    my $cidrs = $self->{_fwd_allow_cidrs} //= _parse_cidrs(
        eval { $self->{config}{forward}{allow_peers} } // ''
    );
    for my $c (@$cidrs) {
        return 1 if ($peer & $c->[1]) == $c->[0];
    }
    return 0;
}

# ---- capability predicates ------------------------------------------
# One predicate per privilege tier. The handlers call these and so does
# WHOAMI, so what WHOAMI tells a caller cannot drift from what the handlers
# enforce. Each returns a plain scalar (never a list: they sit in `unless`).

# may_update tier: self_update deploy deploy_dnsmasq reset_ble dnsmasq_switch
# dhcp_cycle push_aps address_forget purge_stale mesh_tunnel write_config.
sub _cli_may_update {
    my ($self, $cli) = @_;
    return (_peer_is_loopback($cli) || ($cli->{auth} && $cli->{auth}{may_update})) ? 1 : 0;
}

# may_internet tier: he_net he_update he_diag relay.
sub _cli_may_internet {
    my ($self, $cli) = @_;
    return (_peer_is_loopback($cli) || ($cli->{auth} && $cli->{auth}{may_internet})) ? 1 : 0;
}

# POLL / selfcheck gate. undef = allowed; 'disabled' = [debug] enabled=off;
# 'unauthorized' = /etc/net-mgr/allowed_debug exists and the caller is
# neither loopback nor a may_debug key (no allowlist file = POLL is open).
sub _debug_refusal {
    my ($self, $cli) = @_;
    my $en = lc($self->{config}{debug}{enabled} // 'on');
    return 'disabled' if $en =~ /^(off|no|0|false|disabled)$/;
    if (NetMgr::Auth::principals('/etc/net-mgr/allowed_debug')) {
        return 'unauthorized'
            unless _peer_is_loopback($cli) || ($cli->{auth} && $cli->{auth}{may_debug});
    }
    return undef;
}

# REPAIR caller admission. undef = admitted; else the refusal text (the
# per-action prohibit_* and prohibit_all checks stay in _handle_repair).
sub _repair_refusal {
    my ($self, $cli) = @_;
    return undef if _peer_is_loopback($cli);
    my $rcfg = $self->{config}{repair} || {};
    return "remote callers refused by [repair] prohibit_remote"
        if _repair_is_true($rcfg->{prohibit_remote});
    return "unauthenticated remote callers refused by [repair] prohibit_unauth"
        if _repair_is_true($rcfg->{prohibit_unauth})
        && !($cli->{auth} && $cli->{auth}{verified});
    return undef;
}

# TRACEROUTE admission. undef = admitted; else the refusal text.
sub _diag_refusal {
    my ($self, $cli) = @_;
    my $dcfg = $self->{config}{diag} || {};
    my $is_lb = _peer_is_loopback($cli);
    return "remote callers refused by [diag] prohibit_remote"
        if !$is_lb && _repair_is_true($dcfg->{prohibit_remote});
    return "unauthenticated remote callers refused by [diag] prohibit_unauth"
        if !$is_lb && _repair_is_true($dcfg->{prohibit_unauth})
        && !($cli->{auth} && $cli->{auth}{verified});
    return "all diagnostics prohibited by [diag] prohibit_all"
        if _repair_is_true($dcfg->{prohibit_all});
    return "prohibited by [diag] prohibit_traceroute"
        if _repair_is_true($dcfg->{prohibit_traceroute});
    return undef;
}

# OBSERVE kind=publish_self: loopback, any verified key, or a source address
# recorded in the peers table as a mesh member.
sub _cli_may_publish_self {
    my ($self, $cli) = @_;
    return 1 if _peer_is_loopback($cli);
    return 1 if $cli->{auth} && $cli->{auth}{verified};
    return $self->_peer_is_known_mesh_member($cli) ? 1 : 0;
}

sub _parse_cidrs {
    my ($s) = @_;
    my @out;
    for my $tok (split /[\s,]+/, $s) {
        next unless length $tok;
        if ($tok =~ m{^(\d+)\.(\d+)\.(\d+)\.(\d+)(?:/(\d+))?$}) {
            my ($a,$b,$c,$d,$pl) = ($1,$2,$3,$4,$5);
            $pl //= 32;
            next unless $pl >= 0 && $pl <= 32;
            my $ipi  = ($a << 24) | ($b << 16) | ($c << 8) | $d;
            my $mask = $pl == 0 ? 0 : ((0xffffffff << (32 - $pl)) & 0xffffffff);
            push @out, [ $ipi & $mask, $mask ];
        }
    }
    return \@out;
}

# Walks every consumer's subscriptions; for each that matches table+WHERE,
# pushes a ROW line. Called after every UPSERT/insert/event.
sub _emit_change {
    my ($self, %args) = @_;
    my $table = $args{table};
    my $op    = $args{op};
    my $row   = $args{row} or return;
    my $match_row = _row_for_match($row);

    for my $cli (values %{ $self->{clients} }) {
        my $subs = $cli->{subs} or next;
        for my $sub_id (keys %$subs) {
            my $sub = $subs->{$sub_id};
            next unless $sub->{table} eq $table;
            next unless $sub->{mode} eq 'stream' || $sub->{mode} eq 'snapshot+stream';
            if ($sub->{where_ast}) {
                next unless eval_ast($sub->{where_ast}, $match_row);
            }
            $self->_send($cli, format_row($sub_id, $table, $op, %$row));
        }
    }
}

# Convert a DB row (DATETIME strings) to a hash with epoch seconds for
# date-shaped values, so WHERE-eval's now()/interval comparisons work.
sub _row_for_match {
    my ($row) = @_;
    my %out;
    for my $k (keys %$row) {
        my $v = $row->{$k};
        if (defined $v && $v =~ /^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)/) {
            require Time::Local;
            $out{$k} = eval { Time::Local::timelocal($6, $5, $4, $3, $2-1, $1) }
                       // $v;
        } else {
            $out{$k} = $v;
        }
    }
    return \%out;
}

# ---- TRIGGER ---------------------------------------------------------

sub _handle_trigger {
    my ($self, $cli, $cmd) = @_;
    my $name = $cmd->{name};
    my $wait = $cmd->{wait};

    if ($name eq 'scan-ap') {
        my @ips = $self->_known_ap_ips;
        return $self->_send($cli, format_err("no APs known"))
            unless @ips;
        my $bin = $self->_producer_path('net-poll-ap');
        return $self->_send($cli, format_err("net-poll-ap not found at $bin"))
            unless -x $bin;

        my $pid = fork();
        return $self->_send($cli, format_err("fork: $!"))
            unless defined $pid;
        if ($pid == 0) {
            # Child: close inherited sockets, exec the producer.
            for my $c (values %{ $self->{clients} }) {
                close $c->{sock} if $c->{sock};
            }
            for my $l (values %{ $self->{listeners} }) {
                close $l->{sock} if $l->{sock};
            }
            $ENV{NET_MGR_LISTEN} = $self->_child_connect_addr;
            exec $bin, @ips;
            exit 127;
        }
        $self->_log("trigger scan-ap pid=$pid ips=" . scalar(@ips)
                  . ($wait ? ' (WAIT)' : ''));

        # Don't block in waitpid — the child needs to connect back here
        # to push observations, which we can't accept while blocked.
        # Record the pending trigger; the main loop reaps it.
        $self->{triggers}{$pid} = {
            cli_fd     => ($wait ? fileno($cli->{sock}) : undef),
            name       => $name,
            started_at => time(),
        };
        $self->_send($cli, format_ok(name => $name, pid => $pid))
            unless $wait;
        return;
    }

    if ($name eq 'wifi-survey') {
        # net-wifi-survey ssh's to every AP and runs the channel scan.
        # The web CGI runs as www-data and has no ssh keys, so it
        # delegates here — the daemon runs as root with keys available.
        my $bin = $self->_producer_path('net-wifi-survey');
        return $self->_send($cli, format_err("net-wifi-survey not found at $bin"))
            unless -x $bin;
        my $pid = fork();
        return $self->_send($cli, format_err("fork: $!"))
            unless defined $pid;
        if ($pid == 0) {
            for my $c (values %{ $self->{clients} }) {
                close $c->{sock} if $c->{sock};
            }
            for my $l (values %{ $self->{listeners} }) {
                close $l->{sock} if $l->{sock};
            }
            $ENV{NET_MGR_LISTEN} = $self->_child_connect_addr;
            exec $bin;
            exit 127;
        }
        $self->_log("trigger wifi-survey pid=$pid"
                  . ($wait ? ' (WAIT)' : ''));
        $self->{triggers}{$pid} = {
            cli_fd     => ($wait ? fileno($cli->{sock}) : undef),
            name       => $name,
            started_at => time(),
        };
        $self->_send($cli, format_ok(name => $name, pid => $pid))
            unless $wait;
        return;
    }

    if ($name eq 'discover') {
        my $bin = $self->_producer_path('net-discover');
        return $self->_send($cli, format_err("net-discover not found at $bin"))
            unless -x $bin;
        my @args = ('--discover');
        if ($cmd->{kv}{network}) {
            push @args, '--network', $cmd->{kv}{network};
        }
        my $pid = fork();
        return $self->_send($cli, format_err("fork: $!"))
            unless defined $pid;
        if ($pid == 0) {
            for my $c (values %{ $self->{clients} }) {
                close $c->{sock} if $c->{sock};
            }
            for my $l (values %{ $self->{listeners} }) {
                close $l->{sock} if $l->{sock};
            }
            $ENV{NET_MGR_LISTEN} = $self->_child_connect_addr;
            exec $bin, @args;
            exit 127;
        }
        $self->_log("trigger discover pid=$pid args=@args"
                  . ($wait ? ' (WAIT)' : ''));
        $self->{triggers}{$pid} = {
            cli_fd     => ($wait ? fileno($cli->{sock}) : undef),
            name       => $name,
            started_at => time(),
        };
        $self->_send($cli, format_ok(name => $name, pid => $pid))
            unless $wait;
        return;
    }

    if ($name eq 'presence') {
        my $bin = $self->_producer_path('net-discover');
        return $self->_send($cli, format_err("net-discover not found at $bin"))
            unless -x $bin;
        my $pid = fork();
        return $self->_send($cli, format_err("fork: $!")) unless defined $pid;
        if ($pid == 0) {
            for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
            for my $l (values %{ $self->{listeners} }) {
                close $l->{sock} if $l->{sock};
            }
            $ENV{NET_MGR_LISTEN} = $self->_child_connect_addr;
            exec $bin, '--presence';
            exit 127;
        }
        $self->_log("trigger presence pid=$pid" . ($wait ? ' (WAIT)' : ''));
        $self->{triggers}{$pid} = {
            cli_fd     => ($wait ? fileno($cli->{sock}) : undef),
            name       => $name,
            started_at => time(),
        };
        $self->_send($cli, format_ok(name => $name, pid => $pid))
            unless $wait;
        return;
    }

    if ($name eq 'probe-host') {
        return $self->_send($cli, format_err("trigger '$name' not yet implemented"));
    }

    if ($name eq 'reset-rtt') {
        # In-process: no fork, just clear the RTT fields. addr= picks
        # one IP; addr= absent + all=1 clears every row.
        my $kv   = $cmd->{kv} || {};
        my $addr = $kv->{addr};
        my $all  = $kv->{all};
        my $n;
        if ($addr) {
            $n = $self->{db}->reset_rtt(addr => $addr);
        } elsif ($all) {
            $n = $self->{db}->reset_rtt;
        } else {
            return $self->_send($cli,
                format_err("reset-rtt needs addr=<ip> or all=1"));
        }
        $self->_log("trigger reset-rtt rows=$n addr=" . ($addr // '*'));
        return $self->_send($cli, format_ok(name => $name, rows => $n));
    }

    $self->_send($cli, format_err("unknown trigger '$name'"));
}

# Flip currently-online interfaces back to offline if their last_seen
# is older than the grace period. Cheap query; runs at most every 30s.
# Walk a parsed WHERE AST looking for a `ts > ago(N)` (or AND-chain
# containing one), return the absolute epoch threshold. Used to push a
# windowed snapshot down into SQL when the events table is queried.
# Conservative — only matches a few common shapes; falls through (=
# no SQL filter) for anything fancier and the in-Perl WHERE eval still
# applies.
sub _extract_ts_lower_bound {
    my ($ast) = @_;
    return undef unless ref $ast eq 'ARRAY' && @$ast;
    my $op = $ast->[0];
    if ($op eq 'and') {
        for my $branch (@{$ast}[1 .. $#$ast]) {
            my $b = _extract_ts_lower_bound($branch);
            return $b if $b;
        }
        return undef;
    }
    if ($op eq '>' || $op eq '>=') {
        my ($lhs, $rhs) = @{$ast}[1, 2];
        return undef unless ref $lhs eq 'ARRAY' && $lhs->[0] eq 'col'
                         && $lhs->[1] eq 'ts';
        return undef unless ref $rhs eq 'ARRAY' && $rhs->[0] eq 'fn_ago';
        my $secs = $rhs->[1];
        return undef unless ref $secs eq 'ARRAY' && $secs->[0] eq 'num';
        return time() - $secs->[1];
    }
    return undef;
}

# Run periodically: drop events older than retention. Bounded by an
# hourly cap so the daemon doesn't keep slamming DELETE on a tiny table.
sub _purge_old_events {
    my ($self) = @_;
    my $now = time();
    return if ($now - ($self->{_last_purge} // 0)) < 3600;
    $self->{_last_purge} = $now;
    my $days = $self->{config}{manager}{event_retention_days} // 7;
    return unless $days > 0;
    my $n = $self->{db}->purge_events(days => $days);
    $self->_log("purged $n event row(s) older than ${days}d") if $n && $n > 0;
}

# Keep chat_messages from filling with bridge startup markers.
#
# Called from the main loop beside _purge_old_events, which is the one
# automatic purge in this codebase provably running in production, needs no
# config to work, and needs no cross-file registration. See the [scrub]
# comment in Config.pm for why the [scheduling] registry is not used.
#
# Runs on EVERY node, with no master check. chat_messages is absent from
# @REPLICATED and has no _apply_/_delete_ handler, so the rows are
# per-node-local in both directions: gateway2 holds 111k, zmc1 79k and nas3
# 26k in three independent id spaces, and a master-only scrub would clean one
# node and leave the others dirty for ever. It could not run on gateway2
# regardless -- with no [cluster] section its role is never set, so the usual
# `eq 'master'` test is false there permanently.
sub _scrub_tick {
    my ($self) = @_;
    my $cfg  = $self->{config}{scrub} || {};
    my $mode = $cfg->{mode} // 'enforce';
    return if $mode eq 'off';

    my $now = time();
    my $iv  = $cfg->{interval} // 3600;
    return if ($now - ($self->{_last_scrub} // 0)) < $iv;
    $self->{_last_scrub} = $now;

    eval {
        my $c = $self->{db}->count_bridge_markers(
            min_age     => ($cfg->{chat_marker_min_age} // 86400),
            recent_secs => $iv,
        );
        return unless $c->{total};

        # If markers are still ARRIVING, some bridge is crash-looping again.
        # Cleaning up after a live producer keeps the table tidy, makes the
        # row count look healthy, and hides the fault -- which is precisely
        # how this went unnoticed for a month. Refuse, and say so loudly.
        my $alarm = $cfg->{chat_marker_alarm_per_hour} // 10;
        if ($c->{recent} > $alarm) {
            $self->_log("scrub: SOURCE STILL ACTIVE — $c->{recent} bridge marker(s) "
                      . "arrived in the last ${iv}s (threshold $alarm). NOT deleting "
                      . "$c->{deletable} row(s): a bitchat bridge is looping, fix that "
                      . "first or the scrub will mask it.");
            eval { $self->_log_event(type => 'scrub_blocked',
                                     detail => "markers_recent=$c->{recent} "
                                             . "deletable=$c->{deletable}") };
            return;
        }

        if ($mode ne 'enforce') {
            $self->_log("scrub (report): $c->{deletable} bridge marker row(s) "
                      . "removable, $c->{kept} kept, $c->{total} total");
            return;
        }

        my $removed = $self->{db}->purge_bridge_markers(
            min_age => ($cfg->{chat_marker_min_age}     // 86400),
            batch   => ($cfg->{chat_marker_batch}       // 5000),
            max     => ($cfg->{chat_marker_max_per_run} // 20000),
        );
        return unless $removed;
        my $left = $c->{deletable} - $removed;
        $self->_log("scrub: removed $removed bridge marker row(s)"
                  . ($left > 0 ? ", $left still to go (capped per run)" : '')
                  . "; $c->{kept} kept");
        eval { $self->_log_event(type => 'scrub', detail => "chat_markers=$removed") };
    };
    $self->_log("scrub failed: $@") if $@;
}

sub _age_out_offline {
    my ($self) = @_;
    my $grace = $self->{config}{manager}{offline_after} // 300;
    return unless $grace && $grace > 0;
    my $now = time();
    return if ($now - ($self->{_last_age_check} // 0)) < 30;
    $self->{_last_age_check} = $now;

    my $rows = $self->{db}->dbh->selectall_arrayref(
        "SELECT mac FROM interfaces
          WHERE online = 1
            AND last_seen < DATE_SUB(NOW(), INTERVAL ? SECOND)",
        { Slice => {} }, $grace
    );
    return unless @$rows;
    for my $r (@$rows) {
        my $upd = $self->_upsert('interfaces', 'upsert_interface',
            mac => $r->{mac}, online => 0);
        if ($upd->{op} eq 'update'
            && grep { $_ eq 'online' } @{ $upd->{changed_fields} })
        {
            $self->_log_event(type => 'interface_offline', mac => $r->{mac});
        }
    }
}

# Periodic, daemon-initiated TRIGGERs. Reads intervals from
# $cfg->{scheduling} and fires the matching producer when due.
# Skips if a previous run of the same name is still pending.
sub _check_periodic_triggers {
    my ($self) = @_;
    my $sched = $self->{config}{scheduling} || {};
    my $now   = time();
    $self->{periodic_last} //= {};

    # NB this list is the gate: a name absent here is never considered, no
    # matter what [scheduling] says, and _fire_periodic's branch for it is
    # then dead code. 'uplink' was added to both the config defaults and the
    # dispatch and still never ran, for exactly that reason.
    for my $name (qw(scan-ap presence discover find-peers import-leases push-dnsmasq ddns he-dns ipv6_vlan wireguard netif register-self bitchat-sweep pending-tasks uplink)) {
        my $interval = $sched->{$name} // 0;
        # netif: track interface changes (WiFi/USB up/down) and rebind the
        # 'all'/'auto' listeners. Auto-enable at 30s for those specs (an explicit
        # address list is static, so it stays off). SIGHUP gives an instant nudge.
        if ($name eq 'netif' && !$interval) {
            my $spec = $self->{config}{manager}{listen} || 'all';
            $interval = 30 if grep { lc($_) eq 'all' || lc($_) eq 'auto' }
                              map { s/^\s+|\s+$//gr } split /,/, $spec;
        }
        # register-self: refresh this node's interface inventory and forward it to
        # the master so dedup propagates cluster-wide. Netif rescan already calls
        # this on interface change, but on nodes with a fixed listen= (no netif)
        # it would otherwise only run at daemon start.
        $interval ||= 300 if $name eq 'register-self';
        # pending-tasks: drain outstanding work. Self-enabling, because a queue
        # nobody drains is worse than no queue - it would collect failures and
        # look like a record of them rather than a plan to fix them.
        $interval ||= 120 if $name eq 'pending-tasks';
        # wireguard: keep WireGuard VLANs (hub peers, member links) in step with
        # mesh_tunnels. Always on: a hub has no config to say so, and the tick
        # is one indexed SELECT that returns at once when there are no wg rows.
        $interval ||= 30 if $name eq 'wireguard';
        # ipv6_vlan keep-up: re-establish a managed IPv6 net that's down. Auto-
        # enable at 60s when there's one to keep up (the control VLAN has an id,
        # or an he6in4 network is mode=on).
        if ($name eq 'ipv6_vlan' && !$interval) {
            my $vl = $self->{config}{ipv6_vlan} || {};
            my $cl = $self->{config}{cluster}   || {};
            my $want = length($vl->{network_management}{id} // $cl->{control_vlan_id} // '');
            unless ($want) {
                for my $e (values %$vl) {
                    next unless ref $e eq 'HASH';
                    $want = 1, last
                        if lc($e->{mode} // 'off') eq 'on'
                        || lc($e->{type} // '') eq 'relay';
                }
            }
            $interval = 60 if $want;
        }
        # ddns: watch the WAN IP and run /etc/net-mgr/ddns hooks on change. Cadence
        # from [ddns] interval; auto-enable at 120s when that dir has hooks, so
        # dropping a script in activates it without extra config.
        # he-dns: reconcile the Hurricane Electric zone against LIVE state for
        # BOTH families. The [ddns] periodic above fires hooks when the WAN IPv4
        # changes, which covers v4 at the instant it moves but has no IPv6
        # equivalent and never notices a record that drifted for some other
        # reason (a hand-edit, an update that failed, a tunnel rebuilt at a new
        # PoP). Check-only here — it logs drift and does not write, so a wrong
        # live reading can never silently overwrite a zone. Auto-enables at 15min
        # ONLY when a map exists, so nodes without one never run it.
        if ($name eq 'he-dns' && !$interval) {
            my $map = $self->{config}{he_dns}{map} || '/etc/net-mgr/ddnx.conf';
            $interval = 900 if -r $map;
        }
        if ($name eq 'ddns') {
            $interval = $self->{config}{ddns}{interval} // 0;
            $interval ||= 120 if NetMgr::Ddns::hooks($self->{config}{ddns}{dir}
                                                     || '/etc/net-mgr/ddns');
        }
        # find-peers powers cluster auto-discovery: default it to 5 min when this
        # node auto-discovers and the operator hasn't set a [scheduling] cadence,
        # so a fresh follower bootstraps the mesh without any extra config.
        $interval ||= 300 if $name eq 'find-peers' && $self->{cluster}{auto_spec};
        # push-dnsmasq polls dhcp_reservations for changes and regenerates/pushes
        # when this node opts in ([dhcp] gen_local / push_aps). Default 30s when
        # opted in; otherwise interval 0 = inert (never runs).
        $interval ||= 30 if $name eq 'push-dnsmasq'
            && ((($self->{config}{dnsmasq}{mode} // 'off') eq 'auto')
                 || $self->{config}{dnsmasq}{push_aps});
        # bitchat-sweep: mark stale bitchat_peers rows disconnected + purge old
        # ones. Auto-enable at 60s ONLY when the table exists (this node ran
        # the schema v33 migration). Prevents the accumulation of
        # bigsony-bridge duplicates the user saw after several helper
        # restarts each generated a fresh Noise key + fresh peer_id row.
        $interval ||= 60 if $name eq 'bitchat-sweep'
            && $self->{db}->current_schema_version >= 33;
        # register-self: re-publish this host's identity, interfaces and
        # listening services every 5 minutes. Registration already happens on
        # startup and on netif rescan, which covers "an interface came up" - the
        # beacon covers everything those miss: a service started or stopped long
        # after boot, a row aged out elsewhere, a master that was down when we
        # first announced, or a node whose publish raced the mesh forming. It is
        # cheap and idempotent (every upsert is keyed), so the failure mode of
        # running it too often is a bumped last_seen, while the failure mode of
        # not running it is the fleet quietly not knowing what a host serves.
        $interval ||= 300 if $name eq 'register-self';
        next unless $interval && $interval > 0;
        my $last = $self->{periodic_last}{$name} // 0;
        next if ($now - $last) < $interval;

        # Don't pile up if the previous run is still going
        if (grep { $_->{name} eq $name } values %{ $self->{triggers} }) {
            next;
        }
        $self->{periodic_last}{$name} = $now;
        $self->_fire_periodic($name);
    }
}

sub _fire_periodic {
    my ($self, $name) = @_;
    if ($name eq 'push-dnsmasq') { $self->_sync_dnsmasq; return }
    if ($name eq 'pending-tasks') { $self->_run_pending_tasks; return }
    if ($name eq 'register-self') { $self->_register_self_interfaces; return }
    if ($name eq 'bitchat-sweep') {
        # Two-stage sweep: peers with is_connected=1 that haven't been
        # refreshed by the supervisor's poll for 90s go to is_connected=0.
        # Rows sitting at is_connected=0 for over 30 min get purged.
        # Windows tuned for a 30-second supervisor poll cadence + a few
        # missed cycles' tolerance.
        eval { $self->{db}->sweep_bitchat_peers(
            stale_secs => 90, purge_secs => 1800) };
        $self->_log("bitchat-sweep failed: $@") if $@;
        return;
    }
    if ($name eq 'ddns')         { $self->_check_ddns;   return }
    if ($name eq 'he-dns')       { $self->_check_he_dns; return }
    if ($name eq 'uplink')       { $self->_uplink_tick;     return }
    if ($name eq 'ipv6_vlan')    { $self->_check_ipv6_vlans; return }
    if ($name eq 'wireguard')    { $self->_wg_sync; return }
    if ($name eq 'netif')        { $self->_recheck_listeners; return }
    if ($name eq 'register-self'){ $self->_register_self_interfaces; return }
    my ($bin, @args);
    if ($name eq 'scan-ap') {
        my @ips = $self->_known_ap_ips;
        return unless @ips;
        $bin  = $self->_producer_path('net-poll-ap');
        @args = @ips;
    } elsif ($name eq 'presence') {
        $bin  = $self->_producer_path('net-discover');
        @args = ('--presence');
    } elsif ($name eq 'discover') {
        $bin  = $self->_producer_path('net-discover');
        @args = ('--discover');
    } elsif ($name eq 'find-peers') {
        # Auto-discover other net-mgr daemons on the LAN. The tool
        # writes its findings to the local `peers` table; the new
        # 'unconfigured peer found' event-emit path lives in
        # net-find-peers itself (sees a peer whose primary_name
        # isn't in [cluster] members, emits an event). Keeping the
        # logic there avoids duplicating it in this dispatcher.
        $bin  = $self->_producer_path('net-find-peers');
        @args = ('--quiet');
        # Cold start: when auto-discovering, let net-find-peers fall back to a
        # direct local-/24 sweep if the peers table is still empty (the normal
        # scan only probes already-known addresses, which a fresh follower lacks).
        push @args, '--bootstrap' if $self->{cluster}{auto_spec};
    } elsif ($name eq 'import-leases') {
        # Pull the APs'/gateways' current DHCP leases — catches devices that
        # never answer an active scan (sleepy sensors, smart plugs). Opt-in via
        # [scheduling] import-leases (it ssh's out to every AP/gateway).
        $bin  = $self->_producer_path('net-import-dnsmasq');
        @args = ('--auto', '--leases');
    } else {
        return;
    }
    return unless $bin && -x $bin;

    my $pid = fork();
    return unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
        close $self->{listen} if $self->{listen};
        # A connectable address for the child to reach US — NOT the raw config
        # 'listen' value, which may be a bind spec like 'auto' or '0.0.0.0:7531'
        # that you can't connect() to ("connect auto:7531: Invalid argument").
        # That silently broke net-find-peers (and every forked producer) on any
        # node configured `listen = auto`: the child died before populating the
        # peers table, so auto-discovery never found a master.
        $ENV{NET_MGR_LISTEN} = $self->_self_connect_addr;
        exec $bin, @args;
        exit 127;
    }
    my $next = $self->{config}{scheduling}{$name} // '?';
    $self->_log("periodic $name pid=$pid (next in ${next}s)");
    $self->{triggers}{$pid} = {
        cli_fd     => undef,
        name       => $name,
        started_at => time(),
    };
}

# ---- pending_tasks worker -------------------------------------------------
#
# Drains work that was asked for and has not landed. The point is that a push to
# an unreachable target stops being a warning nobody keeps and becomes a row
# that survives until the target answers - an AP that was between sshd moods
# gets the reservation when it comes back, instead of serving the old address
# indefinitely while the DB says the move was done.
#
# Attempts run as forked producers like every other job here; the OUTCOME is
# recorded in _reap_triggers, which is the only place the exit status exists.
sub _run_pending_tasks {
    my ($self) = @_;
    my $is_master = (($self->{cluster_runtime}{role} // $self->{cluster}{role} // '') eq 'master');
    return unless $is_master;          # AP credentials and the queue live here
    my $due = eval { $self->{db}->tasks_due(10) } || [];
    return unless @$due;
    for my $t (@$due) {
        # One attempt per task in flight: a slow ssh must not have three copies
        # of itself queued behind it.
        next if grep { ($_->{task_id} // 0) == $t->{id} } values %{ $self->{triggers} };
        $self->_attempt_task($t);
    }
}

sub _attempt_task {
    my ($self, $t) = @_;
    my ($bin, @args);
    if ($t->{kind} eq 'push_aps') {
        $bin = $self->_producer_path('net-push-ap');
        @args = ('--apply', length($t->{target} // '') ? $t->{target} : '--auto');
    } else {
        # An unknown kind is a bug, not a transient: retrying it forever would
        # hide that. Drop it and say so.
        $self->_log("pending task $t->{id}: unknown kind '$t->{kind}' — discarding");
        eval { $self->{db}->task_done($t->{id}) };
        return;
    }
    unless ($bin && -x $bin) {
        eval { $self->{db}->task_failed($t->{id}, "producer missing") };
        return;
    }
    my $pid = fork();
    return unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
        close $self->{listen} if $self->{listen};
        $ENV{NET_MGR_LISTEN} = $self->_self_connect_addr;
        exec $bin, @args;
        exit 127;
    }
    $self->{triggers}{$pid} = { cli_fd => undef, name => "task-$t->{kind}",
                                started_at => time(), task_id => $t->{id},
                                task_kind => $t->{kind}, task_target => $t->{target} };
    $self->_log("pending task $t->{id} ($t->{kind}"
              . (length($t->{target} // '') ? " -> $t->{target}" : '')
              . ") attempt " . (($t->{attempts} // 0) + 1) . " pid=$pid");
}

# Record the outcome of a task attempt. Called from _reap_triggers, which owns
# the exit status.
sub _task_outcome {
    my ($self, $t, $exit) = @_;
    my $id = $t->{task_id} or return;
    if ($exit == 0) {
        eval { $self->{db}->task_done($id) };
        $self->_log("pending task $id ($t->{task_kind}) done");
        return;
    }
    my $n = eval { $self->{db}->task_failed($id, "exit $exit") } // 0;
    $self->_log("pending task $id ($t->{task_kind}) failed exit=$exit attempt=$n");

    my $cfg      = $self->{config}{alerts} || {};
    my $notify   = $cfg->{notify_after}   // 2;   # "more than a couple of tries"
    my $escalate = $cfg->{escalate_after} // 4;

    my $row = eval { $self->{db}->dbh->selectrow_hashref(
        "SELECT * FROM pending_tasks WHERE id = ?", undef, $id) } or return;

    if ($n >= $notify && !$row->{notified_at}) {
        my $what = $row->{kind} . (length($row->{target}) ? " -> $row->{target}" : '');
        $self->_notify_admin(
            "net-mgr: $what still outstanding after $n attempts",
            "Task $id ($what) has failed $n times.\n"
          . "First queued: $row->{first_seen}\n"
          . "Last error:   " . ($row->{last_error} // '?') . "\n\n"
          . "It stays queued and will keep retrying with backoff.\n"
          . "Until it lands, the target may still be serving stale data.\n");
        eval { $self->{db}->task_mark($id, 'notified_at') };
    }

    # Escalation needs a NAMED target: "reboot the AP" is only meaningful when we
    # know which one. A fleet-wide push that fails is reported, not escalated -
    # rebooting every AP because one is unreachable would be a worse outage than
    # the stale lease it is trying to fix.
    if ($n >= $escalate && !$row->{escalated_at}
        && $row->{kind} eq 'push_aps' && length $row->{target}
        && ($cfg->{escalate_ap_reboot} // 0)) {
        $self->_log("pending task $id: escalating — rebooting AP $row->{target}");
        eval { $self->_reboot_ap($row->{target}) };
        eval { $self->{db}->task_mark($id, 'escalated_at') };
    }
}

# Mail the admin. Recipient from [alerts] email, default root - a local mailbox
# that exists on every node, so the default cannot silently go nowhere the way
# an unset address would.
sub _notify_admin {
    my ($self, $subject, $body) = @_;
    my $to = ($self->{config}{alerts} || {})->{email} || 'root';
    my $ok = eval {
        open my $mh, '|-', 'sendmail', '-t' or die "no sendmail\n";
        print {$mh} "To: $to\nSubject: $subject\n\n$body";
        close $mh;
        1;
    };
    unless ($ok) {
        # Never let a missing MTA lose the alert: the log is the fallback and is
        # what an operator reads when the mail never arrives.
        $self->_log("ALERT (mail to $to failed: " . ($@ || 'unknown') . ") $subject");
        return 0;
    }
    $self->_log("alerted $to: $subject");
    return 1;
}

sub _reboot_ap {
    my ($self, $ap) = @_;
    my $bin = $self->_producer_path('net-poll-ap');
    return unless $bin && -x $bin;
    my $pid = fork();
    return unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
        close $self->{listen} if $self->{listen};
        $ENV{NET_MGR_LISTEN} = $self->_self_connect_addr;
        exec $bin, '--reboot', $ap;
        exit 127;
    }
    $self->{triggers}{$pid} = { cli_fd => undef, name => 'ap-reboot',
                                started_at => time() };
}


# Regenerate / push dnsmasq config when dhcp_reservations has changed. Gated by
# [dnsmasq] mode = auto (this node regenerates its OWN dnsmasq from the local DB
# replica + reload — the gateway "do it automatically on reservation updates"
# path) and, on the master, [dnsmasq] push_aps (push DD-WRT AP static_leases).
# Default OFF, so this is inert until a node opts in. Change is detected by a
# (count | max updated_at) signature so rapid edits coalesce into one
# regen/push; the first observation after startup only primes the signature (no
# push on restart). Work runs in forked children, reaped like any other trigger.
# (An operator/master can also force a regen out-of-band via OBSERVE
# kind=regen_dnsmasq -> _obs_regen_dnsmasq, independent of the auto poll.)
sub _sync_dnsmasq {
    my ($self) = @_;
    my $cfg       = $self->{config}{dnsmasq} || {};
    my $is_master = (($self->{cluster_runtime}{role} // $self->{cluster}{role} // '') eq 'master');
    my $want_gen  = (($cfg->{mode} // 'off') eq 'auto') ? 1 : 0;   # gateway: self-regen on change
    my $want_aps  = ($is_master && $cfg->{push_aps})    ? 1 : 0;   # master: push DD-WRT APs
    return unless $want_gen || $want_aps;

    my $sig = eval {
        my $r = $self->{db}->dbh->selectrow_arrayref(
            "SELECT COUNT(*), COALESCE(MAX(updated_at), '') FROM dhcp_reservations");
        $r ? ($r->[0] . '|' . $r->[1]) : '';
    };
    $sig //= '';
    my $primed = exists $self->{dnsmasq_sig};
    return if $primed && $self->{dnsmasq_sig} eq $sig;
    $self->{dnsmasq_sig} = $sig;
    return unless $primed;          # first run after start: prime only, don't push

    $self->_log("dnsmasq sync: reservations changed (sig=$sig) gen=$want_gen aps=$want_aps");
    my @jobs;
    push @jobs, [ $self->_producer_path('net-gen-dnsmasq'), '--from-db', '--reload' ] if $want_gen;
    push @jobs, [ $self->_producer_path('net-push-ap'),     '--apply', '--auto'     ] if $want_aps;
    for my $j (@jobs) {
        my ($bin, @args) = @$j;
        unless ($bin && -x $bin) {
            $self->_log("dnsmasq sync: skip — not executable: " . ($bin // '?'));
            next;
        }
        my $pid = fork();
        next unless defined $pid;
        if ($pid == 0) {
            for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
            close $self->{listen} if $self->{listen};
            $ENV{NET_MGR_LISTEN} = $self->_self_connect_addr;
            exec $bin, @args;
            exit 127;
        }
        $self->_log("dnsmasq sync: $bin @args pid=$pid");
        $self->{triggers}{$pid} = { cli_fd => undef, name => 'push-dnsmasq', started_at => time() };
    }
}

# Non-blocking reap of any TRIGGER children that have exited.
# For WAIT triggers, sends READY to the waiting client (if still connected).
sub _reap_triggers {
    my ($self) = @_;
    while ((my $pid = waitpid(-1, POSIX::WNOHANG())) > 0) {
        my $exit = $? >> 8;
        my $t = delete $self->{triggers}{$pid};
        next unless $t;
        $self->_log("trigger $t->{name} pid=$pid done exit=$exit"
                  . " elapsed=" . (time() - $t->{started_at}) . "s");
        if ($t->{task_id}) { $self->_task_outcome($t, $exit); next }
        if ($t->{name} eq 'self-update') {
            if ($exit == 0) {
                $self->_log("self-update OK — re-execing into the new code");
                $self->_reexec;            # does not return on success
            } else {
                $self->_log("self-update FAILED (exit=$exit) — keeping current version");
            }
            next;
        }
        next unless defined $t->{cli_fd};
        my $cli = $self->{clients}{ $t->{cli_fd} };
        next unless $cli;
        $self->_send($cli, format_ready(name => $t->{name}, pid => $pid,
                                        exit => $exit));
    }
}

# OBSERVE kind=self_update — run the configured update script (pull + reinstall
# the [manager] repo) and, on success, re-exec into the new code. Auth-gated.
# Lets `net-cluster update` redeploy the whole cluster in one shot instead of
# hand-running git pull / make install / restart on every node. The actual steps
# live in a versioned, overridable script (sbin/net-mgr-self-update), not here,
# so an operator can adapt them without touching the daemon. The work runs in a
# forked child so the run loop keeps serving; on success _reap_triggers re-execs.
sub _obs_self_update {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "self_update: not authorized\n" unless defined $who;
    # A remote caller must be on /etc/net-mgr/allowed_updaters; loopback/local
    # root is implicitly trusted (it can already run the script directly).
    unless ($self->_cli_may_update($cli)) {
        die "self_update: '$who' is not an allowed updater "
          . "(add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $repo = $self->{config}{manager}{repo};
    die "self_update: no repo configured (set [manager] repo = /path/to/checkout)\n"
        unless defined $repo && length $repo;
    $repo =~ m{^[\w./-]+$}
        or die "self_update: refusing suspicious repo path '$repo'\n";
    -d "$repo/.git" or die "self_update: '$repo' is not a git checkout\n";
    # Default to the INSTALLED script: a `git pull` of the repo copy can't rewrite
    # it out from under us mid-run. [manager] update_script overrides it.
    my $script = $self->{config}{manager}{update_script}
              // '/usr/local/sbin/net-mgr-self-update';
    -x $script or die "self_update: update script '$script' is not executable\n";
    die "self_update: already in progress\n"
        if grep { $_->{name} eq 'self-update' } values %{ $self->{triggers} };

    my $pid = fork();
    die "self_update: fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
        for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
        $ENV{NET_MGR_REPO} = $repo;     # the script pulls/installs this checkout
        # A deploy hub ([deploy] hosts set) also pushes the new code to its leaf
        # nodes after installing (the script runs net-mgr-deploy, best-effort).
        if (($self->{config}{deploy}{hosts} // '') =~ /\S/) {
            $ENV{NET_MGR_DEPLOY} = '1';
            my $du = $self->{config}{deploy}{user};
            $ENV{NET_MGR_DEPLOY_USER} = $du if defined $du && length $du;
        }
        { no warnings; exec $script; } # exec replaces us; _exit only on failure
        POSIX::_exit(127);
    }
    $self->{triggers}{$pid} = { name => 'self-update', started_at => time(),
                                cli_fd => undef, who => $who };
    $self->_log("self-update started pid=$pid by $who (repo=$repo script=$script)");
    return ();   # OBSERVE OK now; the daemon re-execs when the child succeeds
}

# OBSERVE kind=deploy — push this checkout to the [deploy] hosts (`make deploy`),
# for a deploy HUB (e.g. nas3) feeding leaf nodes that have no repo of their own
# (the gateways). Runs the configured deploy script in a forked child so the run
# loop keeps serving; _reap_triggers just logs the result (no re-exec — this node
# isn't the one changing). Auth-gated on may_update, same as self_update.
sub _obs_deploy {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "deploy: not authorized\n" unless defined $who;
    unless ($self->_cli_may_update($cli)) {
        die "deploy: '$who' is not an allowed updater "
          . "(add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $repo = $self->{config}{manager}{repo};
    die "deploy: no repo configured (set [manager] repo = /path/to/checkout)\n"
        unless defined $repo && length $repo;
    $repo =~ m{^[\w./-]+$}
        or die "deploy: refusing suspicious repo path '$repo'\n";
    -d "$repo/.git" or die "deploy: '$repo' is not a git checkout\n";
    my $script = $self->{config}{manager}{deploy_script}
              // '/usr/local/sbin/net-mgr-deploy';
    -x $script or die "deploy: deploy script '$script' is not executable\n";
    die "deploy: already in progress\n"
        if grep { $_->{name} eq 'deploy' } values %{ $self->{triggers} };

    my $pid = fork();
    die "deploy: fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
        for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
        $ENV{NET_MGR_REPO} = $repo;
        my $du = $self->{config}{deploy}{user};
        $ENV{NET_MGR_DEPLOY_USER} = $du if defined $du && length $du;
        { no warnings; exec $script; }
        POSIX::_exit(127);
    }
    $self->{triggers}{$pid} = { name => 'deploy', started_at => time(),
                                cli_fd => undef, who => $who };
    $self->_log("deploy started pid=$pid by $who (make deploy, repo=$repo script=$script)");
    return ();
}

# OBSERVE kind=deploy_dnsmasq — push our patched dnsmasq to [deploy]
# dnsmasq_hosts. Same authorisation as kind=deploy, plus one extra gate:
# installing RESTARTS the DHCP server for a whole segment, so the caller must
# say confirm=1. Without it the run is a dry run that reports what it would do
# on each host - the accidental outcome is the harmless one.
sub _obs_deploy_dnsmasq {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "deploy_dnsmasq: not authorized\n" unless defined $who;
    unless ($self->_cli_may_update($cli)) {
        die "deploy_dnsmasq: '$who' is not an allowed updater "
          . "(add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $repo = $self->{config}{manager}{repo};
    die "deploy_dnsmasq: no repo configured (set [manager] repo = /path/to/checkout)\n"
        unless defined $repo && length $repo;
    $repo =~ m{^[\w./-]+$}
        or die "deploy_dnsmasq: refusing suspicious repo path '$repo'\n";
    -d "$repo/.git" or die "deploy_dnsmasq: '$repo' is not a git checkout\n";
    my $script = $self->{config}{manager}{deploy_dnsmasq_script}
              // '/usr/local/sbin/net-mgr-deploy-dnsmasq';
    -x $script or die "deploy_dnsmasq: '$script' is not executable\n";
    die "deploy_dnsmasq: already in progress\n"
        if grep { $_->{name} eq 'deploy-dnsmasq' } values %{ $self->{triggers} };

    my $confirm = (($kv->{confirm} // '') eq '1') ? 1 : 0;

    # host= names ONE target, so a gateway can be done without first adding it
    # to [deploy] dnsmasq_hosts on the hub. It reaches make as TARGET=, so keep
    # it to a plain hostname: no spaces, quotes or shell metacharacters.
    my $host = $kv->{host};
    if (defined $host && length $host) {
        $host =~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/
            or die "deploy_dnsmasq: refusing suspicious host '$host'\n";
    }

    my $pid = fork();
    die "deploy_dnsmasq: fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
        for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
        $ENV{NET_MGR_REPO} = $repo;
        $ENV{NET_MGR_DNSMASQ_CONFIRM} = $confirm;
        $ENV{NET_MGR_DNSMASQ_HOST} = $host if defined $host && length $host;
        my $du = $self->{config}{deploy}{user};
        $ENV{NET_MGR_DEPLOY_USER} = $du if defined $du && length $du;
        { no warnings; exec $script; }
        POSIX::_exit(127);
    }
    $self->{triggers}{$pid} = { name => 'deploy-dnsmasq', started_at => time(),
                                cli_fd => undef, who => $who };
    $self->_log("deploy_dnsmasq started pid=$pid by $who "
              . (defined $host && length $host ? "host=$host " : "all dnsmasq_hosts ")
              . ($confirm ? "(INSTALLING to /usr/local/sbin; server not switched)"
                          : "(dry run, no confirm=1)"));
    return ();
}

# OBSERVE kind=reset_ble — bounce the local Bluetooth stack + net-bitchat-bridge.
# Recovery for the "Maximum advertisements reached" wedge that leaves the bridge
# in activating/auto-restart after bluez holds onto advertising slots across a
# helper crash. Auth-gated same as self_update/deploy — restarting host services
# is at least as privileged as pulling code. Runs the configured reset script in
# a forked child; _reap_triggers logs the result (no daemon re-exec — this
# doesn't touch the manager itself).
sub _obs_reset_ble {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "reset_ble: not authorized\n" unless defined $who;
    unless ($self->_cli_may_update($cli)) {
        die "reset_ble: '$who' is not an allowed updater "
          . "(add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $script = $self->{config}{manager}{reset_ble_script}
              // '/usr/local/sbin/net-mgr-reset-ble';
    -x $script or die "reset_ble: script '$script' is not executable\n";
    die "reset_ble: already in progress\n"
        if grep { $_->{name} eq 'reset-ble' } values %{ $self->{triggers} };

    my $pid = fork();
    die "reset_ble: fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
        for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
        { no warnings; exec $script; }
        POSIX::_exit(127);
    }
    $self->{triggers}{$pid} = { name => 'reset-ble', started_at => time(),
                                cli_fd => undef, who => $who };
    $self->_log("reset-ble started pid=$pid by $who (script=$script)");
    return ();
}

# OBSERVE kind=dnsmasq_switch — flip this gateway between the user's custom
# dnsmasq build and the distro-packaged (stock) one. `variant` (custom|stock,
# default custom) is forwarded as argv[1] to the shim; the shim in turn defers
# to an operator-supplied manual switch script for the actual binary/unit
# swap (path overridable via [manager] dnsmasq_switch_impl, exported as
# NET_MGR_DNSMASQ_SWITCH_IMPL). variant=stock has a guaranteed dpkg-dist
# restore fallback even if the manual script is missing, so an operator who
# lands on 'custom' can always get back to 'stock'. Auth-gated same as
# self_update/reset_ble — swapping a running service is at least as privileged
# as pulling code. Forked child so the run loop keeps serving; _reap_triggers
# just logs the result (no daemon re-exec).
sub _obs_dnsmasq_switch {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "dnsmasq_switch: not authorized\n" unless defined $who;
    unless ($self->_cli_may_update($cli)) {
        die "dnsmasq_switch: '$who' is not an allowed updater "
          . "(add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $variant = $kv->{variant} // 'custom';
    $variant =~ /^(?:custom|stock)$/
        or die "dnsmasq_switch: variant must be 'custom' or 'stock' (got '$variant')\n";
    # force=1 re-applies the variant the node is already on. That is what makes
    # this a dnsmasq RESTART lever, which matters because dnsmasq re-reads hosts
    # and resolv-file on SIGHUP but never its configuration — and on a gateway
    # with no ssh there is no other way to make a config change take effect.
    my $force = ($kv->{force} // '') =~ /^(?:1|y|yes|true|on)$/i ? 1 : 0;
    my $script = $self->{config}{manager}{dnsmasq_switch_script}
              // '/usr/local/sbin/net-mgr-dnsmasq-switch';
    -x $script or die "dnsmasq_switch: script '$script' is not executable\n";
    die "dnsmasq_switch: already in progress\n"
        if grep { $_->{name} eq 'dnsmasq-switch' } values %{ $self->{triggers} };

    # [manager] dnsmasq_switch_impl overrides the shim's default path to the
    # operator's manual switch script. Passed via env so the shim (a plain
    # /bin/sh) can pick it up without argv parsing gymnastics.
    my $impl = $self->{config}{manager}{dnsmasq_switch_impl};

    my $pid = fork();
    die "dnsmasq_switch: fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
        for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
        $ENV{NET_MGR_DNSMASQ_SWITCH_IMPL} = $impl if defined $impl && length $impl;
        $ENV{FORCE} = 1 if $force;
        { no warnings; exec $script, $variant; }
        POSIX::_exit(127);
    }
    $self->{triggers}{$pid} = { name => 'dnsmasq-switch', started_at => time(),
                                cli_fd => undef, who => $who };
    $self->_log("dnsmasq-switch started pid=$pid by $who "
              . "(script=$script variant=$variant"
              . ($force ? " force=1" : '')
              . (defined $impl && length $impl ? " impl=$impl" : '')
              . ")");
    return ();
}

# OBSERVE kind=dhcp_cycle — release + reacquire a DHCP lease on the named
# interface via /usr/local/bin/net-dhcp-cycle. Used to drive a controlled
# DHCPREQUEST/DHCPACK window against the gateway's dnsmasq event socket so an
# operator can verify events flow through into net-mgr's addresses /
# dhcp_leases tables — and also for post-config-change lease refreshes. Auth-
# gated same as self_update/reset_ble: bouncing an interface can drop live SSH
# sessions, so it's at least as privileged as pulling code. iface is required;
# count/gap/settle are forwarded to the script's --repeat/--gap/--settle. One
# in-flight cycle per interface (a second request for the SAME iface is
# refused; parallel cycles on different interfaces are fine). Forked child so
# the run loop keeps serving; _reap_triggers just logs exit.
sub _obs_dhcp_cycle {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "dhcp_cycle: not authorized\n" unless defined $who;
    unless ($self->_cli_may_update($cli)) {
        die "dhcp_cycle: '$who' is not an allowed updater "
          . "(add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $iface = $kv->{iface};
    defined $iface && length $iface
        or die "dhcp_cycle: iface=<name> is required\n";
    $iface =~ /\A[A-Za-z0-9\@.+_\-]{1,32}\z/
        or die "dhcp_cycle: implausible iface name '$iface'\n";

    my %opt;
    for my $k (qw(count gap settle)) {
        next unless defined $kv->{$k} && length $kv->{$k};
        $kv->{$k} =~ /\A[0-9]+\z/
            or die "dhcp_cycle: $k must be a positive integer (got '$kv->{$k}')\n";
        $opt{$k} = 0 + $kv->{$k};
    }
    if (defined $opt{count}  && ($opt{count}  < 1 || $opt{count}  > 20)) {
        die "dhcp_cycle: count must be in 1..20 (got $opt{count})\n";
    }
    if (defined $opt{gap}    && ($opt{gap}    < 1 || $opt{gap}    > 60)) {
        die "dhcp_cycle: gap must be in 1..60 seconds (got $opt{gap})\n";
    }
    if (defined $opt{settle} && ($opt{settle} < 1 || $opt{settle} > 30)) {
        die "dhcp_cycle: settle must be in 1..30 seconds (got $opt{settle})\n";
    }

    my $script = $self->{config}{manager}{dhcp_cycle_script}
              // '/usr/local/bin/net-dhcp-cycle';
    -x $script or die "dhcp_cycle: script '$script' is not executable\n";
    die "dhcp_cycle: already in progress for iface=$iface\n"
        if grep { $_->{name} eq 'dhcp-cycle' && ($_->{iface} // '') eq $iface }
               values %{ $self->{triggers} };

    my @args;
    push @args, '--repeat', $opt{count}  if defined $opt{count};
    push @args, '--gap',    $opt{gap}    if defined $opt{gap};
    push @args, '--settle', $opt{settle} if defined $opt{settle};
    push @args, $iface;

    my $pid = fork();
    die "dhcp_cycle: fork failed: $!\n" unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
        for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
        { no warnings; exec $script, @args; }
        POSIX::_exit(127);
    }
    $self->{triggers}{$pid} = { name => 'dhcp-cycle', started_at => time(),
                                cli_fd => undef, who => $who, iface => $iface };
    $self->_log("dhcp-cycle started pid=$pid by $who "
              . "(script=$script iface=$iface"
              . (defined $opt{count}  ? " count=$opt{count}"   : '')
              . (defined $opt{gap}    ? " gap=$opt{gap}"       : '')
              . (defined $opt{settle} ? " settle=$opt{settle}" : '')
              . ")");
    return ();
}

# Re-exec the daemon into freshly installed code (after self_update). Relaunch
# with the exact original argv via /proc/self/cmdline. Perl marks our sockets
# close-on-exec, so the replacement process rebinds cleanly.
sub _reexec {
    my ($self) = @_;
    my @argv;
    if (open my $fh, '<', '/proc/self/cmdline') {
        local $/; my $raw = <$fh> // ''; close $fh;
        @argv = grep { length } split /\0/, $raw;
    }
    @argv = ($^X, $0, @ARGV) unless @argv;
    $self->_log("self-update: re-exec @argv");
    { no warnings; exec { $argv[0] } @argv; }
    $self->_log("self-update: re-exec failed: $! — exiting for systemd to restart");
    exit 1;     # Restart=on-failure brings us back up on the new code
}

# ---- POLL ----------------------------------------------------------------
#
# Synchronous RPC: peer asks the daemon to run a whitelisted local probe
# and ship the captured stdout back in the OK reply.  Output is base64-
# encoded so newlines/quotes survive the kv wire format.  No client-
# supplied shell — the name argument indexes into %POLL_SCRIPTS only.
#
# Runs as the daemon user (typically root, which is what iptables-save
# needs).  Same trust boundary as the rest of the protocol: anyone who
# can reach :7531 can already drive producers via TRIGGER, so POLL
# isn't widening the attack surface — just exposing read-only probes
# of host state that the daemon can already see.
# Each value is either a shell-script string (run via /bin/sh -c) or
# a code-ref that returns a string. The dispatcher in _handle_poll
# picks the right path.
# fw_state carries the v6 tables as well as the v4 ones. IPv4 on these gateways
# is shielded incidentally by MASQUERADE, so an empty filter table there is
# survivable; IPv6 has no NAT to hide behind, and a host holding a global
# address is reachable from the Internet the moment nothing filters it. An
# audit that reads only iptables-save reports such a node clean, which is worse
# than not auditing it. A node with no ip6tables at all emits an empty section
# — the consumer must read that as UNKNOWN, not as "no rules".
my %POLL_SCRIPTS = (
    # Which WiFi profiles this node knows, and which come up on their own. The
    # profile NAME for a given interface had no remote answer before this: no
    # probe returned nmcli output, so `nmcli connection up <name>` driven over
    # the mesh meant guessing a name, which either does nothing or acts on the
    # wrong interface. AUTOCONNECT matters as much as the name - an automatic
    # profile is re-raised by NetworkManager after a reboot or an NM restart,
    # silently undoing a deliberate disconnect such as [uplink_failover]
    # lowering a backup radio.
    # Falls back to raw nmcli on a node where net-wifi has not landed yet.
    wifi => <<'SH',
if command -v net-wifi >/dev/null 2>&1; then
  net-wifi --brief
elif command -v nmcli >/dev/null 2>&1; then
  echo "# net-wifi absent; raw nmcli (name:type:device:active:autoconnect)"
  nmcli -t -f NAME,TYPE,DEVICE,ACTIVE,AUTOCONNECT connection show 2>/dev/null |
    awk -F: '$2 == "802-11-wireless"'
else
  echo "no nmcli on this host"
fi
SH
    fw_state => <<'SH',
echo ===KIND===
if [ -f /tmp/.rc_started ] || [ -e /jffs ]; then echo dd-wrt
elif [ -f /etc/openwrt_release ]; then echo openwrt
elif [ -e /usr/bin/cygpath ]; then echo cygwin
else echo linux; fi
echo ===HOSTNAME===
hostname 2>/dev/null
echo ===ROUTES===
ip -4 route show 2>/dev/null || route -n 2>/dev/null
echo ===NAT===
iptables-save -t nat 2>/dev/null
echo ===FILTER===
iptables-save -t filter 2>/dev/null
echo ===ROUTES6===
ip -6 route show 2>/dev/null
echo ===NAT6===
ip6tables-save -t nat 2>/dev/null
echo ===FILTER6===
ip6tables-save -t filter 2>/dev/null
echo ===END===
SH
    ssh_forwards => 'pgrep -lfa ssh 2>/dev/null',
    'host-debug' => sub {
        require NetMgr::HostDebug;
        return NetMgr::HostDebug::format_report();
    },
    # IPv6 state — for debugging the ipv6_vlan model (control VLAN, he6in4 tunnel,
    # relay) on a node you can't ssh to.
    ipv6 => <<'SH',
echo "=== global v6 addresses (which iface has what) ==="
ip -6 -br addr show 2>/dev/null | grep -vE "^lo " | grep -iE "2[0-9a-f:]+|fd[0-9a-f:]+" || ip -6 addr show scope global 2>/dev/null
echo "=== default v6 route(s) ==="
ip -6 route show default 2>/dev/null
echo "=== sit tunnels (he6in4) ==="
ip -d link show type sit 2>/dev/null | grep -E ":|link/sit"
echo "=== forwarding ==="
sysctl net.ipv6.conf.all.forwarding 2>/dev/null
echo "=== disable_ipv6 per iface (1 = v6 off; ip -6 addr add -> EPERM even as root) ==="
grep -H . /proc/sys/net/ipv6/conf/*/disable_ipv6 2>/dev/null | sed 's|/proc/sys/net/ipv6/conf/||; s|/disable_ipv6:|: |'
echo "=== v6 neighbors ==="
ip -6 neigh show 2>/dev/null | grep -vi fe80 | head -10
SH
    # BLE radio state plus a SHORT unfiltered advertising-report capture, so a
    # node's Bluetooth can be inspected - and RSSI sampled for ranging - on a
    # host there is no ssh to. nas3 is the case in point: its dongle sits off
    # the axis the other stations share, which is where a fourth vantage is
    # worth most, and this protocol is the only way in.
    #
    # btmon, not bluetoothctl: BlueZ's discovery filter DEDUPLICATES, so the
    # console reports RSSI only when it changes. That gives a handful of
    # irregular samples and made a static 1 m link read -50, -57 and -76 on
    # consecutive runs. btmon reads LE Advertising Reports off the HCI socket,
    # so the rate is the beacon's advertising interval. A scan must be running
    # for reports to flow, hence the backgrounded scan.
    #
    # KEPT SHORT DELIBERATELY. _handle_poll slurps the child's stdout with
    # local $/ and this daemon is single-threaded, so the whole node stops
    # answering for as long as a probe runs - an earlier 26s version wedged it.
    # 8s is enough for several adverts per beacon at typical 100-1000ms
    # intervals; sample longer by polling repeatedly rather than by blocking.
    ble => <<'SH',
echo "=== adapters ==="
timeout 3 hciconfig -a 2>/dev/null | grep -E "^hci|BD Address|UP RUNNING|DOWN|LMP Version"
echo "=== controller settings (advertising? privacy?) ==="
# EVERY command here must be individually bounded: _handle_poll reads the
# child to EOF on a single-threaded daemon, so one command that never
# returns freezes POLL for the whole node. btmgmt does exactly that on
# some adapters - it opens the mgmt socket and blocks - which wedged this
# node until the timeout was added.
timeout 3 btmgmt info 2>/dev/null | grep -E "addr |current settings" || echo "  (btmgmt unavailable/blocked)"
echo "=== 8s advertising-report capture (best rssi per address) ==="
# PASSIVE ONLY. An earlier version started its own `bluetoothctl scan on` to
# make reports flow, and that broke the thing it was meant to observe: BlueZ
# allows one discovery session per adapter, so nas3's bitchat helper died on
# "Failed to start device discovery: Operation already in progress" every 30s
# while this probe's scan was live. A diagnostic must never contend for the
# resource it reports on. We therefore read whatever discovery is ALREADY
# running - which on a bridge node is continuous anyway - and say so plainly
# when there is none, rather than manufacturing traffic.
if hciconfig 2>/dev/null | grep -q INQUIRY; then
  :
else
  echo "  (no discovery active on this adapter - state only, no samples;"
  echo "   start a scan on the host if you want RSSI from here)"
fi
timeout 8 btmon 2>/dev/null | awk '
  /Address: [0-9A-F:]{17}/ { for(i=1;i<=NF;i++) if($i ~ /^[0-9A-F:]{17}$/) a=$i }
  /RSSI: -?[0-9]+ dBm/ { for(i=1;i<=NF;i++) if($i=="RSSI:") { r=$(i+1)+0;
      if(a!=""){ if(!(a in mx) || r>mx[a]) mx[a]=r; c[a]++; a="" } } }
  END { for(k in c) printf "  %-18s best=%-6s n=%s
", k, mx[k], c[k] }' | sort -k2
SH
    ifaces => 'ip -br addr show 2>/dev/null',
    routes => 'echo "== v4 =="; ip -4 route show 2>/dev/null; echo "== v6 =="; ip -6 route show 2>/dev/null',
    # The active /etc/net-mgr/config. Plain text, no creds (creds live in
    # /etc/net-mgr/secrets/ and /etc/net-mgr/root.conf — neither is exposed by
    # any probe). Lets an operator audit a remote node's config without ssh,
    # and pairs with `net-cluster put` (round-trip: poll, edit, put).
    config => 'cat /etc/net-mgr/config 2>/dev/null',
    # IPv6 reachability FROM this node — forwarding, the v6 firewall (a FORWARD
    # DROP silently eats relayed traffic), and ping to public v6. Run on the
    # uplink (gateway3) to test its own tunnel; on a relay client to test the
    # whole path. ~6s (pings).
    'ipv6-ping' => <<'SH',
echo "=== forwarding (all/default) ==="
sysctl net.ipv6.conf.all.forwarding net.ipv6.conf.default.forwarding 2>/dev/null
echo "=== ip6tables policy + FORWARD chain ==="
ip6tables -S 2>/dev/null | grep -E "^-P|FORWARD" | head -20 || echo "(no ip6tables / not permitted)"
echo "=== ping6 Cloudflare 2606:4700:4700::1111 ==="
ping6 -c2 -W2 2606:4700:4700::1111 2>&1 | tail -3
echo "=== ping6 Google 2001:4860:4860::8888 ==="
ping6 -c2 -W2 2001:4860:4860::8888 2>&1 | tail -3
SH
);

# Coderef POLLs that need access to the daemon object (for in-memory
# state, e.g. the cluster's peer_caps table). Keyed identically to
# %POLL_SCRIPTS; checked first.
my %POLL_METHODS = (
    # Rendered dnsmasq data, for the patched dnsmasq to pull over the
    # protocol instead of reading generated files.
    #
    # A POLL_METHOD, NOT a POLL_SCRIPT running net-gen-dnsmasq. A shell probe
    # would DEADLOCK: _handle_poll slurps the child's stdout with local $/,
    # while this single-threaded daemon is itself the process that has to answer
    # that child's SUBSCRIBE. Going straight to $self->{db} avoids the child
    # entirely.
    #
    # The naming policy is NOT reimplemented here - it is the same
    # NetMgr::Producer::DnsmasqConf::render() that net-gen-dnsmasq writes files
    # from, so the file path and the protocol path cannot disagree about DNS.
    #
    # '#' is a comment to both of dnsmasq's parsers, so the section markers are
    # inert if one ever leaks into a bank file.
    'dnsmasq-conf' => sub {
        my ($self) = @_;
        require NetMgr::Producer::DnsmasqConf;
        my $cfg  = $self->{config} || {};
        my $dn   = $cfg->{dnsmasq} || {};
        my $dh   = $cfg->{dhcp}    || {};
        my $db   = $self->{db};
        my $r = NetMgr::Producer::DnsmasqConf::render(
            reservations => $db->query_table('dhcp_reservations'),
            machines     => $db->query_table('machines'),
            interfaces   => $db->query_table('interfaces'),
            ranges       => $db->query_table('dhcp_ranges'),
            domain       => ($dh->{domain} // 'grfx.com'),
            lease        => ($dh->{host_lease} // 1440),
            qualify      => (lc($dn->{multihomed} // 'short') eq 'qualified'),
            bare_bank    => 1,      # the client feeds these to the BANK parser
            warn         => sub { $self->_log("dnsmasq-conf: $_[0]") },
        );
        my (@dhcp, @hosts);
        for my $zone (sort keys %{ $r->{zones} }) {
            push @dhcp,  $r->{zones}{$zone}{dhcp}  // '';
            push @hosts, $r->{zones}{$zone}{hosts} // '';
        }
        # Control section: steers the dnsmasq PROCESS rather than configuring
        # it. Emitted first so a standby stops answering before it is handed a
        # config, not after.
        #
        # A standby holds its sockets, config and lease file and simply does
        # not answer, so failover is a flag flip rather than a restart — and
        # the fleet can tell "deliberately dormant" from "dead", which it
        # cannot when the service is stopped.
        my $standby = ($self->{config}{dnsmasq}{standby} // 0) ? 1 : 0;
        # Mirror the role into a marker file the patched dnsmasq reads at
        # startup. Without it the role is only ever learned from THIS payload,
        # so a restarted standby answers until it arrives — and if this daemon
        # is unreachable it never arrives, leaving the standby serving a pool
        # that overlaps the active server's. Local state is what lets a node
        # be correct with no upstream at all.
        $self->_write_standby_marker($standby);
        return "#=== control ===
standby $standby
" .          "#=== dhcp ===
" . join('', @dhcp)
             . "#=== hosts ===
" . join('', @hosts)
             . "#=== end ===
";
    },
    'peer-caps' => sub {
        my ($self) = @_;
        my $caps = $self->{cluster}{peer_caps} || {};
        my @lines;
        for my $name (sort keys %$caps) {
            my $list = join(',', @{ $caps->{$name} || [] });
            push @lines, "$name\t$list";
        }
        return join("\n", @lines) . "\n";
    },
    # Recent daemon log — the tail of [manager] log, or journald if the daemon
    # logs to stderr under systemd. Read-only window into what the daemon just
    # did (ipv6_vlan attach decisions, election, errors) on a node you can't ssh
    # to. Gated like every POLL probe (see _handle_poll).
    'netmgr-log' => sub {
        my ($self) = @_;
        # Prefer journald: net-mgr.service logs StandardOutput=journal, so the
        # [manager] log FILE is usually a stale relic. Fall back to the file only
        # when journald has nothing for us (non-systemd host, older build).
        my $unit = $self->{config}{manager}{unit} || 'net-mgr';
        my $j = `journalctl -u "$unit.service" -n 120 --no-pager 2>/dev/null`;
        $j = `journalctl -t "$unit" -n 120 --no-pager 2>/dev/null` if $j !~ /\S/;
        return "== journalctl $unit -n 120 ==\n$j" if $j =~ /\S/;
        my $log = $self->{config}{manager}{log} || '/var/log/net-mgr.log';
        return "== tail -120 $log ==\n" . `tail -n 120 "$log" 2>/dev/null` if -r $log;
        return "(no journald entries for $unit and no readable $log)\n";
    },
    # One-shot net-find-peers --bootstrap --print run, for diagnosing
    # cluster-discovery problems on a node you can't ssh to. The --print mode
    # never writes to the DB, so this is read-only.
    'find-peers' => sub {
        my $bin = '/usr/local/bin/net-find-peers';
        return "(net-find-peers not found at $bin)\n" unless -x $bin;
        return "== $bin --bootstrap --print ==\n"
             . `$bin --bootstrap --print --timeout 1 2>&1`;
    },
    # Tail of net-mgr-relay.service — separate unit, separate journal. Needed
    # to diagnose replication problems (relay can't reach master, is subscribed
    # to too few tables, is connecting but the snapshot fails, etc.) on a node
    # where ssh isn't an option.
    'relay-log' => sub {
        my $unit = 'net-mgr-relay';
        my $j = `journalctl -u "$unit.service" -n 120 --no-pager 2>/dev/null`;
        return "== journalctl $unit -n 120 ==\n$j" if $j =~ /\S/;
        return "(no journald entries for $unit)\n";
    },
    # Tail of net-bitchat-bridge.service — supervisor + bitchat-jsonl child
    # journal. Non-invasive: read-only, no side effects on the bridge. Gated
    # by [debug] enabled (master switch) AND [bitchat_bridge] diag_journal
    # (per-probe kill switch, default on). Useful when a foreign client (the
    # Java Android app, our WIP iOS build, etc.) fires NOISE_HANDSHAKE_INIT
    # and we need to see whether bitchat-jsonl received it, refused it, or
    # silently dropped the frame — the receive-side is otherwise a black box.
    'bitchat-bridge-log' => sub {
        my ($self) = @_;
        my $cfg = $self->{config}{bitchat_bridge} || {};
        my $en = lc($cfg->{diag_journal} // 'on');
        if ($en =~ /^(off|no|0|false|disabled)$/) {
            return "(POLL bitchat-bridge-log refused — [bitchat_bridge] diag_journal = off)\n";
        }
        my $lines = int($cfg->{diag_journal_lines} // 500);
        $lines = 100  if $lines < 100;
        $lines = 5000 if $lines > 5000;
        my $unit = 'net-bitchat-bridge';
        # Child bitchat-jsonl procs inherit the supervisor's SyslogIdentifier,
        # so -u <unit>.service catches them. Fall back to -t on older builds
        # where the unit reroutes only the supervisor.
        my $j = `journalctl -u "$unit.service" -n $lines --no-pager 2>/dev/null`;
        $j = `journalctl -t "$unit" -n $lines --no-pager 2>/dev/null` if $j !~ /\S/;
        return "== journalctl $unit -n $lines ==\n$j" if $j =~ /\S/;
        return "(no journald entries for $unit)\n";
    },
);

# Keep /etc/net-mgr/standby in step with [dnsmasq] standby.
#
# The patched dnsmasq reads this file at startup to settle its role before it
# serves anything. Presence means standby; absence on a net-mgr-configured node
# means active. That is deliberately a FILE and not just the payload directive:
# a role that only travels over the wire is unknown for the whole window
# between exec and the first fetch, and unknown forever if this daemon is down
# — which is precisely when a standby must not start answering.
#
# Write-then-rename so a reader never sees a half-written file, and touch the
# disk only on an actual change: this runs on every payload render.
sub _write_standby_marker {
    my ($self, $standby) = @_;
    my $path = '/etc/net-mgr/standby';
    my $have = -e $path ? 1 : 0;
    return if $have == $standby;          # already correct — leave it alone
    if ($standby) {
        my $tmp = "$path.new.$$";
        if (open my $fh, '>', $tmp) {
            print $fh "# written by net-mgr: this node is a dnsmasq standby.
"
                    . "# Presence of this file makes the patched dnsmasq start
"
                    . "# dormant, before it has spoken to net-mgr at all.
";
            close $fh;
            unless (rename $tmp, $path) {
                unlink $tmp;
                $self->_log("standby marker: rename to $path failed: $!");
                return;
            }
            $self->_log("standby marker: $path created (this node is a standby)");
        }
        else { $self->_log("standby marker: cannot write $tmp: $!") }
    }
    else {
        unlink $path
            ? $self->_log("standby marker: $path removed (this node is active)")
            : $self->_log("standby marker: cannot remove $path: $!");
    }
}

sub _handle_poll {
    my ($self, $cli, $cmd) = @_;
    # Debug/query gate. [debug] enabled (default on) is the master switch; turn it
    # off to refuse all POLL. When /etc/net-mgr/allowed_debug exists, restrict POLL
    # to loopback or keys flagged may_debug; with no allowlist POLL stays open
    # (read-only probes, same trust boundary as TRIGGER — back-compat).
    # The gate itself is _debug_refusal, shared with selfcheck and WHOAMI.
    my $refusal = $self->_debug_refusal($cli);
    if (defined $refusal && $refusal eq 'disabled') {
        return $self->_send($cli, format_err("POLL disabled ([debug] enabled=off)"));
    }
    if (defined $refusal) {
        return $self->_send($cli,
            format_err("POLL: not authorized (add the key to /etc/net-mgr/allowed_debug)"));
    }
    my $name = $cmd->{name} // '';
    my $method = $POLL_METHODS{$name};
    my $handler = $POLL_SCRIPTS{$name};
    if (!defined $method && !defined $handler) {
        my @ok = sort(keys %POLL_SCRIPTS, keys %POLL_METHODS);
        return $self->_send($cli,
            format_err("unknown POLL '$name' (allowed: @ok)"));
    }
    my $output = '';
    eval {
        if ($method) {
            $output = $method->($self) // '';
        } elsif (ref($handler) eq 'CODE') {
            $output = $handler->() // '';
        } else {
            open(my $fh, '-|', '/bin/sh', '-c', $handler)
                or die "fork /bin/sh: $!\n";
            local $/;
            $output = <$fh> // '';
            close $fh;
        }
    };
    if ($@) {
        my $e = $@; chomp $e;
        return $self->_send($cli, format_err("POLL $name: $e"));
    }
    require MIME::Base64;
    my $b64 = MIME::Base64::encode_base64($output, '');   # no newlines
    $self->_send($cli, format_ok(name => $name, output => $b64));
    $self->_log("poll $name from $cli->{ident} ("
              . length($output) . " bytes)");
}

# Returns sorted unique v4 addresses for known APs.
sub _known_ap_ips {
    my ($self) = @_;
    my $rows = $self->{db}->dbh->selectall_arrayref(
        "SELECT DISTINCT ad.addr
           FROM aps a JOIN addresses ad ON ad.mac = a.mac
          WHERE ad.family = 'v4'
          ORDER BY ad.addr",
        { Slice => {} }
    );
    return map { $_->{addr} } @$rows;
}

# Locate a sibling producer binary. Looks at config[paths] first, then
# alongside the daemon under sbin/../bin/.
sub _producer_path {
    my ($self, $name) = @_;
    my $cfg_path = $self->{config}{paths}{$name};
    return $cfg_path if $cfg_path;
    # Source-tree layout: lib/NetMgr/Manager.pm → ../../bin/<name>
    require File::Basename;
    my $here = File::Basename::dirname(__FILE__);
    for my $cand ("$here/../../bin/$name",
                  "$FindBin::Bin/../bin/$name",
                  "/usr/local/bin/$name") {
        return $cand if -x $cand;
    }
    return "$here/../../bin/$name";   # report this in the error
}

# ---- upsert + emit wrappers ------------------------------------------
# Keeps the OBSERVE handlers tidy and ensures every change reaches
# subscribers. $table is the logical table name; $method is the DB
# method (e.g. 'upsert_interface').

sub _upsert {
    my ($self, $table, $method, %args) = @_;
    my $r = $self->{db}->$method(%args);
    if ($r->{op} && $r->{op} ne 'noop' && $r->{now}) {
        $self->_emit_change(table => $table, op => $r->{op}, row => $r->{now});
    }
    return $r;
}

sub _log_event {
    my ($self, %ev) = @_;
    my $id = $self->{db}->log_event(%ev);
    $self->_log("event $ev{type} mac=" . ($ev{mac} // '-')
                                . " addr=" . ($ev{addr} // '-'));
    # Re-fetch the row so subscribers see exactly what's persisted.
    my $row = $self->{db}->dbh->selectrow_hashref(
        "SELECT * FROM events WHERE id = ?", undef, $id);
    $self->_emit_change(table => 'events', op => 'insert', row => $row) if $row;
    return $id;
}


# ---- net-chat --------------------------------------------------------
#
# Named chat sessions hosted by the daemon. Control verbs (CHAT_OPEN /
# SET / CLOSE / JOIN / LEAVE / ALLOW / DENY / APPROVE / REJECT) flow
# through the handlers below; message posting rides OBSERVE
# kind=chat_msg (_obs_chat_msg). Reading history / listing sessions /
# streaming a roster all use the generic SUBSCRIBE machinery against
# the chat_* tables (registered in %SUBSCRIBABLE).

# Resolve the caller's chat identity. A verified-AUTH connection is its
# key_id (an 'agent'); a loopback connection is trusted to self-declare
# `as=NAME` (a 'human', used by the web GUI passing REMOTE_USER) and
# falls back to 'local'. Anyone else is unauthenticated → (undef,undef).
sub _chat_identity {
    my ($self, $cli, $kv) = @_;
    if ($cli->{auth} && $cli->{auth}{verified}) {
        return ($cli->{auth}{key_id}, 'agent');
    }
    if (_peer_is_loopback($cli)) {
        my $as = (defined $kv && length($kv->{as} // '')) ? $kv->{as} : 'local';
        return ($as, 'human');
    }
    # Unverified remote: an unauthed connection that supplies a self-asserted
    # name (as=NAME). The name carries the 'unverified:' prefix so it's blatant
    # in every UI surface — owners are explicitly accepting that the name is
    # not cryptographically tied to a key. Used by the see-and-request flow:
    # the user can browse open sessions and ask active members to admit them.
    # CHAT_JOIN routes unverified principals through the request flow even for
    # mode=open (no auto-admit); other write verbs treat them as non-members
    # until/unless a member approves.
    if (defined $kv && length($kv->{as} // '')) {
        my $as = $kv->{as};
        # Strip any leading 'unverified:' the client might have prepended, then
        # add it ourselves — the prefix belongs to the daemon, not the client.
        $as =~ s/^\s*unverified:\s*//i;
        return ("unverified:$as", 'unverified') if length $as;
    }
    return (undef, undef);
}

# Sanity-normalise an OpenSSH-format public key arriving in a kv field. Strips
# stray whitespace, collapses internal runs to single spaces, refuses anything
# that doesn't look like a real pubkey ("ssh-*", "ecdsa-*", "sk-*", followed by
# a base64 blob). 4 KiB length cap. Returns undef on rejection so callers can
# treat that as "no pubkey supplied" (the request still goes through, just
# without durable-key auth on approval).
sub _normalize_pubkey {
    my ($v) = @_;
    return undef unless defined $v && length $v;
    return undef if length($v) > 4096;
    $v =~ s/\A\s+|\s+\z//g;
    $v =~ s/\s+/ /g;
    return undef unless $v =~ m{\A(?:ssh-(?:rsa|dss|ed25519|ed25519-sk)
                                       |ecdsa-sha2-[A-Za-z0-9-]+
                                       |sk-(?:ssh-ed25519|ecdsa-sha2-[A-Za-z0-9-]+))
                                 \s+[A-Za-z0-9+/=]{40,}
                                 (?:\s+\S.*)?\z}x;
    return $v;
}

# Compute the SHA256 fingerprint + key_type of an OpenSSH-format public key by
# shelling out to ssh-keygen -lf. Returns (key_id, key_type) — "SHA256:...",
# "ed25519"/"rsa"/etc — or (undef, undef) on failure. Used when persisting an
# unverified user's pubkey to chat_authorized_keys on approval; the resulting
# key_id is what the future AUTH dance will present as its principal.
sub _pubkey_fingerprint {
    my ($pubkey) = @_;
    return (undef, undef) unless defined $pubkey && length $pubkey;
    require File::Temp;
    my $tmp = File::Temp->new(TEMPLATE => 'netmgr-pk-XXXXXX',
                              TMPDIR => 1, SUFFIX => '.pub', UNLINK => 1);
    binmode $tmp;
    print $tmp $pubkey;
    $tmp->flush;
    # `ssh-keygen -l -E sha256 -f <file>` ⇒ "256 SHA256:... user@host (ED25519)"
    my $out = `ssh-keygen -l -E sha256 -f '@{[ $tmp->filename ]}' 2>/dev/null`;
    return (undef, undef) unless defined $out && $out =~ /SHA256:/;
    chomp $out;
    my ($fp)  = $out =~ /(SHA256:\S+)/;
    my ($typ) = $out =~ /\(([A-Za-z0-9_-]+)\)\s*\z/;
    return (undef, undef) unless defined $fp && length $fp;
    return ($fp, lc($typ // ''));
}

# Active member: principal currently present in the session (chat_presence row).
# An active member can admit (allow/approve) other principals — that's the
# see-and-request flow: not only the owner, but anyone currently in the chat
# can let a requester in.
sub _chat_is_active_member {
    my ($self, $session, $principal) = @_;
    return 0 unless defined $session && defined $principal;
    my $rows = $self->{db}->dbh->selectall_arrayref(
        "SELECT 1 FROM chat_presence WHERE session = ? AND principal = ? LIMIT 1",
        { Slice => {} }, $session, $principal);
    return scalar(@$rows) ? 1 : 0;
}

# Session names: a short safe token usable bare in WHERE clauses and URLs.
sub _chat_valid_name {
    my ($n) = @_;
    return defined $n && $n =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/;
}

# May $principal administer $session_row (edit/close/manage membership)?
# Loopback is trusted as an admin (matches net-mgr's loopback model);
# otherwise only the creator or an 'owner'-role member qualifies.
sub _chat_may_admin {
    my ($self, $cli, $session_row, $principal) = @_;
    return 1 if _peer_is_loopback($cli);
    return 0 unless defined $principal;
    return 1 if $session_row->{created_by} eq $principal;
    my $m = $self->{db}->get_chat_member($session_row->{name}, $principal);
    return $m && $m->{role} eq 'owner';
}

# Add this connection to a session's live roster + emit to subscribers.
sub _chat_presence_add {
    my ($self, $cli, $session, $principal) = @_;
    my $conn_id = fileno($cli->{sock});
    return unless defined $conn_id;
    my $r = $self->{db}->upsert_chat_presence(
        session => $session, conn_id => $conn_id, principal => $principal);
    $self->_emit_change(table => 'chat_presence', op => $r->{op}, row => $r->{now})
        if $r->{op} ne 'noop' && $r->{now};
}

sub _handle_chat_open {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    return $self->_send($cli, format_err("CHAT_OPEN: not authorized"))
        unless defined $who;
    my $name = $kv->{name};
    return $self->_send($cli, format_err("CHAT_OPEN: bad/missing name="))
        unless _chat_valid_name($name);
    my $mode = $kv->{mode} // 'open';
    return $self->_send($cli, format_err("CHAT_OPEN: bad mode '$mode'"))
        unless $mode =~ /\A(open|list|request)\z/;

    # A previously-closed session is reopened (not rejected as 'exists') by an
    # owner/admin — otherwise CHAT_CLOSE is irreversible and follow/post stay
    # blocked forever. mode/topic are updated only if explicitly supplied.
    if (my $existing = $self->{db}->get_chat_session($name)) {
        if ($existing->{status} eq 'closed') {
            return $self->_send($cli,
                format_err("CHAT_OPEN: not authorized to reopen '$name'"))
                unless $self->_chat_may_admin($cli, $existing, $who);
            # Resurrect archived messages back into the DB before reopening.
            eval { $self->_chat_restore($name) };
            $self->_log("chat resurrect $name failed: $@") if $@;
            my $rr = $self->{db}->reopen_chat_session($name,
                (defined $kv->{mode}  ? (access_mode => $mode)        : ()),
                (defined $kv->{topic} ? (topic       => $kv->{topic}) : ()),
                (exists  $kv->{vlan}  ? (ipv6_vlan   => $kv->{vlan})  : ()));
            $self->_emit_change(table => 'chat_sessions', op => 'update',
                                row => $rr->{now}) if $rr->{now};
            $self->_log("chat reopen $name by $who");
            return $self->_send($cli, format_ok(name => $name,
                mode => ($rr->{now}{access_mode} // $mode),
                status => 'open', reopened => 1));
        }
        return $self->_send($cli, format_err("CHAT_OPEN: session '$name' exists"));
    }

    my $r = eval {
        $self->{db}->open_chat_session(
            name => $name, created_by => $who,
            access_mode => $mode, topic => $kv->{topic},
            (defined $kv->{vlan} ? (ipv6_vlan => $kv->{vlan}) : ()));
    };
    return $self->_send($cli, format_err("CHAT_OPEN: $@")) if $@;
    return $self->_send($cli, format_err("CHAT_OPEN: session '$name' exists"))
        if $r->{op} eq 'exists';

    # Creator becomes owner-member, then stream both new rows.
    my $m = $self->{db}->set_chat_member(
        session => $name, principal => $who, role => 'owner',
        state => 'member', added_by => $who);
    $self->_emit_change(table => 'chat_sessions', op => 'insert', row => $r->{now});
    $self->_emit_change(table => 'chat_members',  op => 'insert', row => $m->{now})
        if $m->{now};
    $self->_log("chat open $name by $who mode=$mode");
    $self->_send($cli, format_ok(name => $name, mode => $mode));
}

sub _handle_chat_set {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{name};
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli, format_err("CHAT_SET: no such session '".($name//'')."'"));
    return $self->_send($cli, format_err("CHAT_SET: not authorized"))
        unless $self->_chat_may_admin($cli, $s, $who);
    if (defined $kv->{mode} && $kv->{mode} !~ /\A(open|list|request)\z/) {
        return $self->_send($cli, format_err("CHAT_SET: bad mode '$kv->{mode}'"));
    }
    my $r = eval {
        $self->{db}->set_chat_session(
            name => $name,
            (defined $kv->{mode}  ? (access_mode => $kv->{mode})  : ()),
            (exists  $kv->{topic} ? (topic       => $kv->{topic}) : ()),
            (exists  $kv->{vlan}  ? (ipv6_vlan   => $kv->{vlan})  : ()));
    };
    return $self->_send($cli, format_err("CHAT_SET: $@")) if $@;
    $self->_emit_change(table => 'chat_sessions', op => 'update', row => $r->{now})
        if $r->{now};
    $self->_send($cli, format_ok(name => $name));
}

sub _handle_chat_close {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{name};
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli, format_err("CHAT_CLOSE: no such session '".($name//'')."'"));
    return $self->_send($cli, format_err("CHAT_CLOSE: not authorized"))
        unless $self->_chat_may_admin($cli, $s, $who);

    # Move the messages out of the DB into the on-disk archive (kept until
    # explicitly deleted). The chat_sessions row stays so owners can find and
    # resurrect it. If archiving fails, abort the close — don't lose messages.
    my $dir = eval { $self->_chat_archive($name, $s) };
    if ($@) {
        my $e = $@; $e =~ s/\s+\z//;
        $self->_log("chat close $name: archive FAILED: $e");
        return $self->_send($cli, format_err("CHAT_CLOSE: archive failed: $e"));
    }

    my $r = $self->{db}->close_chat_session($name);
    $self->_emit_change(table => 'chat_sessions', op => 'update', row => $r->{now})
        if $r->{now};
    $self->_log("chat close $name by ".($who//'?')." -> $dir");
    $self->_send($cli, format_ok(name => $name, status => 'closed', archive => $dir));
}

sub _chat_archive_base {
    my ($self) = @_;
    return $self->{config}{chat}{archive_dir} // '/var/lib/net-mgr/chat';
}

# Serialize a session's messages (+ metadata + members) to its archive
# directory, then delete the message rows from the DB. Returns the directory.
sub _chat_archive {
    my ($self, $name, $s) = @_;
    my $base     = $self->_chat_archive_base;
    my $messages = $self->{db}->get_chat_messages($name);
    # Guard: never overwrite a non-empty archive with an empty one (e.g. a
    # chat closed again with 0 live messages). Keep the existing archive.
    if (!@$messages && NetMgr::ChatArchive::has_archive($base, $name)) {
        $self->_log("chat close $name: 0 live messages, keeping existing archive");
        return NetMgr::ChatArchive::dir($base, $name);
    }
    my $members  = $self->{db}->dbh->selectall_arrayref(
        "SELECT * FROM chat_members WHERE session = ?", { Slice => {} }, $name);
    my $dir = NetMgr::ChatArchive::write_archive($base, $s, $members, $messages);
    $self->{db}->delete_chat_messages($name);
    return $dir;
}

# CHAT_DELETE name=N — owner-only, destructive: remove the chat's whole archive
# directory and its DB rows (members/messages/presence cascade off the session).
sub _handle_chat_delete {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{name};
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli,
            format_err("CHAT_DELETE: no such session '" . ($name // '') . "'"));
    return $self->_send($cli, format_err("CHAT_DELETE: not authorized"))
        unless $self->_chat_may_admin($cli, $s, $who);

    eval { NetMgr::ChatArchive::delete_archive($self->_chat_archive_base, $name) };
    $self->_log("chat delete $name: archive rm failed: $@") if $@;
    $self->{db}->delete_chat_session($name);
    $self->_emit_change(table => 'chat_sessions', op => 'delete', row => $s);
    $self->_log("chat delete $name by " . ($who // '?'));
    $self->_send($cli, format_ok(name => $name, deleted => 1));
}

# Resurrect: pull archived messages back into the DB (only when the session has
# none live, so a reopen can't duplicate them). Ids/ts are preserved.
sub _chat_restore {
    my ($self, $name) = @_;
    my $base = $self->_chat_archive_base;
    return unless NetMgr::ChatArchive::has_archive($base, $name);
    my ($have) = $self->{db}->dbh->selectrow_array(
        "SELECT COUNT(*) FROM chat_messages WHERE session = ?", undef, $name);
    return if $have;
    my $msgs = NetMgr::ChatArchive::read_messages($base, $name);
    # session isn't stored per-message (it's the archive dir); supply it here.
    $self->{db}->restore_chat_message(%$_, session => $name) for @$msgs;
    $self->_log("chat resurrect $name: restored " . scalar(@$msgs) . " message(s)");
}

# May $who post to / upload to / read files of session $s? Open sessions are
# public for AUTHED principals; unverified principals (self-asserted names with
# no cryptographic backing) must be explicit members regardless of access_mode,
# so an unauthed visitor can browse + request but can't speak in 'open' chats
# until a member admits them. Loopback bypasses (local human / local agent).
sub _chat_may_post {
    my ($self, $cli, $s, $who) = @_;
    return 1 if _peer_is_loopback($cli);
    return 0 unless defined $who;
    my $is_unverified = ($who =~ /^unverified:/);
    return 1 if $s->{access_mode} eq 'open' && !$is_unverified;
    my $m = $self->{db}->get_chat_member($s->{name}, $who);
    return $m && $m->{state} eq 'member';
}

sub _human_size {
    my ($n) = @_;
    return "$n B" if $n < 1024;
    my @u = ('KB', 'MB', 'GB', 'TB');
    my ($v, $i) = ($n, -1);
    do { $v /= 1024; $i++ } while ($v >= 1024 && $i < $#u);
    return sprintf("%.1f %s", $v, $u[$i]);
}

# Resolve session + authorize for a file op; returns ($session_row, $who) or
# sends an ERR and returns () on failure.
sub _chat_file_auth {
    my ($self, $cli, $verb, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{session};
    unless (defined $name && length $name) {
        $self->_send($cli, format_err("$verb: missing session=")); return;
    }
    my $s = $self->{db}->get_chat_session($name);
    unless ($s) {
        $self->_send($cli, format_err("$verb: no such session '$name'")); return;
    }
    unless ($self->_chat_may_post($cli, $s, $who)) {
        $self->_send($cli, format_err("$verb: not authorized")); return;
    }
    return ($s, $who);
}

# CHAT_PUT session=N file=F offset=O [eof=1] data=base64 — write a file chunk
# into the chat's files/ dir. On eof, post a system message announcing it.
sub _handle_chat_put {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($s, $who) = $self->_chat_file_auth($cli, 'CHAT_PUT', $kv) or return;
    my $name = $s->{name};
    return $self->_send($cli, format_err("CHAT_PUT: session '$name' is closed"))
        if $s->{status} eq 'closed';
    my $file = $kv->{file};
    return $self->_send($cli, format_err("CHAT_PUT: missing file="))
        unless defined $file && length $file;

    my $path = eval { NetMgr::ChatArchive::file_path($self->_chat_archive_base, $name, $file) };
    return $self->_send($cli, format_err("CHAT_PUT: $@")) if $@;

    my $offset = $kv->{offset} // 0;
    require MIME::Base64;
    my $data = defined $kv->{data} ? MIME::Base64::decode_base64($kv->{data}) : '';

    my $mode = ($offset == 0) ? '>' : '+<';
    open my $fh, $mode, $path
        or return $self->_send($cli, format_err("CHAT_PUT: open $path: $!"));
    binmode $fh;
    seek($fh, $offset, 0) if $offset;
    print {$fh} $data;
    truncate($fh, $offset + length($data)) if $kv->{eof};   # drop any stale tail
    close $fh;

    unless ($kv->{eof}) {
        return $self->_send($cli, format_ok(session => $name, file => $file,
            offset => $offset + length($data)));
    }

    my $size = -s $path;
    my $msg = $self->{db}->insert_chat_message(
        session => $name, sender => 'system', sender_kind => 'system',
        body => ($who // 'someone') . " uploaded $file (" . _human_size($size) . ")");
    $self->{db}->touch_chat_activity($name);
    $self->_emit_change(table => 'chat_messages', op => 'insert', row => $msg);
    $self->_log("chat put $name/$file by " . ($who // '?') . " ($size bytes)");
    $self->_send($cli, format_ok(session => $name, file => $file, size => $size));
}

# CHAT_GET session=N file=F [offset=O] — return a base64 chunk; the reply
# carries size/offset/eof so the client can loop.
sub _handle_chat_get {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($s, $who) = $self->_chat_file_auth($cli, 'CHAT_GET', $kv) or return;
    my $name = $s->{name};
    my $file = $kv->{file};
    return $self->_send($cli, format_err("CHAT_GET: missing file="))
        unless defined $file && length $file;
    my $path = eval { NetMgr::ChatArchive::file_path($self->_chat_archive_base, $name, $file) };
    return $self->_send($cli, format_err("CHAT_GET: $@")) if $@;
    return $self->_send($cli, format_err("CHAT_GET: no such file '$file'")) unless -f $path;

    my $offset = $kv->{offset} // 0;
    my $total  = -s $path;
    open my $fh, '<', $path
        or return $self->_send($cli, format_err("CHAT_GET: open $path: $!"));
    binmode $fh;
    seek($fh, $offset, 0);
    my $got = read($fh, my $buf, 48 * 1024);
    close $fh;
    $buf = '' unless defined $got;
    my $eof = ($offset + length($buf) >= $total) ? 1 : 0;
    require MIME::Base64;
    $self->_send($cli, format_ok(session => $name, file => $file, size => $total,
        offset => $offset, eof => $eof,
        data => MIME::Base64::encode_base64($buf, '')));
}

# CHAT_LS session=N — list uploaded files (base64 JSON: [{name,size,mtime},…]).
sub _handle_chat_ls {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($s) = $self->_chat_file_auth($cli, 'CHAT_LS', $kv) or return;
    my $name = $s->{name};
    my $files = NetMgr::ChatArchive::list_files($self->_chat_archive_base, $name);
    require MIME::Base64;
    require JSON::PP;
    my $json = JSON::PP->new->canonical->encode($files);
    $self->_send($cli, format_ok(session => $name, count => scalar(@$files),
        files => MIME::Base64::encode_base64($json, '')));
}

# CHAT_RM session=N file=F — delete one uploaded file (posting ACL, like
# upload). Posts a system message announcing the removal.
sub _handle_chat_rm {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($s, $who) = $self->_chat_file_auth($cli, 'CHAT_RM', $kv) or return;
    my $name = $s->{name};
    my $file = $kv->{file};
    return $self->_send($cli, format_err("CHAT_RM: missing file="))
        unless defined $file && length $file;

    my $removed = eval {
        NetMgr::ChatArchive::delete_file($self->_chat_archive_base, $name, $file) };
    return $self->_send($cli, format_err("CHAT_RM: $@")) if $@;
    return $self->_send($cli, format_err("CHAT_RM: no such file '$file'"))
        unless $removed;

    my $msg = $self->{db}->insert_chat_message(
        session => $name, sender => 'system', sender_kind => 'system',
        body => ($who // 'someone') . " deleted $file");
    $self->{db}->touch_chat_activity($name);
    $self->_emit_change(table => 'chat_messages', op => 'insert', row => $msg);
    $self->_log("chat rm $name/$file by " . ($who // '?'));
    $self->_send($cli, format_ok(session => $name, file => $file, deleted => 1));
}

sub _handle_chat_join {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who, $kind) = $self->_chat_identity($cli, $kv);
    return $self->_send($cli, format_err("CHAT_JOIN: not authorized (no identity)"))
        unless defined $who;
    my $name = $kv->{session} // $kv->{name};
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli, format_err("CHAT_JOIN: no such session '".($name//'')."'"));
    return $self->_send($cli, format_err("CHAT_JOIN: session '$name' is closed"))
        if $s->{status} eq 'closed';

    my $mode      = $s->{access_mode};
    my $existing  = $self->{db}->get_chat_member($name, $who);
    my $is_member  = $existing && $existing->{state} eq 'member';
    my $is_invited = $existing && $existing->{state} eq 'invited';
    my $is_admin   = $self->_chat_may_admin($cli, $s, $who);
    # A key on the chat's persistent authorized-key list joins automatically,
    # even if its live member row is gone (e.g. roster cleared, or it was an
    # owner pre-load via CHAT_ALLOW <key_id>).
    my $key_ok = (($kind // '') eq 'agent'
                  && $self->{db}->get_chat_authorized_key($name, $who)) ? 1 : 0;

    # Unverified principals (unauthed remote with as=NAME) ALWAYS go through
    # the request flow, even on mode=open. mode=open means "any authed user may
    # join without per-session approval" — that trust premise doesn't apply to
    # a self-asserted name with no cryptographic backing.
    my $unverified = (($kind // '') eq 'unverified');
    unless ($is_member || $is_invited || $is_admin || $key_ok
            || ($mode eq 'open' && !$unverified)) {
        # Not authorized yet. Rather than a flat reject, record a join request
        # and notify owners + active members (anyone subscribed WHERE state=
        # "requested" gets the approval pop-up). Approving saves the key (see
        # _handle_chat_member_op), so the next join is automatic. Applies to
        # 'list', 'request', and an unverified user on 'open'.
        #
        # An optional pubkey kv lets the requester include their SSH public key
        # ("ssh-ed25519 AAAA... [comment]"). On approval that pubkey moves into
        # chat_authorized_keys; the user's next connect can AUTH with the
        # matching private key (chat-key fallthrough, NetMgr::Auth) and is
        # auto-admitted without a second ask. Only accepted for unverified
        # joins (an already-authed user is already known by their key).
        my $req_pubkey = ($unverified && defined $kv->{pubkey}
                                      && length $kv->{pubkey})
                         ? _normalize_pubkey($kv->{pubkey}) : undef;
        # Capture the peer address the request came in on, so the approver
        # sees WHERE it originated regardless of the (potentially self-
        # asserted) principal. Skipped for loopback — IP isn't informative.
        my $req_from;
        if ($cli->{sock} && !_peer_is_loopback($cli)) {
            $req_from = eval { $cli->{sock}->peerhost } // '';
            my $pp = eval { $cli->{sock}->peerport };
            $req_from .= ":$pp" if defined $pp && length $req_from;
            $req_from = undef unless length $req_from;
        }
        my $m = $self->{db}->set_chat_member(
            session => $name, principal => $who, state => 'requested',
            added_by => $who, request_pubkey => $req_pubkey,
            requested_from => $req_from);
        $self->_emit_change(table => 'chat_members', op => 'update', row => $m->{now})
            if $m->{now};
        $self->_log("chat join-request $name by $who"
                  . ($req_from   ? " from $req_from"                  : '')
                  . ($req_pubkey ? " [+pubkey for durable auth]"      : ''));
        return $self->_send($cli, format_ok(session => $name, state => 'requested'));
    }

    # Allowed: ensure a member row (idempotent) and add live presence.
    if (!$is_member) {
        my $m = $self->{db}->set_chat_member(
            session => $name, principal => $who, state => 'member', added_by => $who);
        $self->_emit_change(table => 'chat_members', op => 'update', row => $m->{now})
            if $m->{now};
    }
    $self->_chat_presence_add($cli, $name, $who);
    $self->_log("chat join $name by $who");
    $self->_send($cli, format_ok(session => $name, state => 'member'));
}

sub _handle_chat_leave {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my $name = $kv->{session} // $kv->{name};
    return $self->_send($cli, format_err("CHAT_LEAVE: missing session="))
        unless defined $name;
    my $conn_id = fileno($cli->{sock});
    my $row = defined $conn_id
        ? $self->{db}->delete_chat_presence($name, $conn_id) : undef;
    $self->_emit_change(table => 'chat_presence', op => 'delete', row => $row) if $row;
    $self->_send($cli, format_ok(session => $name));
}

# CHAT_ALLOW / DENY / APPROVE / REJECT — owner edits to the membership
# list. allow/approve → state 'member'; deny/reject → state 'denied'.
# Change a member's role (promote to owner, demote back to member). Owner-
# only: only existing owners of the session can transition roles. The
# target must already be a state='member' row; we don't promote pending
# requests (they should be approved first, THEN promoted). Refuses to
# demote the last owner — session would be un-manageable.
sub _handle_chat_role_op {
    my ($self, $cli, $cmd, $op) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{session} // $kv->{name};
    my $principal = $kv->{principal};
    my $verb = "CHAT_" . uc $op;
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli, format_err(
            "$verb: no such session '".($name//'')."'"));
    return $self->_send($cli, format_err("$verb: only owners may $op"))
        unless $self->_chat_may_admin($cli, $s, $who);
    return $self->_send($cli, format_err("$verb: missing principal="))
        unless defined $principal && length $principal;
    my $existing = $self->{db}->get_chat_member($name, $principal);
    return $self->_send($cli, format_err(
        "$verb: '$principal' is not a member of '$name'"))
        unless $existing && ($existing->{state} // '') eq 'member';
    my $new_role = ($op eq 'promote') ? 'owner' : 'member';
    if (($existing->{role} // '') eq $new_role) {
        return $self->_send($cli, format_ok(session => $name,
            principal => $principal, role => $new_role, unchanged => 1));
    }
    # Demote safety: refuse to demote the last owner.
    if ($op eq 'demote') {
        my ($cnt) = $self->{db}->dbh->selectrow_array(
            "SELECT COUNT(*) FROM chat_members "
          . "WHERE session=? AND role='owner' AND state='member'",
            undef, $name);
        return $self->_send($cli, format_err(
            "$verb: refuse to demote the last owner of '$name' "
          . "(close the chat first, or promote another owner)"))
            if $cnt <= 1;
    }
    my $m = $self->{db}->set_chat_member(
        session => $name, principal => $principal,
        role => $new_role, state => 'member', added_by => $who);
    $self->_emit_change(table => 'chat_members', op => 'update', row => $m->{now})
        if $m->{now};
    $self->_log("chat $op $name/$principal by $who -> role=$new_role");
    return $self->_send($cli, format_ok(session => $name,
        principal => $principal, role => $new_role));
}

# Delete a chat_members row entirely (as opposed to CHAT_DENY which sets
# state='denied' but keeps the row). Owner-only. Refuses to delete the
# last owner. The principal can rejoin later via CHAT_JOIN; this just
# forgets the current record + its request_pubkey/requested_from.
sub _handle_chat_member_delete {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{session} // $kv->{name};
    my $principal = $kv->{principal};
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli, format_err(
            "CHAT_MEMBER_DELETE: no such session '".($name//'')."'"));
    return $self->_send($cli, format_err(
        "CHAT_MEMBER_DELETE: only owners may delete members"))
        unless $self->_chat_may_admin($cli, $s, $who);
    return $self->_send($cli, format_err("CHAT_MEMBER_DELETE: missing principal="))
        unless defined $principal && length $principal;
    my $existing = $self->{db}->get_chat_member($name, $principal);
    return $self->_send($cli, format_err(
        "CHAT_MEMBER_DELETE: '$principal' is not a member of '$name'"))
        unless $existing;
    # Safety: don't delete the last owner (would leave the session
    # un-manageable). Applies whether the caller IS that owner or another
    # owner — close the chat first if you're winding it down.
    if (($existing->{role} // '') eq 'owner'
        && ($existing->{state} // '') eq 'member') {
        my ($cnt) = $self->{db}->dbh->selectrow_array(
            "SELECT COUNT(*) FROM chat_members "
          . "WHERE session=? AND role='owner' AND state='member'",
            undef, $name);
        return $self->_send($cli, format_err(
            "CHAT_MEMBER_DELETE: refuse to delete the last owner of "
          . "'$name' (close the chat first)"))
            if $cnt <= 1;
    }
    # Wipe every trace of the principal for this session — not just the
    # chat_members row. Otherwise a "deleted" user can rejoin instantly
    # via the durable chat-key path, or lingers in the presence roster
    # until their existing socket closes. Order matters: presence first
    # (transient), then authorized_keys (durable), then the member row.
    my $prior_key = $self->{db}->get_chat_authorized_key($name, $principal);
    my $n_pres = eval {
        $self->{db}->dbh->do(
            "DELETE FROM chat_presence WHERE session = ? AND principal = ?",
            undef, $name, $principal);
    } // 0;
    $self->{db}->remove_chat_authorized_key($name, $principal);
    $self->{db}->delete_chat_member($name, $principal);
    # Emit deletes so subscribers (GUI Members dialog, other clients)
    # see the row disappear from every relevant table.
    if ($prior_key) {
        $self->_emit_change(table => 'chat_authorized_keys', op => 'delete',
            row => $prior_key);
    }
    if ($n_pres && $n_pres > 0) {
        $self->_emit_change(table => 'chat_presence', op => 'delete',
            row => { session => $name, principal => $principal });
    }
    $self->_emit_change(table => 'chat_members', op => 'delete',
        row => { session => $name, principal => $principal });
    $self->_log("chat member-delete $name/$principal by $who"
              . " [-member" . ($prior_key ? " -key" : "")
              . ($n_pres ? " -presence" : "") . "]");
    return $self->_send($cli, format_ok(session => $name,
        principal => $principal, deleted => 1,
        cleared_key      => $prior_key ? 1 : 0,
        cleared_presence => ($n_pres ? 1 : 0)));
}

sub _handle_chat_member_op {
    my ($self, $cli, $cmd, $op) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{session} // $kv->{name};
    my $principal = $kv->{principal};
    my $verb = "CHAT_" . uc $op;
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli, format_err("$verb: no such session '".($name//'')."'"));
    # Admin can always; an ACTIVE MEMBER (currently present in the session) may
    # also admit/deny — that's the see-and-request feature: anyone in the chat
    # can let an unverified user in, not just the owner. Unverified principals
    # themselves cannot approve others (would be a self-elevation loop).
    my $is_admin_op = $self->_chat_may_admin($cli, $s, $who);
    my $is_active   = defined $who
                   && ($who !~ /^unverified:/)
                   && $self->_chat_is_active_member($name, $who);
    return $self->_send($cli, format_err("$verb: not authorized"))
        unless $is_admin_op || $is_active;
    return $self->_send($cli, format_err("$verb: missing principal="))
        unless defined $principal && length $principal;
    my $state = ($op eq 'allow' || $op eq 'approve') ? 'member' : 'denied';
    my $m = $self->{db}->set_chat_member(
        session => $name, principal => $principal, state => $state, added_by => $who);
    $self->_emit_change(table => 'chat_members', op => 'update', row => $m->{now})
        if $m->{now};

    # Persist (or revoke) the SSH key on the chat's durable authorized-key list
    # when the principal is a key fingerprint. Humans on loopback ('as' names)
    # have no key, so they're tracked by membership only.
    my ($ktype, $label) = $self->{db}->host_key_identity($principal);
    if ($ktype ne '' || $principal =~ /^SHA256:/) {
        if ($state eq 'member') {
            my $k = $self->{db}->add_chat_authorized_key(
                session => $name, key_id => $principal,
                key_type => $ktype, label => $label, added_by => $who);
            $self->_emit_change(table => 'chat_authorized_keys', op => 'update', row => $k)
                if $k;
        } else {
            my $had = $self->{db}->get_chat_authorized_key($name, $principal);
            $self->{db}->remove_chat_authorized_key($name, $principal);
            $self->_emit_change(table => 'chat_authorized_keys', op => 'delete', row => $had)
                if $had;
        }
    }

    # Durable chat-key auth: an UNVERIFIED requester who included their SSH
    # pubkey at request time gets that key persisted to chat_authorized_keys on
    # approval. The fingerprint becomes the durable key_id; the future AUTH
    # chat-key fallthrough (NetMgr::Auth) will recognise the key and auto-admit.
    # Reject/deny clears the pending pubkey so it isn't preserved across a
    # rejected request.
    if ($principal =~ /^unverified:/) {
        my $row = $self->{db}->get_chat_member($name, $principal);
        my $pk  = $row ? $row->{request_pubkey} : undef;
        if ($state eq 'member' && defined $pk && length $pk) {
            my ($fp, $ktyp2) = _pubkey_fingerprint($pk);
            if (defined $fp) {
                # Strip "unverified:" for the label so it reads cleanly in the
                # owner's key list ("Alice" rather than "unverified:Alice").
                (my $lbl = $principal) =~ s/^unverified://;
                my $k = $self->{db}->add_chat_authorized_key(
                    session => $name, key_id => $fp,
                    key_type => $ktyp2, label => $lbl,
                    added_by => $who, pubkey => $pk);
                $self->_emit_change(table => 'chat_authorized_keys',
                                    op => 'update', row => $k) if $k;
                $self->_log("chat $op $name: bound pubkey $fp to '$lbl'");
            } else {
                $self->_log("chat $op $name: pubkey on '$principal' "
                          . "didn't parse — skipped durable-key persist");
            }
        }
        # Clear the pending pubkey regardless of outcome (it's done its job, or
        # the request was denied and shouldn't linger).
        $self->{db}->clear_chat_member_request_pubkey($name, $principal);
    }
    $self->_log("chat $op $name principal=$principal by ".($who//'?'));
    $self->_send($cli, format_ok(session => $name, principal => $principal, state => $state));
}

# CHAT_KEYS session=N — list a chat's authorized SSH keys (owner only). Returns
# OK count=N keys=<base64 JSON [{key_id,key_type,label,added_by,added_at},…]>.
sub _handle_chat_keys {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my ($who) = $self->_chat_identity($cli, $kv);
    my $name = $kv->{session} // $kv->{name};
    my $s = $self->{db}->get_chat_session($name)
        or return $self->_send($cli, format_err("CHAT_KEYS: no such session '".($name//'')."'"));
    return $self->_send($cli, format_err("CHAT_KEYS: not authorized"))
        unless $self->_chat_may_admin($cli, $s, $who);
    my $keys = $self->{db}->list_chat_authorized_keys($name);
    require MIME::Base64;
    require JSON::PP;
    my $json = JSON::PP->new->canonical->encode($keys);
    $self->_send($cli, format_ok(session => $name, count => scalar(@$keys),
        keys => MIME::Base64::encode_base64($json, '')));
}

# OBSERVE kind=chat_msg session=N body="..." [in_reply_to=ID] [as=NAME]
# Posts one message. Identity is server-stamped from the verified key
# (or loopback `as`); a closed session or a non-member (on list/request
# sessions) is rejected. Returns no events — it does its own emit.
sub _obs_chat_msg {
    my ($self, $cli, $kv) = @_;
    my ($who, $kind) = $self->_chat_identity($cli, $kv);
    die "not authorized to post\n" unless defined $who;
    my $name = $kv->{session} // $kv->{name};
    my $body = $kv->{body};
    die "chat_msg: missing session=\n" unless defined $name && length $name;
    die "chat_msg: missing body=\n"    unless defined $body && length $body;
    my $s = $self->{db}->get_chat_session($name)
        or die "chat_msg: no such session '$name'\n";
    die "chat_msg: session '$name' is closed\n" if $s->{status} eq 'closed';

    # Mode=open is public for AUTHED principals; unverified principals must be
    # explicit members regardless (see _chat_may_post — same rule).
    my $is_unverified = ($who =~ /^unverified:/);
    if (($s->{access_mode} ne 'open' || $is_unverified)
        && !_peer_is_loopback($cli)) {
        my $m = $self->{db}->get_chat_member($name, $who);
        die "chat_msg: not a member of '$name'\n"
            unless $m && $m->{state} eq 'member';
    }

    my $row = $self->{db}->insert_chat_message(
        session => $name, sender => $who, sender_kind => $kind,
        body => $body, in_reply_to => $kv->{in_reply_to});
    $self->{db}->touch_chat_activity($name);
    $self->_emit_change(table => 'chat_messages', op => 'insert', row => $row);
    # Stream the bumped last_activity so session lists re-sort live.
    my $fresh = $self->{db}->get_chat_session($name);
    $self->_emit_change(table => 'chat_sessions', op => 'update', row => $fresh)
        if $fresh;
    return ();   # not a network event; no events-table row
}

# ---- DB-native DHCP plan: reservations + ranges ----------------------
#
# Writes require an authorized identity (a verified key or a loopback
# peer) — same trust model as the chat admin ops. The upserts go through
# _upsert so the change streams to the net-reserve GUI and the cluster
# relay carries it to peers. Deletes snapshot-then-emit like the other
# *_delete observers.

# Mirror INET_ATON for the /24 a reservation falls in, when the caller
# didn't pass subnet_cidr explicitly.
sub _dhcp_subnet_of {
    my ($ip) = @_;
    return undef unless defined $ip && $ip =~ /\A(\d+\.\d+\.\d+)\.\d+\z/;
    return "$1.0/24";
}

# OBSERVE kind=dhcp_reservation ip=.. [mac=..] [name=..] [subnet_cidr=..]
#   [grp=..] [notes=..] [as=NAME]
#
# Merge semantics: this verb is both create and edit — ip is the row key.
#   * If no row exists at ip, mac is required (create path).
#   * If a row exists, mac is optional (keeps current) — supply it only to
#     rebind the reservation to a different device.
#   * Any of name/grp/notes/subnet_cidr that is OMITTED from the OBSERVE
#     preserves the existing value on the row. To CLEAR a field, send it
#     explicitly as an empty string. This lets `net-reserve reserve IP
#     --name NEW` rename without clobbering grp/notes to NULL, which the
#     old "always pass VALUES(..)" behaviour did.
sub _obs_dhcp_reservation {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "dhcp_reservation: not authorized\n" unless defined $who;
    my $ip  = $kv->{ip};
    die "dhcp_reservation: ip required\n"  unless defined $ip  && length $ip;
    die "dhcp_reservation: bad ip '$ip'\n"
        unless $ip =~ /\A\d+\.\d+\.\d+\.\d+\z/;
    # Reservation names are HOST LABELS, not FQDNs: net-gen-dnsmasq appends the
    # fleet domain itself when it writes the hosts section, so a stored
    # "wc13.grfx.com" is emitted as "wc13.grfx.com  wc13.grfx.com.grfx.com" and
    # the host stops answering to its own short name. The GUI strips the domain
    # when it PRE-FILLS the field, but not on save, and any other client could
    # send one too - so enforce it here, where every write lands.
    #
    # The domain is read from [dhcp] FIRST because that is where the generator
    # reads it (net-gen-dnsmasq: $dhcp_cfg{domain}); [dns] and [cluster] are
    # checked as fallbacks. Reading only [dns] made this a silent no-op on the
    # master, which is exactly where it has to work.
    if (defined $kv->{name} && length $kv->{name}) {
        my $c = $self->{config} || {};
        my $dom;
        for my $sect (qw(dhcp dns cluster)) {
            next unless ref $c->{$sect} eq 'HASH';
            my $d = $c->{$sect}{domain};
            next unless defined $d;
            $d =~ s/^\s+|\s+$//g;
            next unless length $d;
            $dom = $d;
            last;
        }
        # Fall back to the SAME literal net-gen-dnsmasq falls back to
        # (bin/net-gen-dnsmasq: $domain_opt // $dhcp_cfg{domain} // 'grfx.com').
        # This fleet has no [dhcp] section at all, so the domain actually
        # appended to every hosts line comes from that hardcoded default - a
        # config-only lookup here finds nothing to strip and fails open, which
        # is precisely how the first two attempts at this silently did nothing.
        # If the generator's default ever changes, this must change with it.
        $dom = 'grfx.com' unless defined $dom && length $dom;
        $kv->{name} =~ s/\.\Q$dom\E\.?\z//i;
    }
    # Single fetch: reused for the duplicate-MAC guard AND the merge below,
    # so we don't hit the DB twice on the edit path.
    my $existing = $self->{db}->get_dhcp_reservation($ip);
    my $mac      = $kv->{mac};
    # mac is only required when creating a fresh row. On an edit, omitting
    # mac keeps whatever the row already has.
    if (defined $mac && length $mac) {
        die "dhcp_reservation: bad mac '$mac'\n"
            unless $mac =~ /\A[0-9a-fA-F:]{17}\z/;
    } else {
        die "dhcp_reservation: mac required\n" unless $existing;
        $mac = $existing->{mac};
    }
    # One reservation per MAC: refuse a NEW reservation for a device already
    # reserved at another address (it should be moved/released, not duplicated).
    # Updating the reservation already at this IP is fine, as is an explicit
    # force=1 (multi-homed edge cases).
    unless ($existing || $kv->{force}) {
        my $other = $self->{db}->dhcp_reservation_for_mac($mac);
        die "dhcp_reservation: $mac is already reserved at $other->{ip}"
          . (defined $other->{name} && length $other->{name} ? " ($other->{name})" : '')
          . " - move or release it first (or force=1)\n"
            if $other;
    }
    # Merge helper: caller sent it → use their value (empty string clears);
    # otherwise inherit the existing row's value; else undef (create fresh).
    my $merge = sub {
        my ($k) = @_;
        return $kv->{$k} if exists $kv->{$k};
        return $existing ? $existing->{$k} : undef;
    };
    my $name = $merge->('name');
    # Auto-name from the MAC's correlated machine ONLY when creating a fresh
    # row with no name supplied — so reservations don't sit nameless in
    # dnsmasq/DNS. NEVER re-derive over an existing name: doing so on an
    # edit would silently replace an operator-set label with whatever
    # name_for_mac returns (often an mDNS "DESKTOP-*" string — the exact
    # thing the operator is trying to escape when they rename).
    if (!$existing && (!defined $name || $name eq '')) {
        $name = $self->{db}->name_for_mac($mac);
    }
    $self->_upsert('dhcp_reservations', 'upsert_dhcp_reservation',
        ip          => $ip,
        mac         => $mac,
        name        => $name,
        subnet_cidr => ($merge->('subnet_cidr') // _dhcp_subnet_of($ip)),
        grp         => $merge->('grp'),
        notes       => $merge->('notes'),
        updated_by  => $who,
    );
    $self->_log("dhcp reservation $ip -> $mac by $who");
    # A reservation with a name is authoritative name evidence for this MAC:
    # the operator has typed the label and the daemon has just written it into
    # dnsmasq. Mirror it into machines + hostnames so net-lookup / net-name /
    # net-diag <name> resolve without a separate registration step. Pattern
    # copied from _apply_self_inventory (above): upsert the machine directly
    # (keyed by primary_name), then $self->_upsert the hostname so subscribers
    # see the row via replication.
    $self->_register_reservation_machine($mac, $name, "reserved by $who")
        if defined $name && length $name;
    $self->_broadcast_regen_dnsmasq;
    return ();
}

# Bind $name to a machine row + hostname row, driven by a dhcp_reservation
# OBSERVE (or the startup backfill). Idempotent — safe to re-run.
#
# MAC-first resolution: a reservation names an EXISTING physical device
# (identified by MAC), not a fresh one. Consulting primary_name alone
# would silently create a duplicate machine row every time an operator
# renames a reserved host, leaving the mac-bound machine stuck under
# its old auto-discovered name (e.g. p620a orphaned while
# DESKTOP-3SRS8MD kept the interface). We now:
#
#   1. Look up the machine bound to this MAC via the interfaces table.
#   2. Look up any machine already carrying primary_name = $name.
#   3. If both exist and disagree, MERGE the name-side row into the
#      mac-side row (hostnames + interfaces reparented, orphan deleted),
#      then rename to $name.
#   4. If only the interface exists, rename that machine to $name.
#   5. If only a same-name machine exists, reuse it.
#   6. Otherwise create a fresh machine.
#
# $note lands in machines.notes on first insert only (upsert_machine
# won't overwrite an existing notes column when we omit the arg on a
# repeat). Returns the machine id used, or undef if none could be
# established.
sub _register_reservation_machine {
    my ($self, $mac, $name, $note) = @_;
    my $db = $self->{db} or return undef;

    # Step 1: find machine via interface for this MAC — that's the
    # machine already correlated with real-world traffic.
    my $iface_mid;
    if (defined $mac && length $mac) {
        ($iface_mid) = $db->dbh->selectrow_array(
            "SELECT machine_id FROM interfaces
              WHERE mac = ? AND machine_id IS NOT NULL",
            undef, $mac);
    }

    # Step 2: also look up any pre-existing machine with primary_name = $name
    # (from a prior reservation attempt on a different MAC, or an
    # earlier backfill run against the old code).
    my ($name_mid) = $db->dbh->selectrow_array(
        "SELECT id FROM machines WHERE primary_name = ?", undef, $name);

    my $mid;
    if ($iface_mid && $name_mid && $iface_mid != $name_mid) {
        # BOTH exist and disagree. Prefer the mac-linked one, MERGE
        # $name_mid into it: rename $iface_mid to $name, move
        # hostnames from $name_mid to $iface_mid, delete $name_mid.
        $mid = $iface_mid;
        $self->_merge_machines($name_mid, $iface_mid, $name);
    }
    elsif ($iface_mid) {
        # Interface's machine gets renamed to reservation name.
        $mid = $iface_mid;
        $db->upsert_machine(id => $mid, primary_name => $name, online => 1);
    }
    elsif ($name_mid) {
        # No interface but a same-name machine exists — reuse it.
        $mid = $name_mid;
    }
    else {
        # No prior evidence — create fresh.
        my $r = $db->upsert_machine(
            primary_name => $name,
            online       => 1,
            (defined $note && length $note ? (notes => $note) : ()),
        );
        $mid = $r->{now}{id} if $r && $r->{now};
    }
    return undef unless $mid;

    # Route through _upsert so subscribers (followers' net-mgr-relay) actually
    # receive the hostname row via the replication stream — same reasoning as
    # the comment in _apply_self_inventory. source='reservation' distinguishes
    # this attestation from 'self', 'dhcp', 'dhcp.master', 'ap', 'ssh-hostkey'.
    $self->_upsert('hostnames', 'upsert_hostname',
        machine_id => $mid, name => $name, source => 'reservation');

    # Retire the names this reservation USED to have.
    #
    # Renaming a reservation bound the new name and left every previous one in
    # place, so a device accumulated every name it had ever been given and all
    # of them stayed live in DNS. A Tapo strip ended up answering to P316M,
    # pwrctrl12, pwrctrl13 and pwrstrip9 at once, and `net-lookup pwrctrl13`
    # still resolved for a reservation that no longer existed — which reads as
    # "the rename didn't stick".
    #
    # Only reservation-sourced rows are touched. 'dhcp', 'self', 'ap' and
    # 'ssh-hostkey' names are OBSERVATIONS of what the device calls itself and
    # are not ours to retract; these two sources are assertions made by this
    # code and by net-reserve's push, so they are exactly what a rename should
    # supersede. Nothing here can remove a name the device is still announcing.
    #
    # delete_hostname returns the rows it removed so the delete reaches
    # subscribers and follower relays — same reasoning as _merge_machines.
    if (defined $mac && length $mac) {
        my $stale = $db->dbh->selectall_arrayref(
            "SELECT DISTINCT name FROM hostnames
              WHERE machine_id = ? AND name <> ?
                AND source IN ('reservation', 'dhcp_reservation')",
            { Slice => {} }, $mid, $name);
        for my $row (@{ $stale || [] }) {
            for my $deleted ($db->delete_hostname($mid, $row->{name})) {
                $self->_emit_change(table => 'hostnames', op => 'delete',
                                    row => $deleted);
            }
            $self->_log("reservation rename: retired name '$row->{name}'"
                      . " (superseded by '$name') on machine $mid");
        }
    }
    return $mid;
}

# Fold one machine row into another. Reparents hostnames + interfaces
# (both keyed on machine_id) from $from_id onto $to_id, drops the now-
# orphan machine row, and renames the survivor to $new_name. Used by
# _register_reservation_machine when the mac-bound machine and a
# same-primary_name machine turn out to be duplicates of the same
# physical host.
sub _merge_machines {
    my ($self, $from_id, $to_id, $new_name) = @_;
    my $db  = $self->{db};
    my $dbh = $db->dbh;

    # Every mutation must reach subscribers (net-watch, follower relays)
    # via the existing _upsert / _emit_change pipeline. Raw dbh->do calls
    # are invisible to that pipeline, so followers would silently keep the
    # from-machine's hostnames/interfaces (and the machines row itself).
    # Route through the same helpers used elsewhere for cross-machine
    # rebinds (see _associate_machine's rebind arm and _obs_isp_link_delete).

    # (1) Reparent hostnames. upsert_hostname is keyed on
    # (machine_id, name, source), so a machine_id change is inherently
    # delete+insert. Snapshot distinct names on $from_id, drop each via
    # delete_hostname (which returns every row it deleted so the caller
    # can emit), then re-upsert each row on $to_id with its original
    # source. If the survivor already carries an identical (name,source)
    # row, upsert_hostname reports 'noop' and _upsert skips emit — which
    # is fine, followers already have that row.
    my $names = $dbh->selectall_arrayref(
        "SELECT DISTINCT name FROM hostnames WHERE machine_id = ?",
        { Slice => {} }, $from_id) || [];
    for my $nr (@$names) {
        my $name = $nr->{name};
        for my $deleted ($db->delete_hostname($from_id, $name)) {
            $self->_emit_change(table => 'hostnames', op => 'delete',
                                row => $deleted);
            $self->_upsert('hostnames', 'upsert_hostname',
                machine_id => $to_id,
                name       => $deleted->{name},
                source     => $deleted->{source});
        }
    }

    # (2) Reparent interfaces. upsert_interface accepts a machine_id
    # change on an existing (mac) row and returns op=update, which
    # _upsert forwards as an emit. Idempotent: if a follower has already
    # seen the rebind, the second application is a noop and no event
    # fires.
    my $ifaces = $dbh->selectall_arrayref(
        "SELECT mac FROM interfaces WHERE machine_id = ?",
        { Slice => {} }, $from_id) || [];
    for my $ir (@$ifaces) {
        $self->_upsert('interfaces', 'upsert_interface',
            mac => $ir->{mac}, machine_id => $to_id);
    }

    # (3) Delete the now-orphan machines row. There is no delete_machine
    # DB helper, so snapshot-then-delete-then-emit by hand, matching the
    # dhcp_reservation_delete / isp_link_delete pattern. Hostnames on
    # $from_id have already been reparented above, so the FK's
    # ON DELETE CASCADE has nothing left to sweep. If $from_id is
    # somehow already gone (e.g. a partially-replayed merge on restart),
    # the SELECT returns undef and we skip the emit — DELETE of a
    # missing row is a benign no-op.
    my $was = $dbh->selectrow_hashref(
        "SELECT * FROM machines WHERE id = ?", undef, $from_id);
    $dbh->do("DELETE FROM machines WHERE id = ?", undef, $from_id);
    $self->_emit_change(table => 'machines', op => 'delete', row => $was)
        if $was;

    # (4) Rename the survivor. Route through _upsert so the primary_name
    # change replicates. Bare $db->upsert_machine(...) mutates the row
    # without emitting.
    $self->_upsert('machines', 'upsert_machine',
        id => $to_id, primary_name => $new_name, online => 1);

    $self->_log("machines: merged id=$from_id into id=$to_id, renamed to '$new_name'");
}

# One-shot startup backfill: for every dhcp_reservations row with a
# non-empty name, ensure there's a machines row keyed by primary_name and
# a hostnames row (source='reservation') pointing at it. Retroactively
# fixes hosts whose reservation was created before the OBSERVE handler
# started propagating identity — e.g. p620a on nas3 — without needing the
# operator to re-issue `net-reserve reserve`. Guarded by the config knob
# [manager] backfill_reservation_machines (default: true) so operators
# can opt out. Called once from start_listener.
sub _backfill_reservation_machines {
    my ($self) = @_;
    my $db = $self->{db} or return;
    # Off with 0, off, no or false (any case); unset or anything else leaves
    # it on. A plain truth test took the documented "=false" for true.
    my $v = $self->{config}{manager}{backfill_reservation_machines};
    return if defined $v && $v =~ /\A\s*(?:0|off|no|false)\s*\z/i;
    my $rows = eval {
        $db->dbh->selectall_arrayref(
            "SELECT ip, mac, name FROM dhcp_reservations
              WHERE name IS NOT NULL AND name <> ''",
            { Slice => {} });
    };
    if ($@) {
        $self->_log("[backfill] reservation scan failed: $@");
        return;
    }
    my $registered = 0;
    for my $r (@{ $rows || [] }) {
        my ($name, $mac, $ip) = ($r->{name}, $r->{mac}, $r->{ip});
        next unless defined $name && length $name;
        next unless defined $mac  && length $mac;
        # Let every named reservation flow through the mac-first merge
        # helper. _register_reservation_machine is idempotent: it no-ops
        # when nothing needs to change, merges when the mac and name
        # point at different machines, renames when the interface's
        # machine is still unnamed, and creates only when neither side
        # exists. Short-circuiting on primary_name would prevent those
        # convergent updates from ever running on subsequent backfills.
        my $new_mid = eval {
            $self->_register_reservation_machine(
                $mac, $name, 'created by dhcp_reservations backfill');
        };
        if ($@) {
            $self->_log("[backfill] $name ($mac at $ip) failed: $@");
            next;
        }
        next unless $new_mid;
        $registered++;
        $self->_log("[backfill] registered $name (mac $mac) from dhcp_reservations");
    }
    $self->_log("[backfill] dhcp_reservations: $registered new machine(s) registered")
        if $registered;
}

# OBSERVE kind=dhcp_reservation_delete ip=..
sub _obs_dhcp_reservation_delete {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "dhcp_reservation_delete: not authorized\n" unless defined $who;
    my $ip = $kv->{ip};
    die "dhcp_reservation_delete: ip required\n" unless defined $ip && length $ip;
    my $row = $self->{db}->delete_dhcp_reservation($ip);
    $self->_emit_change(table => 'dhcp_reservations', op => 'delete', row => $row)
        if $row;
    $self->_log("dhcp reservation delete $ip by $who") if $row;
    $self->_broadcast_regen_dnsmasq if $row;
    return ();
}

# OBSERVE kind=dhcp_reservation_move ip=OLD new_ip=NEW — reallocate an
# existing reservation to a different address, atomically, keeping its
# mac/name/group. Emits a delete of the old row + insert of the new.
sub _obs_dhcp_reservation_move {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "dhcp_reservation_move: not authorized\n" unless defined $who;
    my $old = $kv->{ip} // $kv->{old_ip};
    my $new = $kv->{new_ip};
    die "dhcp_reservation_move: ip (old) required\n" unless defined $old && length $old;
    die "dhcp_reservation_move: new_ip required\n"   unless defined $new && length $new;
    die "dhcp_reservation_move: bad new_ip '$new'\n"
        unless $new =~ /\A\d+\.\d+\.\d+\.\d+\z/;
    my $res = $self->{db}->move_dhcp_reservation($old, $new,
        subnet_cidr => _dhcp_subnet_of($new), updated_by => $who,
        ($kv->{force} ? (force => 1) : ()));
    die "dhcp_reservation_move: no reservation at '$old'\n" unless $res;
    # Name the occupant in the refusal. "already reserved" alone leaves the
    # operator to go and look up what is in the way before they can decide
    # whether replacing it is safe.
    if ($res->{error}) {
        my $at = $res->{new} || {};
        my $who_has = join ' ', grep { defined && length }
                      ($at->{name}, $at->{mac});
        die "dhcp_reservation_move: '$new' is already reserved"
          . ($who_has ? " by $who_has" : '')
          . " — pass force=1 to replace it\n";
    }
    $self->_emit_change(table => 'dhcp_reservations', op => 'delete', row => $res->{old})
        if $res->{old};
    $self->_emit_change(table => 'dhcp_reservations', op => 'insert', row => $res->{new})
        if $res->{new};
    # A replacement removed somebody else's reservation; that must be in the
    # log even though the operator confirmed it, because the owner of the
    # displaced entry did not.
    if ($res->{replaced}) {
        $self->_emit_change(table => 'dhcp_reservations', op => 'delete',
                            row => $res->{replaced});
        $self->_log(sprintf('dhcp reservation move %s -> %s REPLACED %s (%s) by %s',
            $old, $new, ($res->{replaced}{name} // '?'),
            ($res->{replaced}{mac} // '?'), $who));
    }
    $self->_log("dhcp reservation move $old -> $new by $who");
    $self->_broadcast_regen_dnsmasq;
    return ();
}

# OBSERVE kind=dhcp_range subnet_cidr=.. start_ip=.. end_ip=.. [zone=..] [notes=..]
sub _obs_dhcp_range {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "dhcp_range: not authorized\n" unless defined $who;
    my $cidr  = $kv->{subnet_cidr};
    my $start = $kv->{start_ip};
    my $end   = $kv->{end_ip};
    die "dhcp_range: subnet_cidr required\n" unless defined $cidr  && length $cidr;
    die "dhcp_range: start_ip required\n"    unless defined $start && length $start;
    die "dhcp_range: end_ip required\n"      unless defined $end   && length $end;
    # A zone names the SUBNET, but it is stored per pool row, so the table can
    # disagree with itself. Nothing downstream notices: the resolver runs
    # `SELECT DISTINCT subnet_cidr ... WHERE zone = ?`, so two rows of one subnet
    # carrying different zones quietly UNION their subnets into both zones, and a
    # name like nas3-home starts answering with a dmz address. Refuse the write —
    # a wrong zone is worse than no zone, because it fails silently.
    if (defined $kv->{zone} && length $kv->{zone}) {
        my ($clash) = $self->{db}->dbh->selectrow_array(
            "SELECT zone FROM dhcp_ranges
              WHERE subnet_cidr = ? AND start_ip <> ?
                AND zone IS NOT NULL AND zone <> '' AND LOWER(zone) <> LOWER(?)
              LIMIT 1",
            undef, $cidr, $start, $kv->{zone});
        die "dhcp_range: $cidr is already zone '$clash'; refusing to also call it"
          . " '$kv->{zone}' (one zone per subnet — clear the others first)\n"
            if defined $clash;
    }
    $self->_upsert('dhcp_ranges', 'upsert_dhcp_range',
        subnet_cidr => $cidr, start_ip => $start, end_ip => $end,
        zone => $kv->{zone}, notes => $kv->{notes});
    $self->_log("dhcp range $cidr $start-$end by $who");
    return ();
}

# OBSERVE kind=dhcp_range_delete subnet_cidr=.. start_ip=..
sub _obs_dhcp_range_delete {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "dhcp_range_delete: not authorized\n" unless defined $who;
    my ($cidr, $start) = ($kv->{subnet_cidr}, $kv->{start_ip});
    die "dhcp_range_delete: subnet_cidr + start_ip required\n"
        unless defined $cidr && defined $start;
    my $row = $self->{db}->delete_dhcp_range($cidr, $start);
    $self->_emit_change(table => 'dhcp_ranges', op => 'delete', row => $row)
        if $row;
    $self->_log("dhcp range delete $cidr $start by $who") if $row;
    return ();
}

# OBSERVE kind=sms_contact number=+1408... name=".." [kind=..] [service=..]
#                           [enabled=0|1] [notes=".."]
#
# Who net-sms notifies. Stored in the DB rather than a per-host config file so
# every node has the list — the node that needs to raise an alarm is not
# necessarily one an operator configured, and in an outage it may be the only
# one still able to reach a radio.
#
# NOTE the field name collision: the protocol's own `kind` selects the verb, so
# a contact's kind (mobile/voip/landline) travels as `ctype` to avoid shadowing
# it. Learned the hard way — `kind=voip` would have re-dispatched the OBSERVE.
sub _obs_sms_contact {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "sms_contact: not authorized
" unless defined $who;
    my $number = $kv->{number};
    die "sms_contact: number required
" unless defined $number && length $number;
    die "sms_contact: number must be E.164, e.g. +14085551234
"
        unless $number =~ /^\+[1-9]\d{7,14}$/;
    my $r = $self->_upsert('sms_contacts', 'upsert_sms_contact',
        number  => $number,
        name    => $kv->{name},
        kind    => $kv->{ctype},
        service => $kv->{service},
        notes   => $kv->{notes},
        (exists $kv->{enabled} ? (enabled => ($kv->{enabled} ? 1 : 0)) : ()));
    $self->_log("sms_contact $number ($r->{op}) by $who");
    return ();
}

# OBSERVE kind=sms_service name=numberbarn [url=..] [account=..] [svckind=web]
#                          [from_number=..] [forwards_to=..] [secret_name=..]
#                          [status=active|pending|broken] [enabled=0|1] [notes=..]
#
# A service net-sms can send THROUGH. Holds no password: this table replicates
# fleet-wide, so a credential here would copy itself to every node. secret_name
# names a root-owned 0600 file that NetMgr::Secret reads locally instead.
#
# `svckind` for the same reason a contact's kind is `ctype` — the protocol's own
# `kind` field selects the verb and cannot be reused for a payload field.
sub _obs_sms_service {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "sms_service: not authorized
" unless defined $who;
    my $name = $kv->{name};
    die "sms_service: name required
" unless defined $name && length $name;
    die "sms_service: name must be a short slug
" unless $name =~ /^[A-Za-z0-9_.-]{1,64}$/;
    # Refuse anything that looks like a credential: the field does not exist,
    # and silently dropping it would leave an operator thinking it was stored.
    for my $bad (qw(password passwd secret pass token api_key)) {
        die "sms_service: '$bad' is not stored in the DB - put it in "
          . "/etc/net-mgr/secrets/<name> and set secret_name
"
            if exists $kv->{$bad};
    }
    my $r = $self->_upsert('sms_services', 'upsert_sms_service',
        name        => $name,
        kind        => $kv->{svckind},
        direction   => $kv->{direction},
        url         => $kv->{url},
        account     => $kv->{account},
        from_number => $kv->{from_number},
        forwards_to => $kv->{forwards_to},
        secret_name => $kv->{secret_name},
        status      => $kv->{status},
        notes       => $kv->{notes},
        (exists $kv->{enabled} ? (enabled => ($kv->{enabled} ? 1 : 0)) : ()));
    $self->_log("sms_service $name ($r->{op}) by $who");
    return ();
}

# OBSERVE kind=sms_contact_delete number=+1408...
sub _obs_sms_contact_delete {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "sms_contact_delete: not authorized
" unless defined $who;
    my $number = $kv->{number};
    die "sms_contact_delete: number required
" unless defined $number && length $number;
    my $row = $self->{db}->delete_sms_contact($number);
    $self->_emit_change(table => 'sms_contacts', op => 'delete', row => $row) if $row;
    $self->_log("sms_contact delete $number by $who") if $row;
    return ();
}

# kind=regen_dnsmasq — the master (or an operator, e.g. `net-cluster regen`)
# tells this node to regenerate its own dnsmasq config from its DB replica and
# reload. Honoured only if [dnsmasq] mode isn't 'off' (i.e. this node manages a
# local dnsmasq). Forked + reaped like any trigger; a single regen at a time.
# A push from the master arrives here as OBSERVE kind=regen_dnsmasq. On a
# FOLLOWER the relay is a separate process writing replicated rows straight to
# the DB, so _emit_change never runs and the dnsmasq client's doorbell
# (SUBSCRIBE sub=1 mode=stream FROM dhcp_reservations) never rings. It would
# then sit until its own refresh timer expired - or forever, on a build with no
# such timer. Ringing it here turns the master's push into an immediate local
# re-POLL, which is what puts a reservation into the running server.
#
# The row carried is a live, unmodified reservation sent as an 'update', so any
# other consumer that actually applies rows treats it as an idempotent no-op;
# only the dnsmasq client, which reads every streamed ROW as "something
# changed" and re-POLLs for the rendered config, acts on it.
sub _ring_dnsmasq_doorbell {
    my ($self) = @_;
    my $listeners = 0;
    for my $cli (values %{ $self->{clients} }) {
        my $subs = $cli->{subs} or next;
        for my $sub (values %$subs) {
            next unless ($sub->{table} // '') eq 'dhcp_reservations';
            next unless ($sub->{mode}  // '') eq 'stream'
                     || ($sub->{mode}  // '') eq 'snapshot+stream';
            $listeners++;
        }
    }
    return 0 unless $listeners;
    my $rows = eval { $self->{db}->query_table('dhcp_reservations') } || [];
    my $row  = $rows->[0] or return 0;
    $self->_emit_change(table => 'dhcp_reservations', op => 'update', row => $row);
    $self->_log("regen_dnsmasq: rang dhcp_reservations doorbell for $listeners consumer(s)");
    return $listeners;
}

# OBSERVE kind=regen_hosts — rebuild the DHCP hosts fragment and reassemble the
# [hosts] targets on THIS node. A no-op where no [hosts] section exists, which
# is what makes it safe to fan out to every peer rather than only to DHCP
# servers: /etc/hosts matters on any machine someone types a name on, and the
# master is usually not a dnsmasq node at all.
# OBSERVE kind=push_aps — regenerate the DD-WRT APs' static_leases from the DB
# and restart their dnsmasq. The APs serve DHCP from their own NVRAM, so a
# reservation that reaches the gateways but not the APs leaves an AP handing out
# the address the operator just moved a device OFF - which is how a machine ends
# up answering on two addresses at once and the stale one outlives the change.
#
# _sync_dnsmasq already does this, but passively: only on the master, only when
# [dnsmasq] push_aps is set, and only when its polling signature notices. An
# explicit Push is a direct instruction and should not be conditional on a
# passive-mode flag, so this runs whenever asked - the operator pressing Push has
# said what they want. Still master-only, because the AP ssh credentials live
# there, and still one-at-a-time.
sub _obs_push_aps {
    my ($self, $cli, $kv) = @_;
    my ($who) = $self->_chat_identity($cli, $kv);
    die "push_aps: not authorized\n" unless defined $who;
    unless ($self->_cli_may_update($cli)) {
        die "push_aps: '$who' is not an allowed updater\n";
    }
    my $is_master = (($self->{cluster_runtime}{role} // $self->{cluster}{role} // '') eq 'master');
    unless ($is_master) {
        # Not an error: a follower forwards nothing and simply has no APs to
        # push. Saying so beats a silent no-op that looks like success.
        $self->_log("push_aps: ignored — this node is not the master");
        return ();
    }
    my $bin = $self->_producer_path('net-push-ap');
    unless ($bin && -x $bin) { $self->_log("push_aps: net-push-ap missing"); return () }
    if (grep { ($_->{name} // '') eq 'push-aps' } values %{ $self->{triggers} }) {
        return ();   # one in flight already
    }
    # Queue it FIRST, then attempt it. The queue is what makes an unreachable
    # AP survive: if this attempt fails, the row stays and the pending-tasks
    # worker keeps retrying with backoff instead of the push being lost with
    # the terminal that asked for it. On success the row is removed by
    # _task_outcome, so a working push leaves nothing behind.
    my $t = eval { $self->{db}->task_enqueue(kind => "push_aps", target => "",
                                             payload => ($cli->{ident} // "?")) };
    unless ($t) {
        $self->_log("push_aps: could not queue the task: $@");
        return ();
    }
    $self->_attempt_task($t);
    return ();
}

sub _obs_regen_hosts {
    my ($self, $cli, $kv) = @_;
    my $cfg = $self->{config}{hosts};
    return () unless ref $cfg eq 'HASH' && %$cfg;
    my $bin = $self->_producer_path('net-gen-hosts');
    unless ($bin && -x $bin) { $self->_log("regen_hosts: net-gen-hosts missing"); return () }
    if (grep { ($_->{name} // '') eq 'regen-hosts' } values %{ $self->{triggers} }) {
        return ();   # one in flight already
    }
    my $pid = fork();
    return () unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
        close $self->{listen} if $self->{listen};
        $ENV{NET_MGR_LISTEN} = $self->_self_connect_addr;
        exec $bin;
        exit 127;
    }
    $self->_log("regen_hosts: net-gen-hosts pid=$pid (told by "
              . ($cli->{ident} // '?') . ")");
    $self->{triggers}{$pid} = { cli_fd => undef, name => 'regen-hosts', started_at => time() };
    return ();
}

sub _obs_regen_dnsmasq {
    my ($self, $cli, $kv) = @_;
    # Ring first: a netmgr-fed dnsmasq pulls its whole config over the socket
    # and needs no generated file, so the doorbell must not sit behind
    # [dnsmasq] mode=off the way the file regeneration below does.
    $self->_ring_dnsmasq_doorbell();
    my $mode = $self->{config}{dnsmasq}{mode} // 'off';
    if ($mode eq 'off') { $self->_log("regen_dnsmasq: ignored ([dnsmasq] mode=off)"); return () }
    my $bin = $self->_producer_path('net-gen-dnsmasq');
    unless ($bin && -x $bin) { $self->_log("regen_dnsmasq: net-gen-dnsmasq missing"); return () }
    if (grep { ($_->{name} // '') eq 'regen-dnsmasq' } values %{ $self->{triggers} }) {
        return ();   # one in flight already
    }
    my $pid = fork();
    return () unless defined $pid;
    if ($pid == 0) {
        for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
        close $self->{listen} if $self->{listen};
        $ENV{NET_MGR_LISTEN} = $self->_self_connect_addr;
        exec $bin, '--from-db', '--reload';
        exit 127;
    }
    $self->_log("regen_dnsmasq: net-gen-dnsmasq --from-db --reload pid=$pid (told by "
              . ($cli->{ident} // '?') . ")");
    $self->{triggers}{$pid} = { cli_fd => undef, name => 'regen-dnsmasq', started_at => time() };
    return ();
}

# Event-driven dnsmasq refresh. Called from the dhcp_reservation OBSERVE
# handlers so a reservation edit propagates immediately instead of waiting
# for the receiver's 30s push-dnsmasq tick to notice the (count | MAX(updated_at))
# signature move. Two paths:
#   (a) Self: fire the existing _obs_regen_dnsmasq on this node (its own
#       mode-off short-circuit + one-in-flight guard apply — safe to call
#       unconditionally).
#   (b) Peers: fork a child that walks list_node_capabilities, filters to
#       members advertising the 'dnsmasq' capability, and sends
#       OBSERVE kind=regen_dnsmasq to each via NetMgr::Client. Fork pattern
#       mirrors _bitchat_relay_fanout / _forward_observe_to_master.
# A 2s per-master debounce coalesces batch imports (e.g. net-import-dnsmasq
# upserting 100 rows) to a single fan-out; receivers already coalesce via
# the one-in-flight guard. Failure on any single peer is logged and skipped;
# that peer's own 30s push-dnsmasq tick catches up.
sub _broadcast_regen_dnsmasq {
    my ($self) = @_;
    # Always fire locally — _obs_regen_dnsmasq handles mode-off / in-flight.
    eval { $self->_obs_regen_dnsmasq({ ident => 'self' }, {}) };
    $self->_log("regen_dnsmasq self-fire failed: $@") if $@;
    # /etc/hosts is rebuilt on the same trigger: a DHCP change is exactly when
    # the hosts fragment goes stale, and a stale line there outranks DNS for
    # every local tool (ping, ssh, curl) that goes through the system resolver.
    eval { $self->_obs_regen_hosts({ ident => 'self' }, {}) };
    $self->_log("regen_hosts self-fire failed: $@") if $@;
    # Debounce network fan-out: a bulk import shouldn't do N_peers * N_rows
    # connect/observe/bye round-trips on the main path.
    my $now = time();
    return if ($now - ($self->{regen_dnsmasq_bcast_at} // 0)) < 2;
    $self->{regen_dnsmasq_bcast_at} = $now;
    my $pid = fork();
    return unless defined $pid;
    if ($pid) {
        $self->{triggers}{$pid} = { cli_fd => undef, name => 'regen-dnsmasq-fanout', started_at => $now };
        return;
    }
    # child
    for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
    close $self->{listen} if $self->{listen};
    my $me   = $self->{cluster}{self_name} // '';
    my $rows = eval { $self->{db}->list_node_capabilities } || [];
    for my $r (@$rows) {
        my $member = $r->{member} // '';
        next unless length $member;
        next if $member eq $me;
        my %caps = map { $_ => 1 }
                   grep { length }
                   split /,/, ($r->{capabilities} // '');
        my $addr = eval { $self->{mesh}->address_for($member) }
                || "$member:7531";
        my $ok = eval {
            require NetMgr::Client;
            my $c = NetMgr::Client->new(listen => $addr, timeout => 6);
            $c->hello(consumer => "regen-dnsmasq-fanout.$$");
            eval { $c->auth };   # tolerate no-key (mirrors _forward_observe_to_master)
            # Hosts on EVERY node - a machine need not serve DHCP for someone
            # to type a name at it, and the master usually serves none. A node
            # with no [hosts] section treats this as a no-op.
            $c->observe(kind => 'regen_hosts');
            $c->observe(kind => 'regen_dnsmasq') if $caps{dnsmasq};
            $c->bye;
            1;
        };
        if (!$ok) {
            $self->_log("regen_dnsmasq fanout to $member ($addr) failed: $@")
                if $@;
        }
    }
    exit 0;
}

# kind=ap_exclude — set the per-AP host blacklist (space-separated globs of
# names NOT to push to that AP's DHCP static leases; net-push-ap reads it).
# '' clears it. Stored on aps.exclude, kept across AP rescans (upsert_ap only
# rewrites it when given). Replicates via the normal aps change stream.
sub _obs_ap_exclude {
    my ($self, $cli, $kv) = @_;
    my $mac = lc($kv->{mac} // '');
    die "ap_exclude: valid mac required\n"
        unless $mac =~ /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/;
    $self->_upsert('aps', 'upsert_ap',
        mac => $mac, exclude => (defined $kv->{exclude} ? $kv->{exclude} : ''));
    $self->_log("ap_exclude $mac = '" . ($kv->{exclude} // '') . "'");
    return ();
}

# OBSERVE kind=he_net action=up|down — bring the HE 6in4 uplink up or down on
# demand. Params come from [ipv6_vlan], overridable per-call (server=, prefix=,
# local_suffix=, name=, ext_if=, forwarding=). Gated on /etc/net-mgr/
# allowed_internet (may_internet) — it runs `ip tunnel`/`sysctl` as root. Lets an
# operator establish the IPv6 uplink on a gateway over the mesh with no ssh, with
# a narrow per-capability grant (no full scope needed).
sub _obs_he_net {
    my ($self, $cli, $kv) = @_;
    # Gated on the dedicated allowed_internet capability (or loopback/local
    # root). Full scope is not required — this is a narrow, per-capability grant.
    unless ($self->_cli_may_internet($cli)) {
        die "he_net: not authorized (add the key to /etc/net-mgr/allowed_internet)\n";
    }
    my $name = $kv->{name} // 'he_net';
    my $e = ($self->{config}{ipv6_vlan} || {})->{$name} || {};
    # Fill anything missing from mesh_tunnels (the cluster-replicated table is
    # the durable source of truth; config-file keys override; OBSERVE kv still
    # overrides everything below).
    $e = $self->_merge_tunnel_from_db($name, $e);
    my $action = $kv->{action} // 'up';
    if ($action eq 'down') {
        NetMgr::Tunnel::down(name => $name, log => sub { $self->_log($_[0]) });
        return ();
    }
    my ($addr, $err) = NetMgr::Tunnel::up(
        name         => $name,
        server       => $kv->{server}       // $e->{server},
        prefix       => $kv->{prefix}       // $e->{prefix},
        local_suffix => $kv->{local_suffix} // $e->{local_suffix} // '2',
        forwarding   => (defined $kv->{forwarding} ? $kv->{forwarding}
                                                   : (defined $e->{forwarding} ? $e->{forwarding} : 1)),
        ext_if       => (($kv->{ext_if} // $e->{ext_if}) || undef),
        log          => sub { $self->_log($_[0]) },
    );
    die "he_net: $err\n" if $err;
    $self->_log("he_net: up via OBSERVE — local6=$addr");
    return ();
}

# OBSERVE kind=he_update — push the current WAN IPv4 to HE on demand (over the
# mesh). Same auth gate as he_net (may_internet), and the same secret-store path
# — useful to force a refresh after fixing a stale registration, or as the manual
# poke when [ddns] isn't watching the WAN interface. Without name=NAME refreshes
# every configured he6in4; with name=NAME refreshes just that one.
sub _obs_he_update {
    my ($self, $cli, $kv) = @_;
    unless ($self->_cli_may_internet($cli)) {
        die "he_update: not authorized (add the key to /etc/net-mgr/allowed_internet)\n";
    }
    # Master-routed form: target=<owner_node> means "I am that owner, you have
    # the secret — please fire the curl on my behalf, with myip=<my WAN>".
    # The master looks up the row for the target in mesh_tunnels, reads its
    # local secret (named in mesh_tunnels.secret_name), and calls curl with
    # the supplied myip so HE registers the TARGET's WAN, not the master's.
    if (my $target = $kv->{target}) {
        my $kind = $kv->{tunnel_kind} // 'he6in4';
        my $row  = $self->{db}->get_mesh_tunnel($target, $kind)
            or die "he_update: no mesh_tunnels row for owner=$target kind=$kind\n";
        my %e = (
            tunnel_id     => $row->{provider_id},
            update_secret => $row->{secret_name},
            myip          => $kv->{myip},
        );
        die "he_update: row for $target has no provider_id\n"
            unless defined $e{tunnel_id} && length $e{tunnel_id};
        die "he_update: row for $target has no secret_name\n"
            unless defined $e{update_secret} && length $e{update_secret};
        $self->_he_update_endpoint($kv->{name} // 'he_net', \%e);
        return ();
    }
    if (my $name = $kv->{name}) {
        my $e = ($self->{config}{ipv6_vlan} || {})->{$name}
            or die "he_update: no [ipv6_vlan '$name']\n";
        $self->_he_update_endpoint($name, $e);
    } else {
        $self->_he_update_endpoints;
    }
    return ();
}

# OBSERVE kind=he_diag — introspect this node's he6in4 IPv6 uplink and hand the
# result back over the mesh, so an operator with NO ssh to a gateway can see WHY
# the tunnel is dark without eyes on the box. The daemon runs as root, so it
# reads the tunnel/route/forwarding state and probes HE + the v6 Internet
# directly. READ-ONLY. Gated on may_internet, like he_net/he_update. Returns kv:
# report_b64 (a base64 text report — fetch with `net-cluster … --json`) plus
# top-line flags a caller can branch on without decoding: local_v4,
# local_v4_scope (public|private|cgnat|none — private/cgnat means 6in4 is
# structurally broken), tunnel_ifaces, routed_lan (0|1 — is the routed-/64 LAN
# address the peers forward through actually up?), forwarding, he_server_ping,
# tunnel_remote_ping, ext_v6. A few 1s pings block the loop briefly — same shape
# as he_net/he_update, and it's a manual one-shot.
sub _obs_he_diag {
    my ($self, $cli, $kv) = @_;
    unless ($self->_cli_may_internet($cli)) {
        die "he_diag: not authorized (add the key to /etc/net-mgr/allowed_internet)\n";
    }
    my $name = $kv->{name} // 'he_net';
    $name =~ /^[\w.\-]+$/ or die "he_diag: bad name '$name'\n";
    my $e = ($self->{config}{ipv6_vlan} || {})->{$name} || {};
    $e = $self->_merge_tunnel_from_db($name, $e);
    my $server  = $e->{server} // $e->{server_v4} // '';
    my $tprefix = $e->{prefix} // $e->{tunnel_prefix} // '';
    my $rprefix = $e->{routed_prefix} // '';
    my $ext_if  = $e->{ext_if};
    $ext_if = undef unless defined $ext_if && $ext_if =~ /^[\w.\-]+$/;

    # network portion of each /64 (distinctive substring for addr matching)
    my $rnet = $rprefix; $rnet =~ s{/\d+\s*$}{}; $rnet =~ s/:+$//;
    my $tnet = $tprefix; $tnet =~ s{/\d+\s*$}{}; $tnet =~ s/:+$//;
    my $ping1 = sub { my ($fam,$dst)=@_; my $o=`ping $fam -c1 -W1 $dst 2>&1`;
                      ($o =~ /1 (?:packets )?received/) ? 'ok' : 'FAIL' };

    my (@r, %f);
    my $host = `hostname 2>/dev/null`; chomp $host;
    push @r, "== he_diag '$name' on $host ==";
    push @r, "config: server=" . ($server || '-')
           . " tunnel_prefix=" . ($tprefix || '-')
           . " routed_prefix=" . ($rprefix || '-')
           . " mode=" . ($e->{mode} // '-')
           . " ext_if=" . ($ext_if // '(auto)')
           . " tunnel_id=" . ($e->{tunnel_id} // $e->{provider_id} // '-');

    # 1) tunnel local IPv4 endpoint + scope — private/cgnat here == 6in4 broken
    my ($lif, $lv4) = NetMgr::Tunnel::external_ipv4($ext_if);
    my $scope = !defined $lv4                                             ? 'none'
              : $lv4 =~ /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/ ? 'private'
              : $lv4 =~ /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./       ? 'cgnat'
              :                                                             'public';
    $f{local_v4}       = $lv4 // 'none';
    $f{local_v4_scope} = $scope;
    push @r, "tunnel local endpoint: iface=" . ($lif // '-') . " ipv4=" . ($lv4 // 'none')
           . " scope=$scope"
           . (($scope eq 'private' || $scope eq 'cgnat')
              ? "  <<< 6in4 cannot work: HE routes to a public IPv4, this endpoint is $scope-NATed"
              : ($scope eq 'none' ? "  <<< no WAN IPv4 on the default-route iface" : ""));

    # 2) sit/6in4 tunnel interfaces
    my $sit = `ip -d -o link show type sit 2>/dev/null`;
    my @tuns = grep { $_ ne 'sit0' } ($sit =~ /^\d+:\s+([^:@\s]+)/mg);
    $f{tunnel_ifaces} = @tuns ? join(',', @tuns) : 'none';
    push @r, "sit tunnels: " . $f{tunnel_ifaces};
    for my $ln (split /\n/, $sit) { $ln =~ s/\\\s*$//; push @r, "  $ln" if $ln =~ /\S/; }

    # 3) global v6 addrs — is the routed-/64 LAN addr up (what peers forward via)?
    my $v6 = `ip -6 -o addr show scope global 2>/dev/null`;
    push @r, "global v6 addrs:";
    for my $ln (split /\n/, $v6) { push @r, "  $ln" if $ln =~ /inet6/; }
    $f{routed_lan} = ($rnet && index($v6, $rnet) >= 0) ? 1 : 0;

    # 4) ipv6 forwarding
    my $fwd = '?';
    if (open my $fh, '<', '/proc/sys/net/ipv6/conf/all/forwarding') {
        my $x = <$fh>; close $fh; $fwd = ($x && $x =~ /(\d)/) ? $1 : '?';
    }
    $f{forwarding} = $fwd;
    push @r, "ipv6 forwarding(all) = $fwd";

    # 5) default v6 route
    my $dr = `ip -6 route show default 2>/dev/null`; $dr =~ s/\s*\n/ | /g; $dr =~ s/ \| $//;
    push @r, "default v6 route: " . ($dr || '(none)');

    # 6) HE tunnel server reachable over IPv4?
    $f{he_server_ping} = ($server =~ /^\d{1,3}(?:\.\d{1,3}){3}$/) ? $ping1->('-4', $server) : 'n/a';
    push @r, "HE server ($server) v4 ping: " . $f{he_server_ping};

    # 7) tunnel remote endpoint (HE side ::1) reachable over v6? (does 6in4 flow)
    my $remote = ($tnet =~ /^[0-9a-fA-F:]+$/) ? "$tnet\::1" : '';
    $f{tunnel_remote_ping} = ($remote && $remote =~ /^[0-9a-fA-F:]+$/) ? $ping1->('-6', $remote) : 'n/a';
    push @r, "tunnel remote ($remote) v6 ping: " . $f{tunnel_remote_ping} if $remote;

    # 8) external v6 Internet
    $f{ext_v6} = $ping1->('-6', '2001:4860:4860::8888');
    push @r, "external v6 (2001:4860:4860::8888) ping: " . $f{ext_v6};

    require MIME::Base64;
    $self->_send($cli, format_ok(
        %f,
        report_b64 => MIME::Base64::encode_base64(join("\n", @r) . "\n", ''),
    ));
    return ();
}
# OBSERVE kind=selfcheck — report what code this daemon is ACTUALLY running.
#
# A self-update can log exit=0, install cleanly, re-exec — and the daemon can
# still be answering out of stale modules: a copy earlier in @INC shadowing the
# installed one, an install that wrote sbin/ but not lib/, or a re-exec that
# never took. From outside all of those look identical — the node is healthy,
# it authenticates, and it quietly lacks the code you just shipped. Unpicking
# that used to need a shell on the box. This reports the three-way comparison
# instead: what each NetMgr module is LOADED from, what is INSTALLED, what is
# in the REPO, and every shadowing copy sitting in @INC.
#
# Read-only — it stats and hashes files the daemon already reads and runs no
# command beyond `git rev-parse` in the configured checkout. Gated exactly like
# POLL: [debug] enabled, then /etc/net-mgr/allowed_debug if that file exists.
sub _obs_selfcheck {
    my ($self, $cli, $kv) = @_;
    # The same gate POLL uses: [debug] enabled is the master switch, and the
    # allowlist only RESTRICTS when it exists (absent file = open). Matching it
    # matters — a stricter gate here would refuse exactly when you need this
    # most, on a node you cannot get a shell on to add the key.
    my $refusal = $self->_debug_refusal($cli);
    die "selfcheck disabled ([debug] enabled=off)\n"
        if defined $refusal && $refusal eq 'disabled';
    die "selfcheck: not authorized (add the key to /etc/net-mgr/allowed_debug)\n"
        if defined $refusal;
    require Digest::MD5;
    require MIME::Base64;

    # Short content hash — enough to tell two copies of a .pm apart.
    my $sum = sub {
        my ($p) = @_;
        return undef unless defined $p && -f $p;
        open my $fh, '<', $p or return undef;
        binmode $fh;
        my $h = eval { Digest::MD5->new->addfile($fh)->hexdigest };
        close $fh;
        return defined $h ? substr($h, 0, 8) : undef;
    };
    my $ago = sub {
        my ($d) = @_;
        return $d < 5400   ? int($d/60)    . 'm'
             : $d < 172800 ? int($d/3600)  . 'h'
             :               int($d/86400) . 'd';
    };
    my $when = sub {
        my ($p) = @_;
        return '-' unless defined $p && -e $p;
        my $t = (stat $p)[9];
        return POSIX::strftime('%m-%d %H:%M', localtime $t)
             . ' (' . $ago->(time() - $t) . ' ago)';
    };

    my $host = `hostname 2>/dev/null`; chomp $host;
    my $repo = $self->{config}{manager}{repo};
    $repo = undef unless defined $repo && $repo =~ m{^[\w./-]+$} && -d "$repo/.git";
    # Where `make install` puts modules (the Makefile's PERL5DIR).
    my $p5dir = $self->{config}{manager}{perl5dir} // '/usr/local/share/perl5';

    my (@r, %f);
    push @r, "== selfcheck on $host ==";
    push @r, sprintf("daemon:   pid=%d up=%s version=%s", $$,
                     $ago->(time() - ($self->{started_at} // time())),
                     _read_version());
    push @r, "perl:     $^X";
    push @r, "argv0:    $0";
    push @r, "repo:     " . ($repo // '(none configured)');
    push @r, "perl5dir: $p5dir";
    push @r, "PERL5LIB: " . ($ENV{PERL5LIB} // '(unset)');

    # Schema: what the loaded code believes, against what the database is.
    my $code_schema = do { no warnings 'once'; $NetMgr::DB::SCHEMA_VERSION };
    my $db_schema   = eval { $self->{db}->current_schema_version };
    $f{schema_code} = $code_schema // '?';
    $f{schema_db}   = $db_schema   // '?';
    push @r, sprintf("schema:   code=%s db=%s%s", $f{schema_code}, $f{schema_db},
                     ((defined $code_schema && defined $db_schema
                       && $code_schema != $db_schema)
                      ? '  <-- MIGRATION PENDING' : ''));

    if ($repo) {
        # Read .git directly instead of shelling git. The daemon runs as root
        # while the checkout belongs to its owner, so git refuses the repo as
        # dubious ownership — and that cannot be waved away with -c, because
        # git honours safe.directory only from protected (system/global)
        # config. A couple of file reads have no such problem, need nothing on
        # PATH, and cannot hang.
        my ($head, $br);
        if (open my $fh, '<', "$repo/.git/HEAD") {
            chomp(my $l = <$fh> // '');
            close $fh;
            if ($l =~ m{^ref:\s*(\S+)}) {
                my $ref = $1;
                ($br = $ref) =~ s{^refs/heads/}{};
                if (open my $rf, '<', "$repo/.git/$ref") {
                    chomp($head = <$rf> // '');
                    close $rf;
                }
                elsif (open my $pf, '<', "$repo/.git/packed-refs") {
                    while (my $pl = <$pf>) {
                        next unless $pl =~ /^([0-9a-f]{40})\s+\Q$ref\E\s*$/;
                        $head = $1;
                        last;
                    }
                    close $pf;
                }
            }
            elsif ($l =~ /^([0-9a-f]{40})$/) { $head = $1; $br = '(detached)' }
        }
        if (defined $head && $head =~ /^([0-9a-f]{7})/) {
            $f{head} = $1;
            push @r, sprintf("head:     %s (%s)", $1, $br // '?');
        }
        else {
            push @r, "head:     unavailable (cannot read $repo/.git/HEAD)";
        }
    }

    # The three-way comparison, per loaded NetMgr module.
    my @mods = sort grep { m{^NetMgr/} } keys %INC;
    my ($stale, $uninstalled, $shadowed) = (0, 0, 0);
    my @rows;
    for my $m (@mods) {
        my $loaded = $INC{$m};
        my $inst   = "$p5dir/$m";
        my $rp     = $repo ? "$repo/lib/$m" : undef;
        my ($lh, $ih, $rh) = ($sum->($loaded), $sum->($inst), $sum->($rp));
        my @st;
        # Loaded differs from the repo — this daemon has not picked the code up.
        push @st, 'STALE'         if defined $rh && defined $lh && $rh ne $lh;
        # Repo differs from installed — `make install` did not land the file.
        push @st, 'NOT-INSTALLED' if defined $rh && (!defined $ih || $rh ne $ih);
        # More than one copy in @INC — whichever comes first wins, silently.
        my @copies = grep { -f $_ } map { "$_/$m" } @INC;
        push @st, 'SHADOWED(' . scalar(@copies) . ')' if @copies > 1;
        $stale++       if grep { $_ eq 'STALE' } @st;
        $uninstalled++ if grep { $_ eq 'NOT-INSTALLED' } @st;
        $shadowed++    if grep { /^SHADOWED/ } @st;
        push @rows, [ $m, $lh, $ih, $rh, (join(',', @st) || 'ok'), $loaded, \@copies ];
    }
    $f{modules}     = scalar @mods;
    $f{stale}       = $stale;
    $f{uninstalled} = $uninstalled;
    $f{shadowed}    = $shadowed;

    push @r, '', sprintf('%-26s %-9s %-9s %-9s %s',
                         'module', 'loaded', 'installed', 'repo', 'state');
    for my $row (@rows) {
        push @r, sprintf('%-26s %-9s %-9s %-9s %s', $row->[0],
                         $row->[1] // '-', $row->[2] // '-', $row->[3] // '-',
                         $row->[4]);
    }
    # Spell out the interesting ones — the table above is for scanning, these
    # are the paths you would otherwise have to go and look at by hand.
    for my $row (@rows) {
        my ($m, $lh, $ih, $rh, $st, $loaded, $copies) = @$row;
        next if $st eq 'ok';
        push @r, '', "$m: $st";
        push @r, '  loaded   ' . $loaded . '  ' . $when->($loaded);
        push @r, '  install  ' . "$p5dir/$m" . '  ' . $when->("$p5dir/$m");
        push @r, '  repo     ' . "$repo/lib/$m" . '  ' . $when->("$repo/lib/$m")
            if $repo;
        push @r, '  shadowed by: ' . $_ for grep { $_ ne $loaded } @$copies;
    }
    push @r, '', '@INC:';
    push @r, "  $_" for @INC;

    $self->_send($cli, format_ok(
        %f,
        report_b64 => MIME::Base64::encode_base64(join("\n", @r) . "\n", ''),
    ));
    return ();
}


# OBSERVE kind=mesh_tunnel — write/delete a row of the cluster-replicated
# mesh_tunnels table (tunnel topology — server/prefixes/provider_id per owner).
# Required: action (set|delete), owner_node, kind. For set: any of provider_id,
# server_v4, tunnel_prefix, routed_prefix, notes (the upsert preserves columns
# not supplied — partial updates are allowed). Auth-gated on may_update (same
# trust as code/config writes — this IS a config write, just routed via DB
# instead of a file). Loopback exempt. Emits a row event so replication picks
# it up; followers get the change automatically.
# OBSERVE kind=address_forget mac=… addr=… — retire ONE address row.
#
# The gap this fills: purge_stale is age-based and wholesale, and a row for an
# address nothing occupies can never be superseded, because superseding needs
# an observation AT that address. Such a row is otherwise permanent. Three
# turned up in one afternoon chasing wc12/wc13.
#
# Narrow on purpose: both fields required, matched exactly, no patterns, and
# gated on may_update — it deletes evidence, so it sits at the same tier as a
# config write rather than with the read-only probes.
sub _obs_address_forget {
    my ($self, $cli, $kv) = @_;
    unless ($self->_cli_may_update($cli)) {
        die "address_forget: not authorized (add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $mac  = $kv->{mac}  or die "address_forget: mac= required\n";
    my $addr = $kv->{addr} or die "address_forget: addr= required\n";
    $mac  =~ /\A[0-9a-fA-F:]{17}\z/     or die "address_forget: bad mac '$mac'\n";
    $addr =~ /\A[0-9a-fA-F.:]{3,45}\z/  or die "address_forget: bad addr '$addr'\n";
    my $row = $self->{db}->forget_address(mac => $mac, addr => $addr);
    unless ($row) {
        # Not an error: saying so beats reporting success for a no-op.
        $self->_log("address_forget: no row for $mac at $addr");
        return ();
    }
    $self->_log("address_forget: dropped $addr from $mac"
              . " (source=" . ($row->{source} // '-') . ")"
              . " at the request of " . ($cli->{ident} // '?'));
    $self->_emit_change(table => 'addresses', op => 'delete', row => $row);
    return ();
}

sub _obs_purge_stale {
    my ($self, $cli, $kv) = @_;
    unless ($self->_cli_may_update($cli)) {
        die "purge_stale: not authorized (add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $db = $self->{db} or die "purge_stale: no DB\n";
    # tables: comma list of {hostnames,addresses,leases,conflicts}; 'all'
    # expands to everything. days: age threshold for hostnames/addresses
    # (default 30); dhcp_leases use the row's own expires column. dry_run=1
    # returns counts WITHOUT deleting — net-purge uses it as the preview pass.
    my $tables_kv = lc($kv->{tables} // 'all');
    my %want;
    for my $t (split /[,\s]+/, $tables_kv) {
        next unless length $t;
        if ($t eq 'all') {
            $want{$_} = 1 for qw(leases hostnames addresses conflicts);
        } else { $want{$t} = 1 }
    }
    my $days = $kv->{days};
    $days = 30 unless defined $days && $days =~ /^\d+$/;
    my $dry = $kv->{dry_run} ? 1 : 0;
    my %got;
    eval {
        if ($want{leases}) {
            # days= reaches leases too now: without it the null-expiry rows
            # (most of the table, until every gateway emits expires=) are
            # unreachable and the lease purge silently does nothing.
            $got{leases} = $dry ? $db->count_expired_leases(days => $days)
                                : $db->purge_expired_leases(days => $days);
            # Superseded rows are counted separately: they are removed on the
            # evidence of a newer MAC at the address, not on age, so folding
            # them into the same number would misreport what the age threshold
            # actually did.
            $got{leases_superseded} = $dry ? $db->count_superseded_leases
                                           : $db->purge_superseded_leases;
        }
        if ($want{hostnames}) {
            $got{hostnames} = $dry ? $db->count_stale_hostnames(days => $days)
                                   : $db->purge_stale_hostnames(days => $days);
        }
        if ($want{conflicts}) {
            $got{conflicts} = $dry ? $db->count_conflicting_hostnames
                                   : $db->purge_conflicting_hostnames;
        }
        # Deliberately NOT in the 'all' expansion above: an operator running
        # the documented `net-purge --commit` habit should not silently
        # acquire a new destructive effect on the chat archive. Ask for it:
        #   net-purge --tables chat --commit
        if ($want{chat}) {
            my $c = $db->count_bridge_markers;
            $got{chat_markers} = $dry ? $c->{deletable}
                                      : $db->purge_bridge_markers(max => 10_000_000);
            $got{chat_markers_kept} = $c->{kept};
        }
        if ($want{addresses}) {
            $got{addresses} = $dry ? $db->count_stale_addresses(days => $days)
                                   : $db->purge_stale_addresses(days => $days);
        }
    };
    if ($@) { my $e = $@; chomp $e; die "purge_stale: $e\n" }
    $self->_log(($dry ? "purge_stale DRY-RUN" : "purge_stale")
              . " days=$days "
              . join(' ', map { "$_=$got{$_}" } sort keys %got));
    $self->_send($cli, format_ok(
        dry_run => $dry, days => $days,
        map { ($_ => $got{$_}) } keys %got));
    return ();
}

sub _obs_publish_self {
    my ($self, $cli, $kv) = @_;
    # Loopback always; any AUTH-verified peer; OR a known mesh member by IP.
    # The mesh-member path is what daemons themselves use (the daemon runs as
    # root with no SSH key, so Client::auth can't sign). Trust level matches
    # mesh participation itself: a peer in the peers table has already been
    # seen via HELLO/STATUS — the publish carries the publisher's name as the
    # source tag so reviewers can still see who claimed what.
    unless ($self->_cli_may_publish_self($cli)) {
        die "publish_self: not authorized (verified peer or known mesh member required)\n";
    }
    my $b64 = $kv->{inv_b64};
    die "publish_self: missing inv_b64\n" unless defined $b64 && length $b64;
    require MIME::Base64;
    require JSON::PP;
    my $json = MIME::Base64::decode_base64($b64);
    my $inv  = eval { JSON::PP->new->decode($json) };
    die "publish_self: bad inventory blob: $@\n" if $@ || ref($inv) ne 'HASH';
    die "publish_self: missing host\n"
        unless defined $inv->{host} && length $inv->{host};
    die "publish_self: missing ifaces\n"
        unless ref($inv->{ifaces}) eq 'ARRAY';
    $self->_apply_self_inventory($inv);
    eval { $self->_repair_own_reservations($inv); 1 }
        or $self->_log("reservation self-repair failed: $@");
    my $n = scalar @{ $inv->{ifaces} || [] };
    my $who = ($cli->{auth} && $cli->{auth}{key_id})
           // (_peer_is_loopback($cli) ? 'loopback'
               : ('mesh@' . (eval { $cli->{sock}->peerhost } // '?')));
    $self->_log("publish_self: applied inventory for '$inv->{host}' ($n ifaces) from $who");
    return ();
}

sub _obs_mesh_tunnel {
    my ($self, $cli, $kv) = @_;
    unless ($self->_cli_may_update($cli)) {
        die "mesh_tunnel: not authorized (add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $action = $kv->{action} // 'set';
    my $owner  = $kv->{owner_node};
    # Row column is called 'kind', but the OBSERVE dispatch key is ALSO 'kind' —
    # so the row kind arrives as 'tunnel_kind' here to avoid collision.
    my $tkind  = $kv->{tunnel_kind} // $kv->{row_kind};
    die "mesh_tunnel: owner_node required\n" unless defined $owner && length $owner;
    die "mesh_tunnel: tunnel_kind required\n" unless defined $tkind && length $tkind;
    if ($action eq 'delete') {
        my $was = $self->{db}->get_mesh_tunnel($owner, $tkind);
        $self->{db}->delete_mesh_tunnel($owner, $tkind);
        $self->_emit_change(table => 'mesh_tunnels', op => 'delete', row => $was)
            if $was;
        $self->_log("mesh_tunnel: delete owner=$owner kind=$tkind");
        return ({ type => 'mesh_tunnel_delete', owner_node => $owner, kind => $tkind });
    }
    # _upsert wraps upsert_mesh_tunnel and emits a 'mesh_tunnels' change event
    # so any subscriber (the followers' net-mgr-relay processes) receives the
    # new/updated row in their snapshot+stream session.
    my $r = $self->_upsert('mesh_tunnels', 'upsert_mesh_tunnel',
        owner_node    => $owner,
        kind          => $tkind,
        provider_id   => $kv->{provider_id},
        server_v4     => $kv->{server_v4},
        tunnel_prefix => $kv->{tunnel_prefix},
        routed_prefix => $kv->{routed_prefix},
        notes         => $kv->{notes},
        secret_name   => $kv->{secret_name},
    );
    my $row = $r->{now} || {};
    $self->_log("mesh_tunnel: set owner=$owner kind=$tkind"
              . ($kv->{provider_id}    ? " provider_id=$kv->{provider_id}"      : "")
              . ($kv->{server_v4}      ? " server_v4=$kv->{server_v4}"          : "")
              . ($kv->{tunnel_prefix}  ? " tunnel_prefix=$kv->{tunnel_prefix}"  : "")
              . ($kv->{routed_prefix}  ? " routed_prefix=$kv->{routed_prefix}"  : ""));
    return ({ type => 'mesh_tunnel_set',
              owner_node => $owner, kind => $tkind,
              map { $_ => $row->{$_} }
                  qw(provider_id server_v4 tunnel_prefix routed_prefix) });
}

# OBSERVE kind=write_config — write to a TIGHTLY BOUNDED set of net-mgr config
# paths over the mesh. Designed for the rare case where you need to land a
# config/secret on a node you can't ssh to (a gateway, a roaming follower).
#
# CONSTRAINTS — anything outside is rejected:
#   - path is exactly one of:
#       /etc/net-mgr/config                        (mode 644 default)
#       /etc/net-mgr/config.d/<name>.conf          (mode 644 default)
#       /etc/net-mgr/secrets/<name>                (mode 600 default; refuses other modes)
#       /etc/net-mgr/allowed_<cap>                 (mode 644 default)
#   - <name>/<cap> are [A-Za-z0-9._-]+ (no path traversal). Symlinks at the
#     destination are refused (we won't write THROUGH a symlink as root).
#   - content arrives base64-encoded (kv-safe across the protocol).
#
# AUTH — gated on may_update, same as kind=deploy/self_update (anyone you trust
# to push code is trusted to push config; we don't widen the trust surface).
# Loopback is exempt.
#
# SAFETY — atomic: writes to <path>.tmp.<pid>, fsync, rename into place. The
# previous content is preserved at <path>.bak for manual rollback. The SECRET
# VALUE is never logged; only path + sha1 of the new bytes + size + peer ID.
#
# Returns kv: path, sha1, size, mode, backup. The caller checks `sha1` against
# the local file to confirm the bytes landed verbatim.
sub _obs_write_config {
    my ($self, $cli, $kv) = @_;
    unless ($self->_cli_may_update($cli)) {
        die "write_config: not authorized (add the key to /etc/net-mgr/allowed_updaters)\n";
    }
    my $path = $kv->{path} // '';
    my ($ok, $err, $default_mode) = _validate_write_config_path($path);
    die "write_config: $err\n" unless $ok;
    my $mode = $kv->{mode};
    if (defined $mode && length $mode) {
        $mode =~ /^0?[0-7]{3,4}$/ or die "write_config: bad mode '$mode'\n";
        $mode = oct($mode);
    } else {
        $mode = $default_mode;
    }
    # Secrets are mode 600 — refuse looser modes silently widening the surface.
    if ($path =~ m{^/etc/net-mgr/secrets/} && ($mode & 077)) {
        die sprintf("write_config: secret '%s' refuses mode 0%o — must be 0600\n", $path, $mode);
    }
    my $b64 = $kv->{content_b64};
    die "write_config: missing content_b64\n" unless defined $b64 && length $b64;
    require MIME::Base64;
    my $content = MIME::Base64::decode_base64($b64);
    die "write_config: empty decoded content\n" unless length $content;
    die "write_config: content too large (>1 MiB)\n" if length($content) > 1024*1024;

    require Digest::SHA;
    my $sha = Digest::SHA::sha1_hex($content);

    # If a symlink already lives at $path, refuse — we won't follow it as root.
    if (-l $path) { die "write_config: '$path' is a symlink (refused)\n" }

    # Atomic write: tmp + fsync + rename. Keep a .bak of the previous bytes.
    my $tmp = "$path.tmp.$$";
    my $bak = "$path.bak";
    require File::Path;
    my ($dir) = $path =~ m{^(.+)/[^/]+$};
    File::Path::make_path($dir, { mode => 0755 }) if $dir && !-d $dir;

    if (-e $path && !-l $path) {
        # best-effort backup; failure to backup is NOT fatal — but logged.
        if (system('cp', '-a', '--', $path, $bak) != 0) {
            $self->_log("write_config: could not back up '$path' to '$bak' (continuing)");
        }
    }
    open(my $fh, '>', $tmp) or die "write_config: open $tmp: $!\n";
    binmode($fh);
    print $fh $content or do { close $fh; unlink $tmp; die "write_config: write $tmp: $!\n" };
    $fh->flush;
    # fsync — guard against power loss between rename and content hitting disk.
    eval { require IO::Handle; $fh->sync };
    close $fh or do { unlink $tmp; die "write_config: close $tmp: $!\n" };
    chmod $mode, $tmp or do { unlink $tmp; die "write_config: chmod $tmp: $!\n" };
    rename($tmp, $path) or do { unlink $tmp; die "write_config: rename $tmp -> $path: $!\n" };

    my $who = $cli->{auth} ? ($cli->{auth}{key_id} // 'auth') : 'loopback';
    $self->_log(sprintf("write_config: %s wrote %s (%d bytes, sha1=%s, mode=0%o)",
                       $who, $path, length($content), $sha, $mode));
    $self->_send($cli, format_ok(
        path   => $path,
        sha1   => $sha,
        size   => length($content),
        mode   => sprintf('0%o', $mode),
        backup => (-e $bak ? $bak : ''),
    ));
    return ();
}

# Allow-list policy for write_config. Returns ($ok, $err, $default_mode).
# Reject any path that doesn't match one of the four patterns above. The
# patterns are exact strings/regexes — no globbing, no wildcards, no ../.
sub _validate_write_config_path {
    my ($path) = @_;
    return (0, "missing path") unless defined $path && length $path;
    return (0, "path must be absolute") unless $path =~ m{^/};
    return (0, "path contains '..'")    if index($path, '/../') >= 0 || $path =~ m{/\.\.$};
    return (0, "path contains '//'")    if index($path, '//')  >= 0;

    return (1, undef, 0644) if $path eq '/etc/net-mgr/config';
    return (1, undef, 0644) if $path eq '/etc/net-mgr/bitchat-bridge.conf';
    # The subnet -> zone map (CIDR name [zone-tag]). NetMgr::Subnets reads it
    # alongside dhcp.master's `# zone=` comments, and it is the survivor of the
    # two: dhcp.master is being retired, so anything asking 'is this address in
    # the DMZ' ends up here. Writable for the same reason [config] is.
    return (1, undef, 0644) if $path eq '/etc/net-mgr/subnets';
    return (1, undef, 0644) if $path =~ m{^/etc/net-mgr/config\.d/[A-Za-z0-9._-]+\.conf$};
    return (1, undef, 0600) if $path =~ m{^/etc/net-mgr/secrets/[A-Za-z0-9._-]+$};
    return (1, undef, 0644) if $path =~ m{^/etc/net-mgr/allowed_[a-z_]+$};
    # Per-host deploy overlay: /etc/net-mgr/deploy/<HOST>/<FILE>. The host
    # owning this overlay tree (typically nas3) rsyncs its contents to the
    # leaf during `make install-on`. Lets the deploy hub author config for
    # leaves that have no repo / no write_config trust of their own.
    # <HOST> is a hostname (alnum + dot/dash); <FILE> is one of the same
    # things this allow-list accepts for /etc/net-mgr/ directly.
    return (1, undef, 0644)
        if $path =~ m{^/etc/net-mgr/deploy/[A-Za-z0-9][A-Za-z0-9.-]*/
                       (?: config
                         | config\.d/[A-Za-z0-9._-]+\.conf
                         | allowed_[a-z_]+
                         | subnets
                       )$}x;
    return (1, undef, 0600)
        if $path =~ m{^/etc/net-mgr/deploy/[A-Za-z0-9][A-Za-z0-9.-]*/
                       secrets/[A-Za-z0-9._-]+$}x;
    return (0, "path '$path' not in the write_config allow-list");
}

# OBSERVE kind=relay action=up — set up a type=relay IPv6 network on demand (a
# global address from the routed prefix on the control VLAN / LAN, and ::/0 via
# the uplink unless this node IS the uplink). Params from kv: prefix (routed /64),
# gateway (the uplink's DMZ IPv4), name. Gated on may_internet, like he_net —
# lets an operator stand up the relay on a gateway/node over the mesh, no ssh.
sub _obs_relay {
    my ($self, $cli, $kv) = @_;
    unless ($self->_cli_may_internet($cli)) {
        die "relay: not authorized (add the key to /etc/net-mgr/allowed_internet)\n";
    }
    my $name = $kv->{name} // 'he_net_relay';
    $self->_attach_relay_network($name, {
        type    => 'relay',
        prefix  => $kv->{prefix},
        gateway => $kv->{gateway},
    });
    return ();
}

# ---- OBSERVE dispatch ------------------------------------------------

sub _handle_observe {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my $kind = $kv->{kind} // '';
    my @events;
    eval {
        if    ($kind eq 'ap_self')     { @events = $self->_obs_ap_self($cli, $kv) }
        elsif ($kind eq 'association') { @events = $self->_obs_association($cli, $kv) }
        elsif ($kind eq 'arp')         { @events = $self->_obs_arp($cli, $kv) }
        elsif ($kind eq 'lease')       { @events = $self->_obs_lease($cli, $kv) }
        elsif ($kind eq 'host')        { @events = $self->_obs_host($cli, $kv) }
        elsif ($kind eq 'ssh_host_key'){ @events = $self->_obs_ssh_host_key($cli, $kv) }
        elsif ($kind eq 'port')        { @events = $self->_obs_port($cli, $kv) }
        elsif ($kind eq 'ping')        { @events = $self->_obs_ping($cli, $kv) }
        elsif ($kind eq 'link')        { @events = $self->_obs_link($cli, $kv) }
        elsif ($kind eq 'isp_link')    { @events = $self->_obs_isp_link($cli, $kv) }
        elsif ($kind eq 'isp_secret')  { @events = $self->_obs_isp_secret($cli, $kv) }
        elsif ($kind eq 'isp_link_delete')
                                       { @events = $self->_obs_isp_link_delete($cli, $kv) }
        elsif ($kind eq 'lost_device_delete')
                                       { @events = $self->_obs_lost_device_delete($cli, $kv) }
        elsif ($kind eq 'peer_cap_set')
                                       { @events = $self->_obs_peer_cap_set($cli, $kv) }
        elsif ($kind eq 'peer_cap_clear')
                                       { @events = $self->_obs_peer_cap_clear($cli, $kv) }
        elsif ($kind eq 'event')       { @events = $self->_obs_event($cli, $kv) }
        elsif ($kind eq 'forward')     { @events = $self->_obs_forward($cli, $kv) }
        elsif ($kind eq 'chat_msg')    { @events = $self->_obs_chat_msg($cli, $kv) }
        elsif ($kind eq 'dhcp_reservation')
                                       { @events = $self->_obs_dhcp_reservation($cli, $kv) }
        elsif ($kind eq 'dhcp_reservation_delete')
                                       { @events = $self->_obs_dhcp_reservation_delete($cli, $kv) }
        elsif ($kind eq 'dhcp_reservation_move')
                                       { @events = $self->_obs_dhcp_reservation_move($cli, $kv) }
        elsif ($kind eq 'dhcp_range')  { @events = $self->_obs_dhcp_range($cli, $kv) }
        elsif ($kind eq 'dhcp_range_delete')
                                       { @events = $self->_obs_dhcp_range_delete($cli, $kv) }
        elsif ($kind eq 'sms_contact') { @events = $self->_obs_sms_contact($cli, $kv) }
        elsif ($kind eq 'sms_service') { @events = $self->_obs_sms_service($cli, $kv) }
        elsif ($kind eq 'sms_contact_delete')
                                       { @events = $self->_obs_sms_contact_delete($cli, $kv) }
        elsif ($kind eq 'ap_exclude')  { @events = $self->_obs_ap_exclude($cli, $kv) }
        elsif ($kind eq 'regen_dnsmasq'){ @events = $self->_obs_regen_dnsmasq($cli, $kv) }
        elsif ($kind eq 'regen_hosts')   { @events = $self->_obs_regen_hosts($cli, $kv) }
        elsif ($kind eq 'push_aps')     { @events = $self->_obs_push_aps($cli, $kv) }
        elsif ($kind eq 'self_update') { @events = $self->_obs_self_update($cli, $kv) }
        elsif ($kind eq 'deploy')      { @events = $self->_obs_deploy($cli, $kv) }
        elsif ($kind eq 'deploy_dnsmasq') { @events = $self->_obs_deploy_dnsmasq($cli, $kv) }
        elsif ($kind eq 'reset_ble')   { @events = $self->_obs_reset_ble($cli, $kv) }
        elsif ($kind eq 'dnsmasq_switch')
                                       { @events = $self->_obs_dnsmasq_switch($cli, $kv) }
        elsif ($kind eq 'dhcp_cycle')  { @events = $self->_obs_dhcp_cycle($cli, $kv) }
        elsif ($kind eq 'he_net')      { @events = $self->_obs_he_net($cli, $kv) }
        elsif ($kind eq 'he_update')   { @events = $self->_obs_he_update($cli, $kv) }
        elsif ($kind eq 'he_diag')     { @events = $self->_obs_he_diag($cli, $kv) }
        elsif ($kind eq 'selfcheck')   { @events = $self->_obs_selfcheck($cli, $kv) }
        elsif ($kind eq 'write_config'){ @events = $self->_obs_write_config($cli, $kv) }
        elsif ($kind eq 'mesh_tunnel') { @events = $self->_obs_mesh_tunnel($cli, $kv) }
        elsif ($kind eq 'publish_self'){ @events = $self->_obs_publish_self($cli, $kv) }
        elsif ($kind eq 'purge_stale') { @events = $self->_obs_purge_stale($cli, $kv) }
        elsif ($kind eq 'address_forget')
                                       { @events = $self->_obs_address_forget($cli, $kv) }
        elsif ($kind eq 'relay')       { @events = $self->_obs_relay($cli, $kv) }
        else {
            die "unknown observation kind '$kind'\n";
        }
    };
    if ($@) {
        my $err = $@; chomp $err;
        $self->_send($cli, format_err($err));
        $self->_log("err observe from $cli->{ident}: $err");
        return;
    }
    for my $e (@events) {
        $self->_log_event(%$e);
    }
    $self->_send($cli, format_ok());
}

sub _handle_gone {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my $mac = $kv->{mac};
    return $self->_send($cli, format_err("GONE needs mac=")) unless $mac;
    my $r = $self->_upsert('interfaces', 'upsert_interface',
                           mac => $mac, online => 0);
    if ($r->{op} eq 'update' && grep { $_ eq 'online' } @{ $r->{changed_fields} }) {
        $self->_log_event(type => 'interface_offline', mac => $mac);
    }
    $self->_send($cli, format_ok());
}

# Look up or create a machine identified by name and link an interface
# to it. Adds the (machine_id, name, source) tuple to hostnames. Used
# whenever a producer reports a hostname for a MAC (DHCP lease,
# AP self-name, future SSH-fingerprint).
#
# Auto-correlation rule 1 from the design memo: two interfaces that
# report the same name → same machine.
sub _associate_machine {
    my ($self, $mac, $name, $source) = @_;
    return unless defined $mac && defined $name && length $name && $name ne '*';
    $mac = lc $mac;
    my $iface = $self->{db}->get_interface_by_mac($mac);
    return unless $iface;

    my $mid = $iface->{machine_id};
    if (!$mid) {
        my ($existing) = $self->{db}->dbh->selectrow_array(
            "SELECT id FROM machines WHERE primary_name = ? LIMIT 1",
            undef, $name);
        if ($existing) {
            $mid = $existing;
        } else {
            my $r = $self->_upsert('machines', 'upsert_machine',
                primary_name => $name, online => 1);
            $mid = $r->{now}{id};
        }
        $self->_upsert('interfaces', 'upsert_interface',
            mac => $mac, machine_id => $mid);
    } else {
        # The machine exists but may be nameless (e.g. first seen by a portless
        # scan). Adopt this name as its primary_name when nothing better is set —
        # use the device's own (DHCP) name if none other is given.
        my ($pn) = $self->{db}->dbh->selectrow_array(
            "SELECT primary_name FROM machines WHERE id = ?", undef, $mid);
        $self->_upsert('machines', 'upsert_machine', id => $mid, primary_name => $name)
            unless defined $pn && length $pn;
    }
    # Conflict guard: if $name is the primary_name of a DIFFERENT machine,
    # that machine is the authoritative owner of the name (clevo-lx belongs
    # to machine_id=209, not machine_id=75). A producer reporting (mac, name)
    # for a mac currently bound to the wrong machine is signalling either a
    # DHCP-reuse or a stale interfaces-row binding. Rebind the interface to
    # the rightful owner and write the hostname there — both replicates via
    # the existing _upsert/emit path, and the stale (mid_of_mac, name) row
    # gets explicitly DELETEd + emitted so followers drop it too.
    my $owners = $self->{db}->find_machines_by_primary_name($name);
    my ($name_owner_mid) = map { $_->{id} } @{ $owners || [] };
    if (defined $name_owner_mid && $name_owner_mid != $mid) {
        $self->_log("_associate_machine: '$name' belongs to machine_id="
                  . "$name_owner_mid; rebinding mac $mac (was on $mid)");
        $self->_upsert('interfaces', 'upsert_interface',
            mac => $mac, machine_id => $name_owner_mid);
        # Drop any hostname rows that still claim $name on the wrong machine.
        for my $deleted ($self->{db}->delete_hostname($mid, $name)) {
            $self->_emit_change(table => 'hostnames', op => 'delete',
                                row => $deleted);
        }
        $mid = $name_owner_mid;
    }
    # Ambiguity guard. The check above only covers a name that is some machine's
    # PRIMARY name; hostnames itself is keyed (machine_id, name, source), so the
    # same name may bind to any number of machines and nothing stopped a
    # device-supplied name from being attached to a machine that another device
    # already answers to. Untreated, that silently MERGES distinct devices:
    # observed live, `barrel.grfx.com` was bound to four machines, and machine
    # 291 carried beds-1 + mint + mpy-esp32 + soil-3928 — four separate sensors.
    # The driver is devices that share a name they did not choose: every
    # unconfigured MicroPython board announces `mpy-esp32`, and a DHCP lease can
    # hand a machine the name of whichever device previously held its address.
    #
    # So a name arriving from a LOW-TRUST source is not allowed to attach itself
    # to a second machine. Low-trust means the device (or its lease) told us:
    # dhcp/dnsmasq/ap. Operator-supplied sources (config, reservation) and
    # sources proving we reached the host itself (ssh) still bind, since those
    # are deliberate. A genuine rename is unaffected — the old name is not bound
    # elsewhere, so there is no conflict to trip over.
    my %LOW_TRUST = (dhcp => 1, dnsmasq => 1, ap => 1);
    if ($LOW_TRUST{ $source // '' }) {
        my ($other) = $self->{db}->dbh->selectrow_array(
            "SELECT machine_id FROM hostnames WHERE name = ? AND machine_id <> ? LIMIT 1",
            undef, $name, $mid);
        if (defined $other) {
            $self->_log("_associate_machine: REFUSING to bind '$name' to machine_id=$mid "
                      . "from low-trust source '$source' — machine_id=$other already "
                      . "answers to it (mac $mac). Two devices are reporting one name; "
                      . "give them distinct hostnames, or bind it explicitly.");
            return $mid;
        }
    }
    $self->_upsert('hostnames', 'upsert_hostname',
        machine_id => $mid, name => $name, source => $source);
    return $mid;
}

# ---- per-kind observation handlers -----------------------------------

# Returns: list of event hashrefs to log.
sub _events_from_iface_change {
    my ($r, $extra_addr) = @_;
    my @ev;
    if ($r->{op} eq 'insert') {
        push @ev, { type => 'interface_new', mac => $r->{now}{mac},
                    addr => $extra_addr };
        if ($r->{now}{online}) {
            push @ev, { type => 'interface_online', mac => $r->{now}{mac},
                        addr => $extra_addr };
        }
    } elsif ($r->{op} eq 'update'
             && grep { $_ eq 'online' } @{ $r->{changed_fields} }) {
        push @ev, {
            type => $r->{now}{online} ? 'interface_online' : 'interface_offline',
            mac  => $r->{now}{mac},
            addr => $extra_addr,
        };
    }
    return @ev;
}

sub _events_for_addr_op {
    my ($a, $mac, $ip) = @_;
    return () unless ref $a;
    my @ev;
    push @ev, { type => 'address_added', mac => $mac, addr => $ip }
        if ($a->{op} // '') eq 'insert';
    push @ev, { type => 'address_removed', mac => $_, addr => $ip,
                reason => 'superseded' }
        for @{ $a->{superseded} // [] };
    return @ev;
}

sub _obs_ap_self {
    my ($self, $cli, $kv) = @_;
    my $mac = $kv->{mac} or die "ap_self: mac required (br0 not parsed?)\n";
    my @ev;
    my $iface = $self->_upsert('interfaces', 'upsert_interface',
        mac => $mac, kind => 'wifi', online => 1, live => 1);
    push @ev, _events_from_iface_change($iface, $kv->{ip});

    if ($kv->{ip}) {
        my $a = $self->_upsert('addresses', 'upsert_address',
            mac => $mac, family => 'v4', addr => $kv->{ip}, live => 1,
            defined $kv->{source} ? (source => $kv->{source}) : ());
        push @ev, _events_for_addr_op($a, $mac, $kv->{ip});
    }
    $self->_upsert('aps', 'upsert_ap',
        mac => $mac, ssid => $kv->{ssid},
        model => $kv->{model}, board => $kv->{board});
    # Promote the AP's router_name to a machine identity.
    $self->_associate_machine($mac, $kv->{name}, 'ap') if $kv->{name};
    return @ev;
}

sub _obs_association {
    my ($self, $cli, $kv) = @_;
    my $client_mac = $kv->{client_mac} or die "association: client_mac required\n";
    my $ap_ip      = $kv->{ap_ip};
    my @ev;

    my $iface = $self->_upsert('interfaces', 'upsert_interface',
        mac => $client_mac, kind => 'wifi', online => 1, live => 1);
    push @ev, _events_from_iface_change($iface);

    # Resolve ap_ip → ap_mac via aps/addresses join.
    my $ap_mac;
    if ($ap_ip) {
        my $row = $self->{db}->dbh->selectrow_array(
            "SELECT a.mac FROM aps a
               JOIN addresses ad ON ad.mac = a.mac
              WHERE ad.addr = ? LIMIT 1", undef, $ap_ip);
        $ap_mac = $row;
    }
    if ($ap_mac) {
        my $r = $self->_upsert('associations', 'upsert_association',
            ap_mac     => $ap_mac,
            client_mac => $client_mac,
            iface      => $kv->{iface},
            signal     => $kv->{signal},
            ssid       => $kv->{ssid},
        );
        if ($r->{op} eq 'insert') {
            push @ev, { type => 'ap_associated', mac => $client_mac,
                        details => qq({"ap_mac":"$ap_mac"}) };
        }
    }
    return @ev;
}

sub _obs_arp {
    my ($self, $cli, $kv) = @_;
    my $mac = $kv->{mac} or die "arp: mac required\n";
    my $ip  = $kv->{ip}  or die "arp: ip required\n";
    my @ev;
    my $iface = $self->_upsert('interfaces', 'upsert_interface',
        mac => $mac, kind => 'ethernet', online => 1, live => 1);
    push @ev, _events_from_iface_change($iface, $ip);
    my $a = $self->_upsert('addresses', 'upsert_address',
        mac => $mac, family => 'v4', addr => $ip, live => 1,
        defined $kv->{source} ? (source => $kv->{source}) : ());
    push @ev, _events_for_addr_op($a, $mac, $ip);
    return @ev;
}

sub _obs_lease {
    my ($self, $cli, $kv) = @_;
    my $mac = $kv->{mac} or die "lease: mac required\n";
    my $ip  = $kv->{ip}  or die "lease: ip required\n";
    my @ev;
    my $iface = $self->_upsert('interfaces', 'upsert_interface',
        mac => $mac, online => 1, live => 1);
    push @ev, _events_from_iface_change($iface, $ip);
    my $a = $self->_upsert('addresses', 'upsert_address',
        mac => $mac, family => 'v4', addr => $ip, live => 1,
        defined $kv->{source} ? (source => $kv->{source}) : ());
    push @ev, _events_for_addr_op($a, $mac, $ip);
    $self->_upsert('dhcp_leases', 'upsert_lease',
        mac      => $mac,
        ip       => $ip,
        hostname => $kv->{hostname},
        expires  => $kv->{expires},
    );
    # DHCP-supplied hostname → machine identity.
    $self->_associate_machine($mac, $kv->{hostname}, 'dhcp')
        if $kv->{hostname};
    return @ev;
}

sub _obs_host {
    my ($self, $cli, $kv) = @_;
    # generic host observation (e.g. from net-discover or net-import-dhcp)
    my $mac = $kv->{mac};
    my $ip  = $kv->{ip};
    my @ev;
    if ($mac) {
        # Only mark online for *live* observations. Imports from
        # dhcp.master / dhcp.extra are paper records — they don't
        # prove the device is currently reachable.
        my $src = $kv->{source} // '';
        # Liveness: an explicit live=0/1 wins — net-reserve --push pushes
        # reservations as paper records (known MAC<->name<->IP, but no proof
        # the device is up right now). Otherwise fall back to the source
        # heuristic: file imports (dhcp.master/extra) are paper, anything
        # else is a live sighting.
        my $is_live = defined $kv->{live} ? ($kv->{live} ? 1 : 0)
                    : ($src !~ /:dhcp\.(master|extra)$/);
        my %iface_args = (
            mac    => $mac,
            kind   => $kv->{iface_kind} // 'ethernet',
            vendor => $kv->{vendor},
        );
        if ($is_live) { $iface_args{online} = 1; $iface_args{live} = 1 }
        my $iface = $self->_upsert('interfaces', 'upsert_interface', %iface_args);
        push @ev, _events_from_iface_change($iface, $ip);
        if ($ip) {
            my $a = $self->_upsert('addresses', 'upsert_address',
                mac => $mac, family => $kv->{family} // 'v4', addr => $ip,
                ($is_live ? (live => 1) : ()),
                defined $kv->{source} ? (source => $kv->{source}) : ());
            push @ev, _events_for_addr_op($a, $mac, $ip);
        }
        # Producer supplied a hostname (e.g. dhcp.master importer) →
        # promote to a machine identity. name_source classifies the
        # hostnames row ('dhcp.master', 'dhcp.extra', 'config', ...).
        if ($kv->{name}) {
            $self->_associate_machine(
                $mac, $kv->{name}, $kv->{name_source} // 'config');
        }
    }
    # A pushed reservation name changes what the DHCP servers should SERVE —
    # the dnsmasq payload carries a hosts section as well as a dhcp one — but
    # nothing told them, so a push landed in the database and the servers kept
    # serving the old names until something else happened to trigger a regen.
    # Reservation create/delete/move already broadcast; push did not.
    #
    # Scoped to name-bearing pushes from net-reserve rather than every host
    # observation: _obs_host is also the scanners' entry point, and firing a
    # fleet-wide regen per discovered host would be a storm. The broadcast
    # debounces at 2s, which is protection against a bulk push, not against
    # wiring it to the wrong caller.
    if (defined $kv->{name} && length $kv->{name}
        && ($kv->{name_source} // '') eq 'dhcp_reservation') {
        $self->_broadcast_regen_dnsmasq;
    }
    return @ev;
}

# Find or create a machine by primary_name; returns its id. Used when we know
# the name but not (yet) a MAC to link — e.g. net-ssh recording a host key
# against the alias it just connected to.
sub _machine_id_for_name {
    my ($self, $name) = @_;
    return undef unless defined $name && length $name;
    my ($id) = $self->{db}->dbh->selectrow_array(
        "SELECT id FROM machines WHERE primary_name = ? LIMIT 1", undef, $name);
    return $id if $id;
    my $r = $self->_upsert('machines', 'upsert_machine',
        primary_name => $name, online => 1);
    return $r->{now}{id};
}

# kind=ssh_host_key key_id=SHA256:... [key_type=ed25519] [ip=IP] [mac=MAC]
#                   [name=NAME] [name_source=...] [source=...]
# Record an SSH host key against a machine. A host key is stable per machine,
# so a fingerprint we've seen before identifies the host even on a new IP/MAC.
# Machine resolution, strongest first: an explicit name (net-ssh knows the
# alias) wins; else a previously-recorded machine for this fingerprint (the
# floating-IP case); else the MAC's current machine. When mac+ip are present we
# also refresh their liveness, like a host observation.
sub _obs_ssh_host_key {
    my ($self, $cli, $kv) = @_;
    my $key_id = $kv->{key_id} or die "ssh_host_key: key_id required\n";
    my $mac    = $kv->{mac} ? lc $kv->{mac} : undef;
    my $ip     = $kv->{ip};
    my @ev;

    if ($mac && $ip) {
        my $iface = $self->_upsert('interfaces', 'upsert_interface',
            mac => $mac, kind => $kv->{iface_kind} // 'ethernet',
            online => 1, live => 1);
        push @ev, _events_from_iface_change($iface, $ip);
        my $a = $self->_upsert('addresses', 'upsert_address',
            mac => $mac, family => $kv->{family} // 'v4', addr => $ip, live => 1,
            defined $kv->{source} ? (source => $kv->{source}) : ());
        push @ev, _events_for_addr_op($a, $mac, $ip);
    }

    my $known = $self->{db}->host_key_machine($key_id);
    my $mid;
    if ($kv->{name}) {
        $mid = $self->_machine_id_for_name($kv->{name});
        $self->_associate_machine($mac, $kv->{name},
            $kv->{name_source} // 'ssh-hostkey') if $mac;
    } elsif ($known) {
        # Seen this key before → same machine, wherever it is now.
        $mid = $known;
        if ($mac) {
            my ($pname) = $self->{db}->dbh->selectrow_array(
                "SELECT primary_name FROM machines WHERE id = ?", undef, $known);
            $self->_associate_machine($mac, $pname, 'ssh-hostkey')
                if defined $pname && length $pname;
        }
    } elsif ($mac) {
        my $iface = $self->{db}->get_interface_by_mac($mac);
        $mid = $iface->{machine_id} if $iface && $iface->{machine_id};
    }

    $self->{db}->upsert_host_key(
        key_id => $key_id, key_type => $kv->{key_type}, machine_id => $mid);
    return @ev;
}

sub _obs_forward {
    my ($self, $cli, $kv) = @_;
    my $direction = uc($kv->{direction} // '');
    die "forward: direction must be L/R/D\n" unless $direction =~ /^[LRD]$/;
    die "forward: source_host required\n"    unless $kv->{source_host};
    die "forward: bind_port required\n"      unless defined $kv->{bind_port};

    my $bind_addr = $kv->{bind_addr};
    $bind_addr = '*' if !defined $bind_addr || $bind_addr eq '';

    # Check for existence to pick the right op for downstream subscribers.
    # upsert_forwarding_rule uses INSERT ... ON DUPLICATE KEY UPDATE and
    # returns the post-write row; we just need was-or-wasn't here.
    my $existed = $self->{db}->dbh->selectrow_array(
        "SELECT 1 FROM forwarding_rules
          WHERE source_host = ? AND direction = ?
            AND bind_addr   = ? AND bind_port = ?",
        undef, $kv->{source_host}, $direction, $bind_addr, $kv->{bind_port}
    );

    my $row = $self->{db}->upsert_forwarding_rule(
        source      => $kv->{source}      // 'ssh',
        source_host => $kv->{source_host},
        source_pid  => $kv->{source_pid},
        direction   => $direction,
        bind_addr   => $bind_addr,
        bind_port   => $kv->{bind_port},
        target_host => $kv->{target_host},
        target_port => $kv->{target_port},
        ssh_user    => $kv->{ssh_user},
        ssh_host    => $kv->{ssh_host},
        ssh_port    => $kv->{ssh_port},
        notes       => $kv->{notes},
    );
    $self->_emit_change(
        table => 'forwarding_rules',
        op    => $existed ? 'update' : 'insert',
        row   => $row,
    ) if $row;
    return;
}

sub _obs_port {
    my ($self, $cli, $kv) = @_;
    my $mac  = $kv->{mac}  or die "port: mac required\n";
    my $port = $kv->{port}; defined $port or die "port: port required\n";
    my @ev;
    my $r = $self->_upsert('ports', 'upsert_port',
        mac => $mac, port => $port,
        proto => $kv->{proto} // 'tcp',
        service => $kv->{service},
    );
    if ($r->{op} eq 'insert') {
        push @ev, { type => 'port_opened', mac => $mac,
                    details => qq({"port":$port}) };
    }
    return @ev;
}

# Threshold for emitting ping_slow: rtt must be at least 5× the
# known minimum AND at least 50ms above it. Both gates: avoids
# false positives on tiny baselines (1ms × 5 = 5ms isn't really
# "slow") and on large stable baselines (100ms × 1.5 isn't a spike).
use constant PING_SLOW_RATIO => 5.0;
use constant PING_SLOW_MIN_DELTA_MS => 50.0;

sub _obs_ping {
    my ($self, $cli, $kv) = @_;
    my $mac    = $kv->{mac}    or die "ping: mac required\n";
    my $addr   = $kv->{addr}   or die "ping: addr required\n";
    my $rtt    = $kv->{rtt_ms};
    die "ping: rtt_ms required\n" unless defined $rtt;
    die "ping: rtt_ms not numeric\n" unless $rtt =~ /^\d+(?:\.\d+)?$/;
    my $loss = $kv->{loss_pct};
    if (defined $loss) {
        die "ping: loss_pct not numeric\n" unless $loss =~ /^\d+(?:\.\d+)?$/;
    }

    my %args = (mac => $mac, addr => $addr, family => 'v4', rtt_ms => $rtt);
    $args{loss_pct} = $loss if defined $loss;
    my $r = $self->{db}->update_rtt(%args);
    return unless $r->{found};   # row missing — silent no-op (producer bug)

    # update_rtt writes directly (not via _upsert) so it doesn't auto-
    # broadcast to subscribers. Emit explicitly so net-watch and other
    # streaming consumers see the new last_rtt_ms / min_rtt_ms.
    my $row = $self->{db}->dbh->selectrow_hashref(
        "SELECT * FROM addresses WHERE mac = ? AND family = 'v4' AND addr = ?",
        undef, lc $mac, $addr
    );
    $self->_emit_change(table => 'addresses', op => 'update', row => $row)
        if $row;

    my @ev;

    # Successful ping = the interface is reachable. Flip online=1 if it
    # wasn't already; the interface_online event fires on the offline→
    # online transition (paired with the interface_offline that GONE
    # emits when all of a mac's addresses go silent). Without this,
    # a host that recovered would never log a "came back" event.
    my $iface = $self->_upsert('interfaces', 'upsert_interface',
        mac => $mac, online => 1, live => 1);
    push @ev, _events_from_iface_change($iface, $addr);

    # Emit ping_slow only on the OK→slow transition so a sustained
    # slowness doesn't generate one event per probe. The transition
    # check uses prev_last (the rtt from the previous ping cycle) —
    # if it was already slow, we already emitted then.
    my $min  = $r->{prev_min};
    my $prev = $r->{prev_last};
    if (defined $min && $min > 0
        && $rtt > PING_SLOW_RATIO * $min
        && ($rtt - $min) > PING_SLOW_MIN_DELTA_MS
        && !(defined $prev
             && $prev > PING_SLOW_RATIO * $min
             && ($prev - $min) > PING_SLOW_MIN_DELTA_MS))
    {
        push @ev, {
            type => 'ping_slow',
            mac  => $mac,
            addr => $addr,
            details => sprintf('{"min_rtt_ms":%.3f,"rtt_ms":%.3f}', $min, $rtt),
        };
    }

    return @ev;
}

# kind=link mac=NAME link_speed_mbps=N — push interface link rate.
# Source is sysfs (/sys/class/net/$IF/speed) for wired, iw for wifi;
# producer is bin/net-link-stats. Silent no-op if the interface row
# doesn't exist yet (the producer should know its own MACs).
sub _obs_link {
    my ($self, $cli, $kv) = @_;
    my $mac = $kv->{mac} or die "link: mac required\n";
    my $sp  = $kv->{link_speed_mbps};
    die "link: link_speed_mbps required\n" unless defined $sp;
    die "link: link_speed_mbps not an integer\n" unless $sp =~ /^-?\d+$/;
    my $rows = $self->{db}->update_link_speed(
        mac => $mac, link_speed_mbps => $sp + 0
    );
    if ($rows) {
        # Re-fetch + emit so streaming consumers see the new value.
        my $row = $self->{db}->dbh->selectrow_hashref(
            "SELECT * FROM interfaces WHERE mac = ?", undef, lc $mac
        );
        $self->_emit_change(table => 'interfaces', op => 'update', row => $row)
            if $row;
    }
    return ();
}

# kind=isp_link gateway=NAME isp=NAME [iface=...] [mac=...] [auth_type=...]
#   [auth_user=...] [status=active|standby|broken|unknown] [notes=...]
# Records that a gateway machine connects (or could connect) to a
# given ISP via the named iface, with the listed credentials. Public-
# readable. Resolves the gateway name → machine_id by primary_name.
sub _obs_isp_link {
    my ($self, $cli, $kv) = @_;
    my $gw  = $kv->{gateway} or die "isp_link: gateway required\n";
    my $isp = $kv->{isp}     or die "isp_link: isp required\n";
    my $mid = $self->_machine_id_by_name($gw)
        or die "isp_link: no machine named '$gw'\n";
    my $r = $self->_upsert('isp_links', 'upsert_isp_link',
        gateway_machine_id => $mid,
        isp_name           => $isp,
        iface              => $kv->{iface},
        mac                => $kv->{mac},
        auth_type          => $kv->{auth_type},
        auth_user          => $kv->{auth_user},
        status             => $kv->{status},
        notes              => $kv->{notes},
    );
    return ();
}

# kind=isp_link_delete gateway=NAME isp=NAME — removes the link
# (and via FK CASCADE, any matching secret).
sub _obs_isp_link_delete {
    my ($self, $cli, $kv) = @_;
    my $gw  = $kv->{gateway} or die "isp_link_delete: gateway required\n";
    my $isp = $kv->{isp}     or die "isp_link_delete: isp required\n";
    my $mid = $self->_machine_id_by_name($gw)
        or die "isp_link_delete: no machine named '$gw'\n";
    # Snapshot the row first so we can emit a delete event.
    my $row = $self->{db}->dbh->selectrow_hashref(
        "SELECT * FROM isp_links
          WHERE gateway_machine_id = ? AND isp_name = ?",
        undef, $mid, $isp
    );
    $self->{db}->delete_isp_link(gateway_machine_id => $mid, isp_name => $isp);
    $self->_emit_change(table => 'isp_links', op => 'delete', row => $row)
        if $row;
    return ();
}

# kind=isp_secret gateway=NAME isp=NAME secret=PASS — stores or
# updates the credential. Restricted: requires either a loopback
# peer or an authenticated connection (matching the SUBSCRIBE gate
# on isp_secrets).
sub _obs_isp_secret {
    my ($self, $cli, $kv) = @_;
    unless ($self->_auth_is_full($cli)) {
        die "isp_secret: requires full-scope AUTH (or loopback peer)\n";
    }
    my $gw     = $kv->{gateway} or die "isp_secret: gateway required\n";
    my $isp    = $kv->{isp}     or die "isp_secret: isp required\n";
    my $secret = $kv->{secret};
    die "isp_secret: secret required\n" unless defined $secret;
    my $mid = $self->_machine_id_by_name($gw)
        or die "isp_secret: no machine named '$gw'\n";
    # The corresponding isp_links row must exist (FK).
    my ($exists) = $self->{db}->dbh->selectrow_array(
        "SELECT 1 FROM isp_links
          WHERE gateway_machine_id = ? AND isp_name = ?",
        undef, $mid, $isp
    );
    die "isp_secret: no isp_link for $gw/$isp (create with isp_link first)\n"
        unless $exists;
    $self->{db}->upsert_isp_secret(
        gateway_machine_id => $mid,
        isp_name           => $isp,
        auth_secret        => $secret,
    );
    return ();
}

# kind=lost_device_delete subnet=CIDR mac=MAC — clears the
# lost_devices row that net-find-lost created. Used by the recovery
# scripts after they've put a wandering device back at its proper
# IP, so the device doesn't keep showing on the "Lost devices"
# page.
sub _obs_lost_device_delete {
    my ($self, $cli, $kv) = @_;
    my $subnet = $kv->{subnet} or die "lost_device_delete: subnet required\n";
    my $mac    = $kv->{mac}    or die "lost_device_delete: mac required\n";
    # Snapshot the row first so we can broadcast a delete event.
    my $row = $self->{db}->dbh->selectrow_hashref(
        "SELECT * FROM lost_devices WHERE subnet = ? AND mac = ?",
        undef, $subnet, lc $mac
    );
    $self->{db}->delete_lost_device(subnet => $subnet, mac => $mac);
    $self->_emit_change(table => 'lost_devices', op => 'delete', row => $row)
        if $row;
    return ();
}

# kind=peer_cap_set peer=NAME caps=cap1,cap2[,...] — grant the
# listed capabilities to a peer in THIS daemon's local authority
# table. Persisted to /etc/net-mgr/peers. Requires AUTH (or
# loopback) because changing who can be master is a privileged op.
sub _obs_peer_cap_set {
    my ($self, $cli, $kv) = @_;
    unless ($self->_auth_is_full($cli)) {
        die "peer_cap_set: requires full-scope AUTH (or loopback peer)\n";
    }
    my $peer = $kv->{peer} or die "peer_cap_set: peer required\n";
    die "peer_cap_set: bad peer name '$peer'\n"
        unless $peer =~ /^[\w.-]+$/;
    my $caps = _split_caps($kv->{caps});
    $self->{cluster}{peer_caps}{$peer} = $caps;
    my $err = _write_peers_file($self->{cluster}{peers_file},
                                $self->{cluster}{peer_caps});
    die "peer_cap_set: write failed: $err\n" if $err;
    $self->_log("peer_cap_set $peer = " . join(',', @$caps));
    return ();
}

# kind=peer_cap_clear peer=NAME — remove the peer from this
# daemon's local authority table entirely. Same auth gate.
sub _obs_peer_cap_clear {
    my ($self, $cli, $kv) = @_;
    unless ($self->_auth_is_full($cli)) {
        die "peer_cap_clear: requires full-scope AUTH (or loopback peer)\n";
    }
    my $peer = $kv->{peer} or die "peer_cap_clear: peer required\n";
    delete $self->{cluster}{peer_caps}{$peer};
    my $err = _write_peers_file($self->{cluster}{peers_file},
                                $self->{cluster}{peer_caps});
    die "peer_cap_clear: write failed: $err\n" if $err;
    $self->_log("peer_cap_clear $peer");
    return ();
}

# Atomic rewrite of the peers file. Writes to a sibling tempfile
# and renames over the target, so a partial write can never leave
# a corrupt table. Existing comments / formatting in the file are
# NOT preserved — the daemon owns this file when it's writing it.
# Operator hand-edits should happen with the daemon down (and would
# need to be re-checked against any in-memory state on restart).
# Returns undef on success, an error string otherwise.
sub _write_peers_file {
    my ($path, $caps) = @_;
    my $tmp = "$path.tmp.$$";
    open my $fh, '>', $tmp or return "open $tmp: $!";
    print $fh "# /etc/net-mgr/peers — local authority table\n";
    print $fh "# managed by net-mgr (OBSERVE kind=peer_cap_set/clear)\n";
    print $fh "# format: name: cap1, cap2, ...\n\n";
    for my $name (sort keys %$caps) {
        my $list = join(', ', @{ $caps->{$name} || [] });
        printf $fh "%-20s: %s\n", $name, $list;
    }
    close $fh or return "close $tmp: $!";
    chmod 0644, $tmp;
    rename $tmp, $path or return "rename $tmp $path: $!";
    return undef;
}

sub _machine_id_by_name {
    my ($self, $name) = @_;
    my ($id) = $self->{db}->dbh->selectrow_array(
        "SELECT id FROM machines WHERE primary_name = ? LIMIT 1",
        undef, $name
    );
    return $id;
}

# Lets clients persist arbitrary events without DB credentials. Used by
# net-roam to record wifi_deauth (so the next run can honor a cooldown).
# The dispatch loop in _handle_observe runs returned events through
# _log_event, which writes the row and broadcasts to subscribers.
sub _obs_event {
    my ($self, $cli, $kv) = @_;
    my $type = $kv->{type} or die "event: type required\n";
    return ({
        type    => $type,
        mac     => $kv->{mac},
        addr    => $kv->{addr},
        details => $kv->{details},
    });
}

# ---- dnsmasq event-socket listeners ----------------------------------
#
# Each --event-listen=HOST:PORT-equipped dnsmasq we can reach gets a
# persistent TCP connection from inside this daemon. Sockets are added
# to the same IO::Select that handles client traffic, so events flow
# through the existing main-loop dispatch with no extra threads.

use IO::Socket::INET ();

# Periodic: scan the DB for hosts likely to be running dnsmasq (port
# 53 or 67 known open) and try to connect to their event-listen port,
# default 7533. Re-attempt every minute by default; once attached the
# socket stays in select() forever.
# ---- uplink probe + failover ------------------------------------------
#
# net-uplink-probe owns probing and the DB row; this owns deciding. Keeping them
# apart matters: two implementations of "is this uplink up" would drift, and the
# probe already maintains consecutive_failures, which is the hysteresis counter.
#
# Evaluate BEFORE probing, so a tick acts on the rows the previous probe wrote
# rather than on rows a child process has not finished updating yet.
sub _uplink_tick {
    my ($self) = @_;
    $self->_uplink_failover_eval;

    return unless %{ $self->{config}{uplinks} || {} };
    my $pid = fork();
    if (!defined $pid) { $self->_log("uplink: fork failed: $!"); return }
    if ($pid) { $self->{triggers}{$pid} = { name => 'uplink', started_at => time() }; return }
    for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
    for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
    { no warnings; exec '/usr/local/bin/net-uplink-probe', '--quiet' }
    POSIX::_exit(127);
}

# Is this interface carrying? operstate is the kernel's own answer, so it costs
# nothing and cannot disagree with reality the way remembered state can.
sub _link_is_up {
    my ($self, $dev) = @_;
    return 0 unless length($dev // '');
    open my $fh, '<', "/sys/class/net/$dev/operstate" or return 0;
    chomp(my $s = <$fh> // '');
    close $fh;
    return $s eq 'up' ? 1 : 0;
}

# Converge the backup to the state the primary's health implies. Deliberately NOT
# latched on our own past actions: a latch only ever lowers a link it raised
# itself, so a backup that was already up when the daemon started would stay up
# for ever - which is the opposite of "the backup should not be active unless the
# primary has failed". Reading operstate instead means the desired state is
# enforced no matter who last touched the link, including a human.
#
# Rate-limited, because an uplink that flaps would otherwise cycle a radio every
# minute.
sub _uplink_failover_eval {
    my ($self) = @_;
    my $cfg = $self->{config}{uplink_failover} || {};
    return unless lc($cfg->{mode} // 'off') eq 'on';
    my ($pri, $bak) = ($cfg->{primary} // '', $cfg->{backup} // '');
    return unless length $pri && length $bak;

    my $rows = eval {
        $self->{db}->dbh->selectall_arrayref(
            "SELECT * FROM uplinks", { Slice => {} }) } || [];
    my %by = map { ($_->{label} // '') => $_ } @$rows;
    my $p = $by{$pri} or return;          # nothing probed yet

    my $st   = $self->{uplink_state} ||= {};
    my $now  = time();
    my $gap  = $cfg->{min_gap} // 120;
    my $conn = $cfg->{backup_conn} // '';
    my $dev  = $cfg->{backup_dev}  // '';

    # A device beats a connection name: `nmcli device connect <dev>` picks the
    # matching profile itself, so the profile never has to be known - and on a
    # node reachable only over the mesh it CANNOT be known, because no poll probe
    # returns nmcli output. nmcli's verbs differ between the two forms
    # (device connect/disconnect vs connection up/down), hence the mapping.
    my @cmd_up   = length $dev  ? ('nmcli','device','connect',$dev)
                 : length $conn ? ('nmcli','connection','up',$conn) : ();
    my @cmd_down = length $dev  ? ('nmcli','device','disconnect',$dev)
                 : length $conn ? ('nmcli','connection','down',$conn) : ();
    my $target   = length $dev ? "device '$dev'" : "connection '$conn'";

    my $act = sub {
        my ($what, $why) = @_;           # $what is 'up' or 'down'
        my @cmd = $what eq 'up' ? @cmd_up : @cmd_down;
        if (!@cmd) {
            return if $st->{warned_no_conn};
            $st->{warned_no_conn} = 1;
            $self->_log("uplink_failover: would bring the backup $what ($why) but "
                      . "neither [uplink_failover] backup_dev nor backup_conn is "
                      . "set - name the interface (simplest) or the NM profile");
            return;
        }
        if (($now - ($st->{last_action} // 0)) < $gap) {
            $self->_log("uplink_failover: holding off '$what' on $target ($why) - "
                      . "last action " . ($now - ($st->{last_action} // 0))
                      . "s ago, min_gap=${gap}s");
            return;
        }
        $st->{last_action} = $now;
        $st->{backup_up}   = ($what eq 'up') ? 1 : 0;
        eval { $self->_log_event(type => "uplink_backup_$what",
                                 detail => "$why; " . join(' ', @cmd)) };
        my $pid = fork();
        if (!defined $pid) { $self->_log("uplink_failover: fork failed: $!"); return }
        if ($pid) { $self->{triggers}{$pid} = { name => "uplink-$what",
                                                started_at => $now }; return }
        for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
        for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
        { no warnings; exec @cmd }
        POSIX::_exit(127);
    };

    # What the interface is actually doing right now. With backup_conn (a profile
    # rather than a device) we have no interface to read, so fall back to the
    # remembered state for that form only.
    my $is_up = length $dev ? $self->_link_is_up($dev)
                            : ($st->{backup_up} ? 1 : 0);

    if (($p->{last_status} // '') eq 'fail') {
        $st->{good} = 0;
        my $fails = $p->{consecutive_failures} // 0;
        my $need  = $cfg->{down_after} // 3;
        return if $fails < $need;
        return if $is_up;                              # already carrying
        $act->('up', "primary '$pri' failed $fails consecutive probes (>= $need)");
        return;
    }

    if (($p->{last_status} // '') eq 'ok') {
        $st->{good} = ($st->{good} // 0) + 1;
        my $need = $cfg->{up_after} // 3;
        return unless $is_up;                          # already down
        return if $st->{good} < $need;
        $act->('down', "primary '$pri' healthy for $st->{good} consecutive probes "
                     . "(>= $need); the backup should not carry an idle "
                     . "association while the primary is fine");
    }
    # 'unknown' deliberately does nothing: a probe that has not run yet is not
    # evidence of failure, and acting on it would raise the backup at boot.
}

sub _check_dnsmasq_listeners {
    my ($self) = @_;
    my $cfg = $self->{config}{scanner} // {};
    my $port  = $cfg->{dnsmasq_event_port}           // 7533;
    my $every = $cfg->{dnsmasq_event_check_interval} // 60;
    my $now = time();
    $self->{periodic_last} //= {};
    return if ($now - ($self->{periodic_last}{dnsmasq_listeners} // 0)) < $every;
    $self->{periodic_last}{dnsmasq_listeners} = $now;

    my $rows = $self->{db}->dbh->selectall_arrayref(<<'SQL', { Slice => {} });
        SELECT DISTINCT a.addr
          FROM addresses a
          JOIN ports     p ON p.mac = a.mac
         WHERE a.family = 'v4'
           AND p.port IN (53, 67)
SQL
    for my $r (@$rows) {
        my $key = "$r->{addr}:$port";
        next if $self->{dnsmasq_listeners}{$key};
        $self->_try_connect_dnsmasq($r->{addr}, $port);
    }

    # Nodes named in event_expect are judged even if this process has never
    # seen them attached - that is the point of naming them, since the
    # "ever attached" knowledge does not survive a daemon restart. Attempt
    # them too, so an expected-but-absent node accrues a loss time.
    for my $h (grep { length } split /[\s,]+/,
               ($self->{config}{dnsmasq}{event_expect} // '')) {
        my $key = "$h:$port";
        next if $self->{dnsmasq_listeners}{$key};
        ($self->{dnsmasq_attach}{$key} ||= { host => $h, port => $port })
            ->{expected} = 1;
        $self->_try_connect_dnsmasq($h, $port);
    }

    $self->_dnsmasq_attach_audit($port);
}

# A dnsmasq that has stopped answering on its event port has either been killed
# or replaced by the distro build (which has no --event-listen), and until now
# that was entirely silent: the socket simply stopped producing events. Judge
# only nodes we have seen attached, or that event_expect names, so a node
# legitimately running stock is never nagged.
sub _dnsmasq_attach_audit {
    my ($self, $port) = @_;
    my $cfg = $self->{config}{dnsmasq} || {};
    return unless ($cfg->{event_watch} // 1);
    my $after = $cfg->{event_lost_after} // 300;
    my $now   = time();

    for my $key (sort keys %{ $self->{dnsmasq_attach} || {} }) {
        my $st = $self->{dnsmasq_attach}{$key};
        next if $self->{dnsmasq_listeners}{$key};          # attached: nothing to say
        next unless $st->{ever_attached} || $st->{expected};
        next unless $st->{lost_at};
        next if $st->{alarmed};
        my $down = $now - $st->{lost_at};
        next if $down < $after;

        $st->{alarmed} = 1;
        my $how = $st->{ever_attached} ? 'was attached earlier this run'
                                       : 'named in [dnsmasq] event_expect';
        eval {
            $self->_log_event(
                type   => 'dnsmasq_event_lost',
                addr   => $st->{host},
                detail => sprintf(
                    "no event socket for %ds (%s; %s). The patched dnsmasq is "
                  . "gone or replaced by stock, which has no --event-listen. "
                  . "Fix: net-cluster --peers %s --auth dnsmasq-switch "
                  . "variant=custom force=1",
                    $down, $how, $st->{last_err} // 'refused', $st->{host}),
            );
        };
        $self->_log("dnsmasq event socket LOST on $key for ${down}s — "
                  . ($cfg->{event_reapply} ? "re-applying" : "not re-applying "
                     . "([dnsmasq] event_reapply = 0)"));

        next unless $cfg->{event_reapply};
        my $cap = $cfg->{event_reapply_max} // 3;
        if (($st->{reapplies} // 0) >= $cap) {
            $self->_log("dnsmasq reapply for $key suppressed: hit "
                      . "event_reapply_max=$cap this run");
            next;
        }
        $st->{reapplies} = ($st->{reapplies} // 0) + 1;
        $self->_dnsmasq_reapply_custom($st->{host});
    }
}

# Ask the node to re-apply variant=custom. force=1 is what makes this work at
# all: without it the shim sees the node is already 'custom' per its state file
# and exits 0 having done nothing. Forked, because the main loop must not block
# on a peer that is by definition in a bad way.
sub _dnsmasq_reapply_custom {
    my ($self, $host) = @_;
    my $pid = fork();
    if (!defined $pid) { $self->_log("dnsmasq reapply: fork failed: $!"); return }
    if ($pid) { $self->{triggers}{$pid} = { name => 'dnsmasq-reapply',
                                            started_at => time() }; return }
    # child
    for my $c (values %{ $self->{clients}   }) { close $c->{sock} if $c->{sock} }
    for my $l (values %{ $self->{listeners} }) { close $l->{sock} if $l->{sock} }
    my $ok = eval {
        require NetMgr::Client;
        my $c = NetMgr::Client->new(listen => "$host:7531", timeout => 8);
        $c->hello(consumer => "dnsmasq-reapply.$$");
        $c->auth;    # must be signed: dnsmasq_switch is may_update-gated
        $c->observe(kind => 'dnsmasq_switch', variant => 'custom', force => 1);
        $c->bye;
        1;
    };
    $self->_log("dnsmasq reapply to $host " . ($ok ? "sent" : "FAILED: $@"));
    POSIX::_exit($ok ? 0 : 1);
}

sub _try_connect_dnsmasq {
    my ($self, $host, $port) = @_;
    my $key = "$host:$port";
    my $st  = $self->{dnsmasq_attach}{$key} ||= { host => $host, port => $port };
    my $sock = IO::Socket::INET->new(
        PeerAddr => $host, PeerPort => $port,
        Proto    => 'tcp', Timeout => 1,
    );
    if (!$sock) {
        # Only interesting once we know this node HAD the patched build; a plain
        # refusal from a stock dnsmasq is normal and must stay silent.
        $st->{fails}++;
        $st->{last_err} = $! // 'connect failed';
        $st->{lost_at} //= time() if $st->{ever_attached};
        return;
    }
    $sock->blocking(0);
    $self->{dnsmasq_listeners}{$key} = {
        sock => $sock, host => $host, port => $port, buffer => '',
    };
    $self->{select}->add($sock);
    my $was_alarmed = $st->{alarmed};
    $st->{ever_attached}  = 1;
    $st->{attached_since} = time();
    $st->{fails}          = 0;
    delete $st->{lost_at};
    delete $st->{alarmed};
    $self->_log("dnsmasq listener attached to $key");
    # Only announce recovery if we announced the loss, or every restart of a
    # healthy dnsmasq would produce a pair of events nobody asked for.
    if ($was_alarmed) {
        eval { $self->_log_event(type => 'dnsmasq_event_recovered', addr => $host,
                                 detail => "event socket back on port $port") };
    }
}

sub _drop_dnsmasq_listener {
    my ($self, $key) = @_;
    my $L = delete $self->{dnsmasq_listeners}{$key} // return;
    $self->{select}->remove($L->{sock});
    eval { $L->{sock}->close };
    # Timestamp the loss but do NOT alarm here: a dnsmasq restart drops the
    # socket for a second or two, and an event per restart is noise. The audit
    # decides, once the absence has lasted.
    my $st = $self->{dnsmasq_attach}{$key} ||= {};
    $st->{lost_at} //= time();
    $self->_log("dnsmasq listener dropped from $key");
}

sub _handle_dnsmasq_data {
    my ($self, $key) = @_;
    my $L = $self->{dnsmasq_listeners}{$key} or return;
    my $buf;
    my $n = sysread $L->{sock}, $buf, 4096;
    if (!defined $n || $n == 0) {
        $self->_drop_dnsmasq_listener($key);
        return;
    }
    $L->{buffer} .= $buf;
    while ($L->{buffer} =~ s/^([^\n]*)\n//) {
        $self->_dnsmasq_line($1, $key);
    }
}

# ---- event-socket AUTH -------------------------------------------------
#
# Our dnsmasq fork will not say anything until the consumer proves who it
# is: it sends AUTH-REQUIRED with a nonce, we return an SSHSIG over that
# nonce, and it checks the signature against the allowed-signers file nas3
# deploys alongside the dnsmasq install. A build without the gate, or a
# gateway whose key has not landed yet, never sends the challenge, so none
# of this costs anything there.
#
# The namespace is PINNED to netmgr-event rather than taken from the ns= the
# server advertises. A hostile listener could otherwise nominate 'net-mgr'
# and collect from us a signature valid for the control plane's own AUTH
# exchange, turning a lease feed into a credential oracle.
my $EVENT_SIG_NS = 'netmgr-event';

sub _shq {
    my ($s) = @_;
    return "''" unless defined $s && length $s;
    return $s if $s =~ m{^[A-Za-z0-9_./=,\@:-]+$};
    (my $q = $s) =~ s/'/'\''/g;
    return "'$q'";
}

# The daemon runs as root, so it signs with the node's ssh HOST key and
# calls itself by its short hostname; that needs no new key material and
# no agent. Both are overridable for a node whose identity differs.
sub _dnsmasq_event_identity {
    my ($self) = @_;
    my $cfg = $self->{config}{dnsmasq} // {};
    # Sign with the same host key install-on published. It writes the RSA one
    # by default - the fleet's usual choice - so prefer that and fall back,
    # rather than signing with a key the gateway was never given.
    my $key = $cfg->{event_key};
    unless (defined $key && length $key) {
        for my $cand ('/etc/ssh/ssh_host_rsa_key', '/etc/ssh/ssh_host_ed25519_key') {
            next unless -r $cand;
            $key = $cand;
            last;
        }
        $key = '/etc/ssh/ssh_host_rsa_key' unless defined $key;
    }
    # install-on stamps the published key with the comment netmgr@<host>, and
    # the gate derives its principal from that comment then host-wildcards it
    # to netmgr@*, exactly as NetMgr::Auth does. So present netmgr@<us>: the
    # host part is ignored on purpose, and the key is what actually proves it.
    my $who = $cfg->{event_principal};
    unless (defined $who && length $who) {
        require Sys::Hostname;
        my $h = Sys::Hostname::hostname();
        $h = '' unless defined $h;
        my $dot = index($h, '.');
        $h = substr($h, 0, $dot) if $dot >= 0;
        $who = 'netmgr@' . $h;
    }
    return ($key, $who);
}

sub _dnsmasq_event_auth {
    my ($self, $key, $nonce) = @_;
    my $L = $self->{dnsmasq_listeners}{$key} or return;
    my ($key_file, $principal) = $self->_dnsmasq_event_identity;

    unless (-r $key_file) {
        $self->_log("dnsmasq $key: challenged, but signing key '$key_file' "
                  . "is unreadable - cannot attach");
        return $self->_drop_dnsmasq_listener($key);
    }

    require File::Temp;
    my $tn = File::Temp->new;
    binmode $tn; print $tn $nonce; $tn->flush;
    my $ts = File::Temp->new(SUFFIX => '.sig');

    # setsid/timeout for the same reason NetMgr::Client does it: an
    # encrypted key makes ssh-keygen block on /dev/tty, which would wedge
    # the daemon's whole main loop rather than just this connection.
    my $base = "ssh-keygen -q -Y sign -n $EVENT_SIG_NS -f " . _shq($key_file)
             . " < " . _shq($tn->filename)
             . " > " . _shq($ts->filename) . " 2>/dev/null";
    my $has_timeout = -x '/usr/bin/timeout' || -x '/bin/timeout';
    my $has_setsid  = -x '/usr/bin/setsid'  || -x '/bin/setsid';
    my $cmd = ($has_timeout || $has_setsid)
        ? join(' ', ($has_timeout ? ('timeout', '8') : ()),
                    ($has_setsid  ? ('setsid')       : ()),
                    'sh', '-c', _shq($base))
        : $base;

    if (system($cmd) != 0) {
        $self->_log("dnsmasq $key: could not sign the challenge with "
                  . "'$key_file' - cannot attach");
        return $self->_drop_dnsmasq_listener($key);
    }
    open my $sf, '<', $ts->filename
        or return $self->_drop_dnsmasq_listener($key);
    my $sig = do { local $/; <$sf> };
    close $sf;
    unless (defined $sig && $sig =~ /BEGIN SSH SIGNATURE/) {
        $self->_log("dnsmasq $key: ssh-keygen produced no signature");
        return $self->_drop_dnsmasq_listener($key);
    }

    # Block only for this write: the signature is one small burst and a
    # partial non-blocking write would desynchronise the handshake.
    $L->{sock}->blocking(1);
    my $ok = eval { my $fh = $L->{sock}; print $fh "AUTH principal=$principal\n", $sig; 1 };
    eval { $L->{sock}->blocking(0) };
    return $self->_drop_dnsmasq_listener($key) unless $ok;
    $self->_log("dnsmasq $key: answered challenge as '$principal'");
}

# Control lines from the event socket; everything else is a lease event.
sub _dnsmasq_line {
    my ($self, $line, $key) = @_;
    if ($line =~ /^AUTH-REQUIRED\b/) {
        my ($nonce) = $line =~ /\bnonce=([0-9a-f]{8,})/;
        return $self->_dnsmasq_event_auth($key, $nonce) if defined $nonce;
        $self->_log("dnsmasq $key: AUTH-REQUIRED without a usable nonce");
        return $self->_drop_dnsmasq_listener($key);
    }
    if ($line =~ /^ERR\b/) {
        $self->_log("dnsmasq $key: refused our identity ($line)");
        return $self->_drop_dnsmasq_listener($key);
    }
    return if $line =~ /^OK\b/;
    # The build announces itself the moment it starts sending state. Record it
    # against the attachment so the fleet knows WHICH dnsmasq each node runs -
    # previously unanswerable over the mesh, because no probe reads a remote
    # file and the socket's mere existence only proved "some build with
    # --event-listen". A change in the string is worth an event: it means the
    # binary underneath a node moved, which is exactly the class of thing that
    # went unnoticed before.
    if ($line =~ /^VERSION\s/) {
        my %v;
        while ($line =~ /\b([\w-]+)=(\S+)/g) { $v{$1} = $2 }
        my $st  = $self->{dnsmasq_attach}{$key} ||= {};
        my $was = $st->{version};
        $st->{version}    = $v{dnsmasq} // '?';
        $st->{proto}      = $v{proto};
        $st->{event_auth} = $v{auth};
        $self->_log("dnsmasq at $key is version $st->{version}"
                  . " (proto=" . ($v{proto} // '-')
                  . " auth=" . ($v{auth} // '-') . ")");
        if (defined $was && $was ne $st->{version}) {
            eval { $self->_log_event(
                type   => 'dnsmasq_version_changed',
                addr   => $st->{host} // ($key =~ /^([^:]+)/ ? $1 : $key),
                detail => "dnsmasq on this node changed from $was to $st->{version}") };
        }
        return;
    }
    return $self->_process_dnsmasq_event($line, $key);
}

# Wire format from src/event-socket.c in our patched dnsmasq:
#   EVENT action=<add|del|old|have> ts=<unix> mac=<hex:..> ip=<v4|v6>
#         hostname=<name>
sub _process_dnsmasq_event {
    my ($self, $line, $key) = @_;
    return unless $line =~ /^EVENT\s/;
    my %kv;
    while ($line =~ /\b([\w-]+)=(\S+)/g) { $kv{$1} = $2 }
    my $action = $kv{action} // '';
    my $mac    = $kv{mac};
    my $ip     = $kv{ip};
    return unless $mac && $ip;

    my @ev;
    if ($action =~ /^(?:add|old|have)$/) {
        my $iface = $self->_upsert('interfaces', 'upsert_interface',
            mac => $mac, online => 1, live => 1);
        push @ev, _events_from_iface_change($iface, $ip);
        my $a = $self->_upsert('addresses', 'upsert_address',
            mac => $mac, family => ($ip =~ /:/ ? 'v6' : 'v4'),
            addr => $ip, live => 1, source => "$key:dnsmasq");
        push @ev, _events_for_addr_op($a, $mac, $ip);
        # expires, not ts: ts is when dnsmasq emitted the line, the lease's own
        # expiry is a separate field. Omitted when 0/absent, which is dnsmasq's
        # encoding of an INFINITE lease and the same thing net-import-dnsmasq
        # does with the identical value from the lease file — a NULL expires is
        # then read as a static binding rather than as "expired".
        #
        # This was missing entirely, so every lease learned from the event socket
        # was immortal: NULL expiry means gather() never ages the address out of
        # net-reserve's map and purge_expired_leases (WHERE expires IS NOT NULL)
        # can never remove the row.
        $self->_upsert('dhcp_leases', 'upsert_lease',
            mac      => $mac,
            ip       => $ip,
            hostname => $kv{hostname},
            ($kv{expires} ? (expires => $kv{expires}) : ()),
        );
        $self->_associate_machine($mac, $kv{hostname}, 'dhcp')
            if $kv{hostname};
    }
    elsif ($action eq 'del') {
        my $r = $self->_upsert('interfaces', 'upsert_interface',
            mac => $mac, online => 0);
        if ($r->{op} eq 'update'
            && grep { $_ eq 'online' } @{ $r->{changed_fields} })
        {
            push @ev, { type => 'interface_offline', mac => $mac };
        }
    }
    $self->_log_event(%$_) for @ev;
}

# ---- forward backend (iptables / socat) -----------------------------
#
# Two implementations behind one interface so the FORWARD verb doesn't
# care which is in use. Iptables is preferred when available because
# it's stateless from the daemon's POV (one rule, no child process to
# supervise). Socat is the no-root fallback.
#
# Forward record shape:
#   { method => 'iptables',
#     slot   => 5901,
#     target => '192.168.15.104:5900',
#     cookie => 'net-mgr:fwd:42:5901',   # iptables comment marker
#   }
#   { method => 'socat',
#     slot   => 5901,
#     target => '192.168.15.104:5900',
#     pid    => 12345,
#   }

sub _forward_method {
    my ($self) = @_;
    return $self->{_fwd_method_cache}
        if exists $self->{_fwd_method_cache};

    # Allow explicit pin via [forward] method = iptables|socat in the
    # daemon config. Otherwise probe.
    my $cfg_method = eval { $self->{config}{forward}{method} } // 'auto';
    if ($cfg_method eq 'iptables' || $cfg_method eq 'socat') {
        $self->_log("forward backend pinned to '$cfg_method' by config");
        return $self->{_fwd_method_cache} = $cfg_method;
    }

    # Auto: prefer iptables if we can run it AND we're root.
    if ($> == 0 && _have_cmd('iptables')) {
        # Enable route_localnet on lo; harmless if already on. Required
        # for OUTPUT-chain DNAT from 127.0.0.1/* to a non-loopback dest.
        system('sysctl', '-q', '-w',
               'net.ipv4.conf.lo.route_localnet=1') == 0
            or $self->_log("warn: sysctl route_localnet=1 failed (rc=$?)");
        $self->_log("forward backend = iptables (root + iptables found)");
        return $self->{_fwd_method_cache} = 'iptables';
    }
    if (_have_cmd('socat')) {
        $self->_log("forward backend = socat (no iptables / not root)");
        return $self->{_fwd_method_cache} = 'socat';
    }
    $self->_log("warn: no forward backend available (need iptables+root or socat)");
    return $self->{_fwd_method_cache} = '';
}

sub _have_cmd {
    my ($cmd) = @_;
    for my $d (split /:/, $ENV{PATH} // '/usr/sbin:/sbin:/usr/bin:/bin') {
        return 1 if -x "$d/$cmd";
    }
    return 0;
}

sub _install_forward {
    my ($self, %args) = @_;
    my $slot   = $args{slot}   or croak "slot required";
    my $target = $args{target} or croak "target required";
    my $owner  = $args{owner}  // 'anon';
    my $fd     = $args{fd}     // 0;

    my $method = $self->_forward_method
        or croak "no forward backend available";

    if ($method eq 'iptables') {
        return $self->_iptables_install($slot, $target, $fd);
    } else {
        return $self->_socat_install($slot, $target);
    }
}

sub _remove_forward {
    my ($self, $f) = @_;
    return unless ref $f;
    if ($f->{method} eq 'iptables') {
        return $self->_iptables_remove($f);
    } elsif ($f->{method} eq 'socat') {
        return $self->_socat_remove($f);
    }
    croak "unknown forward method '$f->{method}'";
}

# OUTPUT-chain DNAT in the nat table. -d 127.0.0.1 matches the
# loopback destination that ssh's local end of `ssh -L slot:127.0.0.1:slot`
# will connect to. Comment marker carries fd so cleanup-on-disconnect
# can identify our own rules even if state is lost mid-restart.
sub _iptables_install {
    my ($self, $slot, $target, $fd) = @_;
    my ($ip, $port) = split /:/, $target, 2;
    my $cookie = "net-mgr:fwd:$$:$fd:$slot";
    my @cmd = ('iptables', '-t', 'nat', '-I', 'OUTPUT',
               '-p', 'tcp', '-d', '127.0.0.1', '--dport', $slot,
               '-m', 'comment', '--comment', $cookie,
               '-j', 'DNAT', '--to-destination', "$ip:$port");
    my $rc = system(@cmd);
    if ($rc != 0) {
        croak "iptables install rc=" . ($rc >> 8);
    }
    return {
        method => 'iptables',
        slot   => $slot,
        target => $target,
        cookie => $cookie,
    };
}

sub _iptables_remove {
    my ($self, $f) = @_;
    my ($ip, $port) = split /:/, $f->{target}, 2;
    my @cmd = ('iptables', '-t', 'nat', '-D', 'OUTPUT',
               '-p', 'tcp', '-d', '127.0.0.1', '--dport', $f->{slot},
               '-m', 'comment', '--comment', $f->{cookie},
               '-j', 'DNAT', '--to-destination', "$ip:$port");
    my $rc = system(@cmd);
    croak "iptables remove rc=" . ($rc >> 8) if $rc != 0;
    return 1;
}

# Socat fallback — listens on 127.0.0.1:slot, forks per connection,
# proxies to the target. Detached so a daemon restart doesn't kill
# them, but tracked by pid for explicit teardown.
sub _socat_install {
    my ($self, $slot, $target) = @_;
    my ($ip, $port) = split /:/, $target, 2;
    my $pid = fork;
    croak "fork: $!" unless defined $pid;
    if ($pid == 0) {
        # child: run socat, replacing this process
        POSIX::setsid();
        open STDIN,  '<', '/dev/null';
        open STDOUT, '>>', '/dev/null';
        open STDERR, '>>', '/dev/null';
        exec 'socat',
            "TCP-LISTEN:$slot,bind=127.0.0.1,fork,reuseaddr",
            "TCP:$ip:$port";
        exit 127;
    }
    # parent: tiny grace period, then check it didn't exit immediately
    select(undef, undef, undef, 0.1);
    if (waitpid($pid, POSIX::WNOHANG()) == $pid) {
        croak "socat exited immediately (rc=" . ($? >> 8) . ")";
    }
    return {
        method => 'socat',
        slot   => $slot,
        target => $target,
        pid    => $pid,
    };
}

sub _socat_remove {
    my ($self, $f) = @_;
    my $pid = $f->{pid} or return 1;
    kill 'TERM', $pid;
    # Brief wait for it to die; SIGKILL if it doesn't.
    for (1..10) {
        return 1 if waitpid($pid, POSIX::WNOHANG()) == $pid;
        select(undef, undef, undef, 0.05);
    }
    kill 'KILL', $pid;
    waitpid($pid, 0);
    return 1;
}

# ---- BITCHAT_PEER_UPSERT (loopback-only) --------------------------------
#
# Used by net-bitchat-bridge on this host to keep bitchat_peers in sync
# with what its Rust helper's peer_manager knows. Restricted to loopback
# — a remote peer has no BLE view of this bridge site, and the table is
# intentionally per-site (not cluster-replicated), so accepting a remote
# upsert would just corrupt this site's neighbourhood picture.
#
# Wire format (one peer per verb, kv):
#   BITCHAT_PEER_UPSERT peer_id=HEX16 [nickname="..."] [is_connected=0|1]
#     [signing_pk_hex=HEX64]
sub _handle_bitchat_peer_upsert {
    my ($self, $cli, $cmd) = @_;
    return $self->_send($cli, format_err(
        "BITCHAT_PEER_UPSERT: loopback-only"))
        unless _peer_is_loopback($cli);
    my $kv = $cmd->{kv} || {};
    my $peer_id = $kv->{peer_id};
    unless (defined $peer_id && length $peer_id) {
        return $self->_send($cli, format_err(
            "BITCHAT_PEER_UPSERT: missing peer_id"));
    }
    my $signing_pk;
    if (defined $kv->{signing_pk_hex} && length $kv->{signing_pk_hex}) {
        my $h = $kv->{signing_pk_hex};
        $signing_pk = pack('H*', $h) if $h =~ /^[0-9a-fA-F]{64}$/;
    }
    my $row = eval {
        $self->{db}->set_bitchat_peer(
            peer_id      => $peer_id,
            nickname     => $kv->{nickname},
            is_connected => ($kv->{is_connected} // 0) ? 1 : 0,
            signing_pk   => $signing_pk,
        );
    };
    if ($@) {
        my $e = $@; chomp $e;
        $self->_log("BITCHAT_PEER_UPSERT $peer_id: $e");
        return $self->_send($cli, format_err("BITCHAT_PEER_UPSERT: $e"));
    }
    $self->_emit_change(table => 'bitchat_peers', op => 'update', row => $row)
        if $row;
    return $self->_send($cli, format_ok(peer_id => $peer_id));
}

# ---- BITCHAT_LOC (loopback-only) ----------------------------------------
#
# Records a position CLAIM a BLE peer made on the chat channel. Loopback-only
# for the same reason as BITCHAT_PEER_UPSERT: only this host's bridge saw the
# BLE traffic, so only this host can honestly say who said it. Accepting a
# remote claim would let any mesh member assert a position on another peer's
# behalf — the one thing that would make the whole location picture worthless.
#
# What this is NOT: verification. peer_id is key-derived (SHA-256(noise_pk)[:8])
# so the claim is ATTRIBUTABLE, but a peer that lies produces a perfectly
# well-attributed wrong answer. Corroboration against who physically heard the
# claimant is a separate layer; this one just preserves the claim, with the
# receiving node recorded so a later check knows where it entered the mesh.
#
# Wire format kv:
#   BITCHAT_LOC peer_id=HEX16 lat=<deg> lon=<deg>
#     [acc=<m>] [alt=<m>] [src=gps|network|fused] [age=<s>] [nickname="..."]
sub _handle_bitchat_loc {
    my ($self, $cli, $cmd) = @_;
    return $self->_send($cli, format_err("BITCHAT_LOC: loopback-only"))
        unless _peer_is_loopback($cli);
    my $kv = $cmd->{kv} || {};
    my $peer_id = $kv->{peer_id};
    return $self->_send($cli, format_err("BITCHAT_LOC: missing peer_id"))
        unless defined $peer_id && $peer_id =~ /^[0-9a-fA-F]{1,16}$/;
    return $self->_send($cli, format_err("BITCHAT_LOC: missing lat/lon"))
        unless defined $kv->{lat} && defined $kv->{lon};

    require Sys::Hostname;
    my $via = $self->{cluster}{self_name} || Sys::Hostname::hostname();
    $via =~ s/\..*// if defined $via;      # short name; the zone is implied

    my $row = eval {
        $self->{db}->add_bitchat_location(
            peer_id    => $peer_id,
            lat        => $kv->{lat},
            lon        => $kv->{lon},
            accuracy_m => $kv->{acc},
            altitude_m => $kv->{alt},
            source     => $kv->{src},
            fix_age_s  => $kv->{age},
            nickname   => $kv->{nickname},
            # Which node received the claim. Matters for corroboration later:
            # a claim is only as good as the site that heard it, and a site
            # that never had BLE range on the claimant is a red flag.
            via_node   => $via,
        );
    };
    if ($@) {
        my $e = $@; chomp $e;
        $self->_log("BITCHAT_LOC $peer_id: $e");
        return $self->_send($cli, format_err("BITCHAT_LOC: $e"));
    }
    # add_bitchat_location returns undef for an out-of-range pair rather than
    # storing nonsense. Say so plainly — a silently dropped claim is worse than
    # a rejected one, because the sender keeps believing it was recorded.
    unless ($row) {
        return $self->_send($cli, format_err("BITCHAT_LOC: rejected (lat/lon out of range)"));
    }
    $self->_log(sprintf("bitchat-loc: %s%s at %s,%s%s",
        $peer_id,
        (defined $kv->{nickname} && length $kv->{nickname}) ? " ($kv->{nickname})" : '',
        $kv->{lat}, $kv->{lon},
        (defined $kv->{acc} && length $kv->{acc}) ? " acc=$kv->{acc}m" : ''));
    $self->_emit_change(table => 'bitchat_locations', op => 'insert', row => $row);
    return $self->_send($cli, format_ok(peer_id => $peer_id));
}

# ---- BITCHAT_PACKET_RELAY (cross-site BitChat mesh binding) --------------
#
# Threads a raw BitChat wire packet through the net-mgr cluster so bridge
# sites bind their BLE meshes over IP. Two entry points:
#
#   From loopback with no origin: LOCAL origin — the local supervisor
#   captured a packet on BLE and wants it re-radiated at every other
#   BLE-capable bridge site. Fan out to every ble-capable mesh peer.
#   Deliberately NOT delivered to local SUBSCRIBE listeners here, because
#   the local helper already emitted this packet and would re-inject its
#   own broadcast in a self-loop.
#
#   From ANY caller with origin set: REMOTE origin — a peer bridge's
#   fan-out just landed on us. LRU-dedup (bloom-scale defense against
#   in-flight duplicates before the helper's own bloom sees them), then
#   _emit_change so local supervisor's SUBSCRIBE stream sees a ROW event
#   and can call {"cmd":"inject_packet"} on its helper.
#
# Wire format kv:
#   BITCHAT_PACKET_RELAY packet_id=HEX32 hex=<packet_hex_bytes>
#     from=<label> [origin=<site_name>]
#
# Loop guards:
#   - packet_id LRU (last N packet ids; skip on hit)
#   - origin field short-circuits re-fanout at remote sites
#   - supervisor filters helper packet_rx events whose from starts with
#     "relay:" (see net-bitchat-bridge — those are packets we injected)
sub _handle_bitchat_packet_relay {
    my ($self, $cli, $cmd) = @_;
    my $kv = $cmd->{kv} || {};
    my $pid     = $kv->{packet_id} // '';
    my $hex     = $kv->{hex}       // '';
    my $origin  = $kv->{origin}    // '';
    my $from    = $kv->{from}      // '';
    my $session = $kv->{session}   // '';   # which chat session this relays for
    my $me      = $self->{cluster}{self_name} // '';

    unless (length $pid && length $hex) {
        return $self->_send($cli,
            format_err('BITCHAT_PACKET_RELAY: need packet_id + hex'));
    }

    # LRU dedup — a moderately-sized ring of recent packet ids. Not
    # security-critical, so a plain hash + insertion-order eviction
    # is enough. Both origin (self-fanout) and remote paths share it.
    $self->{_bitchat_relay_lru}      //= {};
    $self->{_bitchat_relay_lru_ord}  //= [];
    if ($self->{_bitchat_relay_lru}{$pid}++) {
        return $self->_send($cli, format_ok(dedup => 1));
    }
    push @{ $self->{_bitchat_relay_lru_ord} }, $pid;
    while (scalar(@{ $self->{_bitchat_relay_lru_ord} }) > 4096) {
        my $old = shift @{ $self->{_bitchat_relay_lru_ord} };
        delete $self->{_bitchat_relay_lru}{$old};
    }

    if ($origin eq '' || $origin eq $me) {
        # LOCAL origin — supervisor asked us to broadcast this packet
        # across the mesh. Must come from loopback (nobody else should
        # spoof our origin). Fan out; don't deliver locally.
        return $self->_send($cli, format_err(
            "BITCHAT_PACKET_RELAY: local origin requires loopback"))
            unless _peer_is_loopback($cli);
        my $count = $self->_bitchat_relay_fanout(
            packet_id => $pid, hex => $hex, from => $from,
            origin    => $me, session => $session);
        return $self->_send($cli, format_ok(fanned => $count));
    }

    # REMOTE origin — hand off to local SUBSCRIBE listeners so the
    # supervisor's stream picks it up and injects into the helper.
    $self->_emit_change(
        table => 'bitchat_relay_packets',
        op    => 'insert',
        row   => {
            packet_id => $pid,
            hex       => $hex,
            origin    => $origin,
            from_addr => $from,
            session   => $session,   # so the receiving bridge injects only for its session
            seen_at   => time(),
        });
    return $self->_send($cli, format_ok(injected => 1));
}

# Fan out one packet to every mesh peer with 'ble' in their advertised
# node_capabilities. Skips self by member name. Returns the number of peers
# the packet was DISPATCHED to (dials happen in a forked child, so this is
# the target count, not a per-peer success count).
#
# VLAN routing: when the packet's session (chat_sessions.ipv6_vlan) is bound
# to a named [ipv6_vlan], each peer's dial target becomes its routable IPv6
# (the he6in4 tunnel endpoint from the cluster-replicated mesh_tunnels table)
# instead of the LAN control-plane address — extending the mesh over the
# Internet. Peers without a tunnel row fall back to the LAN address.
#
# Non-blocking: all DB lookups happen HERE (parent, event loop); the actual
# connect/observe/bye dials are handed to a forked child (mirrors
# _broadcast_regen_dnsmasq) so a slow or unreachable peer — very likely for a
# remote v6 site — can't block the daemon. The old sync-sequential version
# wedged the event loop under relay load.
sub _bitchat_relay_fanout {
    my ($self, %a) = @_;
    my $me    = $self->{cluster}{self_name} // '';
    my $rows  = eval { $self->{db}->list_node_capabilities } || [];

    # Session -> [ipv6_vlan] binding. Empty = LAN relay (unchanged behaviour).
    my $vlan;
    if (length($a{session} // '')) {
        my $s = eval { $self->{db}->get_chat_session($a{session}) };
        $vlan = $s->{ipv6_vlan}
            if $s && defined $s->{ipv6_vlan} && length $s->{ipv6_vlan};
    }
    # One query for every peer's he6in4 tunnel prefix (rather than per peer).
    my %v6prefix;
    if (defined $vlan) {
        my $mt = eval { $self->{db}->list_mesh_tunnels('he6in4') } || [];
        for my $t (@$mt) {
            $v6prefix{ $t->{owner_node} } = $t->{tunnel_prefix}
                if length($t->{owner_node} // '') && length($t->{tunnel_prefix} // '');
        }
    }

    my @targets;
    for my $r (@$rows) {
        my $member = $r->{member} // '';
        next unless length $member;
        next if $member eq $me;
        my %caps = map { $_ => 1 }
                   grep { length }
                   split /,/, ($r->{capabilities} // '');
        next unless $caps{ble};
        my $addr;
        if (defined $vlan && $v6prefix{$member}) {
            $addr = _bitchat_relay_v6_dial($v6prefix{$member});
        }
        $addr //= (eval { $self->{mesh}->address_for($member) } || "$member:7531");
        push @targets, { member => $member, addr => $addr };
    }
    return 0 unless @targets;

    # Bound concurrent fanout children so a packet flood can't fork-storm.
    my $live = grep { ($_->{name} // '') eq 'bitchat-relay-fanout' }
               values %{ $self->{triggers} || {} };
    if ($live >= 32) {
        $self->_log("bitchat-relay fanout: $live in flight; dropping "
                  . ($a{packet_id} // '?'));
        return 0;
    }

    my $pid = fork();
    if (!defined $pid) {                 # fork failed — inline rather than drop
        $self->_bitchat_relay_dial(\@targets, \%a);
        return scalar @targets;
    }
    if ($pid) {
        $self->{triggers}{$pid} = { cli_fd => undef,
            name => 'bitchat-relay-fanout', started_at => time() };
        return scalar @targets;
    }
    # child: drop inherited sockets so we don't disturb the parent's I/O.
    for my $c (values %{ $self->{clients} }) { close $c->{sock} if $c->{sock} }
    close $self->{listen} if $self->{listen};
    $self->_bitchat_relay_dial(\@targets, \%a);
    exit 0;
}

# The blocking part of the fanout: dial each pre-resolved target and push the
# packet. Runs in the forked child (or inline on fork failure). No DB access
# (all lookups were done in the parent) so the shared dbh is never touched
# across the fork.
sub _bitchat_relay_dial {
    my ($self, $targets, $a) = @_;
    require NetMgr::Client;
    for my $t (@$targets) {
        my $ok = eval {
            my $c = NetMgr::Client->new(listen => $t->{addr}, timeout => 6);
            $c->hello(consumer => "bitchat-relay-fanout.$$");
            eval { $c->auth };   # tolerate no-key (mirrors _forward_observe_to_master)
            $c->send_recv('BITCHAT_PACKET_RELAY '
                        . NetMgr::Protocol::format_kv(
                            packet_id => $a->{packet_id},
                            hex       => $a->{hex},
                            from      => $a->{from},
                            origin    => $a->{origin},
                            (length($a->{session} // '')
                                ? (session => $a->{session}) : ()),
                          ));
            $c->bye;
            1;
        };
        $self->_log("bitchat-relay fanout to $t->{member} ($t->{addr}) failed: $@")
            if !$ok && $@;
    }
}

# Peer's routable v6 dial target for a bound vlan: the he6in4 tunnel endpoint
# (tunnel_prefix::2). Returns "[v6]:7531" or undef (caller falls back to LAN).
# local_suffix defaults to 2 (the tunnel client endpoint that comes up with
# the tunnel); a node overriding it would need the endpoint stored on
# mesh_tunnels — a future refinement.
sub _bitchat_relay_v6_dial {
    my ($prefix) = @_;
    return undef unless defined $prefix && length $prefix;
    require NetMgr::Tunnel;
    require NetMgr::Addr;
    my $v6 = NetMgr::Tunnel::tunnel_addr($prefix, 2);
    return undef unless defined $v6 && length $v6 && $v6 =~ /:/;
    return NetMgr::Addr::join_hostport($v6, 7531);
}

# ---- REPAIR (default-allow, [repair] gates) ----------------------------
#
# Allowlisted host-maintenance actions the daemon runs on the caller's behalf.
# Admission: DEFAULT ALLOW. Any caller (loopback or remote, authenticated
# or not) reaches the action dispatcher unless the [repair] config section
# prohibits it. Two prohibition switches:
#
#   [repair]
#   prohibit_remote      = true   ; refuse non-loopback callers (default false)
#   prohibit_unauth      = true   ; refuse remote callers who did not AUTH
#                                 ; (default false; ignored on loopback)
#   prohibit_all         = true   ; kill switch, refuses every action
#   prohibit_<action>    = true   ; per-action kill (wifi_cycle, ...)
#
# Rationale: net-mgr already runs as root and the cluster is a trusted
# private mesh; requiring a per-node allowlist file for what is really
# just a link-cycle is too much friction. Operators who want the tighter
# posture set prohibit_remote or prohibit_unauth explicitly. The may_repair
# AUTH cap is still computed (see _handle_auth_response) so operators can
# still gate specific actions off may_repair via config policy externally.
#
# Wire format:
#   REPAIR action=<name> [iface=<name>] [name=<conn>]
#
# Actions (unknown names rejected):
#   wifi_cycle      iface=IF        nmcli device disconnect + connect
#   ethernet_cycle  iface=IF        ip link set IF down + up
#   dhcp_cycle      iface=IF        dhclient -r + dhclient (else dhcpcd -k + dhcpcd)
#   conn_up         name=CONN       nmcli connection up CONN
#   conn_down       name=CONN       nmcli connection down CONN
#   add_public_dns  [iface=IF] [k=N] [ipv6=on] [probe=on] [revert=on]
#                                   probe the public_dns_servers catalog,
#                                   record ping/dig RTTs into the DB, and
#                                   attach the top-K reachable to the active-
#                                   default NM profile as additive fallback
#                                   DNS (nmcli con modify +ipv4.dns / +ipv6.dns
#                                   + nmcli device reapply — non-disruptive,
#                                   no link blip, no new DHCP handshake).
#                                   probe=on records probe results without
#                                   touching NM. revert=on removes every
#                                   catalog address currently in the profile.
#
# Iface names must match /^[a-zA-Z0-9_-]{1,32}$/. Connection names may be
# more free-form (nmcli con names allow spaces / punctuation) but shell
# metacharacters are rejected up front; system(LIST) below never invokes a
# shell so validated args are passed through as argv without word-splitting.
#
# Site policy: gateway boxes should set `[repair] prohibit_add_public_dns=on`
# — DNS on the WAN gateway is authoritative and shouldn't be rewritten by a
# remote REPAIR. Leaf laptops leave it default-allow.
sub _handle_repair {
    my ($self, $cli, $cmd) = @_;
    my $rcfg = ($self->{config}{repair} ||= {});
    # Caller admission (prohibit_remote / prohibit_unauth) is shared with WHOAMI.
    if (defined(my $why = $self->_repair_refusal($cli))) {
        return $self->_send($cli, format_err("REPAIR: $why"));
    }

    my $kv = $cmd->{kv} || {};
    my $action = $kv->{action} // '';
    unless (length $action) {
        return $self->_send($cli, format_err("REPAIR: missing action="));
    }

    my %HANDLERS = (
        wifi_cycle     => \&_repair_wifi_cycle,
        ethernet_cycle => \&_repair_ethernet_cycle,
        dhcp_cycle     => \&_repair_dhcp_cycle,
        conn_up        => \&_repair_conn_up,
        conn_down      => \&_repair_conn_down,
        add_public_dns => \&_repair_add_public_dns,
    );
    unless (exists $HANDLERS{$action}) {
        return $self->_send($cli,
            format_err("REPAIR: unknown action '$action' "
                     . "(expected one of: "
                     . join(', ', sort keys %HANDLERS) . ")"));
    }

    # Config gate — default ALLOW. prohibit_all is the master switch;
    # prohibit_<action> is per-rung. Both default off/absent = allowed.
    # ($rcfg already declared at the scope check above.)
    if (_repair_is_true($rcfg->{prohibit_all})) {
        return $self->_send($cli,
            format_err("REPAIR: all actions prohibited by [repair] prohibit_all"));
    }
    my $pkey = "prohibit_$action";
    if (_repair_is_true($rcfg->{$pkey})) {
        return $self->_send($cli,
            format_err("REPAIR: action '$action' prohibited by [repair] $pkey"));
    }

    my ($rc, $err, $note) = eval { $HANDLERS{$action}->($self, $kv) };
    if ($@) {
        my $e = $@; chomp $e;
        $self->_log("REPAIR $action: $e");
        return $self->_send($cli, format_err("REPAIR: $e"));
    }
    if (defined $rc && $rc != 0) {
        my $msg = "REPAIR: action '$action' failed rc=$rc"
                . (defined $err  ? " ($err)"  : '')
                . (defined $note ? " [$note]" : '');
        $self->_log($msg);
        return $self->_send($cli, format_err($msg));
    }
    $self->_log("REPAIR $action ok" . (defined $note ? " [$note]" : ''));
    return $self->_send($cli, format_ok(
        action => $action,
        rc     => ($rc // 0),
        (defined $note ? (note => $note) : ()),
    ));
}

# on|yes|true|1 (case-insensitive) → true. Anything else (undef, off, no,
# false, 0, empty, garbage) → false. Matches the token vocabulary the rest
# of net-mgr uses for gate keys (see [bitchat_bridge] mode, [debug] enabled).
sub _repair_is_true {
    my ($v) = @_;
    return 0 unless defined $v && length $v;
    return $v =~ /^(1|on|yes|true)$/i ? 1 : 0;
}

sub _repair_valid_iface {
    my ($v) = @_;
    return defined $v && length $v && $v =~ /^[a-zA-Z0-9_-]{1,32}$/;
}

# nmcli connection names are free-form user strings and often contain
# spaces / colons / dots. system(LIST) below doesn't shell-word-split so
# spaces are safe, but reject anything that could confuse a shell-out or
# a downstream operator (control chars, common shell metachars, leading '-'
# so it can't be misparsed as an option).
sub _repair_valid_conn_name {
    my ($v) = @_;
    return 0 unless defined $v && length $v;
    return 0 if length($v) > 64;
    return 0 if $v =~ /\A-/;                                    # no leading dash
    return 0 if $v =~ m{[\x00-\x1f\x7f\`\$\\"'|;&<>()*?\[\]{}]}; # no meta/ctrl
    return 1;
}

# Run one shell-out with argv-form system() (no shell involved). Returns
# (rc, err); err is set only when exec itself failed.
sub _repair_run {
    my ($self, @cmd) = @_;
    $self->_log("REPAIR shell: @cmd");
    my $rc = system(@cmd);
    if ($rc == -1) { return (127, "exec failed: $!") }
    return ($rc >> 8, undef);
}

sub _repair_wifi_cycle {
    my ($self, $kv) = @_;
    my $iface = $kv->{iface};
    die "wifi_cycle: missing or bad iface=<name>\n"
        unless _repair_valid_iface($iface);
    my ($rc, $err) = $self->_repair_run('nmcli', 'device', 'disconnect', $iface);
    return ($rc, ($err // 'nmcli disconnect failed'), "iface=$iface") if $rc != 0;
    sleep 2;
    ($rc, $err) = $self->_repair_run('nmcli', 'device', 'connect', $iface);
    return ($rc, ($err // 'nmcli connect failed'), "iface=$iface") if $rc != 0;
    return (0, undef, "iface=$iface");
}

sub _repair_ethernet_cycle {
    my ($self, $kv) = @_;
    my $iface = $kv->{iface};
    die "ethernet_cycle: missing or bad iface=<name>\n"
        unless _repair_valid_iface($iface);
    my ($rc, $err) = $self->_repair_run('ip', 'link', 'set', $iface, 'down');
    return ($rc, ($err // 'ip link down failed'), "iface=$iface") if $rc != 0;
    sleep 1;
    ($rc, $err) = $self->_repair_run('ip', 'link', 'set', $iface, 'up');
    return ($rc, ($err // 'ip link up failed'),   "iface=$iface") if $rc != 0;
    return (0, undef, "iface=$iface");
}

sub _repair_dhcp_cycle {
    my ($self, $kv) = @_;
    my $iface = $kv->{iface};
    die "dhcp_cycle: missing or bad iface=<name>\n"
        unless _repair_valid_iface($iface);
    # Mirror bin/net-diag's PATH probe: prefer dhclient (Debian/Ubuntu
    # default), fall back to dhcpcd. Absolute paths would pin us to one
    # distro; PATH lookup via system() is the same trick _watch_have uses.
    my ($rel_cmd, $ren_cmd);
    if (_repair_have('dhclient')) {
        $rel_cmd = ['dhclient', '-r', $iface];
        $ren_cmd = ['dhclient', '-1', $iface];
    } elsif (_repair_have('dhcpcd')) {
        $rel_cmd = ['dhcpcd', '-k', $iface];
        $ren_cmd = ['dhcpcd', $iface];
    } else {
        die "dhcp_cycle: neither dhclient nor dhcpcd found on PATH\n";
    }
    my ($rc, $err) = $self->_repair_run(@$rel_cmd);
    return ($rc, ($err // 'DHCP release failed'), "iface=$iface") if $rc != 0;
    ($rc, $err) = $self->_repair_run(@$ren_cmd);
    return ($rc, ($err // 'DHCP renew failed'),   "iface=$iface") if $rc != 0;
    return (0, undef, "iface=$iface");
}

sub _repair_conn_up {
    my ($self, $kv) = @_;
    my $name = $kv->{name};
    die "conn_up: missing or unsafe name=<connection>\n"
        unless _repair_valid_conn_name($name);
    my ($rc, $err) = $self->_repair_run('nmcli', 'connection', 'up', $name);
    return ($rc, ($err // 'nmcli con up failed'), "name=$name") if $rc != 0;
    return (0, undef, "name=$name");
}

sub _repair_conn_down {
    my ($self, $kv) = @_;
    my $name = $kv->{name};
    die "conn_down: missing or unsafe name=<connection>\n"
        unless _repair_valid_conn_name($name);
    my ($rc, $err) = $self->_repair_run('nmcli', 'connection', 'down', $name);
    return ($rc, ($err // 'nmcli con down failed'), "name=$name") if $rc != 0;
    return (0, undef, "name=$name");
}

# Simple PATH probe — walk $ENV{PATH} for an executable named $prog. Used
# by _repair_dhcp_cycle to pick dhclient vs dhcpcd without hardcoding
# /sbin vs /usr/sbin (differs by distro).
sub _repair_have {
    my ($prog) = @_;
    return 0 unless defined $prog && length $prog;
    for my $d (split /:/, ($ENV{PATH} // '/usr/sbin:/usr/bin:/sbin:/bin')) {
        return 1 if length $d && -x "$d/$prog";
    }
    return 0;
}

# IP-literal validators for _repair_add_public_dns. inet_pton is stricter
# than a regex (rejects 300.0.0.0, 8.8.8, etc.), and we don't want to
# reuse _repair_valid_conn_name here — that's shell-safety, not IP
# validity.
sub _repair_valid_ipv4 {
    my ($v) = @_;
    return 0 unless defined $v && length $v;
    require Socket;
    return defined Socket::inet_pton(Socket::AF_INET(), $v) ? 1 : 0;
}
sub _repair_valid_ipv6 {
    my ($v) = @_;
    return 0 unless defined $v && length $v;
    require Socket;
    return defined Socket::inet_pton(Socket::AF_INET6(), $v) ? 1 : 0;
}

# Discover the active-default NM profile. Cross-references
# `ip -4 route show default` (or -6) against `nmcli con show --active`.
# Returns ($profile_name, $device) or (undef, undef) if nothing looks
# like a default route.
sub _repair_active_default_profile {
    my ($self, $family) = @_;
    my $flag = ($family && $family == 6) ? '-6' : '-4';
    my $rt   = `ip $flag route show default 2>/dev/null` // '';
    my @lines = grep { length } split /\n/, $rt;
    return (undef, undef) unless @lines;
    # Sort by metric (10th col in `ip route` output is "metric NN"). Fall
    # back to first line if metrics can't be parsed.
    my ($best) = sort {
        my ($ma) = ($a =~ /metric\s+(\d+)/);
        my ($mb) = ($b =~ /metric\s+(\d+)/);
        ($ma // 0) <=> ($mb // 0);
    } @lines;
    my ($dev) = ($best =~ /\bdev\s+(\S+)/);
    return (undef, undef) unless $dev;
    my $act = `nmcli -t -f NAME,DEVICE con show --active 2>/dev/null` // '';
    for my $l (split /\n/, $act) {
        # nmcli -t escapes ':' in names as '\:'; split with negative-look
        # to preserve those.
        my @parts = split /(?<!\\):/, $l;
        next unless @parts >= 2;
        my $name = $parts[0]; $name =~ s/\\:/:/g;
        my $d    = $parts[1];
        return ($name, $dev) if defined $d && $d eq $dev;
    }
    return (undef, $dev);
}

# One-shot reachability check for a single candidate. Returns a hashref
# { status, ping_ms, dns_ms }. status is 'ok' if dig answered; otherwise
# 'timeout'/'unreachable' (best-effort — dig's exit code is the pass/fail
# signal, ping is latency only for those that reply).
sub _repair_probe_dns_server {
    my ($self, $addr) = @_;
    my %r = (status => 'unknown', ping_ms => undef, dns_ms => undef);

    # dig: pass/fail signal + RTT via wall-clock (dig doesn't print RTT
    # in +short mode). Timing is host-side and includes fork overhead;
    # good enough for ranking a batch of ~10 servers.
    if (_repair_have('dig')) {
        require Time::HiRes;
        my $t0  = Time::HiRes::time();
        my $out = `dig +time=2 +tries=1 \@$addr dns.google A +short 2>/dev/null`;
        my $rc  = $? >> 8;
        my $ms  = int((Time::HiRes::time() - $t0) * 1000 + 0.5);
        if ($rc == 0 && defined $out && length $out) {
            $r{status} = 'ok';
            $r{dns_ms} = $ms;
        } else {
            $r{status} = 'timeout';
        }
    } else {
        # No dig — fall back to a TCP:53 connect check as pass/fail.
        require IO::Socket::INET;
        my $s = IO::Socket::INET->new(
            PeerAddr => $addr, PeerPort => 53,
            Proto    => 'tcp', Timeout  => 2);
        $r{status} = $s ? 'ok' : 'unreachable';
        close $s if $s;
    }

    # Latency (best-effort). Some resolvers drop ICMP (some Quad9
    # variants, some corporate); NULL is fine.
    if (_repair_have('ping')) {
        my $v6 = ($addr =~ /:/) ? '-6' : '-4';
        my $out = `ping $v6 -c 1 -W 2 -q $addr 2>/dev/null`;
        if (defined $out && $out =~ m{= [0-9.]+/([0-9.]+)/}) {
            $r{ping_ms} = $1 + 0;
        }
    }
    return \%r;
}

# Read the current fallback DNS list from the profile so revert=on can
# remove exactly the addresses this handler previously added. Returns
# arrayref of addr strings currently in `ipv4.dns` / `ipv6.dns`.
# argv-form open() rather than backticks — NM profile names can contain
# spaces ("Wired connection 1") and shell-quoting them safely is a
# footgun.
sub _repair_profile_dns {
    my ($self, $profile, $family) = @_;
    my $prop = ($family == 6) ? 'ipv6.dns' : 'ipv4.dns';
    my @argv = ('nmcli', '-g', $prop, 'con', 'show', $profile);
    my $pid = open(my $fh, '-|');
    return [] unless defined $pid;
    if ($pid == 0) {
        open(STDERR, '>', '/dev/null');
        exec { $argv[0] } @argv;
        exit 127;
    }
    my $out = do { local $/; <$fh> };
    close $fh;
    return [] unless defined $out;
    chomp $out;
    return [] unless length $out;
    # nmcli -g output uses ':' as the field separator between properties,
    # but within a list-valued property the addresses are separated by
    # ',' (or by ' ' on some older NM builds). Handle both.
    my @a = grep { length } split /[,\s]+/, $out;
    return \@a;
}

# The workhorse. Args from kv:
#   iface=<if>      optional; else discover active-default profile
#   k=<N>           default 3; number of top-K survivors to attach
#   ipv6=on|1       include family=6 candidates (default: family=4 only)
#   probe=on|1      record probe results only; do NOT touch NM
#   revert=on|1     remove every catalog addr currently in the profile
#                   (single-shot rollback; ignores k)
sub _repair_add_public_dns {
    my ($self, $kv) = @_;
    my $k = defined $kv->{k} ? ($kv->{k} + 0) : 3;
    $k = 1 if $k < 1;
    $k = 8 if $k > 8;
    my $want_ipv6 = _repair_is_true($kv->{ipv6});
    my $probe_only = _repair_is_true($kv->{probe});
    my $revert     = _repair_is_true($kv->{revert});
    my $family     = $want_ipv6 ? 6 : 4;

    # Optional iface override — if the caller pinned an iface, find the
    # profile bound to it. Otherwise walk from the default route.
    my ($profile, $dev);
    if (defined $kv->{iface} && length $kv->{iface}) {
        die "add_public_dns: bad iface '$kv->{iface}'\n"
            unless _repair_valid_iface($kv->{iface});
        $dev = $kv->{iface};
        my $act = `nmcli -t -f NAME,DEVICE con show --active 2>/dev/null` // '';
        for my $l (split /\n/, $act) {
            my @parts = split /(?<!\\):/, $l;
            next unless @parts >= 2;
            my $n = $parts[0]; $n =~ s/\\:/:/g;
            if ($parts[1] eq $dev) { $profile = $n; last }
        }
        die "add_public_dns: no active profile on iface $dev\n"
            unless defined $profile;
    } else {
        ($profile, $dev) = $self->_repair_active_default_profile($family);
        die "add_public_dns: no active-default route on family v$family\n"
            unless defined $profile && defined $dev;
    }

    # Catalog rows (family-filtered, enabled=1 only).
    my $rows = $self->{db}->list_public_dns_servers(
        family => $family, enabled_only => 1);
    my @candidates = @{ $rows || [] };
    die "add_public_dns: no enabled family=v$family rows in "
      . "public_dns_servers\n" unless @candidates;

    # REVERT: remove every catalog addr currently in the profile's
    # ipv4.dns / ipv6.dns list. Non-disruptive (nmcli device reapply).
    if ($revert) {
        my $prop = ($family == 6) ? 'ipv6.dns' : 'ipv4.dns';
        my %in_catalog = map { $_->{addr} => 1 } @candidates;
        my $cur = $self->_repair_profile_dns($profile, $family);
        my @drop = grep { $in_catalog{$_} } @$cur;
        return (0, undef, "revert: none of catalog in profile=$profile")
            unless @drop;
        for my $a (@drop) {
            my ($rc, $err) = $self->_repair_run(
                'nmcli', 'con', 'modify', $profile, "-$prop", $a);
            return ($rc, ($err // "nmcli -$prop failed"),
                    "profile=$profile addr=$a") if $rc != 0;
        }
        my ($rc, $err) = $self->_repair_run('nmcli', 'device', 'reapply', $dev);
        return ($rc, ($err // 'nmcli reapply failed'),
                "profile=$profile dev=$dev") if $rc != 0;
        return (0, undef,
            "revert profile=$profile removed=" . scalar(@drop));
    }

    # Probe every candidate; rank by dns_ms ASC; fastest wins the batch.
    my @ranked;
    for my $row (@candidates) {
        my $addr = $row->{addr};
        # Belt-and-suspenders IP validation — catch a bogus DB row before
        # it lands on the nmcli argv.
        my $ok_ip = ($family == 6) ? _repair_valid_ipv6($addr)
                                   : _repair_valid_ipv4($addr);
        next unless $ok_ip;
        my $r = $self->_repair_probe_dns_server($addr);
        push @ranked, { %$row, %$r };
    }
    # Order: reachable first, then by dns_ms ASC. Undef dns_ms sorts last.
    @ranked = sort {
        my $ao = ($a->{status} eq 'ok') ? 0 : 1;
        my $bo = ($b->{status} eq 'ok') ? 0 : 1;
        return $ao <=> $bo if $ao != $bo;
        my $ad = defined $a->{dns_ms} ? $a->{dns_ms} : 999_999;
        my $bd = defined $b->{dns_ms} ? $b->{dns_ms} : 999_999;
        $ad <=> $bd;
    } @ranked;

    # Winner: the fastest that answered.
    my ($winner) = grep { $_->{status} eq 'ok' } @ranked;

    # Record probe results in the DB (both ok and non-ok). Emits change
    # events so subscribers see the update.
    for my $r (@ranked) {
        my $is_win = ($winner && $r->{addr} eq $winner->{addr}) ? 1 : 0;
        my $rec = $self->{db}->record_public_dns_probe(
            addr    => $r->{addr},
            status  => $r->{status},
            ping_ms => $r->{ping_ms},
            dns_ms  => $r->{dns_ms},
            win     => $is_win,
        );
        $self->_emit_change(table => 'public_dns_servers',
                            op    => 'update',
                            row   => $rec->{now}) if $rec && $rec->{now};
    }

    if ($probe_only) {
        my $ok_n = scalar grep { $_->{status} eq 'ok' } @ranked;
        return (0, undef,
            "probe profile=$profile family=v$family "
          . "ok=$ok_n/" . scalar(@ranked)
          . (defined $winner ? " winner=$winner->{addr}" : ''));
    }

    # Attach top-K reachable to the profile as additive fallback DNS.
    # Additive semantics require ignore-auto-dns=no (default, but assert
    # explicitly — the memory pin warns it can silently be flipped
    # elsewhere).
    my @top = grep { $_->{status} eq 'ok' } @ranked;
    $#top = $k - 1 if @top > $k;
    return (0, undef, "no reachable candidates on profile=$profile family=v$family")
        unless @top;

    my $prop = ($family == 6) ? 'ipv6.dns' : 'ipv4.dns';
    my $auto_flag = ($family == 6) ? 'ipv6.ignore-auto-dns'
                                    : 'ipv4.ignore-auto-dns';
    my ($rc, $err) = $self->_repair_run(
        'nmcli', 'con', 'modify', $profile, $auto_flag, 'no');
    return ($rc, ($err // "nmcli $auto_flag failed"),
            "profile=$profile") if $rc != 0;

    # Skip addresses already present so re-runs are idempotent.
    my %have = map { $_ => 1 } @{ $self->_repair_profile_dns($profile, $family) };
    my @added;
    for my $r (@top) {
        if ($have{ $r->{addr} }) {
            next;
        }
        ($rc, $err) = $self->_repair_run(
            'nmcli', 'con', 'modify', $profile, "+$prop", $r->{addr});
        return ($rc, ($err // "nmcli +$prop failed"),
                "profile=$profile addr=$r->{addr}") if $rc != 0;
        push @added, $r->{addr};
    }

    # nmcli device reapply — non-disruptive; pushes the profile change
    # into resolv.conf without a link blip / new DHCP handshake. Only
    # reapply if we actually changed anything (avoid spurious log noise
    # on a pure-noop re-run).
    if (@added) {
        ($rc, $err) = $self->_repair_run('nmcli', 'device', 'reapply', $dev);
        return ($rc, ($err // 'nmcli reapply failed'),
                "profile=$profile dev=$dev added=" . join(',', @added))
            if $rc != 0;
    }
    return (0, undef,
        "profile=$profile dev=$dev family=v$family "
      . "added=" . (scalar @added)
      . " (top=" . join(',', @added) . ')');
}

# ---- TRACEROUTE (default-allow, [diag] gates) --------------------------
#
# Read-only diagnostic. The daemon runs `traceroute -n` on the caller's
# behalf and returns the per-hop summary. Modeled directly on REPAIR
# (default ALLOW; operators tighten via [diag] prohibit_* keys). [diag]
# is intentionally distinct from [debug] (POLL's gate): POLL's whitelisted
# scripts are debug probes; TRACEROUTE is a first-class diagnostic verb
# with its own admission model and its own audit-line prefix.
#
# Admission:
#
#   [diag]
#   prohibit_traceroute = true   ; per-probe kill switch
#   prohibit_remote     = true   ; refuse non-loopback callers (default false)
#   prohibit_unauth     = true   ; refuse remote callers who did not AUTH
#                                ; (default false; ignored on loopback)
#   prohibit_all        = true   ; kill switch, refuses every diag verb
#
# Wire format:
#   TRACEROUTE target=<HOST_OR_IP> [max_hops=15] [timeout_s=2] [src_iface=IF]
#
# Reply (base64-in-kv, mirrors POLL's structured/large-output pattern):
#   OK target=X count=K reached=0|1 duration_ms=N hops_b64=<base64(TSV)>
# where the decoded TSV is one line per hop:
#   <n>\t<rtt_ms>\t<addr>
# with '-' for missing rtt / unreachable hops.
sub _handle_traceroute {
    my ($self, $cli, $cmd) = @_;
    # Admission is _diag_refusal, shared with WHOAMI.
    if (defined(my $why = $self->_diag_refusal($cli))) {
        return $self->_send($cli, format_err("TRACEROUTE: $why"));
    }

    my $kv = $cmd->{kv} || {};
    my $target = $kv->{target} // '';
    unless (_traceroute_valid_target($target)) {
        return $self->_send($cli, format_err(
            "TRACEROUTE: missing or invalid target= (v4/v6/hostname, 1..255"
          . " chars, [a-zA-Z0-9._:-])"));
    }
    my $max_hops = _traceroute_int($kv->{max_hops},  15, 1, 30);
    my $timeout  = _traceroute_int($kv->{timeout_s},  2, 1, 10);
    my $src_iface = $kv->{src_iface};
    if (defined $src_iface && length $src_iface) {
        unless (_repair_valid_iface($src_iface)) {
            return $self->_send($cli, format_err(
                "TRACEROUTE: invalid src_iface= (want [a-zA-Z0-9_-]{1,32})"));
        }
    } else {
        $src_iface = undef;
    }

    # Pick binary: traceroute6 if target is a v6 literal or contains ':',
    # else plain traceroute. Both accept the same -n/-w/-m/-i argv.
    my $bin = ($target =~ /:/) ? 'traceroute6' : 'traceroute';
    unless (_repair_have($bin)) {
        return $self->_send($cli, format_err(
            "TRACEROUTE: '$bin' not on PATH"));
    }

    my @argv = ($bin, '-n', '-w', $timeout, '-m', $max_hops);
    push @argv, '-i', $src_iface if defined $src_iface;
    push @argv, $target;

    my $t0 = Time::HiRes::time();
    $self->_log("TRACEROUTE run: @argv");
    my $output = '';
    my $exec_err;
    eval {
        # argv-form open(-|) — no /bin/sh, no word-splitting on $target.
        # 2>&1 needs a shell, so we manually redirect via a child that
        # dup2s stderr onto stdout before exec.
        my $pid = open(my $fh, '-|');
        if (!defined $pid) { die "fork: $!\n" }
        if ($pid == 0) {
            # child
            open(STDERR, '>&', \*STDOUT) or exit 127;
            exec { $argv[0] } @argv;
            exit 127;
        }
        local $/;
        $output = <$fh> // '';
        close $fh;
    };
    if ($@) {
        my $e = $@; chomp $e;
        $exec_err = $e;
    }
    my $duration_ms = int((Time::HiRes::time() - $t0) * 1000);

    if (defined $exec_err) {
        $self->_log("TRACEROUTE target=$target exec err: $exec_err");
        return $self->_send($cli, format_err(
            "TRACEROUTE: $exec_err"));
    }

    # Cap raw text at 4096 bytes before parsing to keep pathological
    # output from ballooning the reply frame.
    if (length($output) > 4096) {
        $output = substr($output, 0, 4096);
    }

    my ($hops_tsv, $count, $reached) = _traceroute_parse($output, $target);

    require MIME::Base64;
    my $b64 = MIME::Base64::encode_base64($hops_tsv, '');   # no newlines

    $self->_log("TRACEROUTE target=$target count=$count reached=$reached"
              . " duration_ms=$duration_ms");
    return $self->_send($cli, format_ok(
        target      => $target,
        count       => $count,
        reached     => $reached,
        duration_ms => $duration_ms,
        hops_b64    => $b64,
    ));
}

# Target sanity: reject shell metas / leading dash / control chars, accept
# v4 dotted, v6 colon-hex, or DNS names. Length-capped at 255 (RFC 1035).
sub _traceroute_valid_target {
    my ($v) = @_;
    return 0 unless defined $v && length $v;
    return 0 if length($v) > 255;
    return 0 if $v =~ /\A-/;                          # no leading dash
    return 0 unless $v =~ /\A[a-zA-Z0-9._:\-]+\z/;    # metaset only
    return 1;
}

# Clamp a caller-supplied integer to [$lo,$hi] with $default on missing /
# non-numeric input. Mirrors the "sanitize then pass to argv" pattern used
# by _repair_valid_iface for iface names.
sub _traceroute_int {
    my ($v, $default, $lo, $hi) = @_;
    return $default unless defined $v && length $v && $v =~ /\A\d+\z/;
    my $n = $v + 0;
    $n = $lo if $n < $lo;
    $n = $hi if $n > $hi;
    return $n;
}

# Turn raw `traceroute -n` output into a TSV summary + counters. Each
# input hop line looks like one of:
#     " 1  192.168.1.1  0.383 ms  0.421 ms  0.478 ms"
#     " 3  * * *"
# We emit one TSV row per hop: "<n>\t<rtt_ms>\t<addr>\n", with '-' where
# either field is unknown. `reached` is 1 iff the last hop's address
# matches the requested target (v4 numeric compare; v6 / hostname just
# string-match — traceroute prints `-n` numeric so the target is what
# came out of DNS resolution in the header).
sub _traceroute_parse {
    my ($raw, $target) = @_;
    my @tsv;
    my $last_addr = '';
    my $count = 0;
    for my $line (split /\n/, $raw) {
        # Match a hop line: leading digits followed by space.
        next unless $line =~ /\A\s*(\d+)\s+(.*)\z/;
        my ($n, $rest) = ($1, $2);
        my ($addr, $rtt);
        if ($rest =~ /\A\*/) {
            # e.g. "* * *" — unreachable hop
            $addr = '-';
            $rtt  = '-';
        }
        elsif ($rest =~ /\A(\S+)\s+(.*)\z/) {
            $addr = $1;
            my $tail = $2;
            # First "X.Y ms" (or "X ms") in the tail is the reported rtt.
            if ($tail =~ /(\d+(?:\.\d+)?)\s*ms/) {
                $rtt = $1;
            } else {
                $rtt = '-';
            }
        }
        else {
            $addr = '-';
            $rtt  = '-';
        }
        push @tsv, "$n\t$rtt\t$addr";
        $last_addr = $addr if $addr ne '-';
        $count++;
    }
    my $reached = ($last_addr ne '' && $last_addr eq $target) ? 1 : 0;
    my $out = @tsv ? (join("\n", @tsv) . "\n") : '';
    return ($out, $count, $reached);
}

1;
