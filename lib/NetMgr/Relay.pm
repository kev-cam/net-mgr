package NetMgr::Relay;
# Subscribes to a peer net-mgr instance and replicates rows into the
# local DB. One process per peer (forked by sbin/net-mgr-relay).
#
# Replicated tables, in dependency order:
#   machines      → matched by primary_name; populates a peer_id→local_id
#                    map used by downstream tables
#   hostnames     → machine_id translated via map
#   interfaces    → machine_id translated; mac is the natural key
#   addresses     → mac is the natural key
#   ports         → mac+port+proto natural key
#   aps           → mac PK
#   associations  → ap_mac+client_mac natural keys
#   dhcp_leases   → mac+ip natural keys
#   aliases       → name PK; machine_id translated
#   containers    → host+owner+name natural key
#
# Loop prevention: applies via direct DB upsert, NOT via the manager's
# emit_change pipeline. So a replicated row doesn't get re-streamed back
# to peers — bidirectional peering is safe.

use strict;
use warnings;
use Carp qw(croak);
use NetMgr::Client;
use NetMgr::Protocol qw(parse_line);

my @REPLICATED = qw(
    machines hostnames interfaces addresses ports
    aps associations dhcp_leases aliases
    dhcp_ranges dhcp_reservations
    mesh_tunnels node_capabilities
    wan_services wan_service_candidates wan_service_health
    sms_contacts sms_services
    zone_classes wifi_zones interface_zones
    bitchat_locations
    containers
);

# ORDER IN @REPLICATED MATTERS for the three zone tables: wifi_zones.zone_class
# and interface_zones.zone_class are FOREIGN KEYs onto zone_classes(name), so
# the parent is subscribed first. That alone is not sufficient — the stream can
# still deliver a child row before the parent's snapshot has been applied — so
# each child handler also INSERT IGNOREs its parent class. An FK rejection here
# is exactly the failure that killed the daemon in register_self
# (ports.mac -> interfaces.mac), and a lost zone row is worse than a redundant
# INSERT IGNORE.
#
# NOTE on latency: net-zones writes DIRECT DBI and never calls _emit_change, so
# zone edits do NOT stream. They reach followers via the snapshot half of the
# relay's snapshot+stream SUBSCRIBE, i.e. on the next relay (re)connect — not
# within seconds of the edit. Do not treat a follower's zone view as live.
#
# NOTE on bitchat_locations: it is HISTORY and grows without bound, and a
# follower re-snapshots it on every relay reconnect. Fine while it is small;
# revisit with a WHERE clause or a retention cut if the trail gets long.

sub run {
    my (%args) = @_;
    my $peer = $args{peer} or croak "peer required";
    my $db   = $args{db}   or croak "db required";
    my $log  = $args{log_fh} // \*STDERR;
    my $backoff = $args{backoff} // 5;
    # The cluster_member name to stamp on every replicated row's
    # replicated_from column. The script (net-mgr-relay) passes
    # this in from its election result. Without it, rows still
    # replicate but aren't tagged — useful for --peer debug runs
    # where we don't want to claim a particular master identity.
    my $repl_from = $args{replicated_from};

    while (1) {
        my $err;
        eval {
            _log($log, "[relay] connecting to $peer");
            my $cli = NetMgr::Client->new(listen => $peer, timeout => 5);
            $cli->hello(consumer => "net-mgr-relay.$$");
            # If no master_name was passed in, derive it from the
            # peer's own STATUS — saves the caller from doing it.
            $repl_from //= do {
                my $st = eval { $cli->status };
                $st && $st->{cluster_member};
            };
            _run_session($cli, $db, $log, $repl_from);
            $cli->bye;
        };
        $err = $@;
        chomp $err if defined $err;
        _log($log, "[relay] $peer disconnected: $err") if $err;
        sleep $backoff;
    }
}

sub _run_session {
    my ($cli, $db, $log, $repl_from) = @_;
    my %idmap;     # peer_machine_id → local_machine_id

    my $sub = 0;
    my %sub_table;
    for my $t (@REPLICATED) {
        $sub++;
        $sub_table{$sub} = $t;
        $cli->send_line("SUBSCRIBE sub=$sub mode=snapshot+stream FROM $t");
    }

    while (defined(my $line = $cli->recv_line)) {
        # Don't let one unparsable line tear down the whole subscription (which
        # then reconnects and re-streams from scratch). parse_line croaks on a
        # malformed line; log + skip it and keep replicating.
        my $cmd = eval { parse_line($line) };
        if ($@ || !$cmd) {
            _log($log, "[relay] skipping unparsable line: "
                     . substr($line // '', 0, 80)) if $@;
            next;
        }
        if ($cmd->{verb} eq 'ROW') {
            my $kv     = $cmd->{kv};
            my $table  = $kv->{table};
            if (($kv->{op} // '') eq 'delete') {
                # Propagate the master's deletions. Without this the relay
                # upserts a delete event's row straight back in, resurrecting it
                # — a pool the master removed never went away on followers.
                if (my $del = __PACKAGE__->can("_delete_$table")) {
                    eval { $del->($db, $kv) };
                    _log($log, "[relay] delete $table: $@") if $@;
                } else {
                    # A table with an _apply_ but no _delete_ silently diverges:
                    # the row lives on this node forever, and the scoped REFRESH
                    # below cannot save us because it upserts what the master HAS
                    # and never prunes what it no longer has. That is invisible
                    # until someone notices a released address still resolving,
                    # so say it out loud rather than dropping the event.
                    _log($log, "[relay] no _delete_$table handler - "
                             . "deletion NOT replicated (row kept locally)");
                }
            } else {
                my $apply = __PACKAGE__->can("_apply_$table") or next;
                eval { $apply->($db, $kv, \%idmap, $repl_from) };
                _log($log, "[relay] apply $table: $@") if $@;
            }
        } elsif ($cmd->{verb} eq 'ERR') {
            _log($log, "[relay] peer ERR: $cmd->{msg}");
        }
        # ignore OK / EOS
    }
}

sub _log {
    my ($fh, $msg) = @_;
    my @t = localtime;
    printf {$fh} "%04d-%02d-%02d %02d:%02d:%02d %s\n",
        $t[5]+1900, $t[4]+1, $t[3], $t[2], $t[1], $t[0], $msg;
}

# ---- per-table apply functions --------------------------------------
#
# Each _apply_$table($db, $row, $idmap, $repl_from):
#   1. UPSERT the row using the existing DB method.
#   2. If $repl_from is set, stamp replicated_from on the row by
#      its natural key. This is a single UPDATE; cheap and lets
#      the upsert methods stay untouched. On the next replication
#      tick the master's value is re-stamped, so local divergence
#      between ticks gets overwritten.
#
# _stamp($db, $table, $repl_from, WHERE_clause, @binds) does the
# stamp uniformly so each apply function stays short.

sub _stamp {
    my ($db, $table, $repl_from, $where, @binds) = @_;
    return unless defined $repl_from && length $repl_from;
    $db->dbh->do(
        "UPDATE $table SET replicated_from = ? WHERE $where",
        undef, $repl_from, @binds
    );
}

sub _apply_machines {
    my ($db, $row, $idmap, $repl_from) = @_;
    my $name = $row->{primary_name};
    return unless defined $name && length $name;
    my ($lid) = $db->dbh->selectrow_array(
        "SELECT id FROM machines WHERE primary_name = ?", undef, $name);
    if ($lid) {
        $db->upsert_machine(id => $lid,
            primary_name => $name,
            online => $row->{online} // 0,
            notes  => $row->{notes});
    } else {
        my $r = $db->upsert_machine(
            primary_name => $name,
            online => $row->{online} // 0,
            notes  => $row->{notes});
        $lid = $r->{now}{id};
    }
    $idmap->{ $row->{id} } = $lid if $row->{id};
    _stamp($db, 'machines', $repl_from, 'id = ?', $lid);
}

# Resolve a peer machine_id to a LOCAL id that still exists.
#
# %idmap is populated by _apply_machines and then trusted for the rest of the
# session — but the daemon shares this database and can delete a machines row
# underneath us (purge, dedup, a machine going away). The mapping then points
# at an id that is gone, and every subsequent child insert for that machine
# dies on its foreign key. That is how a couple of stale mappings turned into
# 308 `apply hostnames` FK failures in one relay log: the entry is never
# invalidated, so it poisons every row that follows.
#
# Verifying costs one indexed lookup per child row and converts a thrown
# exception plus a lost row into a clean skip. Dropping the stale entry is the
# part that stops the cascade: the next _apply_machines re-resolves it by
# primary_name, and the snapshot half of the next reconnect re-delivers the
# children. We cannot recreate the parent here — a child row carries only the
# id, never the primary_name that machines are keyed on.
sub _live_machine_id {
    my ($db, $idmap, $peer_mid) = @_;
    return undef unless defined $peer_mid && length $peer_mid;
    my $lid = $idmap->{$peer_mid};
    return undef unless $lid;
    my ($ok) = $db->dbh->selectrow_array(
        "SELECT 1 FROM machines WHERE id = ?", undef, $lid);
    return $lid if $ok;
    delete $idmap->{$peer_mid};      # stale — stop it poisoning later rows
    return undef;
}

sub _apply_hostnames {
    my ($db, $row, $idmap, $repl_from) = @_;
    my $mid = _live_machine_id($db, $idmap, $row->{machine_id});
    return unless $mid && $row->{name} && $row->{source};
    $db->upsert_hostname(
        machine_id => $mid,
        name       => $row->{name},
        source     => $row->{source},
    );
    _stamp($db, 'hostnames', $repl_from,
           'machine_id = ? AND name = ? AND source = ?',
           $mid, $row->{name}, $row->{source});
    # Authoritative-name semantic: a 'self' source replicates from the master
    # downstream when a daemon registered itself; it asserts THIS machine is
    # the one answering to $name. Drop both:
    #   (1) other-mid bindings for the same name (clevo-lx accidentally on
    #       clevo-air's mid from a prior DHCP correlation)
    #   (2) same-mid OTHER-SOURCE bindings (the dhcp/dhcp.master attestations
    #       become redundant once self has spoken — what makes the user's GUI
    #       stop showing the same name twice on the same machine)
    # Other sources (dhcp, dhcp.master, etc.) don't trigger any cleanup —
    # only the producer-as-authority does.
    if (($row->{source} // '') eq 'self') {
        my $orphans = $db->dbh->selectall_arrayref(
            "SELECT DISTINCT machine_id FROM hostnames
              WHERE name = ? AND machine_id <> ?",
            { Slice => {} }, $row->{name}, $mid);
        for my $r (@{ $orphans || [] }) {
            $db->delete_hostname($r->{machine_id}, $row->{name});
        }
        $db->dbh->do(
            "DELETE FROM hostnames
              WHERE machine_id = ? AND name = ? AND source <> 'self'",
            undef, $mid, $row->{name});
    }
}

sub _apply_interfaces {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{mac};
    my %args = ( mac => $row->{mac} );
    $args{kind}    = $row->{kind}    if defined $row->{kind};
    $args{vendor}  = $row->{vendor}  if defined $row->{vendor};
    $args{online}  = $row->{online}  if defined $row->{online};
    # Preserve peer's last_observed exactly (don't auto-bump on receiver)
    $args{last_observed} = $row->{last_observed}
        if defined $row->{last_observed} && length $row->{last_observed};
    if (defined $row->{machine_id} && $row->{machine_id} ne '') {
        # Same staleness check as hostnames. An interface whose machine has
        # gone is still worth recording — it keeps its MAC identity, which is
        # what names actually bind to — so this omits machine_id rather than
        # dropping the row.
        my $lmid = _live_machine_id($db, $idmap, $row->{machine_id});
        $args{machine_id} = $lmid if $lmid;
    }
    $db->upsert_interface(%args);
    _stamp($db, 'interfaces', $repl_from, 'mac = ?', lc $row->{mac});
}

sub _apply_addresses {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{mac} && $row->{addr} && $row->{family};
    $db->upsert_address(
        mac    => $row->{mac},
        family => $row->{family},
        addr   => $row->{addr},
        (defined $row->{source} ? (source => $row->{source}) : ()),
        (defined $row->{last_observed} && length $row->{last_observed}
            ? (last_observed => $row->{last_observed}) : ()),
    );
    _stamp($db, 'addresses', $repl_from,
           'mac = ? AND family = ? AND addr = ?',
           lc $row->{mac}, $row->{family}, $row->{addr});
    # Self-wins: when an authoritative <host>:self row arrives, retire local
    # observation-sourced rows for the SAME (mac, family) that name a
    # different addr — they're describing IPs this NIC no longer holds.
    # Producer-side does the same locally; this is the cluster-wide mirror.
    if (($row->{source} // '') =~ /:self\z/) {
        $db->dbh->do(
            "DELETE FROM addresses
              WHERE mac = ? AND family = ? AND addr <> ?
                AND ( source LIKE '%:arp'
                   OR source LIKE '%:nmap'
                   OR source LIKE '%:DHCP'
                   OR source LIKE '%:dhcp'
                   OR source LIKE '%:dhcp.master' )",
            undef, lc $row->{mac}, $row->{family}, $row->{addr});
    }
}

sub _apply_ports {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{mac} && defined $row->{port};
    $db->upsert_port(
        mac     => $row->{mac},
        port    => $row->{port},
        proto   => $row->{proto} // 'tcp',
        service => $row->{service},
    );
    _stamp($db, 'ports', $repl_from,
           'mac = ? AND port = ? AND proto = ?',
           lc $row->{mac}, $row->{port}, $row->{proto} // 'tcp');
}

sub _apply_aps {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{mac};
    $db->upsert_ap(
        mac     => $row->{mac},
        ssid    => $row->{ssid},
        model   => $row->{model},
        board   => $row->{board},
        exclude => $row->{exclude},
    );
    _stamp($db, 'aps', $repl_from, 'mac = ?', lc $row->{mac});
}

sub _apply_associations {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{ap_mac} && $row->{client_mac};
    $db->upsert_association(
        ap_mac     => $row->{ap_mac},
        client_mac => $row->{client_mac},
        iface      => $row->{iface},
        signal     => $row->{signal},
    );
    _stamp($db, 'associations', $repl_from,
           'ap_mac = ? AND client_mac = ?',
           lc $row->{ap_mac}, lc $row->{client_mac});
}

sub _apply_dhcp_leases {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{mac} && $row->{ip};
    $db->upsert_lease(
        mac      => $row->{mac},
        ip       => $row->{ip},
        hostname => $row->{hostname},
        expires  => $row->{expires},
        ap_mac   => $row->{ap_mac},
    );
    _stamp($db, 'dhcp_leases', $repl_from,
           'mac = ? AND ip = ?', lc $row->{mac}, $row->{ip});
}

sub _apply_aliases {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{name};
    my $mid = $idmap->{ $row->{machine_id} // '' };
    return unless $mid;
    $db->upsert_alias(
        name               => $row->{name},
        machine_id         => $mid,
        prefer_subnet_cidr => $row->{prefer_subnet_cidr},
        source             => $row->{source},
        notes              => $row->{notes},
    );
    _stamp($db, 'aliases', $repl_from, 'name = ?', $row->{name});
}

# DB-native DHCP plan. No machine-id remap — these are keyed by IP/subnet,
# not machine, so they replicate verbatim.
sub _apply_dhcp_ranges {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{subnet_cidr} && $row->{start_ip} && $row->{end_ip};
    $db->upsert_dhcp_range(
        subnet_cidr => $row->{subnet_cidr},
        start_ip    => $row->{start_ip},
        end_ip      => $row->{end_ip},
        zone        => $row->{zone},
        notes       => $row->{notes},
    );
    # An AP serves a single pool: once its current range is in, drop any OTHER
    # range still tagged to the same server (a stale replica the master changed
    # or moved but whose delete we missed — e.g. Nighthawk's pool moving from
    # 192.168.223.x to 192.168.15.x). Guarded on a non-empty server tag so
    # untagged ranges never clobber each other.
    if (defined $row->{notes} && length $row->{notes}) {
        $db->dbh->do(
            "DELETE FROM dhcp_ranges
              WHERE notes = ? AND NOT (subnet_cidr = ? AND start_ip = ?)",
            undef, $row->{notes}, $row->{subnet_cidr}, $row->{start_ip});
    }
    _stamp($db, 'dhcp_ranges', $repl_from,
           'subnet_cidr = ? AND start_ip = ?',
           $row->{subnet_cidr}, $row->{start_ip});
}

# Notification contacts. Keyed by number, no machine-id remap needed, so they
# replicate verbatim like the DHCP plan does.
sub _apply_sms_contacts {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{number} && $row->{name};
    $db->upsert_sms_contact(
        number  => $row->{number},
        name    => $row->{name},
        kind    => $row->{kind},
        service => $row->{service},
        enabled => $row->{enabled},
        notes   => $row->{notes},
    );
    _stamp($db, 'sms_contacts', $repl_from, 'number = ?', $row->{number});
}

sub _apply_sms_services {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{name};
    $db->upsert_sms_service(map { $_ => $row->{$_} }
        qw(name kind direction url account from_number forwards_to secret_name status enabled notes));
    _stamp($db, 'sms_services', $repl_from, 'name = ?', $row->{name});
}

sub _delete_sms_services {
    my ($db, $row) = @_;
    return unless $row->{name};
    $db->delete_sms_service($row->{name});
}

sub _delete_sms_contacts {
    my ($db, $row) = @_;
    return unless $row->{number};
    $db->delete_sms_contact($row->{number});
}

sub _delete_dhcp_ranges {
    my ($db, $row) = @_;
    return unless $row->{subnet_cidr} && $row->{start_ip};
    $db->delete_dhcp_range($row->{subnet_cidr}, $row->{start_ip});
}

# Keyed on ip alone, which is the table's primary key - deliberately NOT on
# (ip, mac). A release followed by a re-reservation of the same address to a
# different device is two events, and matching the mac as well would make the
# delete miss whenever the follower's copy had already taken the new mac,
# leaving the old row behind for good.
sub _delete_addresses {
    my ($db, $row) = @_;
    return unless $row->{mac} && $row->{addr};
    $db->forget_address(mac => $row->{mac}, addr => $row->{addr},
                        family => $row->{family});
}

sub _delete_dhcp_reservations {
    my ($db, $row) = @_;
    return unless $row->{ip};
    $db->delete_dhcp_reservation($row->{ip});
}

sub _apply_dhcp_reservations {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{ip} && $row->{mac};
    $db->upsert_dhcp_reservation(
        ip          => $row->{ip},
        mac         => $row->{mac},
        name        => $row->{name},
        subnet_cidr => $row->{subnet_cidr},
        grp         => $row->{grp},
        notes       => $row->{notes},
        updated_by  => $row->{updated_by},
    );
    _stamp($db, 'dhcp_reservations', $repl_from, 'ip = ?', $row->{ip});
}

# ---- scoped one-shot refresh (the relay's REFRESH proxy) -------------
#
# Pull ONE subnet's rows from a peer (normally the elected master) into
# the local DB, right now — the synchronous complement to the lazy
# subscribe-stream. Lets an app that needs current data (net-reserve)
# force just the subnet it is looking at, instead of a full resync.
#
# Scoped tables: addresses / dhcp_leases / dhcp_reservations by IP
# prefix, dhcp_ranges by subnet_cidr prefix. addresses.mac carries an
# FK to interfaces and a subnet-scoped pull can't ride the usual
# interfaces-first dependency order, so a bare interface row is ensured
# per MAC before its address lands. The v24 DHCP-plan tables may not
# exist on an older master — their ERR is treated as "no rows".
#
# Returns the number of rows applied. Dies on connect/protocol errors.
sub refresh_subnet {
    my (%a) = @_;
    my $db     = $a{db}     or croak "refresh_subnet: db required";
    my $peer   = $a{peer}   or croak "refresh_subnet: peer required";
    my $subnet = $a{subnet} or croak "refresh_subnet: subnet required";
    my $repl_from = $a{replicated_from};

    my $prefix = _subnet_like_prefix($subnet)
        or croak "refresh_subnet: unsupported subnet '$subnet' "
               . "(need a.b.c.d/len with len >= 8)";

    my $cli = NetMgr::Client->new(listen => $peer,
                                  timeout => $a{timeout} // 10);
    $cli->hello(consumer => "relay-refresh.$$");

    my ($rows, %seen_mac, $sub) = (0);
    for my $r (@{ $cli->snapshot(++$sub, 'addresses',
                                 where => "addr LIKE '$prefix'") }) {
        next unless $r->{mac} && $r->{addr} && $r->{family};
        $db->upsert_interface(mac => $r->{mac})
            unless $seen_mac{ lc $r->{mac} }++;
        _apply_addresses($db, $r, {}, $repl_from);
        $rows++;
    }
    for my $r (@{ $cli->snapshot(++$sub, 'dhcp_leases',
                                 where => "ip LIKE '$prefix'") }) {
        next unless $r->{mac} && $r->{ip};
        $db->upsert_interface(mac => $r->{mac})
            unless $seen_mac{ lc $r->{mac} }++;
        _apply_dhcp_leases($db, $r, {}, $repl_from);
        $rows++;
    }
    my $resv = eval { $cli->snapshot(++$sub, 'dhcp_reservations',
                                     where => "ip LIKE '$prefix'") } || [];
    for my $r (@$resv) {
        next unless $r->{ip} && $r->{mac};
        _apply_dhcp_reservations($db, $r, {}, $repl_from);
        $rows++;
    }
    my $ranges = eval { $cli->snapshot(++$sub, 'dhcp_ranges',
                                       where => "subnet_cidr LIKE '$prefix'") } || [];
    for my $r (@$ranges) {
        next unless $r->{subnet_cidr} && $r->{start_ip} && $r->{end_ip};
        _apply_dhcp_ranges($db, $r, {}, $repl_from);
        $rows++;
    }
    eval { $cli->bye };
    return $rows;
}

# "a.b.c.d/len" → SQL LIKE prefix on the containing octet boundary.
# A non-octet-aligned length rounds DOWN to the wider boundary — the
# pull over-fetches a superset, which is harmless for upserts. The
# same prefix also matches dhcp_ranges.subnet_cidr ("a.b.c.0/24").
sub _subnet_like_prefix {
    my ($s) = @_;
    return undef unless defined $s
        && $s =~ m{\A(\d+)\.(\d+)\.(\d+)\.(\d+)/(\d+)\z};
    my ($a, $b, $c, $d, $len) = ($1, $2, $3, $4, $5);
    return undef if grep { $_ > 255 } $a, $b, $c, $d;
    return "$a.$b.$c.%" if $len >= 24;
    return "$a.$b.%"    if $len >= 16;
    return "$a.%"       if $len >= 8;
    return undef;       # wider than /8: too broad for a "scoped" pull
}

sub _delete_hostnames {
    my ($db, $row) = @_;
    return unless $row->{machine_id} && $row->{name};
    $db->delete_hostname($row->{machine_id}, $row->{name});
}

sub _apply_mesh_tunnels {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless $row->{owner_node} && $row->{kind};
    $db->upsert_mesh_tunnel(
        owner_node      => $row->{owner_node},
        kind            => $row->{kind},
        provider_id     => $row->{provider_id},
        server_v4       => $row->{server_v4},
        tunnel_prefix   => $row->{tunnel_prefix},
        routed_prefix   => $row->{routed_prefix},
        notes           => $row->{notes},
        secret_name     => $row->{secret_name},
        replicated_from => $repl_from,
    );
}

sub _delete_mesh_tunnels {
    my ($db, $row) = @_;
    return unless $row->{owner_node} && $row->{kind};
    $db->delete_mesh_tunnel($row->{owner_node}, $row->{kind});
}

sub _apply_containers {
    my ($db, $row, $idmap, $repl_from) = @_;
    return if grep { !defined $row->{$_} || !length $row->{$_} } qw(host owner name);
    # A machine knows its own containers better than the master does, whose
    # copy of them may be from before the last change here.
    require Sys::Hostname;
    (my $me = Sys::Hostname::hostname()) =~ s/\..*//;
    return if lc $row->{host} eq lc $me;
    $db->upsert_container(map { $_ => (length($row->{$_} // '') ? $row->{$_} : undef) }
        qw(host owner name kind hub role image state ssh_addr ssh_port ssh_user display url));
    _stamp($db, 'containers', $repl_from, 'host = ? AND owner = ? AND name = ?', @$row{qw(host owner name)});
}

sub _delete_containers {
    my ($db, $row) = @_;
    return if grep { !defined $row->{$_} || !length $row->{$_} } qw(host owner name);
    $db->delete_container(@$row{qw(host owner name)});
}

sub _apply_node_capabilities {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless defined $row->{member} && length $row->{member};
    $db->set_node_capabilities(
        member          => $row->{member},
        capabilities    => $row->{capabilities} // '',
        replicated_from => $repl_from,
    );
}

# ---- zone model replication (zone_classes / wifi_zones / interface_zones) ---
#
# These carry the SSID -> security-domain mapping (scorpius = DMZ .15,
# pegasus = Private .223), which the firewall emitter and any AP-steering
# logic both read. A follower that cannot see them cannot decide whether a
# roam would cross a security boundary, which is why they replicate at all.

sub _ensure_zone_class {
    my ($db, $class) = @_;
    return unless defined $class && length $class;
    $db->dbh->do("INSERT IGNORE INTO zone_classes (name) VALUES (?)", undef, $class);
}

sub _apply_zone_classes {
    my ($db, $row) = @_;
    return unless defined $row->{name} && length $row->{name};
    $db->dbh->do(<<'SQL', undef, $row->{name}, $row->{sort_order} // 0, $row->{notes});
INSERT INTO zone_classes (name, sort_order, notes)
VALUES (?, ?, ?)
ON DUPLICATE KEY UPDATE sort_order = VALUES(sort_order), notes = VALUES(notes)
SQL
}

sub _apply_wifi_zones {
    my ($db, $row) = @_;
    return unless defined $row->{ssid}       && length $row->{ssid};
    return unless defined $row->{zone_class} && length $row->{zone_class};
    _ensure_zone_class($db, $row->{zone_class});
    $db->dbh->do(<<'SQL', undef, $row->{ssid}, $row->{zone_class},
INSERT INTO wifi_zones (ssid, zone_class, zone_name, notes)
VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE zone_class = VALUES(zone_class),
                        zone_name  = VALUES(zone_name),
                        notes      = VALUES(notes)
SQL
        $row->{zone_name} // '', $row->{notes});
}

sub _apply_interface_zones {
    my ($db, $row) = @_;
    for my $k (qw(host iface cidr zone_class)) {
        return unless defined $row->{$k} && length $row->{$k};
    }
    _ensure_zone_class($db, $row->{zone_class});
    $db->dbh->do(<<'SQL', undef, @{$row}{qw(host iface cidr zone_class)},
INSERT INTO interface_zones (host, iface, cidr, zone_class, zone_name, notes)
VALUES (?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE zone_class = VALUES(zone_class),
                        zone_name  = VALUES(zone_name),
                        notes      = VALUES(notes)
SQL
        $row->{zone_name} // '', $row->{notes});
}

# A zone REMOVED on the master must go away here too. Without these the relay
# logs "no _delete_<table> handler" and the row lives on forever — worse for a
# zone than for a stale lease, because the firewall emitter and the steering
# logic would keep honouring a classification the operator deleted.
sub _delete_wifi_zones {
    my ($db, $row) = @_;
    return unless defined $row->{ssid} && length $row->{ssid};
    $db->dbh->do("DELETE FROM wifi_zones WHERE ssid = ?", undef, $row->{ssid});
}

sub _delete_interface_zones {
    my ($db, $row) = @_;
    for my $k (qw(host iface cidr)) {
        return unless defined $row->{$k} && length $row->{$k};
    }
    $db->dbh->do("DELETE FROM interface_zones WHERE host = ? AND iface = ? AND cidr = ?",
                 undef, @{$row}{qw(host iface cidr)});
}

# No _delete_zone_classes, deliberately. Dropping a class still referenced by
# wifi_zones or interface_zones would fail its FK anyway, and cascading it
# silently would unclassify every SSID and interface underneath — turning one
# deliberate deletion on the master into a fleet-wide loss of the security
# mapping. Relay will log "no _delete_zone_classes handler" for it; that
# warning is the intended behaviour here, not an oversight.

# ---- BitChat position claims (schema v40) ---------------------------
#
# bitchat_locations is the ONE BitChat table that should cross sites.
# bitchat_peers deliberately does not — see its schema comment: each bridge
# sees its own BLE neighbourhood and merging those adds distance/RSSI
# ambiguity. A position claim is different in kind: it is about where the
# CLAIMANT says it is, not about who happened to hear it, so it means the
# same thing on every node.
#
# via_node is preserved as received, never restamped with the local node.
# It records which bridge site heard the claim, and that is the only thing
# that later lets a claim be checked against who was physically in range to
# hear it — rewriting it locally would destroy the evidence side of a table
# whose whole point is that claims are attributable but unverified.
#
# INSERT IGNORE rather than ON DUPLICATE KEY UPDATE: the table is an
# append-only trail keyed (peer_id, recorded_at), and a replayed event must
# not be able to rewrite a claim already on record, or the history stops
# being evidence. Two sites hearing the same claim within one second collide
# on the primary key and the first recorded wins — correct, since they are
# the same claim.
sub _apply_bitchat_locations {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless defined $row->{peer_id} && $row->{peer_id} =~ /^[0-9a-fA-F]{1,16}$/;
    return unless defined $row->{lat} && length $row->{lat}
               && defined $row->{lon} && length $row->{lon};
    $db->dbh->do(<<'SQL', undef,
INSERT IGNORE INTO bitchat_locations
    (peer_id, recorded_at, lat, lon, accuracy_m, altitude_m,
     source, fix_age_s, nickname, via_node)
VALUES (?, COALESCE(?, CURRENT_TIMESTAMP), ?, ?, ?, ?, ?, ?, ?, ?)
SQL
        $row->{peer_id}, $row->{recorded_at},
        $row->{lat},        $row->{lon},
        $row->{accuracy_m}, $row->{altitude_m},
        $row->{source},     $row->{fix_age_s},
        $row->{nickname},   $row->{via_node});
}

# ---- wan-failover replication (schema v34) --------------------------
#
# No upsert helpers on the DB yet — those arrive in commit B. Until then
# each apply drives a straight INSERT ... ON DUPLICATE KEY UPDATE against
# the primary key, mirroring the _apply_node_capabilities shape (idempotent,
# non-emitting, stamps replicated_from). Columns match sql/schema.sql v34.

sub _apply_wan_services {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless defined $row->{name} && length $row->{name};
    $db->dbh->do(<<'SQL', undef,
INSERT INTO wan_services
    (name, active_member, last_status, last_status_reason,
     last_promotion_at, last_working_at, orchestrator_mode,
     probe_targets, probe_interval_s, fail_streak_threshold,
     min_promotion_secs, quarantine_secs, antiflap_freeze_secs,
     notes, replicated_from)
VALUES (?,?,?,?, ?,?,?, ?,?,?, ?,?,?, ?,?)
ON DUPLICATE KEY UPDATE
    active_member         = VALUES(active_member),
    last_status           = VALUES(last_status),
    last_status_reason    = VALUES(last_status_reason),
    last_promotion_at     = VALUES(last_promotion_at),
    last_working_at       = VALUES(last_working_at),
    orchestrator_mode     = VALUES(orchestrator_mode),
    probe_targets         = VALUES(probe_targets),
    probe_interval_s      = VALUES(probe_interval_s),
    fail_streak_threshold = VALUES(fail_streak_threshold),
    min_promotion_secs    = VALUES(min_promotion_secs),
    quarantine_secs       = VALUES(quarantine_secs),
    antiflap_freeze_secs  = VALUES(antiflap_freeze_secs),
    notes                 = VALUES(notes),
    replicated_from       = COALESCE(VALUES(replicated_from), replicated_from)
SQL
        $row->{name},
        $row->{active_member},
        ($row->{last_status} // 'unknown'),
        $row->{last_status_reason},
        $row->{last_promotion_at},
        $row->{last_working_at},
        ($row->{orchestrator_mode} // 'auto'),
        ($row->{probe_targets} // '1.1.1.1,8.8.8.8'),
        ($row->{probe_interval_s}      // 3),
        ($row->{fail_streak_threshold} // 3),
        ($row->{min_promotion_secs}    // 30),
        ($row->{quarantine_secs}       // 300),
        ($row->{antiflap_freeze_secs}  // 120),
        $row->{notes},
        $repl_from,
    );
}

sub _delete_wan_services {
    my ($db, $row) = @_;
    return unless defined $row->{name} && length $row->{name};
    $db->dbh->do("DELETE FROM wan_services WHERE name = ?", undef, $row->{name});
}

sub _apply_wan_service_candidates {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless defined $row->{service_name} && length $row->{service_name}
               && defined $row->{member}       && length $row->{member};
    $db->dbh->do(<<'SQL', undef,
INSERT INTO wan_service_candidates
    (service_name, member, priority, iface, mac, isp_name,
     apply_hook, teardown_hook, probe_when_standby,
     last_apply_result, last_apply_at, last_apply_note,
     last_working_at, notes, replicated_from)
VALUES (?,?,?, ?,?,?, ?,?,?, ?,?,?, ?,?,?)
ON DUPLICATE KEY UPDATE
    priority           = VALUES(priority),
    iface              = VALUES(iface),
    mac                = VALUES(mac),
    isp_name           = VALUES(isp_name),
    apply_hook         = VALUES(apply_hook),
    teardown_hook      = VALUES(teardown_hook),
    probe_when_standby = VALUES(probe_when_standby),
    last_apply_result  = VALUES(last_apply_result),
    last_apply_at      = VALUES(last_apply_at),
    last_apply_note    = VALUES(last_apply_note),
    last_working_at    = VALUES(last_working_at),
    notes              = VALUES(notes),
    replicated_from    = COALESCE(VALUES(replicated_from), replicated_from)
SQL
        $row->{service_name},
        $row->{member},
        ($row->{priority} // 100),
        $row->{iface},
        $row->{mac},
        $row->{isp_name},
        $row->{apply_hook},
        $row->{teardown_hook},
        (defined $row->{probe_when_standby} ? ($row->{probe_when_standby} ? 1 : 0) : 1),
        $row->{last_apply_result},
        $row->{last_apply_at},
        $row->{last_apply_note},
        $row->{last_working_at},
        $row->{notes},
        $repl_from,
    );
}

sub _delete_wan_service_candidates {
    my ($db, $row) = @_;
    return unless defined $row->{service_name} && length $row->{service_name}
               && defined $row->{member}       && length $row->{member};
    $db->dbh->do(
        "DELETE FROM wan_service_candidates WHERE service_name = ? AND member = ?",
        undef, $row->{service_name}, $row->{member});
}

sub _apply_wan_service_health {
    my ($db, $row, $idmap, $repl_from) = @_;
    return unless defined $row->{service_name} && length $row->{service_name}
               && defined $row->{member}       && length $row->{member}
               && defined $row->{target}       && length $row->{target};
    $db->dbh->do(<<'SQL', undef,
INSERT INTO wan_service_health
    (service_name, member, target,
     last_check, last_ok, last_status, last_rtt_ms,
     consecutive_failures, replicated_from)
VALUES (?,?,?, ?,?,?,?, ?,?)
ON DUPLICATE KEY UPDATE
    last_check           = VALUES(last_check),
    last_ok              = VALUES(last_ok),
    last_status          = VALUES(last_status),
    last_rtt_ms          = VALUES(last_rtt_ms),
    consecutive_failures = VALUES(consecutive_failures),
    replicated_from      = COALESCE(VALUES(replicated_from), replicated_from)
SQL
        $row->{service_name},
        $row->{member},
        $row->{target},
        $row->{last_check},
        $row->{last_ok},
        ($row->{last_status} // 'unknown'),
        $row->{last_rtt_ms},
        ($row->{consecutive_failures} // 0),
        $repl_from,
    );
}

sub _delete_wan_service_health {
    my ($db, $row) = @_;
    return unless defined $row->{service_name} && length $row->{service_name}
               && defined $row->{member}       && length $row->{member}
               && defined $row->{target}       && length $row->{target};
    $db->dbh->do(
        "DELETE FROM wan_service_health
          WHERE service_name = ? AND member = ? AND target = ?",
        undef, $row->{service_name}, $row->{member}, $row->{target});
}

1;
