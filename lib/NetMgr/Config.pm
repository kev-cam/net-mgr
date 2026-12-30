package NetMgr::Config;
# Loads /etc/net-mgr/config (INI-style) into a nested hashref. A per-user file
# (~/.config/net-mgr/config) overlays it for the parts client tools read —
# notably [servers]; see user_path() and servers().
#
# Sections:
#   [manager]   listen, log
#   [mysql]     db, defaults, section
#   [scanner]   networks, presence_interval, discover_interval, reprobe_ports
#   [ap_poll]   interval, ssh_timeout
#   [timeouts]  ap, fping, nmap, dhcp     (dhcp may be 'lease')
#   [paths]     dnsmasq_conf_glob, oui_csv
#   [bindings]  machine "<name>" = mac1, mac2, ...
#   [servers]   <name> = host[:port], plus default = <name>  (client tools)
#
# Durations: '90s', '5m', '24h', '7d', '2w' → seconds. 'lease' kept as-is.
# Defaults are merged so callers can rely on every documented key existing.

use strict;
use warnings;
use Carp qw(croak);

my %DEFAULTS = (
    # Automatic DB tidying. Deliberately NOT under [scheduling]: that registry
    # requires a task name in three separate lists which are already out of
    # step, and a key absent from its duration table is never parsed -- so
    # `scrub = 24h` would arrive as the string "24h" and numify to 24 SECONDS.
    # It is also inert on any node whose [scheduling] block is commented out.
    scrub => {
        mode                     => 'enforce',  # off | report | enforce
        interval                 => 3600,       # seconds between ticks
        chat_markers             => 'keep-newest',
        chat_marker_min_age      => 86400,      # never touch anything newer
        chat_marker_batch        => 5000,       # rows per DELETE
        chat_marker_max_per_run  => 20000,      # ceiling per tick
        chat_marker_alarm_per_hour => 10,       # above this, refuse to clean
    },
    manager => {
        # 'all' (default) = bind every LAN-facing address on this host — any
        # interface, present or future (a periodic + SIGHUP rescan tracks WiFi/USB
        # coming and going). Private/ULA only, so the control port is NOT exposed
        # on a public WAN by default. Carve out interfaces/IPs/CIDRs with
        # listen_exclude below; list a public address explicitly to bind it.
        # 'auto' = the older, narrower form (192.168.* + control_prefix). Or give a
        # comma-separated host[:port] list (e.g. listen = 192.168.15.1:7531);
        # 0.0.0.0:PORT still does a single wildcard bind.
        listen        => 'all',
        # Interfaces / IPs / CIDRs to NOT listen on under 'all' (space/comma list).
        # e.g. listen_exclude = enx00e04c680cbe          # a WAN NIC by name
        #      listen_exclude = 24.6.36.0/22, lxcbr0     # a WAN subnet + a bridge
        listen_exclude => '',
        log           => '/var/log/net-mgr.log',
        # Flip interfaces.online back to 0 when last_seen is older than
        # this many seconds. Combined with the periodic scan-ap /
        # presence triggers (in [scheduling]), keeps online accurate.
        offline_after => 300,
    },
    mysql => {
        db       => 'netmgr',
        # Canonical location (alongside the rest of /etc/net-mgr). The generic
        # /root/.my.cnf is deprecated; mysql_defaults_file() still falls back
        # to it with a one-time warning so existing installs keep working.
        defaults => '/etc/net-mgr/root.conf',
        section  => 'net-mgr',
    },
    scanner => {
        networks          => 'auto',
        presence_interval => 90,
        discover_interval => 86400,
        reprobe_ports     => 604800,
    },
    ap_poll => {
        interval    => 60,
        ssh_timeout => 10,
    },
    timeouts => {
        ap    => 120,
        fping => 180,
        nmap  => 86400,
        dhcp  => 'lease',
    },
    paths => {
        dnsmasq_conf_glob => '/usr/local/sgy/conf.d/dnsmasq-*',
        oui_csv           => '/var/lib/ieee-data/oui.csv',
    },
    bindings => {
        machines => {},
    },
    dns => {
        listen   => '0.0.0.0:53',   # primary bind
        fallback => 5333,           # tried if primary fails (perms or busy);
                                    # 5353 collides with mDNS/avahi
        upstream => 'auto',         # 'auto' = parse /etc/resolv.conf
        ttl      => 60,             # seconds for replies we generate
        domain   => '',             # e.g. 'grfx.com' for FQDN handling
    },
    # Opt-in periodic TRIGGERs the daemon fires on its own.
    # 0 = disabled. Set seconds in /etc/net-mgr/config [scheduling].
    scheduling => {
        'scan-ap' => 0,
        presence  => 0,
        discover  => 0,
        # How often to probe [uplinks] and act on the result. 0 = off, which is
        # the default because probing is only meaningful where [uplinks] is
        # configured - a gateway. net-uplink-probe was previously run by nothing
        # at all, so a configured uplink was never actually checked.
        uplink    => 0,
    },
    # Output directory for net-gen-dnsmasq. Placeholder values
    # themselves live in the dhcp_vars DB table — manage with net-var(1).
    dhcp => {
        out_dir => '/etc/net-mgr/dnsmasq.d',
        # The master corrects a machine's own reservation when the machine
        # reports that the reserved card is no longer in it. self_repair_after:
        # days the old card must have been silent, and the row unedited.
        self_repair       => 'on',
        self_repair_after => 1,
    },
    # How a node keeps its dnsmasq in sync with the federated DB (net-gen-dnsmasq
    # --from-db / net-push-ap). mode: off (default, ignore) | auto (regenerate
    # THIS node's dnsmasq from the DB replica + reload whenever dhcp_reservations
    # change — the gateway path) | command (regen only when told via
    # OBSERVE kind=regen_dnsmasq / `net-cluster regen`). out_dir is where the
    # per-zone files are written (a gateway's include dir). push_aps (master
    # only) also pushes DD-WRT AP static_leases on reservation changes.
    dnsmasq => {
        mode     => 'off',
        out_dir  => '/usr/local/sgy/conf.d',
        push_aps => 0,
        gateways => '',    # space/comma list of DHCP gateways for net-import-dnsmasq --auto
        # How a host with legs on SEVERAL zones is named in the generated files.
        #   short     (default, historical) — the bare name goes into every
        #             zone, so dnsmasq answers e.g. `nas3` itself, round-robining
        #             that host's addresses with no idea which one the asking
        #             client can actually reach.
        #   qualified — for such hosts emit ONLY zone-qualified names
        #             (nas3-up / nas3-dmz). The bare name is then absent from
        #             dnsmasq's local data, so a `server=/…/` delegation can
        #             reach a resolver that chooses per client.
        # Set 'qualified' ONLY once such a resolver is actually answering:
        # dnsmasq consults its own hosts/DHCP data before it forwards anything,
        # so until then the bare name would simply stop resolving.
        multihomed => 'short',
        # How the generated files are laid out, and therefore how dnsmasq has to
        # be told to read them.
        #   files (default, historical) — one file per zone in out_dir:
        #         dnsmasq-<zone> (lines of `dhcp-host=…`) and hosts-<zone>.
        #         dnsmasq must name EACH of them with its own conf-file= /
        #         addn-hosts= line, so minting a new zone writes a file that
        #         NOTHING READS until a human edits dnsmasq.conf on every
        #         gateway — silently, with no error anywhere.
        #   dirs  — out_dir/dhcp.d/<zone> holding bare `mac,name,ip,lease` bank
        #         lines (what --dhcp-hostsdir parses), and out_dir/hosts.d/<zone>.
        #         dnsmasq then needs exactly two lines, identical on every node
        #         and never edited again:
        #             dhcp-hostsdir=<out_dir>/dhcp.d
        #             hostsdir=<out_dir>/hosts.d
        #         A new zone is picked up with no config change anywhere.
        # Switching is two steps: set 'dirs' and regenerate, THEN replace the
        # per-file lines in dnsmasq.conf. Never let conf-file= and dhcp-hostsdir=
        # cover the same reservations at once — dnsmasq rejects a duplicate
        # dhcp-host IP and refuses to start, which is a DHCP outage.
        # NB dnsmasq only ADDS from a watched dir; removals still need the SIGHUP
        # that --reload sends, so keep [dnsmasq] mode = auto.
        layout => 'files',
        # Upstream resolvers for THIS node's dnsmasq, and how it chooses among
        # them. upstreams empty (the default) generates nothing at all, so a
        # node nobody has configured is left exactly as it is.
        #
        # dnsmasq's DEFAULT is to send a query to ONE upstream and only try
        # another once that one has timed out, so a single dead resolver costs
        # every query a timeout. all_servers = 1 sends each query to EVERY
        # upstream and returns whichever answers first, which makes a dead
        # resolver free rather than fatal. That only helps with a plural STATIC
        # list, which is why no_resolv belongs with it: otherwise dnsmasq
        # inherits /etc/resolv.conf, and on a systemd-resolved box that is
        # 127.0.0.53 - one upstream, which is resolved itself, and a forwarding
        # loop straight back if resolved points here in turn.
        #
        # What all_servers costs: every upstream sees every query, and query
        # volume multiplies by the number of upstreams. Do not list a resolver
        # you would not want handed your entire query stream.
        #
        # These become dnsmasq.conf DIRECTIVES. dnsmasq re-reads hosts data and
        # resolv-file on SIGHUP but NOT its configuration, so changing them
        # needs a dnsmasq RESTART - net-gen-dnsmasq says so when they change.
        upstreams       => '',   # space/comma list: IP, IP#port, or /domain/IP
        all_servers     => 0,    # race every upstream, first answer wins
        no_resolv       => 0,    # ignore /etc/resolv.conf (pair with upstreams)
        dns_loop_detect => 0,    # drop an upstream that loops back to us
        # Which already-included file gets the one-line conf-file= block that
        # wires dnsmasq-upstream in. dnsmasq reads only what something NAMES,
        # and which file that is differs per node: gateway3's dnsmasq.conf
        # names <out_dir>/dnsmasq explicitly, which is why that is the default
        # (and it is safe to write: the generator's own glob is dnsmasq-*, so
        # this file is never regenerated). /etc/net-mgr/dnsmasq.conf is NOT a
        # safe default - it appears once in this repo, in
        # sbin/net-mgr-dnsmasq-install appending netmgr=, and nothing anywhere
        # makes dnsmasq read it. Point this at whatever THIS node includes.
        upstream_include => '',  # default: <out_dir>/dnsmasq
        # WATCHING THE EVENT SOCKET. This daemon keeps a persistent TCP
        # connection to every reachable dnsmasq that was started with
        # --event-listen, and that connection is a live health signal for the
        # patched build: the distro dnsmasq has no --event-listen at all, so
        # "reverted to stock" and "killed" both present as the socket going away
        # and not coming back. A brief absence is just a restart; what matters is
        # absence that persists.
        #
        # Only nodes we have SEEN attached are judged, so a node that legitimately
        # runs stock is never nagged about it. That knowledge is per-process, so
        # it is lost across a daemon restart - event_expect names the nodes whose
        # patched dnsmasq must always be there, which survives one.
        event_watch       => 1,     # track attachment and log loss/recovery
        event_expect      => '',    # space/comma addresses that MUST stay attached
        event_lost_after  => 300,   # seconds of continuous absence before alarming
        # Re-applying means restarting dnsmasq on that node. OFF by default: on a
        # WAN edge that is a DNS and DHCP blip, and the alarm above already makes
        # it a one-command fix. Turn it on where unattended recovery is worth more
        # than the blip.
        event_reapply     => 0,     # fire dnsmasq_switch variant=custom force=1
        event_reapply_max => 3,     # ceiling per daemon lifetime, so it cannot flap
    },
    # ACTING ON [uplinks]. The probe records health; this decides what to do
    # about it. The reaction is deliberately one-directional in scope: bring the
    # BACKUP link up when the primary ISP fails, take it down again when the
    # primary recovers, so the backup is not carrying an idle association (and
    # handing out DNS) the rest of the time.
    #
    # backup_conn is the NetworkManager connection to raise/lower and there is NO
    # default: guessing a profile name would either do nothing or act on the wrong
    # interface. With it unset this logs the action it would have taken and does
    # nothing, which is the useful half anyway.
    #
    # Note the primary need not be NM-managed for this to work - on a host whose
    # WAN is driven by a bare dhclient, nothing here touches the primary at all.
    uplink_failover => {
        mode        => 'off',   # off | on
        primary     => '',      # [uplinks] label that should normally carry traffic
        backup      => '',      # [uplinks] label to raise when the primary fails
        backup_conn => '',      # nmcli CONNECTION name for the backup
        # ...or name the DEVICE instead, which is usually what you actually know.
        # `nmcli device connect <dev>` raises the device with whichever profile
        # matches, so the profile's name never has to be discovered - and a
        # profile name is exactly the thing that cannot be read remotely, since no
        # poll probe returns nmcli output. One of backup_conn or backup_dev is
        # required to act; backup_dev wins if both are set, because a device is
        # the less ambiguous of the two.
        backup_dev  => '',      # e.g. wlp0s12f0
        down_after  => 3,       # consecutive primary probe failures before raising
        up_after    => 3,       # consecutive primary successes before lowering again
        min_gap     => 120,     # seconds between actions, so it cannot oscillate
        # WHICH ADDRESSES THIS dnsmasq ANSWERS ON. Unset (the default) emits
        # nothing and leaves the node's existing scope alone.
        #
        # Set this before restarting a gateway's dnsmasq, because a restart is
        # when the bound set is recomputed. Without an explicit scope dnsmasq
        # binds every address of every non-excluded interface -- on a WAN edge
        # that means the public addresses too -- and --local-service does NOT
        # save you: the man page says it "only has effect if there are no
        # --interface, --except-interface, --listen-address or --auth-server
        # options", so a single except-interface line silently disables it.
        #
        # Prefer listen_interfaces over listen_addresses on a DHCP server: DHCP
        # is interface-oriented, and an address list goes stale when a LAN
        # address changes. Interface names are VALIDATED against /sys/class/net
        # and an unknown one is refused, because a name that matches nothing is
        # exactly how a filter comes to do nothing at all while looking correct.
        listen_interfaces => '',  # space/comma list, e.g. 'enp1s0 enx00e04c68'
        listen_addresses  => '',  # optional explicit extras, e.g. '127.0.0.1'
        # With bind_interfaces dnsmasq binds ONLY the scoped addresses, so
        # nothing is listening on the WAN at all. Without it, it binds the
        # wildcard and filters on arrival: queries are still refused, but the
        # port is open to anyone, which on a firewall-less edge is the whole
        # problem. On by default whenever a scope is set. The cost: interfaces
        # that appear LATER are not picked up, so an interface must exist and
        # have its address at start (use bind-dynamic by hand if that is not
        # true on this node).
        bind_interfaces   => 1,
    },
    # BitChat-to-net-chat BLE bridge (bin/net-bitchat-bridge). Default on:
    # the systemd unit is installed enabled, but the supervisor's preflight
    # skips cleanly when no Bluetooth controller is present, no bitchat-jsonl
    # helper is on PATH, or mode = off here. helper_path=auto = let the
    # supervisor find the helper on PATH; otherwise an absolute path.
    bitchat_bridge => {
        mode          => 'on',
        helper_path   => 'auto',
        session_name  => 'bitchat-bridge',
        adapter_index => 0,
        # Read-only journal tail exposed as POLL bitchat-bridge-log — lets
        # an operator (or the Android/iOS client author) inspect what
        # bitchat-jsonl saw on a node they can't ssh to. On by default;
        # set diag_journal = off to refuse the probe. diag_journal_lines
        # clamps -n (default 500, capped at 5000).
        diag_journal       => 'on',
        diag_journal_lines => 500,
    },
    # Control-VLAN attachment. By default every node joins the "network_management"
    # control VLAN (net-mgr creates the 802.1Q sub-interface and addresses it) so
    # the cluster control plane rides a dedicated IPv6 segment. control_attach=off
    # opts a node out. control_vlan_id MUST match the switch trunk and so has no
    # safe default — without it net-mgr logs and skips (won't mis-tag traffic).
    # control_prefix defaults to a ULA derived from the dmz subnet (192.168.15 ->
    # fdc0:a80f::/64). control_addr: ipv4 (default — derive a predictable address
    # from each DMZ IPv4, e.g. 192.168.15.222 -> fdc0:a80f::c0a8:fde, so nodes are
    # easy to find) | slaac (address from a gateway RA source) | eui64 (prefix+MAC)
    # | a static address.
    cluster => {
        control_vlan_name => 'network_management',
        control_addr      => 'ipv4',
        control_attach    => 'on',
    },
    # ipv6_vlan: net-mgr-managed IPv6 networks, one per [ipv6_vlan "<name>"]
    # named section, dispatched by `type`. The defaults (including the default-on
    # network_management control VLAN) and [cluster] control_* back-compat are
    # synthesized in NetMgr::Manager::_ipv6_vlan_networks, so config carries only
    # overrides. Types:
    #   vlan    — 802.1Q control VLAN (NetMgr::Vlan). defaults: attach=on,
    #             addr=ipv4, prefix=auto (derive from dmz). id (the 802.1Q tag)
    #             must be set for it to attach.
    #   he6in4  — Hurricane Electric 6in4 uplink (NetMgr::Tunnel), the legacy
    #             he-ipv6. keys: mode (on=at startup), server (HE remote IPv4),
    #             prefix (routed /64), local_suffix (default 2), forwarding,
    #             ext_if. Driven on demand by `OBSERVE kind=he_net` (gated on
    #             allowed_internet) and bin/net-ipv6.
    ipv6_vlan => {},
    # ddns: run hooks when the WAN (Internet) IPv4 changes (NetMgr::Ddns). Drop
    # executables/symlinks in `dir` — they're run run-parts style with
    # (new_ip old_ip iface) + NET_MGR_WAN_IP* env — to push the new address to a
    # dynamic-DNS provider or re-point the he_net tunnel. interval 0 auto-enables
    # to 120s when `dir` has hooks. ext_if blank = the default-route interface.
    ddns => {
        dir       => '/etc/net-mgr/ddns',
        statefile => '/var/lib/net-mgr/wan-ip',
        interval  => 0,
        ext_if    => '',
    },
    # debug: gates the POLL verb (read-only state probes — ipv6/ifaces/routes/
    # fw_state — run over the mesh). enabled=on (default) allows POLL; off refuses
    # it for everyone. Independently, /etc/net-mgr/allowed_debug (if present)
    # restricts POLL to loopback or listed keys (may_debug); absent = open.
    debug => {
        enabled => 'on',
    },
    # repair: per-node kill switch for REPAIR verb actions (loopback-only host
    # maintenance called by bin/net-diag under --repair when unprivileged).
    # Default: allow all. Any prohibit_<action> = true (or the master
    # prohibit_all) refuses that action with an ERR. Truthy tokens: on|yes|
    # true|1 (case-insensitive). Absent / off / no / false / 0 = allowed.
    repair => {},
    # Named net-mgr daemons client tools can connect to. Each key is a short
    # name mapped to host[:port]; the special key 'default' names the preferred
    # entry. Usually set in the per-user file (~/.config/net-mgr/config) and
    # read via NetMgr::Config->servers; pick one with `--server NAME`.
    servers => {},
    # net-chat: where a closed session's messages + uploaded files are archived
    # (one <archive_dir>/<name>/ per chat). Lives on the daemon hosting the chat.
    chat => {
        archive_dir => '/var/lib/net-mgr/chat',
    },
    # Fleet deploy targets for `make deploy` (build-time tooling, not read by
    # the daemon). hosts = space/comma list of [user@]host; the knobs apply to
    # every host and map onto install-on's options.
    deploy => {
        hosts     => '',     # e.g. "nas3, bigsony, clevo"
        user      => '',     # run `make deploy` as this user (default: repo owner)
        sudo      => '',     # "sudo" to run the remote install as root
        ssh_opts  => '',     # e.g. "-p 2222 -i ~/.ssh/firewall"
        make_args => '',     # e.g. "FORCE=1"
    },
);

# Per-section, which keys should be coerced to integer seconds.
my %DURATION_KEYS = (
    manager    => { offline_after => 1 },
    scanner    => { presence_interval => 1, discover_interval => 1, reprobe_ports => 1 },
    ap_poll    => { interval => 1, ssh_timeout => 1 },
    timeouts   => { ap => 1, fping => 1, nmap => 1, dhcp => 1 },
    dns        => { ttl => 1 },
    scheduling => { 'scan-ap' => 1, presence => 1, discover => 1, uplink => 1,
                    'find-peers' => 1, 'import-leases' => 1, 'push-dnsmasq' => 1,
                    ipv6_vlan => 1, netif => 1, 'he-dns' => 1 },
    ddns       => { interval => 1 },
);

sub load {
    my ($class, $path) = @_;
    $path //= $ENV{NET_MGR_CONF} // '/etc/net-mgr/config';
    my $cfg = _deep_copy(\%DEFAULTS);

    # Load order: main file first, then sibling <path>.d/*.conf in
    # filename-sort order. Overlay files are optional; a missing dir is
    # silently ignored. Each overlay is parsed the same way as the main
    # file — sections + keys merge into the accumulating $cfg, so an
    # overlay setting [repair] prohibit_unauth = true adds that key
    # without disturbing anything else in the main config's [repair].
    # Last-write-wins on collision (later overlays override earlier ones,
    # and every overlay overrides main).
    my @paths = ($path);
    (my $dotd = $path) =~ s{/*$}{.d};
    if (-d $dotd) {
        push @paths, sort glob "$dotd/*.conf";
    }

    for my $p (@paths) {
        next unless -e $p;
        open my $fh, '<', $p or croak "open $p: $!";
        my $section;
        my $subsection;     # for named sections like [ipv6_vlan "he_net"]
        my $lineno = 0;
        while (my $line = <$fh>) {
            $lineno++;
            $line =~ s/[\r\n]+\z//;
            $line =~ s/^\s+//;
            $line =~ s/\s+$//;
            next if $line eq '' || $line =~ /^[#;]/;
            if ($line =~ /^\[([^\]]+)\]\s*$/) {
                my $hdr = $1;
                # Named sub-section: [ipv6_vlan "name"] -> $cfg->{ipv6_vlan}{name}.
                if ($hdr =~ /^ipv6_vlan\s+"?([^"\]]+?)"?\s*$/i) {
                    $section = 'ipv6_vlan';
                    $subsection = $1;
                    $cfg->{ipv6_vlan}{$subsection} //= {};
                    next;
                }
                $section = lc $hdr;
                $subsection = undef;
                $cfg->{$section} //= {};
                next;
            }
            croak "$p:$lineno: line outside any section: $line" unless defined $section;

            if ($section eq 'bindings') {
                if ($line =~ /^machine\s+"([^"]+)"\s*=\s*(.*)$/) {
                    my ($name, $rhs) = ($1, $2);
                    my @macs = grep { length } map { s/^\s+|\s+$//gr } split /,/, $rhs;
                    $cfg->{bindings}{machines}{$name} = [ map { lc } @macs ];
                    next;
                }
                croak "$p:$lineno: bad [bindings] line: $line";
            }

            # [uplinks]
            #   <label> = <role> <target> [via <iface>] [interval <duration>]
            # role     : 'active' (default 60s) or 'backup' (default 1h)
            # target   : ping target, e.g. 1.1.1.1
            # via      : optional interface to bind ping source to
            # interval : optional override (e.g. 30s, 5m, 1h)
            if ($section eq 'uplinks') {
                if ($line =~ /^([\w-]+)\s*=\s*(.*)$/) {
                    my ($label, $rhs) = ($1, $2);
                    my @t = grep { length } split /\s+/, $rhs;
                    my $role   = (@t && $t[0] =~ /^(active|backup)$/i) ? lc shift @t
                                                                       : 'active';
                    my $target = shift @t;
                    croak "$p:$lineno: [uplinks] $label needs a target"
                        unless defined $target;
                    my ($via, $interval);
                    while (@t) {
                        my $kw = shift @t;
                        if    (lc $kw eq 'via')      { $via      = shift @t }
                        elsif (lc $kw eq 'interval') { $interval = parse_duration(shift @t) }
                        else {
                            croak "$p:$lineno: [uplinks] $label: unknown token '$kw'";
                        }
                    }
                    $interval //= ($role eq 'backup' ? 3600 : 60);
                    $cfg->{uplinks}{$label} = {
                        role       => $role,
                        target     => $target,
                        via        => $via,
                        interval_s => $interval,
                    };
                    next;
                }
                croak "$p:$lineno: bad [uplinks] line: $line";
            }

            # [hosts] keys are TARGET PATHS, not identifiers:
            #
            #     [hosts]
            #     /etc/hosts = /etc/hosts.grfx,/etc/hosts.dhcp
            #
            # The key names the file to assemble and the value lists the
            # fragments to concatenate, in order. The generic key pattern below
            # only accepts identifier-shaped keys, so a path would be a parse
            # error - and here the key IS the destination, which is what makes
            # several targets expressible in one section.
            if ($section eq 'hosts' && $line =~ m{^(/[^\s=]+)\s*=\s*(.*)$}) {
                my ($k, $v) = ($1, $2);
                $v =~ s/^"(.*)"$/$1/;
                $cfg->{hosts}{$k} = $v;
                next;
            }

            if ($line =~ /^([A-Za-z_][\w-]*)\s*=\s*(.*)$/) {
                my ($k, $v) = ($1, $2);
                $v =~ s/^"(.*)"$/$1/;
                if (defined $subsection) {
                    $cfg->{$section}{$subsection}{$k} = $v;
                    next;
                }
                if ($DURATION_KEYS{$section} && $DURATION_KEYS{$section}{$k}) {
                    $v = parse_duration($v);
                }
                $cfg->{$section}{$k} = $v;
                next;
            }
            croak "$p:$lineno: unparseable line: $line";
        }
        close $fh;
    }

    return $cfg;
}

# 90s, 5m, 24h, 7d, 2w → seconds. Bare integer → seconds. 'lease' kept.
# Returns the original string for any non-numeric token (e.g. 'lease').
sub parse_duration {
    my ($v) = @_;
    return $v unless defined $v;
    $v =~ s/^\s+|\s+$//g;
    return 0 if $v eq '';
    if ($v =~ /^(\d+)\s*(s|sec|second|seconds)?$/i) { return $1 + 0 }
    if ($v =~ /^(\d+)\s*(m|min|minute|minutes)$/i)  { return $1 * 60 }
    if ($v =~ /^(\d+)\s*(h|hr|hour|hours)$/i)       { return $1 * 3600 }
    if ($v =~ /^(\d+)\s*(d|day|days)$/i)            { return $1 * 86400 }
    if ($v =~ /^(\d+)\s*(w|wk|week|weeks)$/i)       { return $1 * 604800 }
    return $v;   # non-numeric tokens like 'lease' pass through
}

sub _deep_copy {
    my ($x) = @_;
    if (ref $x eq 'HASH')  { return { map { $_ => _deep_copy($x->{$_}) } keys %$x } }
    if (ref $x eq 'ARRAY') { return [ map { _deep_copy($_) } @$x ] }
    return $x;
}

# Sections/keys actually consumed by code at runtime. Anything in a
# user's config not on this list is reported by `dead_keys()` as
# probably-vestigial — used by `make install` to warn about leftover
# keys that the daemon silently ignores.
#
# Keep in sync with the grep:
#   grep -rE '\$cfg->\{|config\}\{' lib bin sbin
my %ACTIVE = (
    manager    => [qw(listen listen_exclude log offline_after event_retention_days repo update_script deploy_script)],
    mysql      => [qw(db defaults section)],
    scanner    => [qw(presence_interval
                       dnsmasq_event_port dnsmasq_event_check_interval)],
    # Every name in Manager's periodic loop belongs here, or setting a cadence
    # for it is reported as a dead key and the operator is invited to delete
    # working config. ddns/register-self/bitchat-sweep were already missing.
    scheduling => [qw(scan-ap presence discover find-peers import-leases
                      push-dnsmasq ddns he-dns ipv6_vlan netif register-self
                      bitchat-sweep)],
    paths      => '*',
    dns        => '*',
    bindings   => '*',                        # parsed for future use
    peers      => '*',                        # consumed by net-mgr-relay
    cluster    => [qw(members role master priority prefer_lan internet_facing
                       election_interval proxy_listen control_prefix
                       control_vlan_name control_vlan_id control_addr
                       control_attach)],      # cluster role / election
                                              # control_prefix: ULA CIDR scoping
                                              # control_vlan_*/control_addr/attach:
                                              # network_management VLAN (NetMgr::Vlan)
                                              # which v6 'auto' binds for the
                                              # control plane (IPV6-TRANSPORT-SPEC.md)
                                              # proxy_listen: net-mgr-relay's
                                              # loopback REFRESH socket
    uplinks    => '*',                        # consumed by net-uplink-probe
    uplink_failover => [qw(mode primary backup backup_conn backup_dev
                           down_after up_after min_gap)],
    dhcp       => '*',                        # placeholders used by net-gen-dnsmasq
    dnsmasq    => [qw(mode out_dir push_aps gateways multihomed layout
                      upstreams all_servers no_resolv dns_loop_detect
                      upstream_include listen_interfaces listen_addresses
                      bind_interfaces
                      event_watch event_expect event_lost_after
                      event_reapply event_reapply_max)], # per-node dnsmasq sync (net-gen-dnsmasq --from-db)
    bitchat_bridge => [qw(mode helper_path session_name adapter_index diag_journal diag_journal_lines)], # BLE bridge (bin/net-bitchat-bridge)
    'net-chat' => [qw(key_file key_id last_session bitchat_scope bitchat_geohash)], # auth-dialog "Always" + last-open session + bitchat scope/geohash
    ipv6_vlan  => [qw(type name mode server prefix local_suffix forwarding ext_if
                      id addr attach gateway
                      tunnel_id update_secret)], # managed IPv6 nets (vlan|he6in4|relay);
                                                 # tunnel_id+update_secret = HE DDNS
                                                 # endpoint update (NetMgr::HE/Secret)
    ddns       => [qw(dir statefile interval ext_if)], # WAN-IP-change hooks (NetMgr::Ddns)
    he_dns     => [qw(map account node proxy interval)], # HE DNS reconcile
                                              # (he-dns periodic; see bin/net-ddnx)
    forward    => [qw(method allow_peers)],   # net-connect FORWARD backend
    servers    => '*',                        # client server list (see servers())
    chat       => [qw(archive_dir)],          # net-chat archive location
    deploy     => [qw(hosts user sudo ssh_opts make_args)],  # make deploy targets
    debug      => [qw(enabled)],              # gates POLL probes (NetMgr::Manager)
    repair     => [qw(prohibit_all prohibit_wifi_cycle prohibit_ethernet_cycle
                       prohibit_dhcp_cycle prohibit_conn_up prohibit_conn_down)],
                                              # REPAIR verb per-action kill switches
);

# Returns a list of "[section] key" strings for entries in $path that
# the runtime code doesn't read. Empty list = config is clean.
sub dead_keys {
    my ($path) = @_;
    $path //= $ENV{NET_MGR_CONF} // '/etc/net-mgr/config';
    return () unless -e $path;
    open my $fh, '<', $path or return ();
    my $section;
    my @dead;
    while (my $line = <$fh>) {
        $line =~ s/[\r\n]+\z//;
        $line =~ s/^\s+//;
        $line =~ s/\s+$//;
        next if $line eq '' || $line =~ /^[#;]/;
        if ($line =~ /^\[([^\]]+)\]\s*$/) {
            my $h = $1;
            $section = ($h =~ /^ipv6_vlan\b/i) ? 'ipv6_vlan' : lc $h;
            next;
        }
        next unless defined $section;
        next unless $line =~ /^([\w-]+)\s*=/;
        my $key = $1;
        my $allowed = $ACTIVE{$section};
        if (!$allowed) {
            push @dead, "[$section] (whole section unused)";
        } elsif ($allowed ne '*' && !grep { $_ eq $key } @$allowed) {
            push @dead, "[$section] $key";
        }
    }
    close $fh;
    my %seen;
    return grep { !$seen{$_}++ } @dead;
}

# Resolve the root MySQL option file a caller should hand to NetMgr::DB.
# The generic /root/.my.cnf is deprecated in favour of /etc/net-mgr/root.conf
# (next to the rest of net-mgr's config). Returns the configured/default path
# if readable; else the legacy /root/.my.cnf with a one-time deprecation
# warning; else the canonical path (so a later "not readable" error names it).
my %_mycnf_warned;
sub mysql_defaults_file {
    my ($class, $cfg) = @_;
    my $configured = (ref $cfg eq 'HASH') ? $cfg->{mysql}{defaults} : undef;
    my $canonical  = '/etc/net-mgr/root.conf';
    my $legacy     = '/root/.my.cnf';
    # Try the explicitly-configured path, then the canonical location, then the
    # deprecated /root/.my.cnf. Trying the canonical path even when the config
    # still pins the old one self-heals an existing install whose creds moved to
    # the new file while [mysql] defaults wasn't updated.
    my (@seen, $first);
    for my $p ($configured, $canonical, $legacy) {
        next unless defined $p && length $p;
        next if grep { $_ eq $p } @seen;
        push @seen, $p;
        $first //= $p;
        next unless -r $p;
        warn "net-mgr: using legacy MySQL option file '$p' "
           . "(deprecated — move it to '$canonical')\n"
            if $p eq $legacy && !$_mycnf_warned{$legacy}++;
        return $p;
    }
    return $first // $canonical;   # none readable: name what we looked for first
}

# Path to the per-user config (XDG: $XDG_CONFIG_HOME/net-mgr/config, else
# ~/.config/net-mgr/config). Undef if HOME is unset and XDG isn't given.
sub user_path {
    my $base = $ENV{XDG_CONFIG_HOME};
    $base ||= "$ENV{HOME}/.config" if defined $ENV{HOME} && length $ENV{HOME};
    return undef unless defined $base && length $base;
    return "$base/net-mgr/config";
}

# Per-user config BASE dir ($XDG_CONFIG_HOME/net-mgr, else ~/.config/net-mgr).
# Sibling to user_path() — user_path() names the single [servers]/[net-chat]
# key-store file inside this dir; user_config_dir() names the dir itself so
# side-car config files (net-chat-autoresponder.conf, shared-wifi.conf, ...)
# can live alongside it under one canonical location. Undef when HOME/XDG
# are both unset — caller falls back to the system path in that case.
sub user_config_dir {
    my $base = $ENV{XDG_CONFIG_HOME};
    $base ||= "$ENV{HOME}/.config" if defined $ENV{HOME} && length $ENV{HOME};
    return undef unless defined $base && length $base;
    return "$base/net-mgr";
}

# Per-user STATE base dir ($XDG_STATE_HOME/net-mgr, else ~/.local/state/net-mgr).
# For files that would normally live under /var/lib/net-mgr/ on a root-owned
# install — e.g. net-chat-autoresponder's SeenFile dedup log. Undef when
# HOME/XDG are both unset.
sub user_state_dir {
    my $base = $ENV{XDG_STATE_HOME};
    $base ||= "$ENV{HOME}/.local/state" if defined $ENV{HOME} && length $ENV{HOME};
    return undef unless defined $base && length $base;
    return "$base/net-mgr";
}

# Resolve a side-car config filename (e.g. 'net-chat-autoresponder.conf' or
# 'shared-wifi.conf') to a full path per the per-euid policy:
#
#   * root (euid 0): ALWAYS the system path (/etc/net-mgr/$name). Preserves
#     bit-for-bit behavior for the root-owned systemd daemon.
#   * unprivileged, user-scope exists (or its .d/ overlay dir does): user path.
#     Any existing content under $XDG_CONFIG_HOME/net-mgr/ takes priority so
#     an operator's Save yesterday is the file we load today.
#   * unprivileged, only system-scope exists: system path (legacy read-only
#     view — a Save later flips the source of truth to user-scope).
#   * unprivileged, neither exists: user path (fresh install — Save has to
#     have a well-defined write target and system-scope is unwritable).
#
# NO CROSS-SCOPE MERGE. The whole file comes from one scope; the caller
# reads whichever path this returns and their .d/ overlay dir sits next to
# it (same base, .conf → .d suffix). Callers stay agnostic to which scope
# they got; the returned path is authoritative for both load and save.
sub resolve_config_file {
    my ($class, $name) = @_;
    croak "resolve_config_file: filename required" unless defined $name && length $name;
    my $system = "/etc/net-mgr/$name";
    return $system if $> == 0;                # root: system path, always
    my $dir = $class->user_config_dir or return $system;
    my $user = "$dir/$name";
    (my $u_dotd = $user) =~ s/\.conf$/.d/;
    return $user   if -e $user || -d $u_dotd; # user has content — user wins
    return $system if -e $system;             # legacy: only /etc has content
    return $user;                             # fresh: create in user scope
}

# Merged [servers] from the system config then the per-user config (user wins).
# In list context returns (\%name_to_addr, $default_addr, $default_name);
# %name_to_addr maps a short name to "host:port" and excludes the special
# 'default' key, whose value names the preferred entry.
sub servers {
    my ($class) = @_;
    my %srv;
    my $default_name;
    for my $path ($ENV{NET_MGR_CONF} // '/etc/net-mgr/config', $class->user_path) {
        next unless defined $path && -e $path && -r _;
        my $cfg = eval { $class->load($path) };
        if ($@) { warn "net-mgr: skipping config $path: $@"; next }
        my $s = $cfg->{servers} or next;
        for my $k (keys %$s) {
            if ($k eq 'default') { $default_name = $s->{$k} }
            else                 { $srv{$k}      = $s->{$k} }
        }
    }
    my $default;
    if (defined $default_name) {
        if (exists $srv{$default_name}) {
            # Symbolic name → look up its host:port entry.
            $default = $srv{$default_name};
        } elsif ($default_name =~ /[.:]/) {
            # Raw host[:port] saved directly (the common case when the
            # user clicked "set default" on an ad-hoc address that has
            # no matching symbolic entry in [servers]). Use it verbatim
            # so the choice actually persists on next launch.
            $default = $default_name;
        }
    }
    return wantarray ? (\%srv, $default, $default_name) : \%srv;
}

# Resolve a server selection to a "host:port" string. $sel may be a name from
# [servers], a literal host[:port], or undef. Returns undef if a given name is
# unknown (caller decides how to complain); undef $sel yields the configured
# default (or undef when none is set).
sub resolve_server {
    my ($class, $sel) = @_;
    my ($srv, $default) = $class->servers;
    return $srv->{$sel} if defined $sel && exists $srv->{$sel};
    return undef        if defined $sel && $sel !~ /[.:]/;   # bare unknown name
    return $sel         if defined $sel && length $sel;      # literal host[:port]
    return $default;                                          # default (maybe undef)
}

# Persist `$key = $value` in [$section] of the per-user config
# (~/.config/net-mgr/config), creating the file/dir/section as needed and
# preserving everything else (an existing $key in that section is replaced).
# Returns the written path; dies on failure.
sub save_user_value {
    my ($class, $section, $key, $value) = @_;
    die "save_user_value: section + key required\n"
        unless defined $section && length $section && defined $key && length $key;
    $value = '' unless defined $value;
    my $path = $class->user_path
        or die "save_user_value: no user config path (set HOME or XDG_CONFIG_HOME)\n";

    my @lines;
    if (-e $path) {
        open my $fh, '<', $path or die "save_user_value: read $path: $!\n";
        @lines = <$fh>;
        close $fh;
    }

    my $sec = lc $section;
    my @out;
    my ($in_sec, $done) = (0, 0);
    for my $line (@lines) {
        if ($line =~ /^\s*\[([^\]]+)\]\s*$/) {
            push @out, "$key = $value\n" if $in_sec && !$done and $done = 1;
            $in_sec = (lc $1 eq $sec) ? 1 : 0;
            push @out, $line;
            next;
        }
        if ($in_sec && $line =~ /^\s*\Q$key\E\s*=/) {
            push @out, "$key = $value\n" unless $done;   # replace existing
            $done = 1;
            next;
        }
        push @out, $line;
    }
    push @out, "$key = $value\n" if $in_sec && !$done and $done = 1;
    unless ($done) {                                      # section absent
        push @out, "\n" if @out && $out[-1] !~ /^\s*$/;
        push @out, "[$section]\n", "$key = $value\n";
    }

    (my $dir = $path) =~ s{/[^/]+$}{};
    if (length $dir && !-d $dir) {
        require File::Path;
        File::Path::make_path($dir);
    }
    my $tmp = "$path.tmp.$$";
    open my $wh, '>', $tmp or die "save_user_value: write $tmp: $!\n";
    print {$wh} @out;
    close $wh or die "save_user_value: close $tmp: $!\n";
    rename $tmp, $path or die "save_user_value: rename $tmp -> $path: $!\n";
    return $path;
}

# Persist the preferred server as `default = <sel>` in [servers]. $sel is a
# server name from [servers] or a literal host[:port].
sub save_default {
    my ($class, $sel) = @_;
    die "save_default: nothing to save\n" unless defined $sel && length $sel;
    return $class->save_user_value('servers', 'default', $sel);
}

1;
