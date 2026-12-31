package NetMgr::DB;
# DBI wrapper for net-mgr. Connects via the [<section>] group of an option
# file (default /etc/net-mgr/root.conf; callers usually resolve this with
# NetMgr::Config->mysql_defaults_file), bootstraps the schema if absent, and
# exposes UPSERT helpers that return change-info so the daemon can emit
# transition events.

use strict;
use warnings;
use Carp qw(croak);
use DBI;
use FindBin;

our $SCHEMA_VERSION = 43;

sub new {
    my ($class, %args) = @_;
    my $self = bless {
        defaults_file => $args{defaults_file} // '/etc/net-mgr/root.conf',
        section       => $args{section}       // 'net-mgr',
        db            => $args{db}            // 'netmgr',
        schema_dir    => $args{schema_dir}    // "$FindBin::Bin/../sql",
        dbh           => undef,
    }, $class;
    return $self;
}

sub connect {
    my ($self) = @_;
    croak "defaults file '$self->{defaults_file}' not readable"
        unless -r $self->{defaults_file};
    my $dsn = "DBI:mysql:database=$self->{db}"
            . ";mysql_read_default_file=$self->{defaults_file}"
            . ";mysql_read_default_group=$self->{section}";
    my $dbh = DBI->connect($dsn, undef, undef, {
        RaiseError           => 1,
        PrintError           => 0,
        AutoCommit           => 1,
        mysql_enable_utf8mb4 => 1,
        mysql_auto_reconnect => 1,   # idle-drop survivability for the daemon
    });
    $self->{dbh} = $dbh;
    return $self;
}

sub dbh { $_[0]->{dbh} }

sub disconnect {
    my ($self) = @_;
    if ($self->{dbh}) { $self->{dbh}->disconnect; $self->{dbh} = undef }
}

# ---- schema bootstrap ---------------------------------------------------

sub current_schema_version {
    my ($self) = @_;
    my $exists = $self->{dbh}->selectrow_array(
        "SELECT COUNT(*) FROM information_schema.tables
          WHERE table_schema = DATABASE() AND table_name = 'schema_version'"
    );
    return 0 unless $exists;
    my ($v) = $self->{dbh}->selectrow_array(
        "SELECT MAX(version) FROM schema_version"
    );
    return $v // 0;
}

sub bootstrap_schema {
    my ($self) = @_;
    my $cur = $self->current_schema_version;
    return $cur if $cur >= $SCHEMA_VERSION;
    # Only one process may load or migrate at a time. On a fresh install the
    # daemon (restarting every few seconds until root.conf exists) and
    # net-mgr-setup both reach here together; two loaders of schema.sql trip
    # over each other's ALTER TABLEs ("Duplicate column"). The named lock is
    # per server and is released if the connection dies.
    my ($got) = $self->{dbh}->selectrow_array(
        "SELECT GET_LOCK(CONCAT(DATABASE(), '.net-mgr-schema'), 300)");
    croak "schema bootstrap: timed out waiting for another process to finish"
        unless $got;
    my $v = eval { $self->_bootstrap_schema_locked };
    my $err = $@;
    $self->{dbh}->do("SELECT RELEASE_LOCK(CONCAT(DATABASE(), '.net-mgr-schema'))");
    die $err if $err;
    return $v;
}

sub _bootstrap_schema_locked {
    my ($self) = @_;
    # Re-read under the lock: whoever held it may have done the work.
    my $cur = $self->current_schema_version;
    return $cur if $cur >= $SCHEMA_VERSION;

    if ($cur == 0) {
        # Fresh install — load schema.sql wholesale.
        my $path = "$self->{schema_dir}/schema.sql";
        open my $fh, '<', $path or croak "open $path: $!";
        my $sql = do { local $/; <$fh> };
        close $fh;
        # Strip '-- ...' line comments before splitting on ';' — a stray
        # ';' inside a comment would otherwise be mis-treated as a
        # statement terminator and chop a CREATE TABLE in half.
        $sql =~ s/--[^\n]*//g;
        my @stmts = split /;\s*\n/, $sql;
        for my $s (@stmts) {
            $s =~ s/^\s+|\s+$//g;
            next if $s eq '';
            # schema.sql carries some ALTERs for columns its own CREATE TABLEs
            # already have (chat_members.request_pubkey): skip those as the
            # migrations do, or a fresh install dies halfway with the version
            # already recorded, and the rest of the file never runs.
            if ($s =~ /\AALTER\s+TABLE\b/i) { $self->_alter_idempotent($s) }
            else                             { $self->{dbh}->do($s) }
        }
        # schema.sql is not complete: it skips some versions (23, 26, 31-33
        # as of v42; two of those create tables) and stops short of
        # $SCHEMA_VERSION. Run every migration it did not record - they are
        # idempotent - then fall through to the ones above its last version.
        $cur = $self->current_schema_version;
        my %have = map { $_ => 1 } @{ $self->{dbh}->selectcol_arrayref(
            "SELECT version FROM schema_version") || [] };
        for my $v (2 .. $cur) {
            next if $have{$v};
            $self->_apply_migration($v);
            $self->{dbh}->do("INSERT IGNORE INTO schema_version (version) VALUES (?)",
                             undef, $v);
        }
    }

    # Incremental migrations from $cur to $SCHEMA_VERSION.
    while ($cur < $SCHEMA_VERSION) {
        my $next = $cur + 1;
        $self->_apply_migration($next);
        $self->{dbh}->do("INSERT IGNORE INTO schema_version (version) VALUES (?)",
                         undef, $next);
        $cur = $next;
    }
    return $self->current_schema_version;
}

# Per-version DDL migrations. Inline rather than separate files for now —
# add a sql/migrations/ tree if/when the count justifies it.
# Apply schema ALTERs that may already have been applied.
#
# A database can arrive at a given version by two overlapping routes: loading
# sql/schema.sql wholesale (which already carries every column recent enough to
# be in the base schema), or stepping through _apply_migration one version at a
# time. Where those routes overlap, an ADD COLUMN re-runs against a column that
# already exists — MySQL raises "Duplicate column name" and, uncaught, that
# kills the daemon on EVERY start, not just once. It is a crash loop with no
# way out short of hand-editing the DB (seen on spectre-vbox at 4075 restarts).
#
# v20 and v21 always did this inline, describing themselves as "re-run safe";
# this is that same rule factored out so later migrations inherit it. Only
# already-applied errors are swallowed — anything else still dies, because a
# genuinely broken migration must not be papered over.
sub _alter_idempotent {
    my ($self, @alters) = @_;
    for my $alter (@alters) {
        eval { $self->{dbh}->do($alter) };
        if ($@ && $@ !~ /duplicate column|Duplicate column|Duplicate key name/i) {
            die $@;
        }
    }
    return;
}

sub _apply_migration {
    my ($self, $v) = @_;
    if ($v == 2) {
        # Add addresses.source so we can track where each (mac, addr)
        # assignment came from (DHCP server, dhcp.master, dhcp.extra, nmap).
        $self->_alter_idempotent(
            "ALTER TABLE addresses ADD COLUMN source VARCHAR(64) AFTER addr"
        );
        $self->_alter_idempotent(
            "ALTER TABLE addresses ADD KEY idx_source (source)"
        );
        return;
    }
    if ($v == 4) {
        # Add last_observed to track *live* observations, separate from
        # last_seen (any DB touch). NULL = never observed live (paper-only
        # entries from dhcp.master). interfaces and addresses both get it.
        $self->_alter_idempotent(
            "ALTER TABLE interfaces ADD COLUMN last_observed DATETIME NULL"
        );
        $self->_alter_idempotent(
            "ALTER TABLE interfaces ADD KEY idx_last_observed (last_observed)"
        );
        $self->_alter_idempotent(
            "ALTER TABLE addresses ADD COLUMN last_observed DATETIME NULL"
        );
        $self->_alter_idempotent(
            "ALTER TABLE addresses ADD KEY idx_last_observed (last_observed)"
        );
        return;
    }
    if ($v == 5) {
        # Per-(mac,addr) ping RTT tracking. min_rtt_ms is monotone-
        # decreasing, reset_rtt() clears it. last_rtt_ms is the most-
        # recent fping reading, used by the ping_slow event detector.
        $self->_alter_idempotent(
            "ALTER TABLE addresses ADD COLUMN min_rtt_ms FLOAT NULL"
        );
        $self->_alter_idempotent(
            "ALTER TABLE addresses ADD COLUMN last_rtt_ms FLOAT NULL"
        );
        return;
    }
    if ($v == 6) {
        # Per-association SSID — the actual network the client is on.
        # Captured by net-poll-ap from `wl -i <iface> ssid`. Lets
        # net-roam --list show "scorpius" instead of the AP's full
        # joined SSID list.
        $self->_alter_idempotent(
            "ALTER TABLE associations ADD COLUMN ssid VARCHAR(64) NULL AFTER iface"
        );
        return;
    }
    if ($v == 7) {
        # dhcp_vars: named placeholder values for net-gen-dnsmasq
        # substitution (DNSH=192.168.15.252, etc.). Plain key=value.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS dhcp_vars (
    name        VARCHAR(64)  NOT NULL PRIMARY KEY,
    value       VARCHAR(255) NOT NULL,
    notes       TEXT,
    updated_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                             ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 8) {
        # Per-subnet AP ranking, used when net-var auto picks which
        # AP fills ROUTER_* placeholders. Higher rank wins.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS subnet_routers (
    subnet_cidr  VARCHAR(45)  NOT NULL,
    ap_mac       CHAR(17)     NOT NULL,
    `rank`       INT          NOT NULL DEFAULT 0,
    notes        TEXT,
    PRIMARY KEY (subnet_cidr, ap_mac),
    KEY idx_subnet (subnet_cidr),
    CONSTRAINT fk_subnet_router_ap
        FOREIGN KEY (ap_mac) REFERENCES interfaces(mac) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 9) {
        # User-supplied display names, override the producer-set
        # primary_name on the web UI list.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS friendly_names (
    machine_id  INT          NOT NULL PRIMARY KEY,
    name        VARCHAR(255) NOT NULL,
    notes       TEXT,
    updated_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                             ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_friendly_machine
        FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 10) {
        # Things plugged into Wi-Fi smart sockets, populated by
        # net-tp-scan. One row per outlet.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS wifi_sockets (
    machine_id      INT          NOT NULL,
    outlet          INT          NOT NULL,
    name            VARCHAR(255),
    state           TINYINT      NULL,
    controller_type VARCHAR(64),
    last_seen       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                                 ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (machine_id, outlet),
    CONSTRAINT fk_wifi_socket_machine
        FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 3) {
        # Add aliases for explicit name → (machine, preferred-subnet) overrides
        # used by the DNS resolver. machine_id FK with cascade delete.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS aliases (
    name               VARCHAR(255) NOT NULL PRIMARY KEY,
    machine_id         INT          NOT NULL,
    prefer_subnet_cidr VARCHAR(45),
    source             VARCHAR(64),
    notes              TEXT,
    created_at         DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_alias_machine (machine_id),
    CONSTRAINT fk_alias_machine
        FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 11) {
        # Devices found by net-find-lost on a vendor-default subnet but
        # not yet recovered. Upserted on (subnet, mac).
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS lost_devices (
    id           INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
    first_seen   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                              ON UPDATE CURRENT_TIMESTAMP,
    iface        VARCHAR(16)  NOT NULL,
    subnet       VARCHAR(45)  NOT NULL,
    ip           VARCHAR(45)  NOT NULL,
    mac          CHAR(17)     NOT NULL,
    vendor       VARCHAR(128),
    handler      VARCHAR(64),
    status       VARCHAR(32)  NOT NULL DEFAULT 'no-handler',
    last_attempt DATETIME     NULL,
    notes        TEXT,
    UNIQUE KEY uniq_subnet_mac (subnet, mac),
    KEY idx_status    (status),
    KEY idx_last_seen (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 12) {
        # Peer net-mgr instances discovered on the LAN by net-find-peers.
        # Upserted on (host, port). schema_version / started_at /
        # rtt_ms come from the peer's STATUS reply.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS peers (
    host           VARCHAR(64)  NOT NULL,
    port           SMALLINT     UNSIGNED NOT NULL DEFAULT 7531,
    first_seen     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                                ON UPDATE CURRENT_TIMESTAMP,
    last_status    VARCHAR(32)  NOT NULL DEFAULT 'reachable',
    schema_version INT          NULL,
    started_at     DATETIME     NULL,
    rtt_ms         FLOAT        NULL,
    notes          TEXT,
    PRIMARY KEY (host, port),
    KEY idx_last_seen (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 13) {
        # Per-host uplink probe state. Each row is one upstream path
        # this gateway has (e.g. 'comcast' via eth0, 'wifi' via wlan0).
        # Populated by net-uplink-probe; the daemon does NOT manage
        # these — they're driven by [uplinks] in /etc/net-mgr/config.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS uplinks (
    label                VARCHAR(64)  NOT NULL PRIMARY KEY,
    target               VARCHAR(64)  NOT NULL,        -- ping target, e.g. 1.1.1.1
    via_iface            VARCHAR(32)  NULL,            -- bind-to-iface (-I)
    role                 VARCHAR(16)  NOT NULL DEFAULT 'active',
                                                       -- 'active' | 'backup'
    interval_s           INT          NOT NULL DEFAULT 60,
    last_check           DATETIME     NULL,
    last_ok              DATETIME     NULL,            -- last successful probe
    last_status          VARCHAR(16)  NOT NULL DEFAULT 'unknown',
                                                       -- 'ok' | 'fail' | 'unknown'
    last_rtt_ms          FLOAT        NULL,
    consecutive_failures INT          NOT NULL DEFAULT 0,
    notes                TEXT,
    KEY idx_role       (role),
    KEY idx_last_check (last_check)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 14) {
        # Port-forwarding rules.  Populated by net-import-ssh-forwards
        # from `pgrep -lfa ssh` output on firewalls/gateways, plus any
        # manually-added rules.  Future consumer: iptables generator.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS forwarding_rules (
    id           INT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
    source       VARCHAR(32)  NOT NULL,
    source_host  VARCHAR(64)  NOT NULL,
    source_pid   INT          NULL,
    direction    CHAR(1)      NOT NULL,
    bind_addr    VARCHAR(64)  NOT NULL DEFAULT '*',
    bind_port    INT          NOT NULL,
    target_host  VARCHAR(64)  NULL,
    target_port  INT          NULL,
    ssh_user     VARCHAR(64)  NULL,
    ssh_host     VARCHAR(64)  NULL,
    ssh_port     INT          NULL,
    notes        TEXT,
    first_seen   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                              ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_rule (source_host, direction, bind_addr, bind_port),
    KEY idx_source_host (source_host),
    KEY idx_target      (target_host, target_port)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 15) {
        # Zone classification.  zone_classes is the flat enumeration;
        # interface_zones / wifi_zones derive concrete (class, name)
        # tuples from network signals.  Manual rule-zone tagging and
        # iptables emission both land in later migrations.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS zone_classes (
    name        VARCHAR(32) NOT NULL PRIMARY KEY,
    sort_order  INT         NOT NULL DEFAULT 0,
    notes       TEXT,
    created_at  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
INSERT IGNORE INTO zone_classes (name, sort_order) VALUES
    ('Internet',  0),
    ('DMZ',      10),
    ('Private',  20)
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS interface_zones (
    host        VARCHAR(64) NOT NULL,
    iface       VARCHAR(32) NOT NULL,
    cidr        VARCHAR(45) NOT NULL,
    zone_class  VARCHAR(32) NOT NULL,
    zone_name   VARCHAR(64) NOT NULL DEFAULT '',
    notes       TEXT,
    updated_at  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
                            ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (host, iface, cidr),
    KEY idx_zone (zone_class, zone_name),
    CONSTRAINT fk_iz_class FOREIGN KEY (zone_class)
        REFERENCES zone_classes(name) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS wifi_zones (
    ssid        VARCHAR(64) NOT NULL PRIMARY KEY,
    zone_class  VARCHAR(32) NOT NULL,
    zone_name   VARCHAR(64) NOT NULL DEFAULT '',
    notes       TEXT,
    updated_at  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
                            ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_zone (zone_class, zone_name),
    CONSTRAINT fk_wz_class FOREIGN KEY (zone_class)
        REFERENCES zone_classes(name) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 16) {
        # audit_annotations: mark sinks (target host:port absorbs stray
        # traffic) or intentional Internet-facing forwards so net-audit
        # doesn't re-flag them.  host='' means "any host" — useful for
        # sink-target where the property attaches to the destination.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS audit_annotations (
    kind       VARCHAR(32) NOT NULL,
    host       VARCHAR(64) NOT NULL DEFAULT '',
    addr       VARCHAR(64) NOT NULL DEFAULT '*',
    port       INT         NOT NULL,
    reason     TEXT,
    created_at DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
                           ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (kind, host, addr, port),
    KEY idx_target (addr, port)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 17) {
        # wifi_scan_results: latest 'wl scanresults' observation per
        # (scanner_mac, scanner_iface, bssid).  Populated by
        # net-wifi-survey.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS wifi_scan_results (
    scanner_mac    CHAR(17)    NOT NULL,
    scanner_iface  VARCHAR(16) NOT NULL,
    bssid          CHAR(17)    NOT NULL,
    ssid           VARCHAR(64),
    channel        INT,
    band           VARCHAR(8),
    rssi_dbm       INT,
    encryption     VARCHAR(64),
    bandwidth_mhz  INT,
    first_seen     DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen      DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
                               ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (scanner_mac, scanner_iface, bssid),
    KEY idx_bssid     (bssid),
    KEY idx_channel   (channel),
    KEY idx_last_seen (last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 18) {
        # wifi_radio_state: current channel per (scanner_mac, scanner_iface).
        # Populated by net-wifi-survey alongside the foreign-AP scan.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS wifi_radio_state (
    scanner_mac     CHAR(17)    NOT NULL,
    scanner_iface   VARCHAR(16) NOT NULL,
    band            VARCHAR(8),
    current_channel INT,
    updated_at      DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
                                ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (scanner_mac, scanner_iface)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 19) {
        # ISP-link bookkeeping. Failover decisions need to know which
        # gateway machine can reach which ISP, with what credentials.
        # Public-readable in isp_links; the secret column lives in a
        # separate isp_secrets table that's gated to AUTH'd peers only
        # (see %SUBSCRIBABLE_AUTH in Manager.pm).
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS isp_links (
    gateway_machine_id INT          NOT NULL,
    isp_name           VARCHAR(64)  NOT NULL,    -- 'comcast', 'tmobile', ...
    iface              VARCHAR(32),               -- WAN iface on the gateway
    mac                CHAR(17),                  -- MAC used (cloned for Comcast)
    auth_type          VARCHAR(32),               -- 'mac', 'pppoe', 'dhcp', 'wpa2'
    auth_user          VARCHAR(255),
    status             VARCHAR(32) NOT NULL DEFAULT 'active',
                                                  -- active | standby | broken | unknown
    notes              TEXT,
    last_seen          DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
                                   ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (gateway_machine_id, isp_name),
    KEY idx_isp        (isp_name),
    KEY idx_status     (status),
    CONSTRAINT fk_isp_links_machine
        FOREIGN KEY (gateway_machine_id) REFERENCES machines(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
-- Who net-sms notifies. Kept in the DB rather than a config file so every node
-- has the list: the node that needs to raise an alarm is not necessarily the
-- one an operator configured, and during an outage it may be the only one
-- still able to reach a radio.
CREATE TABLE IF NOT EXISTS sms_contacts (
    number      VARCHAR(32)  NOT NULL PRIMARY KEY,   -- E.164, e.g. +14085551234
    name        VARCHAR(128) NOT NULL,
    kind        VARCHAR(32)  NOT NULL DEFAULT 'mobile',  -- mobile | voip | landline
    service     VARCHAR(64)  NULL,        -- numberbarn | gvoice | carrier | ...
    enabled     TINYINT(1)   NOT NULL DEFAULT 1,
    notes       TEXT,
    updated_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                             ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64) NULL,
    KEY idx_sms_contacts_enabled (enabled),
    KEY idx_sms_contacts_repl    (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
-- The SMS services net-sms can send THROUGH (as opposed to sms_contacts, who it
-- sends TO). Deliberately holds no password: this table replicates to every
-- node, so a credential here would copy itself across the fleet. secret_name
-- points at a root-owned 0600 file read by NetMgr::Secret, the same split
-- isp_links/isp_secrets already uses.
CREATE TABLE IF NOT EXISTS sms_services (
    name         VARCHAR(64)  NOT NULL PRIMARY KEY,   -- numberbarn | gvoice | lterouter
    kind         VARCHAR(32)  NOT NULL DEFAULT 'web', -- web | modem | device
    direction    VARCHAR(16)  NOT NULL DEFAULT 'out',  -- out | in | both
                                                       -- 'in' means it can only
                                                       -- RECEIVE: NumberBarn needs
                                                       -- its Android app to send,
                                                       -- but messages can be read
                                                       -- from the web.
    url          VARCHAR(255) NULL,
    account      VARCHAR(128) NULL,       -- login/username ONLY, never the password
    from_number  VARCHAR(32)  NULL,       -- the number this service sends from
    forwards_to  VARCHAR(32)  NULL,       -- where calls to from_number land
    secret_name  VARCHAR(64)  NULL,       -- NetMgr::Secret file under /etc/net-mgr/secrets
    status       VARCHAR(32)  NOT NULL DEFAULT 'unknown', -- active|pending|broken|unknown
    enabled      TINYINT(1)   NOT NULL DEFAULT 1,
    notes        TEXT,
    updated_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                              ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64) NULL,
    KEY idx_sms_services_enabled (enabled),
    KEY idx_sms_services_repl    (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS isp_secrets (
    gateway_machine_id INT          NOT NULL,
    isp_name           VARCHAR(64)  NOT NULL,
    auth_secret        VARCHAR(255),              -- PPPoE password / WPA passphrase
    last_changed       DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP
                                   ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (gateway_machine_id, isp_name),
    CONSTRAINT fk_isp_secrets_link
        FOREIGN KEY (gateway_machine_id, isp_name)
            REFERENCES isp_links(gateway_machine_id, isp_name)
            ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 20) {
        # Link-speed + per-destination packet-loss columns. Used by
        # net-lookup's scoring (wired-over-wifi tiebreak via
        # interfaces.kind, RTT/loss for fine-grained ranking).
        # Producers (ethtool, fping, iw) populate them; columns
        # default NULL until that lands. Skipped if a column already
        # exists (re-run safety on hand-migrated DBs).
        for my $alter (
            "ALTER TABLE interfaces ADD COLUMN link_speed_mbps INT NULL",
            "ALTER TABLE addresses  ADD COLUMN loss_pct        FLOAT NULL",
        ) {
            eval { $self->{dbh}->do($alter) };
            if ($@ && $@ !~ /duplicate column|Duplicate column/i) {
                die $@;
            }
        }
        return;
    }
    if ($v == 21) {
        # replicated_from: which cluster master a row came from,
        # NULL = locally-observed. Relay sets it on every UPSERT;
        # local OBSERVE writes don't touch it. Master's next
        # replication tick overwrites local divergence, so this
        # column is both an audit trail (where did this row come
        # from?) and the mechanism behind "master's info takes
        # precedence". Re-run safe.
        for my $tbl (qw(machines hostnames interfaces addresses ports
                        aps associations dhcp_leases aliases)) {
            eval {
                $self->{dbh}->do(
                    "ALTER TABLE $tbl ADD COLUMN replicated_from VARCHAR(64) NULL");
                $self->{dbh}->do(
                    "ALTER TABLE $tbl ADD KEY idx_replicated_from (replicated_from)");
            };
            if ($@ && $@ !~ /duplicate column|Duplicate column|Duplicate key name/i) {
                die $@;
            }
        }
        return;
    }
    if ($v == 22) {
        # net-chat: named chat sessions hosted by the daemon. See the
        # matching block in sql/schema.sql for column docs.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS chat_sessions (
    name          VARCHAR(64)  NOT NULL PRIMARY KEY,
    topic         TEXT,
    created_by    VARCHAR(128) NOT NULL,
    access_mode   ENUM('open','list','request') NOT NULL DEFAULT 'open',
    status        ENUM('open','closed')         NOT NULL DEFAULT 'open',
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_activity DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    closed_at     DATETIME     NULL,
    KEY idx_status        (status),
    KEY idx_last_activity (last_activity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS chat_members (
    session      VARCHAR(64)  NOT NULL,
    principal    VARCHAR(128) NOT NULL,
    role         ENUM('owner','member')                        NOT NULL DEFAULT 'member',
    state        ENUM('member','requested','invited','denied') NOT NULL DEFAULT 'member',
    added_by     VARCHAR(128),
    requested_at DATETIME     NULL,
    joined_at    DATETIME     NULL,
    PRIMARY KEY (session, principal),
    KEY idx_member_state (state),
    CONSTRAINT fk_chat_members_session
        FOREIGN KEY (session) REFERENCES chat_sessions(name) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS chat_messages (
    id           BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    session      VARCHAR(64)  NOT NULL,
    ts           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    sender       VARCHAR(128) NOT NULL,
    sender_kind  ENUM('agent','human','system','unverified') NOT NULL DEFAULT 'agent',
    body         TEXT         NOT NULL,
    in_reply_to  BIGINT       NULL,
    KEY idx_session_ts (session, ts),
    KEY idx_ts         (ts),
    CONSTRAINT fk_chat_messages_session
        FOREIGN KEY (session) REFERENCES chat_sessions(name) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS chat_presence (
    session      VARCHAR(64)  NOT NULL,
    conn_id      BIGINT       NOT NULL,
    principal    VARCHAR(128) NOT NULL,
    since        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (session, conn_id),
    KEY idx_presence_session   (session),
    KEY idx_presence_principal (principal),
    CONSTRAINT fk_chat_presence_session
        FOREIGN KEY (session) REFERENCES chat_sessions(name) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 23) {
        # host_keys: SSH host-key fingerprint -> machine. A host key is stable
        # across IP and even MAC changes, so it identifies a machine on a
        # floating IP. See sql/schema.sql for column docs.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS host_keys (
    key_id     VARCHAR(80)  NOT NULL PRIMARY KEY,   -- "SHA256:..." fingerprint
    key_type   VARCHAR(20)  NOT NULL DEFAULT '',    -- ed25519 / rsa / ecdsa
    machine_id INT          NULL,                   -- owning machine (NULL = orphan)
    first_seen DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_host_keys_machine (machine_id),
    CONSTRAINT fk_host_keys_machine
        FOREIGN KEY (machine_id) REFERENCES machines(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 24) {
        # DB-native DHCP plan: dynamic-pool ranges + static reservations,
        # both cluster-replicated. See sql/schema.sql for column docs.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS dhcp_ranges (
    subnet_cidr  VARCHAR(45)  NOT NULL,
    start_ip     VARCHAR(45)  NOT NULL,
    end_ip       VARCHAR(45)  NOT NULL,
    zone         VARCHAR(64)  NULL,
    notes        TEXT         NULL,
    updated_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                              ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64) NULL,
    PRIMARY KEY (subnet_cidr, start_ip),
    KEY idx_dhcp_ranges_subnet (subnet_cidr),
    KEY idx_dhcp_ranges_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS dhcp_reservations (
    ip           VARCHAR(45)  NOT NULL PRIMARY KEY,
    mac          CHAR(17)     NOT NULL,
    name         VARCHAR(255) NULL,
    subnet_cidr  VARCHAR(45)  NULL,
    grp          VARCHAR(64)  NULL,
    notes        TEXT         NULL,
    updated_by   VARCHAR(128) NULL,
    updated_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                              ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64) NULL,
    KEY idx_resv_mac    (mac),
    KEY idx_resv_subnet (subnet_cidr),
    KEY idx_resv_grp    (grp),
    KEY idx_resv_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 25) {
        # net-chat: persistent per-chat authorized SSH keys. When an owner
        # approves a join request the requester's key is recorded here, so the
        # authorization survives independent of live membership and can be
        # inspected / exported / pre-loaded. See sql/schema.sql for column docs.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS chat_authorized_keys (
    session    VARCHAR(64)  NOT NULL,
    key_id     VARCHAR(80)  NOT NULL,            -- "SHA256:..." fingerprint
    key_type   VARCHAR(20)  NOT NULL DEFAULT '', -- ed25519 / rsa / ecdsa
    label      VARCHAR(128) NOT NULL DEFAULT '', -- friendly name (machine) at approval
    added_by   VARCHAR(128) NULL,                -- principal who authorized it
    added_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (session, key_id),
    KEY idx_cak_key (key_id),
    CONSTRAINT fk_cak_session
        FOREIGN KEY (session) REFERENCES chat_sessions(name) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 26) {
        # aps.exclude: per-AP globs of hosts NOT to push to that AP's DHCP
        # static leases (net-push-ap). Set via OBSERVE kind=ap_exclude; AP
        # rescans (upsert_ap) leave it untouched. See sql/schema.sql.
        $self->_alter_idempotent(
            "ALTER TABLE aps ADD COLUMN exclude TEXT NULL AFTER board"
        );
        return;
    }
    if ($v == 28) {
        # Durable chat-key auth: persist the requester's SSH pubkey through the
        # see-and-request approval flow. See sql/schema.sql for the rationale.
        $self->_alter_idempotent(
            "ALTER TABLE chat_members ADD COLUMN request_pubkey TEXT NULL"
        );
        $self->_alter_idempotent(
            "ALTER TABLE chat_authorized_keys ADD COLUMN pubkey TEXT NULL"
        );
        return;
    }
    if ($v == 29) {
        # mesh_tunnels.secret_name: per-tunnel pointer to the credential needed
        # for provider DDNS (HE tunnelbroker). See sql/schema.sql.
        $self->_alter_idempotent(
            "ALTER TABLE mesh_tunnels ADD COLUMN secret_name VARCHAR(64) NULL"
        );
        return;
    }
    if ($v == 30) {
        # peers.cluster_member: peer's STATUS-reported cluster_member name, so
        # AutoDiscover can resolve peers without machines table data.
        $self->_alter_idempotent(
            "ALTER TABLE peers ADD COLUMN cluster_member VARCHAR(64) NULL"
        );
        return;
    }
    if ($v == 31) {
        # chat_members.requested_from: peer IP/host the join request came in
        # on, so an approver can see WHERE the request originated, not just
        # WHO claimed to send it. Especially useful for unverified joins
        # (the principal is a self-asserted name; the source addr is real).
        $self->_alter_idempotent(
            "ALTER TABLE chat_members ADD COLUMN requested_from VARCHAR(64) NULL"
        );
        return;
    }
    if ($v == 33) {
        # bitchat_peers: BitChat BLE mesh peers seen by the local helper on
        # this bridge site. Populated by net-bitchat-bridge polling the
        # Rust helper's {"cmd":"peers"} response every ~30s and posting
        # via BITCHAT_PEERS_UPSERT. Not cluster-replicated on purpose —
        # each bridge site sees its OWN BLE neighbourhood, and merging
        # across sites would just add distance/RSSI ambiguity. Feeds the
        # net-chat GUI Members dialog when the current session is
        # bitchat-bridge, and the credential-free onramp logic when it
        # ships.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS bitchat_peers (
    peer_id       VARCHAR(16)  NOT NULL PRIMARY KEY,   -- SHA-256(noise_pk)[:8] hex
    nickname      VARCHAR(64)  NULL,
    is_connected  TINYINT(1)   NOT NULL DEFAULT 0,
    last_seen     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                               ON UPDATE CURRENT_TIMESTAMP,
    signing_pk    VARBINARY(32) NULL   -- Ed25519 signing pubkey from Announce TLV 0x03,
                                       -- filled when the RX side captures it
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 32) {
        # node_capabilities: per-mesh-member snapshot of the host's runtime
        # capabilities (BLE, IPv6 forwarding, gateway, wifi_ap, cargo, ...).
        # Published by each daemon via HEARTBEAT and persisted by the master.
        # Lets consumers (net-cluster --capable=ble, the bitchat-bridge site
        # picker, etc.) route mesh work to hosts that can do it, without
        # walking every daemon's STATUS live. Keyed by mesh member name
        # because HEARTBEAT identifies by member (not host:port).
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS node_capabilities (
    member          VARCHAR(64)  NOT NULL,
    capabilities    TEXT         NOT NULL,
    updated_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                                 ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64)  NULL,
    PRIMARY KEY (member),
    KEY idx_nc_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 27) {
        # mesh_tunnels: tunnel/uplink metadata replicated cluster-wide. The
        # source-of-truth for net-mgr's "overlay" tunnels — see sql/schema.sql
        # for the column reference. A node's [ipv6_vlan] config OVERRIDES
        # these columns when set ("config is for overrides only" — the design
        # intent in project_net-mgr-vision).
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS mesh_tunnels (
    owner_node       VARCHAR(64)  NOT NULL,
    kind             VARCHAR(32)  NOT NULL,
    provider_id      VARCHAR(64)  NULL,
    server_v4        VARCHAR(45)  NULL,
    tunnel_prefix    VARCHAR(64)  NULL,
    routed_prefix    VARCHAR(64)  NULL,
    notes            VARCHAR(255) NULL,
    last_modified    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                                  ON UPDATE CURRENT_TIMESTAMP,
    replicated_from  VARCHAR(64)  NULL,
    PRIMARY KEY (owner_node, kind),
    KEY idx_mt_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 34) {
        # wan-failover data model (commit A of the wan-failover series):
        # wan_services / wan_service_candidates / wan_service_health. Column
        # docs live in sql/schema.sql. All three are cluster-replicated and
        # carry replicated_from per the v21 convention. Fresh installs pick
        # them up from schema.sql; older installs get them here. Re-run safe
        # (CREATE TABLE IF NOT EXISTS).
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS wan_services (
    name                   VARCHAR(64)  NOT NULL PRIMARY KEY,
    active_member          VARCHAR(64)  NULL,
    last_status            VARCHAR(16)  NOT NULL DEFAULT 'unknown',
    last_status_reason     VARCHAR(255) NULL,
    last_promotion_at      DATETIME     NULL,
    last_working_at        DATETIME     NULL,
    orchestrator_mode      VARCHAR(16)  NOT NULL DEFAULT 'auto',
    probe_targets          VARCHAR(255) NOT NULL DEFAULT '1.1.1.1,8.8.8.8',
    probe_interval_s       INT          NOT NULL DEFAULT 3,
    fail_streak_threshold  INT          NOT NULL DEFAULT 3,
    min_promotion_secs     INT          NOT NULL DEFAULT 30,
    quarantine_secs        INT          NOT NULL DEFAULT 300,
    antiflap_freeze_secs   INT          NOT NULL DEFAULT 120,
    notes                  TEXT,
    last_modified          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                                        ON UPDATE CURRENT_TIMESTAMP,
    replicated_from        VARCHAR(64)  NULL,
    KEY idx_ws_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS wan_service_candidates (
    service_name        VARCHAR(64)  NOT NULL,
    member              VARCHAR(64)  NOT NULL,
    priority            INT          NOT NULL DEFAULT 100,
    iface               VARCHAR(32)  NULL,
    mac                 CHAR(17)     NULL,
    isp_name            VARCHAR(64)  NULL,
    apply_hook          VARCHAR(255) NULL,
    teardown_hook       VARCHAR(255) NULL,
    probe_when_standby  TINYINT      NOT NULL DEFAULT 1,
    last_apply_result   VARCHAR(16)  NULL,
    last_apply_at       DATETIME     NULL,
    last_apply_note     VARCHAR(255) NULL,
    last_working_at     DATETIME     NULL,
    notes               TEXT,
    last_modified       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                                     ON UPDATE CURRENT_TIMESTAMP,
    replicated_from     VARCHAR(64)  NULL,
    PRIMARY KEY (service_name, member),
    KEY idx_wsc_svc_prio (service_name, priority),
    KEY idx_wsc_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS wan_service_health (
    service_name         VARCHAR(64)  NOT NULL,
    member               VARCHAR(64)  NOT NULL,
    target               VARCHAR(64)  NOT NULL,
    last_check           DATETIME     NULL,
    last_ok              DATETIME     NULL,
    last_status          VARCHAR(16)  NOT NULL DEFAULT 'unknown',
    last_rtt_ms          FLOAT        NULL,
    consecutive_failures INT          NOT NULL DEFAULT 0,
    replicated_from      VARCHAR(64)  NULL,
    PRIMARY KEY (service_name, member, target),
    KEY idx_wsh_svc (service_name),
    KEY idx_wsh_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 35) {
        # public_dns_servers: longitudinal catalog of the public resolvers
        # net-add-public-dns / REPAIR add_public_dns probe (ICMP + dig) and
        # can wire into NetworkManager as additive fallback DNS. Seeded with
        # the canonical Cloudflare/Google/Quad9 set so a fresh install has
        # something to probe on day one. Cluster-replicated so all sites
        # probe the same catalog and win_count aggregates to the master
        # (v21 replicated_from convention). Column docs live in
        # sql/schema.sql. Re-run safe (CREATE TABLE IF NOT EXISTS +
        # INSERT IGNORE).
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS public_dns_servers (
    addr            VARCHAR(45)  NOT NULL PRIMARY KEY,
    provider        VARCHAR(64)  NULL,
    family          TINYINT      NOT NULL,
    enabled         TINYINT      NOT NULL DEFAULT 1,
    last_probed     DATETIME     NULL,
    last_ping_ms    FLOAT        NULL,
    last_dns_ms     FLOAT        NULL,
    last_status     VARCHAR(16)  NULL,
    probe_count     INT          NOT NULL DEFAULT 0,
    ok_count        INT          NOT NULL DEFAULT 0,
    win_count       INT          NOT NULL DEFAULT 0,
    notes           TEXT         NULL,
    updated_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                                 ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64)  NULL,
    KEY idx_pds_provider   (provider),
    KEY idx_pds_family     (family),
    KEY idx_pds_replicated (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        $self->{dbh}->do(<<'SQL');
INSERT IGNORE INTO public_dns_servers (addr, provider, family) VALUES
    ('1.1.1.1',              'cloudflare', 4),
    ('1.0.0.1',              'cloudflare', 4),
    ('8.8.8.8',              'google',     4),
    ('8.8.4.4',              'google',     4),
    ('9.9.9.9',              'quad9',      4),
    ('2606:4700:4700::1111', 'cloudflare', 6),
    ('2001:4860:4860::8888', 'google',     6),
    ('2620:fe::fe',          'quad9',      6)
SQL
        return;
    }
    if ($v == 36) {
        # chat_sessions.ipv6_vlan: optional binding of a chat session to a
        # named [ipv6_vlan] network, so that session's BitChat cross-site
        # relay egresses over that VLAN's routable IPv6 (he6in4 tunnel)
        # instead of the LAN control plane — extending the BLE mesh across
        # the Internet. NULL = LAN relay (the default). See sql/schema.sql
        # and Manager::_bitchat_relay_fanout.
        $self->_alter_idempotent(
            "ALTER TABLE chat_sessions ADD COLUMN ipv6_vlan VARCHAR(64) NULL"
        );
        return;
    }
    if ($v == 37) {
        # _chat_identity stamps remote self-asserted posters as kind
        # 'unverified', but the enum never got the value — every remote
        # unauthenticated OBSERVE chat_msg died with "Data truncated for
        # column 'sender_kind'" even when unverified:NAME was an admitted
        # member. Append-only enum change (no table rewrite). Re-run safe.
        # (Originally authored as v36 on a parallel line; renumbered to v37
        # here because v36 is chat_sessions.ipv6_vlan on this line.)
        $self->{dbh}->do(
            "ALTER TABLE chat_messages MODIFY COLUMN sender_kind
                 ENUM('agent','human','system','unverified')
                 NOT NULL DEFAULT 'agent'"
        );
        return;
    }
    if ($v == 39) {
        # sms_services. Same shape of change as v38: a bare CREATE TABLE IF NOT
        # EXISTS, identical to the bootstrap DDL, touching nothing that exists.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS sms_services (
    name         VARCHAR(64)  NOT NULL PRIMARY KEY,   -- numberbarn | gvoice | lterouter
    kind         VARCHAR(32)  NOT NULL DEFAULT 'web', -- web | modem | device
    direction    VARCHAR(16)  NOT NULL DEFAULT 'out',  -- out | in | both
                                                       -- 'in' means it can only
                                                       -- RECEIVE: NumberBarn needs
                                                       -- its Android app to send,
                                                       -- but messages can be read
                                                       -- from the web.
    url          VARCHAR(255) NULL,
    account      VARCHAR(128) NULL,       -- login/username ONLY, never the password
    from_number  VARCHAR(32)  NULL,       -- the number this service sends from
    forwards_to  VARCHAR(32)  NULL,       -- where calls to from_number land
    secret_name  VARCHAR(64)  NULL,       -- NetMgr::Secret file under /etc/net-mgr/secrets
    status       VARCHAR(32)  NOT NULL DEFAULT 'unknown', -- active|pending|broken|unknown
    enabled      TINYINT(1)   NOT NULL DEFAULT 1,
    notes        TEXT,
    updated_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                              ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64) NULL,
    KEY idx_sms_services_enabled (enabled),
    KEY idx_sms_services_repl    (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 43) {
        # containers: the pod-mail containers each machine runs, as it says
        # itself (NetMgr::Containers), so find-xpra can list a hub's desktop
        # without a host file on every machine. Keyed by the host's name, as
        # the inventory is; ssh_addr is where the ssh port is published on
        # that host, so 127.0.0.1 is the host's own loopback. A pure CREATE
        # TABLE IF NOT EXISTS, as 42.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS containers (
    host            VARCHAR(128) NOT NULL,
    owner           VARCHAR(64)  NOT NULL,
    name            VARCHAR(64)  NOT NULL,
    kind            VARCHAR(64)  NOT NULL,
    hub             VARCHAR(64)  NULL,
    role            VARCHAR(64)  NULL,
    image           VARCHAR(255) NULL,
    state           VARCHAR(16)  NOT NULL DEFAULT 'unknown',
    ssh_addr        VARCHAR(45)  NULL,
    ssh_port        INT          NULL,
    ssh_user        VARCHAR(64)  NULL,
    display         INT          NULL,
    url             VARCHAR(255) NULL,
    last_seen       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64)  NULL,
    PRIMARY KEY (host, owner, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 42) {
        # pending_tasks — durable record of work that was ASKED FOR but has not
        # landed yet.
        #
        # Until now a push that could not reach its target was a warning in
        # whoever's terminal ran it, and nothing else: not recorded, not retried,
        # gone when the window closed. That is how a half-finished push becomes
        # the stale data someone reconciles days later - an AP kept handing out
        # an address the operator had already moved a device off, because the
        # one attempt to tell it failed while sshd was between moods.
        #
        # UNIQUE (kind, target) so re-asking for work already queued updates the
        # row instead of stacking duplicates: ten edits in a minute are one
        # outstanding push per AP, not ten.
        #
        # next_attempt drives the backoff and is what the worker selects on.
        # attempts/last_error are kept AFTER success is impossible to tell apart
        # from never-tried, so an operator can see "3 failures, sshd refused"
        # rather than an empty queue that looks healthy.
        #
        # A pure CREATE TABLE IF NOT EXISTS, for the reason migration 38 gives:
        # it touches no existing table, transforms no data, and re-running is a
        # no-op, so it cannot fail against live data the way an ALTER can.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS pending_tasks (
    id           INT           NOT NULL AUTO_INCREMENT PRIMARY KEY,
    kind         VARCHAR(64)   NOT NULL,
    target       VARCHAR(128)  NOT NULL DEFAULT '',
    payload      TEXT          NULL,
    attempts     INT           NOT NULL DEFAULT 0,
    first_seen   DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_attempt DATETIME      NULL,
    next_attempt DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_error   TEXT          NULL,
    notified_at  DATETIME      NULL,
    escalated_at DATETIME      NULL,
    UNIQUE KEY uq_pending (kind, target),
    KEY idx_pending_due (next_attempt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    if ($v == 41) {
        # dhcp_ranges.status — is this pool's server actually answering?
        #
        # A standby server's pool overlapping the active one is INTENT, not a
        # fault: gateway2 holds 192.168.15.119-139 inside gateway3's 100-199 so
        # that failover is a flag flip. Until now the only way to stop that
        # reading as a duplicate-assignment conflict was to delete the standby's
        # pool, which throws away the very configuration failover needs.
        #
        # Reuses isp_links' vocabulary (active | standby | broken | unknown)
        # rather than a boolean: "deliberately dormant" and "server is down"
        # are different facts about an overlap, and only the first one means
        # the configuration is correct as it stands.
        #
        # Defaults to 'active': every existing pool is assumed live, which is
        # the behaviour before this column existed.
        $self->_alter_idempotent(
            "ALTER TABLE dhcp_ranges
               ADD COLUMN status VARCHAR(16) NOT NULL DEFAULT 'active'"
        );
        return;
    }
    if ($v == 40) {
        # bitchat_locations: position CLAIMS made by BLE peers over the chat
        # channel (the Android client's "LOC lat,lon acc=..m src=gps" line).
        #
        # A claim, not a measurement — deliberately. A peer asserts where it
        # thinks it is; that is attributable (peer_id is SHA-256(noise_pk)[:8],
        # key-derived rather than self-asserted) but not verifiable. Corroborating
        # it against who physically heard the claimant is a separate job, and
        # needs per-sighting RSSI which the BitChat helper does not currently
        # emit — so this table stores the claim side only and the evidence side
        # joins on peer_id later.
        #
        # HISTORY, not current-value: one row per claim, keyed (peer_id,
        # recorded_at). Movement over time is the whole point — a single
        # last-known-position column would throw away the trail that makes a
        # claim checkable against its own past.
        #
        # NO foreign key to bitchat_peers, on purpose. A claim can arrive from a
        # peer this site has not upserted yet, and an FK would reject it at the
        # exact moment the information is most interesting. (See the fresh-node
        # crash in register_self: ports.mac -> interfaces.mac killed the daemon
        # for precisely this reason.) An orphan row is recoverable; a rejected
        # insert is lost.
        $self->_alter_idempotent(
            "CREATE TABLE IF NOT EXISTS bitchat_locations (
                peer_id     VARCHAR(16)   NOT NULL,
                recorded_at DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
                lat         DECIMAL(9,6)  NOT NULL,
                lon         DECIMAL(9,6)  NOT NULL,
                accuracy_m  SMALLINT      NULL,
                altitude_m  SMALLINT      NULL,
                source      VARCHAR(16)   NULL,
                fix_age_s   INT           NULL,
                nickname    VARCHAR(64)   NULL,
                via_node    VARCHAR(64)   NULL,
                PRIMARY KEY (peer_id, recorded_at),
                KEY idx_bcloc_time (recorded_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        );
        return;
    }
    if ($v == 38) {
        # sms_contacts — who net-sms notifies. A pure CREATE TABLE IF NOT
        # EXISTS: no existing table is touched, no data is transformed, and
        # re-running is a no-op, so this cannot fail against live data the way
        # an ALTER can. Kept identical to the bootstrap DDL above.
        $self->{dbh}->do(<<'SQL');
CREATE TABLE IF NOT EXISTS sms_contacts (
    number      VARCHAR(32)  NOT NULL PRIMARY KEY,
    name        VARCHAR(128) NOT NULL,
    kind        VARCHAR(32)  NOT NULL DEFAULT 'mobile',
    service     VARCHAR(64)  NULL,
    enabled     TINYINT(1)   NOT NULL DEFAULT 1,
    notes       TEXT,
    updated_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                             ON UPDATE CURRENT_TIMESTAMP,
    replicated_from VARCHAR(64) NULL,
    KEY idx_sms_contacts_enabled (enabled),
    KEY idx_sms_contacts_repl    (replicated_from)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
SQL
        return;
    }
    croak "no migration for schema v$v";
}

# host_keys: SSH host-key fingerprint <-> machine identity. The fingerprint is
# the stable key; machine_id is filled when we know whose it is (NULL until).
sub upsert_host_key {
    my ($self, %f) = @_;
    my $key_id = $f{key_id} or croak "upsert_host_key: key_id required";
    $self->{dbh}->do(
        "INSERT INTO host_keys (key_id, key_type, machine_id)
         VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE
           key_type   = VALUES(key_type),
           machine_id = COALESCE(VALUES(machine_id), machine_id),
           last_seen  = NOW()",
        undef, $key_id, ($f{key_type} // ''), $f{machine_id});
    return;
}

# Machine id this host key already belongs to, or undef if unseen/orphan.
sub host_key_machine {
    my ($self, $key_id) = @_;
    return undef unless defined $key_id && length $key_id;
    my ($mid) = $self->{dbh}->selectrow_array(
        "SELECT machine_id FROM host_keys WHERE key_id = ?", undef, $key_id);
    return $mid;
}

# Friendly identification for an SSH key_id from host_keys + machines:
# returns (key_type, machine_name), each '' when unknown. Used to label a
# chat's authorized keys with something more human than a raw fingerprint.
sub host_key_identity {
    my ($self, $key_id) = @_;
    return ('', '') unless defined $key_id && length $key_id;
    my $row = $self->{dbh}->selectrow_hashref(
        "SELECT hk.key_type AS key_type, m.primary_name AS name
           FROM host_keys hk
           LEFT JOIN machines m ON m.id = hk.machine_id
          WHERE hk.key_id = ?", undef, $key_id);
    return ('', '') unless $row;
    return ($row->{key_type} // '', $row->{name} // '');
}

# ---- UPSERT helpers ----------------------------------------------------
# Each returns: { op => 'insert'|'update'|'noop', changed_fields => [..],
#                 was => \%before|undef, now => \%after }

sub upsert_interface {
    my ($self, %f) = @_;
    croak "mac required" unless $f{mac};
    $f{mac} = lc $f{mac};

    # `live => 1` (callers passing live observations) bumps last_observed
    # to NOW. Relay can override by passing an explicit
    # `last_observed => $datetime` (preserves the source's value).
    my $live = delete $f{live};
    my $last_observed_explicit = delete $f{last_observed};

    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM interfaces WHERE mac = ?", undef, $f{mac}
    );
    if ($was) {
        my @changed;
        my @set;
        my @bind;
        for my $k (qw(machine_id vendor kind online)) {
            next unless exists $f{$k};
            my $old = $was->{$k};
            my $new = $f{$k};
            next if (!defined $old && !defined $new);
            next if (defined $old && defined $new && $old eq $new);
            push @changed, $k;
            push @set,  "$k = ?";
            push @bind, $new;
        }
        push @set,  "last_seen = CURRENT_TIMESTAMP";
        if (defined $last_observed_explicit) {
            push @set, "last_observed = ?";
            push @bind, $last_observed_explicit;
        } elsif ($live) {
            push @set, "last_observed = CURRENT_TIMESTAMP";
        }
        my $sql = "UPDATE interfaces SET " . join(', ', @set) . " WHERE mac = ?";
        $self->{dbh}->do($sql, undef, @bind, $f{mac});
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM interfaces WHERE mac = ?", undef, $f{mac});
        return {
            op             => @changed ? 'update' : 'noop',
            changed_fields => \@changed,
            was            => $was,
            now            => $now,
        };
    }

    # Insert: if live (or explicit), set last_observed; otherwise leave NULL
    my $insert_last_observed;
    if (defined $last_observed_explicit) {
        $insert_last_observed = $last_observed_explicit;
    } elsif ($live) {
        $insert_last_observed = $self->{dbh}->selectrow_array("SELECT NOW()");
    }
    $self->{dbh}->do(
        "INSERT INTO interfaces (mac, machine_id, vendor, kind, online, last_observed)
         VALUES (?, ?, ?, ?, ?, ?)", undef,
        $f{mac}, $f{machine_id}, $f{vendor}, ($f{kind} // 'unknown'),
        ($f{online} // 0), $insert_last_observed
    );
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM interfaces WHERE mac = ?", undef, $f{mac});
    return { op => 'insert', changed_fields => [keys %$now], was => undef, now => $now };
}

# ---- pending_tasks --------------------------------------------------------
#
# Work that was asked for and has not landed yet. See migration 42 for why it
# is durable rather than a warning on someone's terminal.

# Queue, or refresh, a task. Idempotent on (kind, target): asking again for work
# already outstanding updates the payload and deliberately leaves attempts and
# next_attempt alone, so an operator repeating themselves does not reset a
# backoff and turn a broken target into a hot loop.
sub task_enqueue {
    my ($self, %f) = @_;
    croak "task_enqueue: kind required" unless defined $f{kind} && length $f{kind};
    my $target = defined $f{target} ? $f{target} : '';
    $self->{dbh}->do(
        "INSERT INTO pending_tasks (kind, target, payload, next_attempt)
              VALUES (?, ?, ?, NOW())
         ON DUPLICATE KEY UPDATE payload = VALUES(payload)",
        undef, $f{kind}, $target, $f{payload}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM pending_tasks WHERE kind = ? AND target = ?",
        undef, $f{kind}, $target
    );
}

# Everything whose next_attempt has arrived, oldest first.
sub tasks_due {
    my ($self, $limit) = @_;
    $limit = (defined $limit && $limit =~ /\A\d+\z/ && $limit > 0) ? 0 + $limit : 20;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM pending_tasks WHERE next_attempt <= NOW()
          ORDER BY next_attempt LIMIT $limit", { Slice => {} }
    ) || [];
}

# Everything outstanding, for reporting - net-reserve wants to say "2 APs still
# owe you this push" rather than leaving the operator to guess.
sub tasks_outstanding {
    my ($self) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM pending_tasks ORDER BY first_seen", { Slice => {} }
    ) || [];
}

# The work landed. The row goes; the narrative stays in the log.
sub task_done {
    my ($self, $id) = @_;
    $self->{dbh}->do("DELETE FROM pending_tasks WHERE id = ?", undef, $id);
}

# It failed again: count it, keep the reason, and push the next attempt out with
# exponential backoff, capped so a long-dead target is retried hourly forever
# rather than drifting out to never. Returns the new attempt count so the caller
# can decide about notifying or escalating.
sub task_failed {
    my ($self, $id, $err, %opt) = @_;
    my $base = $opt{base} || 60;
    my $cap  = $opt{cap}  || 3600;
    my $row  = $self->{dbh}->selectrow_hashref(
        "SELECT attempts FROM pending_tasks WHERE id = ?", undef, $id) or return;
    my $n = ($row->{attempts} // 0) + 1;
    my $delay = $base * (2 ** ($n - 1));
    $delay = $cap if $delay > $cap;
    $self->{dbh}->do(
        "UPDATE pending_tasks
            SET attempts = ?, last_error = ?, last_attempt = NOW(),
                next_attempt = DATE_ADD(NOW(), INTERVAL ? SECOND)
          WHERE id = ?",
        undef, $n, $err, $delay, $id
    );
    return $n;
}

# Stamp notified_at / escalated_at so each happens once per outstanding task,
# not once per retry - an AP that is down for a day must not send a mail an hour.
sub task_mark {
    my ($self, $id, $col) = @_;
    return unless defined $col && $col =~ /\A(?:notified_at|escalated_at)\z/;
    $self->{dbh}->do("UPDATE pending_tasks SET $col = NOW() WHERE id = ?", undef, $id);
    return 1;
}


# Delete the rows a MAC has moved off. Separate from _supersede_addresses,
# which removes OTHER MACs from one address; this removes one MAC from its
# previous addresses. Deleting rather than flagging keeps every reader honest
# without each having to learn an "inactive" concept - and the lease and
# reservation tables still hold the history if it is wanted.
sub _retire_moved_addresses {
    my ($self, $mac, $family, $addrs) = @_;
    return unless $addrs && @$addrs;
    my $ph = join ',', ('?') x @$addrs;
    $self->{dbh}->do(
        "DELETE FROM addresses WHERE mac = ? AND family = ? AND addr IN ($ph)",
        undef, $mac, $family, @$addrs
    );
}

sub upsert_address {
    my ($self, %f) = @_;
    croak "mac required"    unless $f{mac};
    croak "addr required"   unless $f{addr};
    croak "family required" unless $f{family};
    $f{mac} = lc $f{mac};

    # Same `live` / explicit `last_observed` semantics as upsert_interface
    my $live = delete $f{live};
    my $last_observed_explicit = delete $f{last_observed};

    # Cross-MAC IP conflict resolution.  A given IP normally belongs to
    # exactly one MAC at a time; stale ARP scans + paper records like
    # dhcp.master can leave behind rows for the same (family, addr) but
    # a different mac.  Compare source priorities:
    #   * If a strictly higher-priority claim already names a different
    #     mac at this addr, skip the incoming observation entirely (the
    #     authoritative source wins).
    #   * If our priority is at least equal, the existing rows are
    #     superseded — delete them after our upsert lands.
    my @to_supersede;
    if (defined $f{source}) {
        my $new_prio = _source_priority($f{source});
        my $existing = $self->{dbh}->selectall_arrayref(
            "SELECT mac, source FROM addresses
              WHERE family = ? AND addr = ? AND mac != ?",
            { Slice => {} }, $f{family}, $f{addr}, $f{mac}
        );
        for my $e (@$existing) {
            my $old_prio = _source_priority($e->{source});
            if ($new_prio < $old_prio) {
                # An authoritative claim from another mac wins — drop this.
                return { op => 'skipped_lower_priority',
                         changed_fields => [], was => undef, now => undef };
            }
            push @to_supersede, $e->{mac};   # equal-or-higher → we win
        }
    }

    # Same-MAC movement. The block above resolves one ADDRESS moving between
    # MACs; this resolves one MAC moving between ADDRESSES, which is what
    # happens every time a device is re-reserved onto a new IP. Without it both
    # rows stay live and anything that expands a name through the MAC offers the
    # abandoned address alongside the current one - net-ping answered a moved
    # camera with the address it had just left, while DNS answered correctly.
    #
    # Scoped to the SAME SUBNET, because a MAC legitimately holds addresses in
    # several: this fleet has 24 multi-homed hosts (opti03 at .223.219 and
    # .15.219 among them) and a roaming interface can wander between segments.
    # Only a second address in the SAME subnet is a contradiction.
    #
    # v4 only. Multiple v6 addresses inside one /64 are normal and expected -
    # SLAAC plus privacy/temporary addresses - so superseding there would delete
    # addresses that are all genuinely live.
    my @moved_from;
    if (($f{family} // '') eq 'v4' && $f{addr} =~ /\A\d+\.\d+\.\d+\.\d+\z/) {
        my ($net) = $f{addr} =~ /\A(\d+\.\d+\.\d+)\./;
        my $rows = $self->{dbh}->selectall_arrayref(
            "SELECT addr, source FROM addresses
              WHERE mac = ? AND family = ? AND addr != ? AND addr LIKE ?",
            { Slice => {} }, $f{mac}, $f{family}, $f{addr}, "$net.%"
        );
        for my $r (@$rows) {
            # Same priority discipline as the cross-MAC case: a lower-priority
            # observation must not evict what an authoritative source recorded.
            next if defined $f{source}
                 && _source_priority($f{source}) < _source_priority($r->{source});
            push @moved_from, $r->{addr};
        }
    }

    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM addresses WHERE mac = ? AND family = ? AND addr = ?",
        undef, $f{mac}, $f{family}, $f{addr}
    );
    if ($was) {
        my @changed;
        my @set; my @bind;
        push @set,  "last_seen = CURRENT_TIMESTAMP";
        my $new_src = $f{source};
        if (defined $new_src
            && _source_priority($new_src) >= _source_priority($was->{source})
            && (($was->{source} // '') ne $new_src))
        {
            push @changed, 'source';
            push @set,  "source = ?";
            push @bind, $new_src;
        }
        if (defined $last_observed_explicit) {
            push @set, "last_observed = ?";
            push @bind, $last_observed_explicit;
        } elsif ($live) {
            push @set, "last_observed = CURRENT_TIMESTAMP";
        }
        my $sql = "UPDATE addresses SET " . join(', ', @set)
                . " WHERE mac = ? AND family = ? AND addr = ?";
        $self->{dbh}->do($sql, undef, @bind, $f{mac}, $f{family}, $f{addr});
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM addresses WHERE mac = ? AND family = ? AND addr = ?",
            undef, $f{mac}, $f{family}, $f{addr}
        );
        $self->_supersede_addresses($f{family}, $f{addr}, \@to_supersede)
            if @to_supersede;
        $self->_retire_moved_addresses($f{mac}, $f{family}, \@moved_from)
            if @moved_from;
        return { op => @changed ? 'update' : 'noop',
                 changed_fields => \@changed, was => $was, now => $now,
                 superseded => [@to_supersede] };
    }
    my $insert_last_observed;
    if    (defined $last_observed_explicit) { $insert_last_observed = $last_observed_explicit }
    elsif ($live) { $insert_last_observed = $self->{dbh}->selectrow_array("SELECT NOW()") }
    $self->{dbh}->do(
        "INSERT INTO addresses (mac, family, addr, source, last_observed)
         VALUES (?, ?, ?, ?, ?)",
        undef, $f{mac}, $f{family}, $f{addr}, $f{source}, $insert_last_observed
    );
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM addresses WHERE mac = ? AND family = ? AND addr = ?",
        undef, $f{mac}, $f{family}, $f{addr}
    );
    $self->_supersede_addresses($f{family}, $f{addr}, \@to_supersede)
        if @to_supersede;
    $self->_retire_moved_addresses($f{mac}, $f{family}, \@moved_from)
        if @moved_from;
    return { op => 'insert', changed_fields => [qw(mac family addr source)],
             was => undef, now => $now, superseded => [@to_supersede] };
}

sub _supersede_addresses {
    my ($self, $family, $addr, $macs) = @_;
    return unless $macs && @$macs;
    my $placeholders = join(',', ('?') x @$macs);
    $self->{dbh}->do(
        "DELETE FROM addresses
          WHERE family = ? AND addr = ? AND mac IN ($placeholders)",
        undef, $family, $addr, @$macs);
}

# Update the ping RTT fields on an existing addresses row. Does NOT
# upsert — pinging happens against IPs we already know; if the row is
# missing it's a producer bug, not a discovery event. Returns
#   { found => 0|1, prev_min => $f|undef, new_min => $f|undef,
#     prev_last => $f|undef, last_rtt_ms => $f }
# so the caller (Manager::_obs_ping) can decide whether the new
# reading crossed a "ping_slow" threshold.
sub update_rtt {
    my ($self, %f) = @_;
    croak "mac required"  unless $f{mac};
    croak "addr required" unless $f{addr};
    croak "rtt_ms required" unless defined $f{rtt_ms};
    my $mac    = lc $f{mac};
    my $addr   = $f{addr};
    my $family = $f{family} // 'v4';
    my $rtt    = $f{rtt_ms} + 0;

    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT min_rtt_ms, last_rtt_ms FROM addresses
          WHERE mac = ? AND family = ? AND addr = ?",
        undef, $mac, $family, $addr
    );
    return { found => 0 } unless $was;

    # Optional loss_pct (multi-sample fping; 0..100 float). Pass undef
    # to leave the existing value alone.
    my $loss = $f{loss_pct};
    if (defined $loss) {
        $self->{dbh}->do(
            "UPDATE addresses
                SET last_rtt_ms   = ?,
                    min_rtt_ms    = LEAST(IFNULL(min_rtt_ms, ?), ?),
                    loss_pct      = ?,
                    last_observed = CURRENT_TIMESTAMP,
                    last_seen     = CURRENT_TIMESTAMP
              WHERE mac = ? AND family = ? AND addr = ?",
            undef, $rtt, $rtt, $rtt, $loss + 0, $mac, $family, $addr
        );
    } else {
        $self->{dbh}->do(
            "UPDATE addresses
                SET last_rtt_ms   = ?,
                    min_rtt_ms    = LEAST(IFNULL(min_rtt_ms, ?), ?),
                    last_observed = CURRENT_TIMESTAMP,
                    last_seen     = CURRENT_TIMESTAMP
              WHERE mac = ? AND family = ? AND addr = ?",
            undef, $rtt, $rtt, $rtt, $mac, $family, $addr
        );
    }
    my ($new_min) = $self->{dbh}->selectrow_array(
        "SELECT min_rtt_ms FROM addresses
          WHERE mac = ? AND family = ? AND addr = ?",
        undef, $mac, $family, $addr
    );
    return {
        found       => 1,
        prev_min    => $was->{min_rtt_ms},
        new_min     => $new_min,
        prev_last   => $was->{last_rtt_ms},
        last_rtt_ms => $rtt,
    };
}

# Update interfaces.link_speed_mbps for a given mac. Returns 1 if a
# row was updated, 0 if there's no such interface yet.
sub update_link_speed {
    my ($self, %f) = @_;
    croak "mac required" unless $f{mac};
    croak "link_speed_mbps required" unless defined $f{link_speed_mbps};
    my $mac = lc $f{mac};
    my $sp  = $f{link_speed_mbps};
    return 0 unless $sp =~ /^-?\d+$/;
    my $rows = $self->{dbh}->do(
        "UPDATE interfaces
            SET link_speed_mbps = ?, last_seen = CURRENT_TIMESTAMP
          WHERE mac = ?",
        undef, $sp + 0, $mac
    );
    return $rows ? 1 : 0;
}

# Manual reset of min_rtt_ms (and last_rtt_ms) so a known-bad
# baseline measurement can be re-learned. Pass mac+addr to clear one
# row, or no args to clear everything. Returns rowcount.
sub reset_rtt {
    my ($self, %f) = @_;
    if ($f{mac} && $f{addr}) {
        return $self->{dbh}->do(
            "UPDATE addresses SET min_rtt_ms = NULL, last_rtt_ms = NULL
              WHERE mac = ? AND family = ? AND addr = ?",
            undef, lc $f{mac}, $f{family} // 'v4', $f{addr}
        );
    }
    if ($f{addr}) {
        return $self->{dbh}->do(
            "UPDATE addresses SET min_rtt_ms = NULL, last_rtt_ms = NULL
              WHERE addr = ?",
            undef, $f{addr}
        );
    }
    return $self->{dbh}->do(
        "UPDATE addresses SET min_rtt_ms = NULL, last_rtt_ms = NULL"
    );
}

# Higher = more authoritative. The exact strings are convention; the suffix
# after the colon classifies the source.
sub _source_priority {
    my ($s) = @_;
    return 0 unless defined $s;
    # dhcp.master is NOT listed here, deliberately.
    #
    # It used to score 5 - above a live DHCP lease (3) and an ARP sighting (1)
    # - so that an AP-lease observation could not downgrade a hand-curated
    # entry. That was right while the file was being maintained. It is dead
    # now, kept only from the transition, and the ranking outlived its reason:
    # 204 of 442 address rows still carried that source, and every one of them
    # was immune to correction. Any observation of where a device ACTUALLY was
    # came back skipped_lower_priority and was discarded, so the table drifted
    # from reality and no amount of scanning could pull it back. Falling
    # through to the default (1) means an equal-priority sighting supersedes
    # it, and the stale rows heal as their devices are next seen.
    return 4 if $s =~ /:dhcp\.extra$/;
    return 3 if $s =~ /:DHCP$/i;       # leased from a DHCP server
    return 3 if $s =~ /:ssh$/i;        # direct probe of host (e.g. AP self-report)
    return 1 if $s =~ /:(arp|nmap)$/i; # passive observation
    return 1;
}

sub upsert_machine {
    my ($self, %f) = @_;
    if ($f{id}) {
        my $was = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM machines WHERE id = ?", undef, $f{id});
        return { op => 'noop', was => undef, now => undef } unless $was;
        my @changed;
        my @set;
        my @bind;
        for my $k (qw(primary_name online notes)) {
            next unless exists $f{$k};
            my $old = $was->{$k}; my $new = $f{$k};
            next if (!defined $old && !defined $new);
            next if (defined $old && defined $new && $old eq $new);
            push @changed, $k;
            push @set,  "$k = ?";
            push @bind, $new;
        }
        push @set, "last_seen = CURRENT_TIMESTAMP";
        $self->{dbh}->do(
            "UPDATE machines SET " . join(', ', @set) . " WHERE id = ?",
            undef, @bind, $f{id});
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM machines WHERE id = ?", undef, $f{id});
        return {
            op             => @changed ? 'update' : 'noop',
            changed_fields => \@changed,
            was            => $was,
            now            => $now,
        };
    }

    $self->{dbh}->do(
        "INSERT INTO machines (primary_name, online, notes) VALUES (?, ?, ?)",
        undef, $f{primary_name}, ($f{online} // 0), $f{notes}
    );
    my $id  = $self->{dbh}->{mysql_insertid};
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM machines WHERE id = ?", undef, $id);
    return { op => 'insert', changed_fields => [keys %$now],
             was => undef, now => $now };
}

sub upsert_hostname {
    my ($self, %f) = @_;
    croak "machine_id, name, source required"
        unless $f{machine_id} && $f{name} && $f{source};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM hostnames
          WHERE machine_id = ? AND name = ? AND source = ?",
        undef, $f{machine_id}, $f{name}, $f{source}
    );
    if ($was) {
        $self->{dbh}->do(
            "UPDATE hostnames SET last_seen = CURRENT_TIMESTAMP
              WHERE machine_id = ? AND name = ? AND source = ?",
            undef, $f{machine_id}, $f{name}, $f{source}
        );
        return { op => 'noop', changed_fields => [],
                 was => $was, now => $was };
    }
    $self->{dbh}->do(
        "INSERT INTO hostnames (machine_id, name, source) VALUES (?, ?, ?)",
        undef, $f{machine_id}, $f{name}, $f{source}
    );
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM hostnames
          WHERE machine_id = ? AND name = ? AND source = ?",
        undef, $f{machine_id}, $f{name}, $f{source}
    );
    return { op => 'insert', changed_fields => [qw(machine_id name source)],
             was => undef, now => $now };
}

# Delete one (machine_id, name) tuple (every row regardless of source); return
# the list of rows that existed before, so callers can emit delete events.
sub delete_hostname {
    my ($self, $machine_id, $name) = @_;
    return () unless defined $machine_id && defined $name;
    my $rows = $self->{dbh}->selectall_arrayref(
        "SELECT * FROM hostnames WHERE machine_id = ? AND name = ?",
        { Slice => {} }, $machine_id, $name);
    return () unless $rows && @$rows;
    $self->{dbh}->do(
        "DELETE FROM hostnames WHERE machine_id = ? AND name = ?",
        undef, $machine_id, $name);
    return @$rows;
}

# Resolve a name to the machine row(s) whose primary_name matches. Returns the
# arrayref of full rows (usually one; multiples mean a duplicate-machines bug).
sub find_machines_by_primary_name {
    my ($self, $name) = @_;
    return [] unless defined $name && length $name;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM machines WHERE primary_name = ?",
        { Slice => {} }, $name);
}

sub upsert_port {
    my ($self, %f) = @_;
    croak "mac, port required" unless $f{mac} && defined $f{port};
    $f{mac}   = lc $f{mac};
    $f{proto} //= 'tcp';

    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM ports WHERE mac = ? AND port = ? AND proto = ?",
        undef, $f{mac}, $f{port}, $f{proto}
    );
    if ($was) {
        my @changed;
        if (exists $f{service} && (($was->{service} // '') ne ($f{service} // ''))) {
            push @changed, 'service';
            $self->{dbh}->do(
                "UPDATE ports SET service = ?, last_seen = CURRENT_TIMESTAMP
                  WHERE mac = ? AND port = ? AND proto = ?",
                undef, $f{service}, $f{mac}, $f{port}, $f{proto}
            );
        } else {
            $self->{dbh}->do(
                "UPDATE ports SET last_seen = CURRENT_TIMESTAMP
                  WHERE mac = ? AND port = ? AND proto = ?",
                undef, $f{mac}, $f{port}, $f{proto}
            );
        }
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM ports WHERE mac = ? AND port = ? AND proto = ?",
            undef, $f{mac}, $f{port}, $f{proto}
        );
        return { op => @changed ? 'update' : 'noop',
                 changed_fields => \@changed, was => $was, now => $now };
    }
    $self->{dbh}->do(
        "INSERT INTO ports (mac, port, proto, service) VALUES (?, ?, ?, ?)",
        undef, $f{mac}, $f{port}, $f{proto}, $f{service}
    );
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM ports WHERE mac = ? AND port = ? AND proto = ?",
        undef, $f{mac}, $f{port}, $f{proto}
    );
    return { op => 'insert', changed_fields => [qw(port service)],
             was => undef, now => $now };
}

sub upsert_ap {
    my ($self, %f) = @_;
    croak "mac required" unless $f{mac};
    $f{mac} = lc $f{mac};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM aps WHERE mac = ?", undef, $f{mac});
    if ($was) {
        my @changed;
        my @set;
        my @bind;
        for my $k (qw(ssid model board exclude)) {
            next unless exists $f{$k};
            my $old = $was->{$k}; my $new = $f{$k};
            next if (!defined $old && !defined $new);
            next if (defined $old && defined $new && $old eq $new);
            push @changed, $k;
            push @set, "$k = ?";
            push @bind, $new;
        }
        push @set, "last_seen = CURRENT_TIMESTAMP";
        $self->{dbh}->do("UPDATE aps SET " . join(', ', @set) . " WHERE mac = ?",
            undef, @bind, $f{mac});
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM aps WHERE mac = ?", undef, $f{mac});
        return { op => @changed ? 'update' : 'noop',
                 changed_fields => \@changed, was => $was, now => $now };
    }
    $self->{dbh}->do(
        "INSERT INTO aps (mac, ssid, model, board, exclude) VALUES (?, ?, ?, ?, ?)",
        undef, $f{mac}, $f{ssid}, $f{model}, $f{board}, $f{exclude}
    );
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM aps WHERE mac = ?", undef, $f{mac});
    return { op => 'insert', changed_fields => [qw(ssid model board exclude)],
             was => undef, now => $now };
}

sub upsert_association {
    my ($self, %f) = @_;
    croak "ap_mac, client_mac required" unless $f{ap_mac} && $f{client_mac};
    $f{ap_mac}     = lc $f{ap_mac};
    $f{client_mac} = lc $f{client_mac};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM associations WHERE ap_mac = ? AND client_mac = ?",
        undef, $f{ap_mac}, $f{client_mac}
    );
    if ($was) {
        my @set;
        my @bind;
        my @changed;
        for my $k (qw(signal iface ssid)) {
            next unless exists $f{$k};
            my $old = $was->{$k}; my $new = $f{$k};
            next if (!defined $old && !defined $new);
            next if (defined $old && defined $new && $old eq $new);
            push @changed, $k;
            push @set, ($k eq 'signal' ? "`signal` = ?" : "$k = ?");
            push @bind, $new;
        }
        push @set, "last_seen = CURRENT_TIMESTAMP";
        $self->{dbh}->do(
            "UPDATE associations SET " . join(', ', @set)
            . " WHERE ap_mac = ? AND client_mac = ?",
            undef, @bind, $f{ap_mac}, $f{client_mac}
        );
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM associations WHERE ap_mac = ? AND client_mac = ?",
            undef, $f{ap_mac}, $f{client_mac}
        );
        return { op => @changed ? 'update' : 'noop',
                 changed_fields => \@changed, was => $was, now => $now };
    }
    $self->{dbh}->do(
        "INSERT INTO associations (ap_mac, client_mac, `signal`, iface, ssid)
         VALUES (?, ?, ?, ?, ?)", undef,
        $f{ap_mac}, $f{client_mac}, $f{signal}, $f{iface}, $f{ssid}
    );
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM associations WHERE ap_mac = ? AND client_mac = ?",
        undef, $f{ap_mac}, $f{client_mac}
    );
    return { op => 'insert',
             changed_fields => [qw(ap_mac client_mac signal iface ssid)],
             was => undef, now => $now };
}

sub upsert_lease {
    my ($self, %f) = @_;
    croak "mac, ip required" unless $f{mac} && $f{ip};
    $f{mac} = lc $f{mac};
    my $exp;
    if (defined $f{expires}) {
        # accept epoch seconds; convert to DATETIME
        if ($f{expires} =~ /^\d+$/) {
            my $v = $f{expires} + 0;
            # dnsmasq writes an ABSOLUTE epoch as the first lease-file column, but
            # some servers (busybox udhcpd, various AP firmwares) write REMAINING
            # SECONDS there instead — and the two are indistinguishable by shape,
            # since every lease parser here matches a bare /^(\d+)/. Passing a
            # duration to localtime() produced expiries back in 1970 (observed in
            # the live DB: "1970-01-02 03:01:44" is 27 hours, "1970-01-21 10:46:14"
            # is 20 days), which makes such a lease look long expired — so
            # purge_stale drops it and net-reserve renders the address as free
            # while a device is still holding it. A real expiry can never be below
            # this threshold (it would predate 2001-09-09) and a plausible lease
            # duration can never be above it, so the cases separate cleanly.
            $v = time() + $v if $v > 0 && $v < 1_000_000_000;
            my @t = localtime($v);
            $exp = sprintf "%04d-%02d-%02d %02d:%02d:%02d",
                $t[5]+1900, $t[4]+1, $t[3], $t[2], $t[1], $t[0];
        } else { $exp = $f{expires} }
    }

    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_leases WHERE mac = ? AND ip = ?",
        undef, $f{mac}, $f{ip}
    );
    if ($was) {
        my @changed;
        my @set;
        my @bind;
        for my $k (qw(hostname ap_mac)) {
            next unless exists $f{$k};
            my $old = $was->{$k}; my $new = $f{$k};
            next if (!defined $old && !defined $new);
            next if (defined $old && defined $new && $old eq $new);
            push @changed, $k;
            push @set, "$k = ?";
            push @bind, $new;
        }
        if (defined $exp && (($was->{expires} // '') ne $exp)) {
            push @changed, 'expires';
            push @set, "expires = ?";
            push @bind, $exp;
        }
        push @set, "last_seen = CURRENT_TIMESTAMP";
        $self->{dbh}->do(
            "UPDATE dhcp_leases SET " . join(', ', @set)
            . " WHERE mac = ? AND ip = ?",
            undef, @bind, $f{mac}, $f{ip}
        );
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM dhcp_leases WHERE mac = ? AND ip = ?",
            undef, $f{mac}, $f{ip}
        );
        return { op => @changed ? 'update' : 'noop',
                 changed_fields => \@changed, was => $was, now => $now };
    }
    $self->{dbh}->do(
        "INSERT INTO dhcp_leases (mac, ip, hostname, expires, ap_mac)
         VALUES (?, ?, ?, ?, ?)", undef,
        $f{mac}, $f{ip}, $f{hostname}, $exp, $f{ap_mac}
    );
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_leases WHERE mac = ? AND ip = ?",
        undef, $f{mac}, $f{ip}
    );
    # An address has ONE current occupant. The primary key is (mac, ip), so a
    # new MAC at an existing address adds a ROW rather than replacing one, and
    # the old tenant lingers forever — .180 accumulated five, .181 four, and
    # net-reserve reported all of them as occupants.
    #
    # Seeing a different MAC at an address is itself the evidence that the
    # previous sighting is obsolete: two hosts cannot hold the same IPv4
    # address on a subnet at once. That is stronger than ageing, and it acts
    # immediately instead of after a timeout — which matters because most
    # leases here carry no expiry to age against.
    #
    # Guarded on last_seen so this can only ever remove rows OLDER than the one
    # just written. Replication can deliver leases out of order, and without
    # the guard a late-arriving stale row would evict the current tenant.
    if ($now && $now->{last_seen}) {
        $self->{dbh}->do(
            "DELETE FROM dhcp_leases
              WHERE ip = ? AND mac <> ? AND last_seen <= ?",
            undef, $f{ip}, $f{mac}, $now->{last_seen}
        );
    }
    return { op => 'insert', changed_fields => [qw(mac ip hostname expires ap_mac)],
             was => undef, now => $now };
}

# Clean up addresses that already carry several MACs: keep the most recently
# seen row per IP, drop the rest. Same rule as the supersession above, applied
# retrospectively to data that accumulated before it existed.
#
# Ties on last_seen keep the lexically-highest MAC purely so the choice is
# deterministic and a re-run is idempotent — with identical timestamps there is
# no evidence favouring either, and picking arbitrarily would make repeated
# purges flap between them.
sub purge_superseded_leases {
    my ($self) = @_;
    my $rows = $self->{dbh}->selectall_arrayref(
        "SELECT ip, mac, last_seen FROM dhcp_leases ORDER BY ip, last_seen DESC, mac DESC",
        { Slice => {} });
    my (%keep, @drop);
    for my $r (@$rows) {
        if (!exists $keep{ $r->{ip} }) { $keep{ $r->{ip} } = $r->{mac}; next }
        push @drop, [ $r->{ip}, $r->{mac} ];
    }
    my $n = 0;
    for my $d (@drop) {
        my $c = $self->{dbh}->do(
            "DELETE FROM dhcp_leases WHERE ip = ? AND mac = ?", undef, @$d);
        $n += $c if $c && $c > 0;
    }
    return $n;
}

sub count_superseded_leases {
    my ($self) = @_;
    my ($n) = $self->{dbh}->selectrow_array(
        "SELECT COALESCE(SUM(c - 1), 0) FROM (
            SELECT COUNT(*) AS c FROM dhcp_leases GROUP BY ip
         ) t WHERE c > 1");
    return $n // 0;
}

sub log_event {
    my ($self, %f) = @_;
    croak "type required" unless $f{type};
    $self->{dbh}->do(
        "INSERT INTO events (type, machine_id, mac, addr, details)
         VALUES (?, ?, ?, ?, ?)", undef,
        $f{type}, $f{machine_id}, ($f{mac} ? lc $f{mac} : undef),
        $f{addr}, $f{details}
    );
    return $self->{dbh}->{mysql_insertid};
}

# ---- reads -------------------------------------------------------------

sub get_interface_by_mac {
    my ($self, $mac) = @_;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM interfaces WHERE mac = ?", undef, lc $mac
    );
}

sub upsert_alias {
    my ($self, %f) = @_;
    croak "name and machine_id required"
        unless defined $f{name} && defined $f{machine_id};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM aliases WHERE name = ?", undef, $f{name});
    if ($was) {
        my @set; my @bind; my @changed;
        for my $k (qw(machine_id prefer_subnet_cidr source notes)) {
            next unless exists $f{$k};
            my $old = $was->{$k}; my $new = $f{$k};
            next if (!defined $old && !defined $new);
            next if (defined $old && defined $new && $old eq $new);
            push @changed, $k;
            push @set, "$k = ?";
            push @bind, $new;
        }
        return { op => 'noop', changed_fields => [], was => $was, now => $was }
            unless @changed;
        $self->{dbh}->do(
            "UPDATE aliases SET " . join(', ', @set) . " WHERE name = ?",
            undef, @bind, $f{name});
        my $now = $self->{dbh}->selectrow_hashref(
            "SELECT * FROM aliases WHERE name = ?", undef, $f{name});
        return { op => 'update', changed_fields => \@changed,
                 was => $was, now => $now };
    }
    $self->{dbh}->do(
        "INSERT INTO aliases (name, machine_id, prefer_subnet_cidr, source, notes)
         VALUES (?, ?, ?, ?, ?)", undef,
        $f{name}, $f{machine_id}, $f{prefer_subnet_cidr},
        $f{source}, $f{notes});
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM aliases WHERE name = ?", undef, $f{name});
    return { op => 'insert',
             changed_fields => [qw(name machine_id prefer_subnet_cidr source notes)],
             was => undef, now => $now };
}

sub delete_alias {
    my ($self, $name) = @_;
    return $self->{dbh}->do("DELETE FROM aliases WHERE name = ?", undef, $name);
}

sub upsert_dhcp_var {
    my ($self, %f) = @_;
    croak "name and value required" unless defined $f{name} && defined $f{value};
    $self->{dbh}->do(
        "INSERT INTO dhcp_vars (name, value, notes) VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE value = VALUES(value), notes = VALUES(notes)",
        undef, $f{name}, $f{value}, $f{notes}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_vars WHERE name = ?", undef, $f{name}
    );
}

sub delete_dhcp_var {
    my ($self, $name) = @_;
    return $self->{dbh}->do("DELETE FROM dhcp_vars WHERE name = ?", undef, $name);
}

# isp_links — public-readable. (machine_id, isp_name) is the PK.
# Empty-string fields normalise to NULL so producers can leave keys
# out without overwriting.
sub upsert_isp_link {
    my ($self, %f) = @_;
    croak "gateway_machine_id required" unless defined $f{gateway_machine_id};
    croak "isp_name required"           unless defined $f{isp_name};
    for my $k (qw(iface mac auth_type auth_user notes)) {
        $f{$k} = undef if defined $f{$k} && $f{$k} eq '';
    }
    $f{status} //= 'active';
    $self->{dbh}->do(<<'SQL', undef,
        INSERT INTO isp_links
            (gateway_machine_id, isp_name, iface, mac,
             auth_type, auth_user, status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE
            iface     = VALUES(iface),
            mac       = VALUES(mac),
            auth_type = VALUES(auth_type),
            auth_user = VALUES(auth_user),
            status    = VALUES(status),
            notes     = VALUES(notes)
SQL
        $f{gateway_machine_id}, $f{isp_name}, $f{iface}, $f{mac},
        $f{auth_type}, $f{auth_user}, $f{status}, $f{notes}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM isp_links
          WHERE gateway_machine_id = ? AND isp_name = ?",
        undef, $f{gateway_machine_id}, $f{isp_name}
    );
}

sub delete_isp_link {
    my ($self, %f) = @_;
    croak "gateway_machine_id required" unless defined $f{gateway_machine_id};
    croak "isp_name required"           unless defined $f{isp_name};
    return $self->{dbh}->do(
        "DELETE FROM isp_links
          WHERE gateway_machine_id = ? AND isp_name = ?",
        undef, $f{gateway_machine_id}, $f{isp_name}
    );
}

# isp_secrets — restricted. The matching isp_links row must exist
# (FK cascades on delete). Caller is responsible for the auth check
# at the protocol layer; this helper just writes.
sub upsert_isp_secret {
    my ($self, %f) = @_;
    croak "gateway_machine_id required" unless defined $f{gateway_machine_id};
    croak "isp_name required"           unless defined $f{isp_name};
    croak "auth_secret required"        unless defined $f{auth_secret};
    $self->{dbh}->do(<<'SQL', undef,
        INSERT INTO isp_secrets (gateway_machine_id, isp_name, auth_secret)
        VALUES (?, ?, ?)
        ON DUPLICATE KEY UPDATE auth_secret = VALUES(auth_secret)
SQL
        $f{gateway_machine_id}, $f{isp_name}, $f{auth_secret}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM isp_secrets
          WHERE gateway_machine_id = ? AND isp_name = ?",
        undef, $f{gateway_machine_id}, $f{isp_name}
    );
}

# mesh_tunnels: tunnel/uplink topology, cluster-replicated. Fields can be NULL
# (e.g. provider_id only meaningful for he6in4). owner_node + kind = PK. The
# upsert returns { op, now } so Manager::_upsert can fan out a change event to
# subscribers (replication path).
sub upsert_mesh_tunnel {
    my ($self, %f) = @_;
    croak "owner_node required" unless defined $f{owner_node} && length $f{owner_node};
    croak "kind required"       unless defined $f{kind}       && length $f{kind};
    my $was = $self->get_mesh_tunnel($f{owner_node}, $f{kind});
    $self->{dbh}->do(<<'SQL', undef,
        INSERT INTO mesh_tunnels
            (owner_node, kind, provider_id, server_v4,
             tunnel_prefix, routed_prefix, notes, secret_name,
             replicated_from)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE
            provider_id     = COALESCE(VALUES(provider_id),     provider_id),
            server_v4       = COALESCE(VALUES(server_v4),       server_v4),
            tunnel_prefix   = COALESCE(VALUES(tunnel_prefix),   tunnel_prefix),
            routed_prefix   = COALESCE(VALUES(routed_prefix),   routed_prefix),
            notes           = COALESCE(VALUES(notes),           notes),
            secret_name     = COALESCE(VALUES(secret_name),     secret_name),
            replicated_from = VALUES(replicated_from)
SQL
        @f{qw(owner_node kind provider_id server_v4
              tunnel_prefix routed_prefix notes secret_name replicated_from)}
    );
    return { op  => ($was ? 'update' : 'insert'),
             now => $self->get_mesh_tunnel($f{owner_node}, $f{kind}) };
}

# Look up the row for one (owner_node, kind). Returns hashref or undef.
sub get_mesh_tunnel {
    my ($self, $owner_node, $kind) = @_;
    return undef unless defined $owner_node && defined $kind;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM mesh_tunnels WHERE owner_node = ? AND kind = ?",
        undef, $owner_node, $kind
    );
}

# List every tunnel. Optional kind filter.
sub list_mesh_tunnels {
    my ($self, $kind) = @_;
    my $sql = "SELECT * FROM mesh_tunnels";
    my @args;
    if (defined $kind && length $kind) {
        $sql .= " WHERE kind = ?";
        push @args, $kind;
    }
    $sql .= " ORDER BY owner_node, kind";
    return $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @args);
}

sub delete_mesh_tunnel {
    my ($self, $owner_node, $kind) = @_;
    return $self->{dbh}->do(
        "DELETE FROM mesh_tunnels WHERE owner_node = ? AND kind = ?",
        undef, $owner_node, $kind
    );
}

sub upsert_wifi_socket {
    my ($self, %f) = @_;
    croak "machine_id and outlet required"
        unless defined $f{machine_id} && defined $f{outlet};
    $self->{dbh}->do(
        "INSERT INTO wifi_sockets (machine_id, outlet, name, state, controller_type)
         VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE name = VALUES(name),
                                 state = VALUES(state),
                                 controller_type = VALUES(controller_type)",
        undef, $f{machine_id}, $f{outlet}, $f{name}, $f{state}, $f{controller_type}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM wifi_sockets WHERE machine_id = ? AND outlet = ?",
        undef, $f{machine_id}, $f{outlet}
    );
}

sub delete_wifi_socket {
    my ($self, %f) = @_;
    if (defined $f{outlet}) {
        return $self->{dbh}->do(
            "DELETE FROM wifi_sockets WHERE machine_id = ? AND outlet = ?",
            undef, $f{machine_id}, $f{outlet});
    }
    return $self->{dbh}->do(
        "DELETE FROM wifi_sockets WHERE machine_id = ?",
        undef, $f{machine_id});
}

sub upsert_friendly_name {
    my ($self, %f) = @_;
    croak "machine_id and name required"
        unless defined $f{machine_id} && defined $f{name};
    $self->{dbh}->do(
        "INSERT INTO friendly_names (machine_id, name, notes) VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE name = VALUES(name), notes = VALUES(notes)",
        undef, $f{machine_id}, $f{name}, $f{notes}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM friendly_names WHERE machine_id = ?",
        undef, $f{machine_id}
    );
}

sub delete_friendly_name {
    my ($self, $mid) = @_;
    return $self->{dbh}->do(
        "DELETE FROM friendly_names WHERE machine_id = ?", undef, $mid);
}

sub upsert_subnet_router {
    my ($self, %f) = @_;
    croak "subnet_cidr and ap_mac required"
        unless defined $f{subnet_cidr} && defined $f{ap_mac};
    $f{ap_mac} = lc $f{ap_mac};
    $f{rank}  //= 0;
    $self->{dbh}->do(
        "INSERT INTO subnet_routers (subnet_cidr, ap_mac, `rank`, notes)
         VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE `rank` = VALUES(`rank`), notes = VALUES(notes)",
        undef, $f{subnet_cidr}, $f{ap_mac}, $f{rank}, $f{notes}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM subnet_routers WHERE subnet_cidr = ? AND ap_mac = ?",
        undef, $f{subnet_cidr}, $f{ap_mac}
    );
}

sub upsert_lost_device {
    my ($self, %f) = @_;
    croak "subnet, mac, ip, iface required"
        unless defined $f{subnet} && defined $f{mac}
            && defined $f{ip}     && defined $f{iface};
    $f{mac}    = lc $f{mac};
    $f{status} //= 'no-handler';
    $self->{dbh}->do(
        "INSERT INTO lost_devices
            (iface, subnet, ip, mac, vendor, handler, status, last_attempt, notes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            iface        = VALUES(iface),
            ip           = VALUES(ip),
            vendor       = COALESCE(VALUES(vendor), vendor),
            handler      = COALESCE(VALUES(handler), handler),
            status       = VALUES(status),
            last_attempt = COALESCE(VALUES(last_attempt), last_attempt),
            notes        = COALESCE(VALUES(notes), notes)",
        undef,
        $f{iface}, $f{subnet}, $f{ip}, $f{mac},
        $f{vendor}, $f{handler}, $f{status}, $f{last_attempt}, $f{notes},
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM lost_devices WHERE subnet = ? AND mac = ?",
        undef, $f{subnet}, $f{mac}
    );
}

sub delete_lost_device {
    my ($self, %f) = @_;
    return $self->{dbh}->do(
        "DELETE FROM lost_devices WHERE subnet = ? AND mac = ?",
        undef, $f{subnet}, lc $f{mac}
    );
}

sub upsert_uplink {
    my ($self, %f) = @_;
    croak "label required" unless defined $f{label};
    $f{role}       //= 'active';
    $f{interval_s} //= ($f{role} eq 'backup' ? 3600 : 60);
    $self->{dbh}->do(
        "INSERT INTO uplinks
            (label, target, via_iface, role, interval_s,
             last_check, last_ok, last_status, last_rtt_ms,
             consecutive_failures, notes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            target               = VALUES(target),
            via_iface            = VALUES(via_iface),
            role                 = VALUES(role),
            interval_s           = VALUES(interval_s),
            last_check           = COALESCE(VALUES(last_check),  last_check),
            last_ok              = COALESCE(VALUES(last_ok),     last_ok),
            last_status          = VALUES(last_status),
            last_rtt_ms          = COALESCE(VALUES(last_rtt_ms), last_rtt_ms),
            consecutive_failures = VALUES(consecutive_failures),
            notes                = COALESCE(VALUES(notes),       notes)",
        undef,
        $f{label}, $f{target}, $f{via_iface}, $f{role}, $f{interval_s},
        $f{last_check}, $f{last_ok}, $f{last_status} // 'unknown', $f{last_rtt_ms},
        $f{consecutive_failures} // 0, $f{notes},
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM uplinks WHERE label = ?", undef, $f{label}
    );
}

# Uplinks whose last_check is older than interval_s seconds ago (or
# was never run). Used by net-uplink-probe to pick what to ping each
# minute.
sub uplinks_due {
    my ($self) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM uplinks
          WHERE last_check IS NULL
             OR last_check < DATE_SUB(NOW(), INTERVAL interval_s SECOND)",
        { Slice => {} }
    );
}

sub upsert_forwarding_rule {
    my ($self, %f) = @_;
    croak "source required"      unless defined $f{source};
    croak "source_host required" unless defined $f{source_host};
    croak "direction required (L/R/D)"
        unless defined $f{direction} && $f{direction} =~ /^[LRD]$/;
    croak "bind_port required" unless defined $f{bind_port};
    $f{bind_addr} //= '*';
    $f{bind_addr}  =  '*' if $f{bind_addr} eq '';

    # All NULL handling delegated to MySQL; we just pass undef through.
    # ON DUPLICATE updates everything that might have changed plus the
    # auto-touched last_seen.  source_pid moves around between restarts
    # of the same ssh process, so we accept the latest reading.
    $self->{dbh}->do(
        "INSERT INTO forwarding_rules
            (source, source_host, source_pid, direction, bind_addr, bind_port,
             target_host, target_port, ssh_user, ssh_host, ssh_port, notes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            source       = VALUES(source),
            source_pid   = VALUES(source_pid),
            target_host  = VALUES(target_host),
            target_port  = VALUES(target_port),
            ssh_user     = COALESCE(VALUES(ssh_user),  ssh_user),
            ssh_host     = COALESCE(VALUES(ssh_host),  ssh_host),
            ssh_port     = COALESCE(VALUES(ssh_port),  ssh_port),
            notes        = COALESCE(VALUES(notes),     notes),
            last_seen    = CURRENT_TIMESTAMP",
        undef,
        $f{source}, $f{source_host}, $f{source_pid}, $f{direction},
        $f{bind_addr}, $f{bind_port}, $f{target_host}, $f{target_port},
        $f{ssh_user}, $f{ssh_host}, $f{ssh_port}, $f{notes},
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM forwarding_rules
          WHERE source_host = ? AND direction = ?
            AND bind_addr   = ? AND bind_port = ?",
        undef, $f{source_host}, $f{direction}, $f{bind_addr}, $f{bind_port}
    );
}

sub delete_forwarding_rule {
    my ($self, %f) = @_;
    return $self->{dbh}->do("DELETE FROM forwarding_rules WHERE id = ?",
        undef, $f{id}) if defined $f{id};
    return $self->{dbh}->do(
        "DELETE FROM forwarding_rules
          WHERE source_host = ? AND direction = ?
            AND bind_addr   = ? AND bind_port = ?",
        undef, $f{source_host}, $f{direction},
        ($f{bind_addr} // '*'), $f{bind_port}
    );
}

sub upsert_peer {
    my ($self, %f) = @_;
    croak "host required" unless defined $f{host};
    $f{port}        //= 7531;
    $f{last_status} //= 'reachable';
    $self->{dbh}->do(
        "INSERT INTO peers
            (host, port, last_status, schema_version, started_at, rtt_ms, notes,
             cluster_member)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            last_status    = VALUES(last_status),
            schema_version = COALESCE(VALUES(schema_version), schema_version),
            started_at     = COALESCE(VALUES(started_at),     started_at),
            rtt_ms         = COALESCE(VALUES(rtt_ms),         rtt_ms),
            notes          = COALESCE(VALUES(notes),          notes),
            cluster_member = COALESCE(VALUES(cluster_member), cluster_member)",
        undef,
        $f{host}, $f{port}, $f{last_status}, $f{schema_version},
        $f{started_at}, $f{rtt_ms}, $f{notes}, $f{cluster_member},
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM peers WHERE host = ? AND port = ?",
        undef, $f{host}, $f{port}
    );
}

sub delete_subnet_router {
    my ($self, %f) = @_;
    return $self->{dbh}->do(
        "DELETE FROM subnet_routers WHERE subnet_cidr = ? AND ap_mac = ?",
        undef, $f{subnet_cidr}, lc $f{ap_mac}
    );
}

sub upsert_zone_class {
    my ($self, %f) = @_;
    croak "name required" unless defined $f{name} && length $f{name};
    $self->{dbh}->do(
        "INSERT INTO zone_classes (name, sort_order, notes) VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE
            sort_order = VALUES(sort_order),
            notes      = COALESCE(VALUES(notes), notes)",
        undef, $f{name}, ($f{sort_order} // 0), $f{notes}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM zone_classes WHERE name = ?", undef, $f{name}
    );
}

sub delete_zone_class {
    my ($self, $name) = @_;
    return $self->{dbh}->do("DELETE FROM zone_classes WHERE name = ?",
        undef, $name);
}

sub upsert_interface_zone {
    my ($self, %f) = @_;
    croak "host, iface, cidr, zone_class required"
        unless defined $f{host} && defined $f{iface}
            && defined $f{cidr} && defined $f{zone_class};
    $f{zone_name} //= '';
    $self->{dbh}->do(
        "INSERT INTO interface_zones
            (host, iface, cidr, zone_class, zone_name, notes)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            zone_class = VALUES(zone_class),
            zone_name  = VALUES(zone_name),
            notes      = COALESCE(VALUES(notes), notes)",
        undef, $f{host}, $f{iface}, $f{cidr},
        $f{zone_class}, $f{zone_name}, $f{notes}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM interface_zones
          WHERE host = ? AND iface = ? AND cidr = ?",
        undef, $f{host}, $f{iface}, $f{cidr}
    );
}

sub delete_interface_zone {
    my ($self, %f) = @_;
    return $self->{dbh}->do(
        "DELETE FROM interface_zones
          WHERE host = ? AND iface = ? AND cidr = ?",
        undef, $f{host}, $f{iface}, $f{cidr}
    );
}

sub upsert_wifi_zone {
    my ($self, %f) = @_;
    croak "ssid, zone_class required"
        unless defined $f{ssid} && defined $f{zone_class};
    $f{zone_name} //= '';
    $self->{dbh}->do(
        "INSERT INTO wifi_zones (ssid, zone_class, zone_name, notes)
         VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            zone_class = VALUES(zone_class),
            zone_name  = VALUES(zone_name),
            notes      = COALESCE(VALUES(notes), notes)",
        undef, $f{ssid}, $f{zone_class}, $f{zone_name}, $f{notes}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM wifi_zones WHERE ssid = ?", undef, $f{ssid}
    );
}

sub delete_wifi_zone {
    my ($self, $ssid) = @_;
    return $self->{dbh}->do("DELETE FROM wifi_zones WHERE ssid = ?",
        undef, $ssid);
}

sub upsert_audit_annotation {
    my ($self, %f) = @_;
    croak "kind required" unless defined $f{kind} && length $f{kind};
    croak "port required" unless defined $f{port};
    $f{host} //= '';
    $f{addr} //= '*';
    $f{addr}   = '*' if $f{addr} eq '';
    $self->{dbh}->do(
        "INSERT INTO audit_annotations (kind, host, addr, port, reason)
         VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            reason = COALESCE(VALUES(reason), reason)",
        undef, $f{kind}, $f{host}, $f{addr}, $f{port}, $f{reason}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM audit_annotations
          WHERE kind = ? AND host = ? AND addr = ? AND port = ?",
        undef, $f{kind}, $f{host}, $f{addr}, $f{port}
    );
}

sub delete_audit_annotation {
    my ($self, %f) = @_;
    croak "kind, port required" unless defined $f{kind} && defined $f{port};
    $f{host} //= '';
    $f{addr} //= '*';
    return $self->{dbh}->do(
        "DELETE FROM audit_annotations
          WHERE kind = ? AND host = ? AND addr = ? AND port = ?",
        undef, $f{kind}, $f{host}, $f{addr}, $f{port}
    );
}

sub upsert_wifi_radio_state {
    my ($self, %f) = @_;
    croak "scanner_mac, scanner_iface required"
        unless defined $f{scanner_mac} && defined $f{scanner_iface};
    $f{scanner_mac} = lc $f{scanner_mac};
    $self->{dbh}->do(
        "INSERT INTO wifi_radio_state
            (scanner_mac, scanner_iface, band, current_channel)
         VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            band            = COALESCE(VALUES(band),            band),
            current_channel = COALESCE(VALUES(current_channel), current_channel)",
        undef,
        $f{scanner_mac}, $f{scanner_iface},
        $f{band}, $f{current_channel},
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM wifi_radio_state
          WHERE scanner_mac = ? AND scanner_iface = ?",
        undef, $f{scanner_mac}, $f{scanner_iface}
    );
}

sub upsert_wifi_scan_result {
    my ($self, %f) = @_;
    croak "scanner_mac, scanner_iface, bssid required"
        unless defined $f{scanner_mac}
            && defined $f{scanner_iface}
            && defined $f{bssid};
    $f{scanner_mac} = lc $f{scanner_mac};
    $f{bssid}       = lc $f{bssid};
    $self->{dbh}->do(
        "INSERT INTO wifi_scan_results
            (scanner_mac, scanner_iface, bssid, ssid, channel, band,
             rssi_dbm, encryption, bandwidth_mhz)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            ssid          = COALESCE(VALUES(ssid),          ssid),
            channel       = COALESCE(VALUES(channel),       channel),
            band          = COALESCE(VALUES(band),          band),
            rssi_dbm      = COALESCE(VALUES(rssi_dbm),      rssi_dbm),
            encryption    = COALESCE(VALUES(encryption),    encryption),
            bandwidth_mhz = COALESCE(VALUES(bandwidth_mhz), bandwidth_mhz)",
        undef,
        $f{scanner_mac}, $f{scanner_iface}, $f{bssid},
        $f{ssid}, $f{channel}, $f{band}, $f{rssi_dbm},
        $f{encryption}, $f{bandwidth_mhz},
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM wifi_scan_results
          WHERE scanner_mac = ? AND scanner_iface = ? AND bssid = ?",
        undef, $f{scanner_mac}, $f{scanner_iface}, $f{bssid}
    );
}

# ---- public_dns_servers -----------------------------------------------
#
# Catalog of upstream public resolvers we probe (ICMP + dig) and can
# wire into NetworkManager as additive fallback DNS. Cluster-replicated
# so all sites share the same candidate list; win_count aggregates
# fastest-of-batch across the mesh (v21 replicated_from convention).

# Return every catalog row, optionally filtered by family (4|6) and
# enabled=1. Sorted deterministically (family, provider, addr) so
# net-add-public-dns --list output doesn't jitter.
sub list_public_dns_servers {
    my ($self, %f) = @_;
    my @where;
    my @bind;
    if (defined $f{family}) {
        push @where, "family = ?";
        push @bind, $f{family};
    }
    if ($f{enabled_only}) {
        push @where, "enabled = 1";
    }
    my $sql = "SELECT * FROM public_dns_servers";
    $sql .= " WHERE " . join(' AND ', @where) if @where;
    $sql .= " ORDER BY family, provider, addr";
    return $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @bind);
}

sub get_public_dns_server {
    my ($self, $addr) = @_;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM public_dns_servers WHERE addr = ?", undef, $addr);
}

# Insert a new candidate row. Returns { op, now } like the other
# upsert_* helpers so _upsert()/_emit_change() can stream it to
# subscribers.
sub upsert_public_dns_server {
    my ($self, %f) = @_;
    my $addr = $f{addr} or croak "upsert_public_dns_server: addr required";
    croak "upsert_public_dns_server: family (4|6) required"
        unless defined $f{family} && ($f{family} == 4 || $f{family} == 6);
    my $existed = $self->get_public_dns_server($addr);
    $self->{dbh}->do(
        "INSERT INTO public_dns_servers
            (addr, provider, family, enabled, notes, replicated_from)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            provider        = COALESCE(VALUES(provider),        provider),
            family          = VALUES(family),
            enabled         = COALESCE(VALUES(enabled),         enabled),
            notes           = COALESCE(VALUES(notes),           notes),
            replicated_from = COALESCE(VALUES(replicated_from), replicated_from)",
        undef,
        $addr, $f{provider}, $f{family},
        (defined $f{enabled} ? $f{enabled} : 1),
        $f{notes}, $f{replicated_from},
    );
    my $now = $self->get_public_dns_server($addr);
    return { op => ($existed ? 'update' : 'insert'), now => $now };
}

# Record a probe result: bumps probe_count, ok_count (when status='ok'),
# and rewrites last_* columns. Optional win=>1 also bumps win_count.
# Returns { op => 'update', now => <row> } for _emit_change plumbing.
sub record_public_dns_probe {
    my ($self, %f) = @_;
    my $addr = $f{addr} or croak "record_public_dns_probe: addr required";
    my $status  = defined $f{status}  ? $f{status}  : 'unknown';
    my $ping_ms = $f{ping_ms};
    my $dns_ms  = $f{dns_ms};
    my $win     = $f{win} ? 1 : 0;
    my $ok      = ($status eq 'ok') ? 1 : 0;
    $self->{dbh}->do(
        "UPDATE public_dns_servers
            SET last_probed  = NOW(),
                last_ping_ms = ?,
                last_dns_ms  = ?,
                last_status  = ?,
                probe_count  = probe_count + 1,
                ok_count     = ok_count    + ?,
                win_count    = win_count   + ?
          WHERE addr = ?",
        undef, $ping_ms, $dns_ms, $status, $ok, $win, $addr);
    my $now = $self->get_public_dns_server($addr);
    return { op => 'update', now => $now };
}

# ---- net-chat ---------------------------------------------------------
#
# Session control + message log + ephemeral presence. The UPSERT-style
# methods return the same { op, now } shape the daemon's _emit_change
# expects, so chat rows stream to subscribers exactly like every other
# table.

sub get_chat_session {
    my ($self, $name) = @_;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM chat_sessions WHERE name = ?", undef, $name);
}

# Create a session. op => 'insert' on success, 'exists' if the name is
# already taken (caller reports ERR). access_mode defaults to 'open'.
# Validate an [ipv6_vlan] binding name. Empty/undef means "unbound" (NULL);
# a set value must be a plain config-section-style token so it can't smuggle
# anything into the config/relay lookups it drives.
sub _norm_ipv6_vlan {
    my ($v) = @_;
    return undef unless defined $v && length $v;
    croak "bad ipv6_vlan name '$v'" unless $v =~ /^[\w.\-]+$/;
    return $v;
}

sub open_chat_session {
    my ($self, %f) = @_;
    croak "name required"       unless defined $f{name} && length $f{name};
    croak "created_by required" unless defined $f{created_by} && length $f{created_by};
    my $mode = $f{access_mode} // 'open';
    croak "bad access_mode '$mode'" unless $mode =~ /^(open|list|request)$/;
    my $vlan = _norm_ipv6_vlan($f{ipv6_vlan});
    if (my $was = $self->get_chat_session($f{name})) {
        return { op => 'exists', now => $was };
    }
    $self->{dbh}->do(
        "INSERT INTO chat_sessions (name, topic, created_by, access_mode, ipv6_vlan)
         VALUES (?, ?, ?, ?, ?)",
        undef, $f{name}, $f{topic}, $f{created_by}, $mode, $vlan);
    return { op => 'insert', now => $self->get_chat_session($f{name}) };
}

# Update topic and/or access_mode on an existing session.
sub set_chat_session {
    my ($self, %f) = @_;
    croak "name required" unless defined $f{name};
    my @set; my @bind;
    if (exists $f{access_mode} && defined $f{access_mode}) {
        croak "bad access_mode '$f{access_mode}'"
            unless $f{access_mode} =~ /^(open|list|request)$/;
        push @set, "access_mode = ?"; push @bind, $f{access_mode};
    }
    if (exists $f{topic}) { push @set, "topic = ?"; push @bind, $f{topic}; }
    # ipv6_vlan: present key = set/clear the binding (empty => NULL/unbind).
    if (exists $f{ipv6_vlan}) {
        push @set, "ipv6_vlan = ?"; push @bind, _norm_ipv6_vlan($f{ipv6_vlan});
    }
    return { op => 'noop', now => $self->get_chat_session($f{name}) } unless @set;
    $self->{dbh}->do(
        "UPDATE chat_sessions SET " . join(', ', @set) . " WHERE name = ?",
        undef, @bind, $f{name});
    return { op => 'update', now => $self->get_chat_session($f{name}) };
}

sub close_chat_session {
    my ($self, $name) = @_;
    my $was = $self->get_chat_session($name) or return { op => 'noop' };
    return { op => 'noop', now => $was } if $was->{status} eq 'closed';
    $self->{dbh}->do(
        "UPDATE chat_sessions SET status = 'closed', closed_at = CURRENT_TIMESTAMP
          WHERE name = ?", undef, $name);
    return { op => 'update', now => $self->get_chat_session($name) };
}

# Reopen a closed session: flip status back to 'open', clear closed_at, and
# optionally update access_mode/topic. The inverse of close_chat_session.
sub reopen_chat_session {
    my ($self, $name, %f) = @_;
    croak "name required" unless defined $name && length $name;
    my @set  = ("status = 'open'", "closed_at = NULL");
    my @bind;
    if (exists $f{access_mode} && defined $f{access_mode}) {
        croak "bad access_mode '$f{access_mode}'"
            unless $f{access_mode} =~ /^(open|list|request)$/;
        push @set, "access_mode = ?"; push @bind, $f{access_mode};
    }
    if (exists $f{topic} && defined $f{topic}) {
        push @set, "topic = ?"; push @bind, $f{topic};
    }
    if (exists $f{ipv6_vlan}) {
        push @set, "ipv6_vlan = ?"; push @bind, _norm_ipv6_vlan($f{ipv6_vlan});
    }
    $self->{dbh}->do(
        "UPDATE chat_sessions SET " . join(', ', @set) . " WHERE name = ?",
        undef, @bind, $name);
    return { op => 'reopen', now => $self->get_chat_session($name) };
}

# Delete a session and (via FK ON DELETE CASCADE) its members, messages, and
# presence. Returns the row that was deleted, or undef if it didn't exist.
sub delete_chat_session {
    my ($self, $name) = @_;
    my $was = $self->get_chat_session($name) or return undef;
    $self->{dbh}->do("DELETE FROM chat_sessions WHERE name = ?", undef, $name);
    return $was;
}

sub touch_chat_activity {
    my ($self, $name) = @_;
    $self->{dbh}->do(
        "UPDATE chat_sessions SET last_activity = CURRENT_TIMESTAMP WHERE name = ?",
        undef, $name);
}

sub delete_chat_member {
    my ($self, $session, $principal) = @_;
    return unless defined $session && defined $principal;
    my $n = $self->{dbh}->do(
        "DELETE FROM chat_members WHERE session = ? AND principal = ?",
        undef, $session, $principal);
    return { session => $session, principal => $principal,
             deleted => ($n && $n > 0) ? 1 : 0 };
}

sub get_chat_member {
    my ($self, $session, $principal) = @_;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM chat_members WHERE session = ? AND principal = ?",
        undef, $session, $principal);
}

# Upsert a membership row. Pass role/state/added_by as wanted; the
# requested_at / joined_at stamps are filled in for the relevant state.
sub set_chat_member {
    my ($self, %f) = @_;
    croak "session + principal required"
        unless defined $f{session} && defined $f{principal};
    my $role  = $f{role}  // 'member';
    my $state = $f{state} // 'member';
    my $req_at  = $state eq 'requested' ? 'CURRENT_TIMESTAMP' : 'NULL';
    my $join_at = $state eq 'member'    ? 'CURRENT_TIMESTAMP' : 'NULL';
    # request_pubkey carries the SSH pubkey supplied with an unverified join
    # request; the request handler stashes it here, the approval handler
    # transfers it to chat_authorized_keys and CLEARs this column (so the
    # ephemeral key sits on the requested row only as long as it's pending).
    $self->{dbh}->do(
        "INSERT INTO chat_members
            (session, principal, role, state, added_by, requested_at, joined_at,
             request_pubkey, requested_from)
         VALUES (?, ?, ?, ?, ?, $req_at, $join_at, ?, ?)
         ON DUPLICATE KEY UPDATE
            role           = VALUES(role),
            state          = VALUES(state),
            added_by       = VALUES(added_by),
            requested_at   = COALESCE(VALUES(requested_at), requested_at),
            joined_at      = COALESCE(VALUES(joined_at),    joined_at),
            request_pubkey = COALESCE(VALUES(request_pubkey), request_pubkey),
            requested_from = COALESCE(VALUES(requested_from), requested_from)",
        undef, $f{session}, $f{principal}, $role, $state, $f{added_by},
        $f{request_pubkey}, $f{requested_from});
    return { op => 'update', now => $self->get_chat_member($f{session}, $f{principal}) };
}

# Clear request_pubkey on a chat_members row (called after the pubkey has been
# moved to chat_authorized_keys at approval time).
sub clear_chat_member_request_pubkey {
    my ($self, $session, $principal) = @_;
    $self->{dbh}->do(
        "UPDATE chat_members SET request_pubkey = NULL
          WHERE session = ? AND principal = ?",
        undef, $session, $principal);
}

# ---- per-chat authorized SSH keys (schema v25) ------------------------

sub get_chat_authorized_key {
    my ($self, $session, $key_id) = @_;
    return undef unless defined $session && defined $key_id;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM chat_authorized_keys WHERE session = ? AND key_id = ?",
        undef, $session, $key_id);
}

# Authorize (or refresh the metadata of) an SSH key for a chat. Idempotent.
sub add_chat_authorized_key {
    my ($self, %f) = @_;
    croak "session + key_id required"
        unless defined $f{session} && defined $f{key_id};
    # pubkey is the OpenSSH-format public key ("ssh-ed25519 AAAA..." [ comment]),
    # exactly the line ssh-keygen -Y verify reads from an allowed_signers file.
    # When supplied, the chat-key AUTH fallthrough (NetMgr::Auth's signers list)
    # can recognise the key on a future connect without it being in any of the
    # /etc/net-mgr/allowed_* files.
    $self->{dbh}->do(
        "INSERT INTO chat_authorized_keys
            (session, key_id, key_type, label, added_by, pubkey)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            key_type = VALUES(key_type),
            label    = VALUES(label),
            added_by = VALUES(added_by),
            pubkey   = COALESCE(VALUES(pubkey), pubkey)",
        undef, $f{session}, $f{key_id}, ($f{key_type} // ''),
        ($f{label} // ''), $f{added_by}, $f{pubkey});
    return $self->get_chat_authorized_key($f{session}, $f{key_id});
}

# Every chat_authorized_keys row that includes a pubkey — for the chat-key
# AUTH fallthrough. Optional $key_id arg narrows to just the rows for that
# fingerprint, which is what the AUTH handler always wants. Each return
# entry has session, key_id, key_type, pubkey, label.
sub list_chat_authorized_pubkeys {
    my ($self, $key_id) = @_;
    if (defined $key_id && length $key_id) {
        return $self->{dbh}->selectall_arrayref(
            "SELECT session, key_id, key_type, pubkey, label
               FROM chat_authorized_keys
              WHERE pubkey IS NOT NULL AND pubkey <> ''
                AND key_id = ?",
            { Slice => {} }, $key_id
        );
    }
    return $self->{dbh}->selectall_arrayref(
        "SELECT session, key_id, key_type, pubkey, label
           FROM chat_authorized_keys
          WHERE pubkey IS NOT NULL AND pubkey <> ''",
        { Slice => {} }
    );
}

sub remove_chat_authorized_key {
    my ($self, $session, $key_id) = @_;
    $self->{dbh}->do(
        "DELETE FROM chat_authorized_keys WHERE session = ? AND key_id = ?",
        undef, $session, $key_id);
}

sub list_chat_authorized_keys {
    my ($self, $session) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT session, key_id, key_type, label, added_by, added_at
           FROM chat_authorized_keys WHERE session = ? ORDER BY label, key_id",
        { Slice => {} }, $session) || [];
}

# All messages of a session, oldest first — for moving them to the archive.
sub get_chat_messages {
    my ($self, $session) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT id, session, ts, sender, sender_kind, body, in_reply_to
           FROM chat_messages WHERE session = ? ORDER BY id",
        { Slice => {} }, $session);
}

# Delete every message of a session (when moving them out to the archive).
sub delete_chat_messages {
    my ($self, $session) = @_;
    $self->{dbh}->do("DELETE FROM chat_messages WHERE session = ?", undef, $session);
}

# Re-insert an archived message verbatim — preserving id and ts so reply
# chains and ordering survive a close/resurrect round trip.
sub restore_chat_message {
    my ($self, %f) = @_;
    croak "session + sender + body required"
        unless defined $f{session} && defined $f{sender} && defined $f{body};
    $self->{dbh}->do(
        "INSERT INTO chat_messages
            (id, session, ts, sender, sender_kind, body, in_reply_to)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        undef, $f{id}, $f{session}, $f{ts}, $f{sender},
        ($f{sender_kind} // 'agent'), $f{body}, $f{in_reply_to});
}

# Append a message. Returns the persisted row (with id + ts) so the
# daemon can emit it to subscribers.
sub insert_chat_message {
    my ($self, %f) = @_;
    croak "session + sender + body required"
        unless defined $f{session} && defined $f{sender} && defined $f{body};
    my $kind = $f{sender_kind} // 'agent';
    $self->{dbh}->do(
        "INSERT INTO chat_messages (session, sender, sender_kind, body, in_reply_to)
         VALUES (?, ?, ?, ?, ?)",
        undef, $f{session}, $f{sender}, $kind, $f{body}, $f{in_reply_to});
    my $id = $self->{dbh}->{mysql_insertid};
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM chat_messages WHERE id = ?", undef, $id);
}

# Presence join. op => 'insert' for a new (session, conn) pair, else
# 'noop'. now is the row (for emit).
sub upsert_chat_presence {
    my ($self, %f) = @_;
    croak "session + conn_id + principal required"
        unless defined $f{session} && defined $f{conn_id} && defined $f{principal};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM chat_presence WHERE session = ? AND conn_id = ?",
        undef, $f{session}, $f{conn_id});
    return { op => 'noop', now => $was } if $was;
    $self->{dbh}->do(
        "INSERT INTO chat_presence (session, conn_id, principal) VALUES (?, ?, ?)",
        undef, $f{session}, $f{conn_id}, $f{principal});
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM chat_presence WHERE session = ? AND conn_id = ?",
        undef, $f{session}, $f{conn_id});
    return { op => 'insert', now => $now };
}

# Remove one (session, conn) presence row. Returns the removed row (for
# a 'delete' emit) or undef if there was none.
sub delete_chat_presence {
    my ($self, $session, $conn_id) = @_;
    my $row = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM chat_presence WHERE session = ? AND conn_id = ?",
        undef, $session, $conn_id) or return undef;
    $self->{dbh}->do(
        "DELETE FROM chat_presence WHERE session = ? AND conn_id = ?",
        undef, $session, $conn_id);
    return $row;
}

# Remove every presence row for a connection (on disconnect). Returns
# the arrayref of removed rows so the caller can emit one delete each.
sub delete_presence_for_conn {
    my ($self, $conn_id) = @_;
    my $rows = $self->{dbh}->selectall_arrayref(
        "SELECT * FROM chat_presence WHERE conn_id = ?",
        { Slice => {} }, $conn_id);
    if (@$rows) {
        $self->{dbh}->do("DELETE FROM chat_presence WHERE conn_id = ?",
                         undef, $conn_id);
    }
    return $rows;
}

# Wipe all presence (daemon startup — every prior connection is gone).
sub clear_chat_presence {
    my ($self) = @_;
    $self->{dbh}->do("DELETE FROM chat_presence");
}

# ---- DB-native DHCP plan: ranges + reservations (schema v24) ---------
#
# These return the {op, now} shape so the daemon's _upsert/_emit_change
# pipeline streams changes to subscribers (the net-reserve GUI) and the
# cluster relay carries them to peers.

# All dynamic-pool ranges, optionally for one subnet. Oldest-stable order.
sub get_dhcp_ranges {
    my ($self, $subnet) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM dhcp_ranges"
        . ($subnet ? " WHERE subnet_cidr = ?" : "")
        . " ORDER BY subnet_cidr, INET_ATON(start_ip)",
        { Slice => {} }, ($subnet ? ($subnet) : ()));
}

# Upsert one dynamic range. Keyed by (subnet_cidr, start_ip).
#
# zone and notes MERGE rather than overwrite: an undef means "I have nothing to
# say about this field", and the stored value survives. Passing the empty string
# is the explicit way to clear one.
#
# This is load-bearing, not defensive tidying. Both fields are written by callers
# that only know part of the row:
#   - net-import-dnsmasq re-imports every pool from a dnsmasq config, which has
#     no notion of a zone, so it sends none. Under the old unconditional
#     `zone = VALUES(zone)` each import silently reset every zone to NULL, which
#     is why all five live rows were NULL despite the column existing.
#   - the cluster relay re-applies a peer's whole table on every reconnect. nas3
#     and gateway3 relay from EACH OTHER (each stamps the other's rows with its
#     own name in replicated_from), so with overwrite semantics a zone set on
#     either node was wiped by the other's NULL seconds later, and no node could
#     hold the value. Merging makes the pair converge on the non-NULL value
#     instead of ping-ponging.
# The cost is that a peer cannot propagate a deliberate clear by sending NULL; it
# must send '' to do that. That is the right trade here — zone/notes are operator
# annotations that no automatic producer is entitled to erase as a side effect.
sub upsert_dhcp_range {
    my ($self, %f) = @_;
    croak "subnet_cidr + start_ip + end_ip required"
        unless defined $f{subnet_cidr} && defined $f{start_ip}
            && defined $f{end_ip};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_ranges WHERE subnet_cidr = ? AND start_ip = ?",
        undef, $f{subnet_cidr}, $f{start_ip});
    $self->{dbh}->do(
        "INSERT INTO dhcp_ranges (subnet_cidr, start_ip, end_ip, zone, notes)
         VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            end_ip = VALUES(end_ip),
            zone   = IF(VALUES(zone)  IS NULL, zone,  NULLIF(VALUES(zone),  '')),
            notes  = IF(VALUES(notes) IS NULL, notes, NULLIF(VALUES(notes), ''))",
        undef, $f{subnet_cidr}, $f{start_ip}, $f{end_ip},
        $f{zone}, $f{notes});
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_ranges WHERE subnet_cidr = ? AND start_ip = ?",
        undef, $f{subnet_cidr}, $f{start_ip});
    return { op => ($was ? 'update' : 'insert'), now => $now };
}

# ---- sms_contacts ---------------------------------------------------

sub get_sms_contacts {
    my ($self, %o) = @_;
    my $sql = "SELECT * FROM sms_contacts";
    $sql .= " WHERE enabled = 1" if $o{enabled_only};
    $sql .= " ORDER BY name, number";
    return $self->{dbh}->selectall_arrayref($sql, { Slice => {} });
}

# Upsert one contact. name is required on insert; on update, fields that are
# undef are LEFT ALONE rather than nulled, so `--enable` need not restate the
# name and a replicated row carrying only part of the record cannot erase the
# rest. Same merge rule as upsert_dhcp_range, for the same reason.
sub upsert_sms_contact {
    my ($self, %f) = @_;
    croak "number required" unless defined $f{number} && length $f{number};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM sms_contacts WHERE number = ?", undef, $f{number});
    croak "name required for a new contact"
        if !$was && !(defined $f{name} && length $f{name});

    # Resolve each field against the stored row here rather than with SQL
    # tricks. An omitted field must keep its stored value (so `--disable` need
    # not restate the name, and a replicated row carrying part of a record
    # cannot erase the rest), but `enabled` and `kind` are NOT NULL, so the
    # INSERT arm cannot simply pass undef and let ON DUPLICATE KEY sort it out —
    # a first insert would fail with "Column 'enabled' cannot be null".
    my $pick = sub {
        my ($k, $default) = @_;
        return $f{$k} if defined $f{$k} && length $f{$k};
        return $was->{$k} if $was && defined $was->{$k};
        return $default;
    };
    my $name    = $pick->('name');
    my $kind    = $pick->('kind', 'mobile');
    my $service = $pick->('service');
    my $notes   = $pick->('notes');
    my $enabled = defined $f{enabled} ? ($f{enabled} ? 1 : 0)
                : ($was ? ($was->{enabled} ? 1 : 0) : 1);

    $self->{dbh}->do(
        "INSERT INTO sms_contacts (number, name, kind, service, enabled, notes)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            name = VALUES(name), kind = VALUES(kind), service = VALUES(service),
            enabled = VALUES(enabled), notes = VALUES(notes)",
        undef, $f{number}, $name, $kind, $service, $enabled, $notes);
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM sms_contacts WHERE number = ?", undef, $f{number});
    return { op => ($was ? 'update' : 'insert'), now => $now };
}

sub get_sms_services {
    my ($self, %o) = @_;
    my $sql = "SELECT * FROM sms_services";
    $sql .= " WHERE enabled = 1" if $o{enabled_only};
    return $self->{dbh}->selectall_arrayref($sql . " ORDER BY name", { Slice => {} });
}

# Same merge rule as upsert_sms_contact: an omitted field keeps its stored
# value, and NOT NULL columns are resolved in Perl so a first insert works.
sub upsert_sms_service {
    my ($self, %f) = @_;
    croak "name required" unless defined $f{name} && length $f{name};
    my $was = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM sms_services WHERE name = ?", undef, $f{name});
    my $pick = sub {
        my ($k, $default) = @_;
        return $f{$k} if defined $f{$k} && length $f{$k};
        return $was->{$k} if $was && defined $was->{$k};
        return $default;
    };
    my $enabled = defined $f{enabled} ? ($f{enabled} ? 1 : 0)
                : ($was ? ($was->{enabled} ? 1 : 0) : 1);
    $self->{dbh}->do(
        "INSERT INTO sms_services (name, kind, direction, url, account, from_number,
                                   forwards_to, secret_name, status, enabled, notes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            kind = VALUES(kind), direction = VALUES(direction),
            url = VALUES(url), account = VALUES(account),
            from_number = VALUES(from_number), forwards_to = VALUES(forwards_to),
            secret_name = VALUES(secret_name), status = VALUES(status),
            enabled = VALUES(enabled), notes = VALUES(notes)",
        undef, $f{name}, $pick->('kind','web'), $pick->('direction','out'),
        $pick->('url'), $pick->('account'),
        $pick->('from_number'), $pick->('forwards_to'), $pick->('secret_name'),
        $pick->('status','unknown'), $enabled, $pick->('notes'));
    my $now = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM sms_services WHERE name = ?", undef, $f{name});
    return { op => ($was ? 'update' : 'insert'), now => $now };
}

sub delete_sms_service {
    my ($self, $name) = @_;
    my $row = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM sms_services WHERE name = ?", undef, $name) or return undef;
    $self->{dbh}->do("DELETE FROM sms_services WHERE name = ?", undef, $name);
    return $row;
}

sub delete_sms_contact {
    my ($self, $number) = @_;
    my $row = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM sms_contacts WHERE number = ?", undef, $number) or return undef;
    $self->{dbh}->do("DELETE FROM sms_contacts WHERE number = ?", undef, $number);
    return $row;
}

# Remove one dynamic range. Returns the deleted row (for a delete emit) or undef.
sub delete_dhcp_range {
    my ($self, $subnet, $start) = @_;
    my $row = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_ranges WHERE subnet_cidr = ? AND start_ip = ?",
        undef, $subnet, $start) or return undef;
    $self->{dbh}->do(
        "DELETE FROM dhcp_ranges WHERE subnet_cidr = ? AND start_ip = ?",
        undef, $subnet, $start);
    return $row;
}

# All reservations, optionally for one subnet.
sub get_dhcp_reservations {
    my ($self, $subnet) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM dhcp_reservations"
        . ($subnet ? " WHERE subnet_cidr = ?" : "")
        . " ORDER BY INET_ATON(ip)",
        { Slice => {} }, ($subnet ? ($subnet) : ()));
}

sub get_dhcp_reservation {
    my ($self, $ip) = @_;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_reservations WHERE ip = ?", undef, $ip);
}

# The reservation currently held by $mac (lowest IP if somehow several), or
# undef. Used to enforce one reservation per MAC.
sub dhcp_reservation_for_mac {
    my ($self, $mac) = @_;
    return undef unless defined $mac && length $mac;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM dhcp_reservations WHERE mac = ? ORDER BY INET_ATON(ip) LIMIT 1",
        undef, lc $mac);
}

# Best host name for a MAC: the primary_name of the machine it's correlated to,
# or undef when the MAC is unknown / uncorrelated. Used to auto-name reservations.
sub name_for_mac {
    my ($self, $mac) = @_;
    return undef unless defined $mac && length $mac;
    my ($name) = $self->{dbh}->selectrow_array(
        "SELECT m.primary_name
           FROM interfaces i JOIN machines m ON m.id = i.machine_id
          WHERE i.mac = ? AND m.primary_name IS NOT NULL AND m.primary_name <> ''
          LIMIT 1", undef, lc $mac);
    return $name;
}

# Upsert one reservation, keyed by IP (one device per address). mac is
# stored lowercased to match interfaces/addresses.
sub upsert_dhcp_reservation {
    my ($self, %f) = @_;
    croak "ip + mac required" unless defined $f{ip} && defined $f{mac};
    my $mac = lc $f{mac};
    my $was = $self->get_dhcp_reservation($f{ip});
    $self->{dbh}->do(
        "INSERT INTO dhcp_reservations
            (ip, mac, name, subnet_cidr, grp, notes, updated_by)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            mac         = VALUES(mac),
            name        = VALUES(name),
            subnet_cidr = VALUES(subnet_cidr),
            grp         = VALUES(grp),
            notes       = VALUES(notes),
            updated_by  = VALUES(updated_by)",
        undef, $f{ip}, $mac, $f{name}, $f{subnet_cidr},
        $f{grp}, $f{notes}, $f{updated_by});
    return { op => ($was ? 'update' : 'insert'),
             now => $self->get_dhcp_reservation($f{ip}) };
}

# Remove a reservation by IP. Returns the deleted row or undef.
sub delete_dhcp_reservation {
    my ($self, $ip) = @_;
    my $row = $self->get_dhcp_reservation($ip) or return undef;
    $self->{dbh}->do("DELETE FROM dhcp_reservations WHERE ip = ?", undef, $ip);
    return $row;
}

# Move a reservation from $old to $new IP, carrying its mac/name/grp/notes.
# Atomic (the device never has two reservations mid-flight). Returns:
#   undef                          — nothing reserved at $old
#   { error => 'occupied', ... }   — $new already holds a different reservation
#   { old => $oldrow, new => $newrow } — moved
# %opts: subnet_cidr (for the new /24), updated_by.
sub move_dhcp_reservation {
    my ($self, $old, $new, %opts) = @_;
    return undef if $old eq $new;     # no-op handled by caller as success
    my $row = $self->get_dhcp_reservation($old) or return undef;
    my $at_new = $self->get_dhcp_reservation($new);
    # Refusing an occupied target is right by default — silently overwriting
    # someone else's reservation is how a working device loses its address.
    # But there was NO way to say "yes, replace it", so a stale entry blocked
    # the move permanently and the only route round it was editing the DB by
    # hand. force => 1 is that route, and the displaced row is returned so the
    # caller can report exactly what it removed rather than just succeeding.
    return { error => 'occupied', new => $at_new } if $at_new && !$opts{force};
    $self->{dbh}->begin_work;
    eval {
        if ($at_new) {
            $self->{dbh}->do("DELETE FROM dhcp_reservations WHERE ip = ?", undef, $new);
        }
        $self->{dbh}->do(
            "INSERT INTO dhcp_reservations
                (ip, mac, name, subnet_cidr, grp, notes, updated_by)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            undef, $new, $row->{mac}, $row->{name},
            ($opts{subnet_cidr} // $row->{subnet_cidr}),
            $row->{grp}, $row->{notes}, ($opts{updated_by} // $row->{updated_by}));
        $self->{dbh}->do("DELETE FROM dhcp_reservations WHERE ip = ?", undef, $old);
        $self->{dbh}->commit;
        1;
    } or do { my $e = $@; eval { $self->{dbh}->rollback }; croak "move failed: $e"; };
    return { old => $row, new => $self->get_dhcp_reservation($new),
             replaced => $at_new };
}

sub query_table {
    my ($self, $table, %opts) = @_;
    my %allowed = map { $_ => 1 } qw(
        machines hostnames interfaces addresses ports aps
        associations dhcp_leases events aliases dhcp_vars
        subnet_routers friendly_names wifi_sockets lost_devices
        peers uplinks isp_links isp_secrets forwarding_rules
        zone_classes interface_zones wifi_zones
        audit_annotations wifi_scan_results wifi_radio_state
        chat_sessions chat_members chat_messages chat_presence
        chat_authorized_keys
        host_keys dhcp_ranges dhcp_reservations
        mesh_tunnels node_capabilities bitchat_peers bitchat_locations
        pending_tasks containers
        wan_services wan_service_candidates wan_service_health
        public_dns_servers sms_contacts sms_services
    );
    croak "unknown table '$table'" unless $allowed{$table};
    my $cols = $opts{cols};
    my $sql  = $cols ? "SELECT " . join(', ', @$cols) . " FROM $table"
                     : "SELECT * FROM $table";
    my @bind;
    # since_epoch lets the caller cap a snapshot to recent rows on
    # tables with a 'ts' column (events). Without this, ping logging
    # at ~2/s × 7d = ~1.3M rows would all stream over the socket on
    # every subscribe, blocking net-watch startup for tens of seconds.
    if ($opts{since_epoch} && _has_ts_column($table)) {
        $sql .= " WHERE ts > FROM_UNIXTIME(?)";
        push @bind, $opts{since_epoch};
    }
    return $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @bind);
}

sub _has_ts_column { $_[0] eq 'events' || $_[0] eq 'chat_messages' }

# Delete events older than $days. Returns rowcount.
sub purge_events {
    my ($self, %f) = @_;
    my $days = $f{days} // 7;
    return $self->{dbh}->do(
        "DELETE FROM events WHERE ts < DATE_SUB(NOW(), INTERVAL ? DAY)",
        undef, $days
    );
}

# Drop DHCP leases that are past their `expires`, OR that carry no expiry and
# have not been seen for $days.
#
# The second clause exists because the first cannot reach most of the table.
# A lease imported from a dnsmasq EVENT that does not carry expires= is stored
# with expires = NULL, and "NULL means static binding, keep forever" then makes
# it immortal: net-reserve reads it as an occupant and purge_expired_leases
# skips it. On this fleet that is 125 of 130 lease rows, so lease purging was
# effectively inert and addresses accumulated every device that had ever held
# them — .180 was showing five occupants at once.
#
# Ageing on last_seen is the same rule already used for hostnames and
# addresses: a row no producer has refreshed in $days is stale whether or not
# it ever declared an expiry. Genuine static bindings live in
# dhcp_reservations, a different table, so nothing durable is lost here — and
# a lease that is still real gets re-learned from the DHCP server anyway.
#
# The underlying fix is the dnsmasq fork emitting expires= (kev-cam/dnsmasq
# ebb01c8); until every gateway runs that binary, this keeps the map honest.
sub purge_expired_leases {
    my ($self, %f) = @_;
    my $days = $f{days};
    my $n = $self->{dbh}->do(
        "DELETE FROM dhcp_leases
          WHERE expires IS NOT NULL AND expires < NOW()"
    );
    $n = ($n && $n > 0) ? $n + 0 : 0;
    if (defined $days && $days > 0) {
        my $m = $self->{dbh}->do(
            "DELETE FROM dhcp_leases
              WHERE expires IS NULL
                AND last_seen IS NOT NULL
                AND last_seen < (NOW() - INTERVAL ? DAY)",
            undef, $days
        );
        $n += $m if $m && $m > 0;
    }
    return $n;
}

# Drop hostname rows whose last_seen is older than $days. Returns the count.
# Caller usually pairs this with purge_conflicting_hostnames so a stale row
# that ALSO has a fresher rival on a different machine gets caught even when
# under the age threshold.
sub purge_stale_hostnames {
    my ($self, %f) = @_;
    my $days = $f{days} // 30;
    my $n = $self->{dbh}->do(
        "DELETE FROM hostnames WHERE last_seen < DATE_SUB(NOW(), INTERVAL ? DAY)",
        undef, $days);
    return ($n && $n > 0) ? $n + 0 : 0;
}

# Which machine keeps a contested hostname.
#
# Extracted because the preview and the delete each had their own idea of the
# answer, and they drifted: the count reported LOSING MACHINES while the delete
# removed LOSING ROWS, and a machine holds one row per source (dhcp,
# reservation, dhcp_reservation). A dry run therefore under-reported — it said
# 30 where the purge removed 41 — which is precisely the wrong direction for a
# preview whose job is to tell you what you are about to lose.
#
# The rule: a machine with something ONLINE keeps the name whatever the
# timestamps say. Replication stamps every binding at the same instant, so
# last_seen ties constantly; only when nothing is online does freshness decide,
# and a remaining tie goes to the NEWER record.
sub _hostname_conflict_keeper {
    my ($self, $name) = @_;
    my ($keep) = $self->{dbh}->selectrow_array(
        "SELECT h.machine_id
           FROM hostnames h
           LEFT JOIN (SELECT machine_id,
                             MAX(online)        AS on_any,
                             MAX(last_observed) AS seen
                        FROM interfaces GROUP BY machine_id) i
             ON i.machine_id = h.machine_id
          WHERE h.name = ?
          ORDER BY COALESCE(i.on_any, 0) DESC,
                   h.last_seen           DESC,
                   i.seen                DESC,
                   h.machine_id          DESC
          LIMIT 1",
        undef, $name);
    return $keep;
}

# Names bound to more than one machine.
sub _conflicting_hostnames {
    my ($self) = @_;
    my $rows = $self->{dbh}->selectall_arrayref(
        "SELECT name FROM hostnames
          GROUP BY name HAVING COUNT(DISTINCT machine_id) > 1",
        { Slice => {} });
    return map { $_->{name} } @{ $rows || [] };
}

# Resolve hostname conflicts: when the SAME name is bound to multiple
# machine_ids, keep the row with the most recent last_seen and drop the rest.
# Exactly the clevo-lx/machine_75 situation. Returns the count of losers
# dropped (zero when there are no conflicts).
sub purge_conflicting_hostnames {
    my ($self) = @_;
    my $dropped = 0;
    for my $name ($self->_conflicting_hostnames) {
        my $keep = $self->_hostname_conflict_keeper($name);
        next unless defined $keep;
        my $n = $self->{dbh}->do(
            "DELETE FROM hostnames WHERE name = ? AND machine_id <> ?",
            undef, $name, $keep);
        $dropped += $n if $n && $n > 0;
    }
    return $dropped;
}

sub count_conflicting_hostnames {
    my ($self) = @_;
    my $n = 0;
    for my $name ($self->_conflicting_hostnames) {
        my $keep = $self->_hostname_conflict_keeper($name);
        next unless defined $keep;
        my ($c) = $self->{dbh}->selectrow_array(
            "SELECT COUNT(*) FROM hostnames WHERE name = ? AND machine_id <> ?",
            undef, $name, $keep);
        $n += $c if $c;
    }
    return $n;
}

# Drop address rows nothing has actually SEEN in $days days.
#
# This used to require last_seen AND last_observed both old. The intent was
# not to delete a row some producer is still refreshing — but replication
# touches last_seen across the whole table at once, so in practice the two
# conditions could not both be satisfied until the threshold crossed the last
# replication sweep, at which point everything qualified at once. Measured on
# 2026-08-30: 0 rows at days=30/14/7, then 346 of 442 at days=3. There was no
# useful setting in between, which makes a destructive tool untrustworthy.
#
# last_observed is the only timestamp that means "we saw something here", so
# that is what decides. Rows never observed fall back to last_seen, so a
# freshly imported entry is not deleted before anything has had a chance to
# confirm it. Sticky manual rows are kept regardless.
sub purge_stale_addresses {
    my ($self, %f) = @_;
    my $days = $f{days} // 30;
    my $n = $self->{dbh}->do(
        "DELETE FROM addresses
          WHERE COALESCE(last_observed, last_seen)
                    < DATE_SUB(NOW(), INTERVAL ? DAY)
            AND (source IS NULL OR source <> 'manual')",
        undef, $days);
    return ($n && $n > 0) ? $n + 0 : 0;
}

# Forget ONE address, named exactly.
#
# Everything else here is age-based or wholesale, which leaves no way to
# retire a single ghost: a row for an address nothing occupies can never be
# superseded, because superseding requires an observation AT that address.
# wc12's .229 is the example — a dead MAC's old lease that no scan can
# contradict and no safe --days can reach.
#
# Deliberately narrow: both mac and addr are required and matched exactly,
# there is no pattern form, and it returns the row so the caller can
# broadcast the delete (addresses replicate, so a silent local delete would
# simply diverge from the followers).
sub forget_address {
    my ($self, %f) = @_;
    my ($mac, $addr) = (lc($f{mac} // ''), $f{addr} // '');
    return undef unless length $mac && length $addr;
    my $family = $f{family} || ($addr =~ /:/ ? 'v6' : 'v4');
    my $row = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM addresses WHERE mac = ? AND family = ? AND addr = ?",
        undef, $mac, $family, $addr);
    return undef unless $row;
    $self->{dbh}->do(
        "DELETE FROM addresses WHERE mac = ? AND family = ? AND addr = ?",
        undef, $mac, $family, $addr);
    return $row;
}

sub count_expired_leases {
    my ($self, %f) = @_;
    my $days = $f{days};
    my ($n) = $self->{dbh}->selectrow_array(
        "SELECT COUNT(*) FROM dhcp_leases
          WHERE expires IS NOT NULL AND expires < NOW()");
    $n //= 0;
    if (defined $days && $days > 0) {
        my ($m) = $self->{dbh}->selectrow_array(
            "SELECT COUNT(*) FROM dhcp_leases
              WHERE expires IS NULL
                AND last_seen IS NOT NULL
                AND last_seen < (NOW() - INTERVAL ? DAY)",
            undef, $days);
        $n += $m // 0;
    }
    return $n;
}

sub count_stale_hostnames {
    my ($self, %f) = @_;
    my $days = $f{days} // 30;
    my ($n) = $self->{dbh}->selectrow_array(
        "SELECT COUNT(*) FROM hostnames
          WHERE last_seen < DATE_SUB(NOW(), INTERVAL ? DAY)", undef, $days);
    return $n // 0;
}

sub count_stale_addresses {
    my ($self, %f) = @_;
    my $days = $f{days} // 30;
    my ($n) = $self->{dbh}->selectrow_array(
        "SELECT COUNT(*) FROM addresses
          WHERE COALESCE(last_observed, last_seen)
                    < DATE_SUB(NOW(), INTERVAL ? DAY)
            AND (source IS NULL OR source <> 'manual')",
        undef, $days);
    return $n // 0;
}

# ---- chat_messages scrub: bridge startup markers ------------------------
#
# A crash-looping bridge supervisor posted its startup marker once per HELPER
# GENERATION instead of once per process: ~115k rows on nas3, ~111k on
# gateway2, ~79k on zmc1, against ~26k, 121 and ~140 real messages. The
# supervisor is fixed (965d843); this keeps the table from filling again and
# clears what is already there.
#
# The predicate is CONTENT, not age, and that is not a style preference: the
# junk is NEWER than the history it buries. nas3's real messages end
# 2026-07-30 while its markers run to 2026-09-25, so a `days =>` cut of the
# kind purge_stale_hostnames uses would delete the archive and keep the junk.
sub _chat_marker_where {
    # Anchored at character 1. An unanchored '%[bridge] online%' also matches
    # genuine BLE-relayed records, which arrive prefixed '[<nick>@bitchat] '.
    # Matching the PREFIX and never the nickname matters too: the markers read
    # 'nick=(compiled-default)' on one node and 'nick=zmc1-bridge' on another,
    # so a literal match would miss entire hosts.
    #
    # Nothing here keys on sender or sender_kind. Every junk row carries
    # sender_kind='human' because the daemon stamps that on any loopback post,
    # and since the marker fix they also carry sender='bitchat-relay' -- the
    # same sender as genuine relayed human messages. Neither field separates
    # them; the body prefix does.
    return "(body LIKE '[bridge] online nick=%' OR body LIKE '[bridge] offline nick=%')";
}

# Keep the newest marker per session. net-chat uses it as the bridge liveness
# signal, so deleting every one leaves the GUI's indicator grey after a
# reconnect. Returns an arrayref of ids to spare.
sub _chat_marker_keep_ids {
    my ($self) = @_;
    my $w = _chat_marker_where();
    my $r = $self->{dbh}->selectcol_arrayref(
        "SELECT MAX(id) FROM chat_messages WHERE $w GROUP BY session");
    return $r || [];
}

# What a scrub WOULD do. Mirrors the count_*/purge_* pairing the rest of the
# purge family uses for dry-run: both sides must share one WHERE, which is
# why _chat_marker_where exists rather than the clause being written twice.
sub count_bridge_markers {
    my ($self, %f) = @_;
    my $min_age = $f{min_age}     // 86400;
    my $recent  = $f{recent_secs} // 3600;
    my $w = _chat_marker_where();

    my ($total) = $self->{dbh}->selectrow_array(
        "SELECT COUNT(*) FROM chat_messages WHERE $w");
    my ($recent_n) = $self->{dbh}->selectrow_array(
        "SELECT COUNT(*) FROM chat_messages
          WHERE $w AND ts > DATE_SUB(NOW(), INTERVAL ? SECOND)",
        undef, $recent);

    my $keep  = $self->_chat_marker_keep_ids;
    my $notin = @$keep ? 'AND id NOT IN (' . join(',', ('?') x @$keep) . ')' : '';
    my ($deletable) = $self->{dbh}->selectrow_array(
        "SELECT COUNT(*) FROM chat_messages
          WHERE $w AND ts < DATE_SUB(NOW(), INTERVAL ? SECOND) $notin",
        undef, $min_age, @$keep);

    $total     //= 0; $deletable //= 0;
    return { total     => $total,
             deletable => $deletable,
             kept      => $total - $deletable,
             recent    => $recent_n // 0 };
}

# Delete them, bounded. Returns the row count actually removed.
sub purge_bridge_markers {
    my ($self, %f) = @_;
    my $min_age = $f{min_age} // 86400;
    my $batch   = int($f{batch} // 5000);
    my $max     = int($f{max}   // 20000);
    $batch = 1 if $batch < 1;
    my $w     = _chat_marker_where();
    my $keep  = $self->_chat_marker_keep_ids;
    my $notin = @$keep ? 'AND id NOT IN (' . join(',', ('?') x @$keep) . ')' : '';

    my $done = 0;
    while ($done < $max) {
        my $lim = ($max - $done) < $batch ? ($max - $done) : $batch;
        # Single-table DELETE, because MySQL accepts LIMIT on those and NOT on
        # a multi-table DELETE -- which is why the keep-set is resolved to ids
        # above rather than joined in here. Batched because one unbounded
        # DELETE over ~115k rows holds locks long enough to stall the daemon
        # writing to the same table, and this runs inside its event loop.
        my $rows = $self->{dbh}->do(
            "DELETE FROM chat_messages
              WHERE $w AND ts < DATE_SUB(NOW(), INTERVAL ? SECOND) $notin
              LIMIT " . int($lim),
            undef, $min_age, @$keep);
        last unless $rows && $rows > 0;
        $done += $rows;
    }
    return $done;
}

# ---- bitchat_peers (schema v33) ----------------------------------------

# Upsert one BitChat peer row (per-bridge-site view of the BLE mesh).
# add_bitchat_location(peer_id=>, lat=>, lon=>, ...) — record one position claim.
# Returns the inserted row, or undef when the coordinates are out of range.
#
# Range-checks lat/lon here rather than trusting the caller: the value came off
# a chat channel from a peer we do not control, and a bad pair silently poisons
# every later distance calculation. Out-of-range is dropped, not clamped —
# clamping would invent a plausible-looking position that was never claimed.
sub add_bitchat_location {
    my ($self, %f) = @_;
    my $pid = $f{peer_id};
    return undef unless defined $pid && $pid =~ /^[0-9a-fA-F]{1,16}$/;
    return undef unless defined $f{lat} && defined $f{lon};
    return undef unless $f{lat} =~ /^-?\d+(?:\.\d+)?$/ && $f{lon} =~ /^-?\d+(?:\.\d+)?$/;
    return undef if $f{lat} < -90  || $f{lat} > 90;
    return undef if $f{lon} < -180 || $f{lon} > 180;
    $self->{dbh}->do(
        "INSERT INTO bitchat_locations
             (peer_id, lat, lon, accuracy_m, altitude_m, source, fix_age_s,
              nickname, via_node)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        undef, lc($pid), $f{lat}, $f{lon},
        $f{accuracy_m}, $f{altitude_m}, $f{source}, $f{fix_age_s},
        $f{nickname}, $f{via_node}
    );
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM bitchat_locations
          WHERE peer_id = ? ORDER BY recorded_at DESC LIMIT 1",
        undef, lc($pid));
}

sub set_bitchat_peer {
    my ($self, %f) = @_;
    croak "peer_id required" unless defined $f{peer_id} && length $f{peer_id};
    $self->{dbh}->do(
        "INSERT INTO bitchat_peers (peer_id, nickname, is_connected, signing_pk)
         VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
            nickname     = COALESCE(VALUES(nickname), nickname),
            is_connected = VALUES(is_connected),
            signing_pk   = COALESCE(VALUES(signing_pk), signing_pk)",
        undef, $f{peer_id}, $f{nickname},
        ($f{is_connected} ? 1 : 0), $f{signing_pk});
    return $self->get_bitchat_peer($f{peer_id});
}

sub get_bitchat_peer {
    my ($self, $peer_id) = @_;
    return unless defined $peer_id && length $peer_id;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM bitchat_peers WHERE peer_id = ?", undef, $peer_id);
}

sub list_bitchat_peers {
    my ($self) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM bitchat_peers ORDER BY is_connected DESC, last_seen DESC",
        { Slice => {} }) || [];
}

# Sweep peers we haven't seen for longer than $stale_secs — sets
# is_connected=0. Optional purge (delete) beyond $purge_secs; skipped when
# $purge_secs is undef so operators can decide the retention window.
sub sweep_bitchat_peers {
    my ($self, %opts) = @_;
    my $stale = $opts{stale_secs}  // 120;    # 2 min
    my $purge = $opts{purge_secs};              # e.g. 86400 * 7 for 7d
    $self->{dbh}->do(
        "UPDATE bitchat_peers SET is_connected = 0
          WHERE is_connected = 1
            AND last_seen < DATE_SUB(NOW(), INTERVAL ? SECOND)",
        undef, $stale);
    if (defined $purge && $purge > 0) {
        $self->{dbh}->do(
            "DELETE FROM bitchat_peers
              WHERE last_seen < DATE_SUB(NOW(), INTERVAL ? SECOND)",
            undef, $purge);
    }
    return;
}

# ---- node_capabilities (schema v32) ------------------------------------

# Fetch the capability row for one mesh member (returns hashref or undef).
sub get_node_capabilities {
    my ($self, $member) = @_;
    return unless defined $member && length $member;
    return $self->{dbh}->selectrow_hashref(
        "SELECT * FROM node_capabilities WHERE member = ?", undef, $member);
}

# List all known members with their capabilities. Handy for
# net-cluster --capable=<x> and for the STATUS-time render.
sub list_node_capabilities {
    my ($self) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT member, capabilities, updated_at, replicated_from
           FROM node_capabilities
          ORDER BY member", { Slice => {} }) || [];
}

# Upsert one member's capabilities. Writers: the master's _handle_heartbeat
# (member=peer, replicated_from=undef) and REFRESH replication paths
# (replicated_from=source of the copy). caps is a comma-separated string:
#   'ble,ipv6,gateway'
sub set_node_capabilities {
    my ($self, %f) = @_;
    croak "member required" unless defined $f{member} && length $f{member};
    my $caps = $f{capabilities} // '';
    $self->{dbh}->do(
        "INSERT INTO node_capabilities (member, capabilities, replicated_from)
         VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE
            capabilities    = VALUES(capabilities),
            replicated_from = COALESCE(VALUES(replicated_from), replicated_from)",
        undef, $f{member}, $caps, $f{replicated_from});
    return { op => 'update', now => $self->get_node_capabilities($f{member}) };
}

# ---- wan_services / candidates / health (schema v34) --------------------
#
# Read-only helpers only in commit A of the wan-failover series — no upsert
# side yet. The orchestrator (commit C) and the OBSERVE verbs (commit B)
# introduce the writers; net-mac uses the list helpers straight from the
# daemon-side snapshot in the meantime.

sub list_wan_services {
    $_[0]->{dbh}->selectall_arrayref(
        "SELECT * FROM wan_services ORDER BY name", { Slice => {} })
}

sub list_wan_service_candidates {
    my ($self, $svc) = @_;
    my $sql = "SELECT * FROM wan_service_candidates";
    my @args;
    if (defined $svc) { $sql .= " WHERE service_name = ?"; push @args, $svc }
    $sql .= " ORDER BY service_name, priority, member";
    $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @args)
}

sub list_wan_service_health {
    my ($self, $svc) = @_;
    my $sql = "SELECT * FROM wan_service_health";
    my @args;
    if (defined $svc) { $sql .= " WHERE service_name = ?"; push @args, $svc }
    $sql .= " ORDER BY service_name, member, target";
    $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @args)
}

# ---- containers (schema v43) --------------------------------------------

sub list_containers {
    my ($self, $host) = @_;
    return $self->{dbh}->selectall_arrayref(
        "SELECT * FROM containers" . (defined $host ? " WHERE host = ?" : '')
        . " ORDER BY host, owner, name", { Slice => {} }, (defined $host ? $host : ())) || [];
}

# One container, whole: a field not given is cleared. noop when only
# last_seen moved, so subscribers hear of changes, not of every inventory.
sub upsert_container {
    my ($self, %f) = @_;
    for (qw(host owner name)) { croak "$_ required" unless defined $f{$_} && length $f{$_} }
    my @key = @f{qw(host owner name)};
    my @col = qw(kind hub role image state ssh_addr ssh_port ssh_user display url);
    $f{kind}  //= 'container';
    $f{state} //= 'unknown';
    my $get = sub { $self->{dbh}->selectrow_hashref(
        "SELECT * FROM containers WHERE host = ? AND owner = ? AND name = ?", undef, @key) };
    my $was = $get->();
    $self->{dbh}->do(
        "INSERT INTO containers (host, owner, name, " . join(', ', @col) . ")
         VALUES (?, ?, ?" . ', ?' x @col . ")
         ON DUPLICATE KEY UPDATE last_seen = NOW(), "
        . join(', ', map { "$_ = VALUES($_)" } @col), undef, @key, @f{@col});
    my $same = $was && !grep { ($was->{$_} // '') ne ($f{$_} // '') } @col;
    return { op => ($same ? 'noop' : $was ? 'update' : 'insert'), was => $was, now => $get->() };
}

sub delete_container {
    my ($self, @key) = @_;
    my $row = $self->{dbh}->selectrow_hashref(
        "SELECT * FROM containers WHERE host = ? AND owner = ? AND name = ?", undef, @key) or return undef;
    $self->{dbh}->do("DELETE FROM containers WHERE host = ? AND owner = ? AND name = ?", undef, @key);
    return $row;
}

sub count_wan_services {
    $_[0]->{dbh}->selectrow_array("SELECT COUNT(*) FROM wan_services") // 0
}

1;
