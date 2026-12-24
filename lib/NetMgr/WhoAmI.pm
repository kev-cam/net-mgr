package NetMgr::WhoAmI;
# WHOAMI: what a net-mgr daemon knows about the connection asking.
#
# The daemon verb (Manager::_handle_whoami) and the client tool
# (bin/net-whoami) share this module. Everything here is pure or takes its
# I/O as an argument (a select callback, a /proc root, command output), so
# it is testable without a daemon, a database or root.
#
#   hints           normalize_hints(%kv)              WHOAMI hostname= macs= ips=
#   key identity    sshsig_fingerprint($sig_b64)      fingerprint of the signer
#                   pubkey_fingerprint($pub_line)     fingerprint of a .pub line
#   transport       loopback_peer_process(...)        who owns the other end of a
#                   classify_loopback_process($p)     loopback TCP connection
#   permissions     permissions(\%facts)              [{name, allowed, why, covers}]
#   records         select_sql(%q), collect_records($select, ...)
#                   mismatches($rec, %ctx)            [{code, text}]
#   wire            encode_blob($ref), decode_blob($b64)
#   client side     parse_ip_link/parse_ip_addr/parse_ifconfig/parse_ipconfig
#                   snapshot_select($snap)            fallback for old daemons
#                   skip_matcher(\@skip), mesh_targets(\@views)   --all-daemons
#                   warnings($view), render_text($view), compare_views(\@views),
#                   report_json($local, \@views)
#
# Privacy rule for the daemon side: WHOAMI reports only the caller's own
# connection state and the records tied to the caller's own addresses, MACs
# and claimed hostname. Those records are already readable by any client
# through SUBSCRIBE (machines/hostnames/interfaces/addresses/... are open
# tables); WHOAMI adds the connection's transport and AUTH state, which no
# other verb exposes. It never returns key material, allowlist contents or
# secrets: a key is shown only as the SHA256 fingerprint of the key the
# caller itself signed with.

use strict;
use warnings;
use MIME::Base64 ();
use Digest::SHA ();
use NetMgr::Addr ();

our $MAX_HINTS    = 16;    # per hint list (macs, ips)
our $MAX_MACHINES = 8;     # machine records reported
our $ROW_LIMIT    = 50;    # per query

# ---- wire blobs ---------------------------------------------------------
# Lists travel as base64 JSON in one kv field, the convention CHAT_LS
# (files=), CHAT_KEYS (keys=) and publish_self (inv_b64=) already use.

sub encode_blob {
    my ($ref) = @_;
    require JSON::PP;
    my $json = JSON::PP->new->canonical(1)->utf8(1)->encode($ref);
    return MIME::Base64::encode_base64($json, '');
}

# Client side. Text comes back as UTF-8 BYTES, not Perl characters: that is
# what every other net-mgr CLI does with wire text, and what a SUBSCRIBE
# snapshot (the reconstruction path) yields, so a WHOAMI answer and a
# reconstruction of the same rows print the same, and printing them (or
# JSON-encoding them without ->utf8) gives valid UTF-8 with no output layer.
# Decoding as UTF-8 first handles \u escapes; numbers are left alone so
# --json keeps them numeric. A blob that is not valid UTF-8 is taken as is.
sub decode_blob {
    my ($b64) = @_;
    return undef unless defined $b64 && length $b64;
    require JSON::PP;
    my $json = MIME::Base64::decode_base64($b64);
    my $d = eval { JSON::PP->new->utf8(1)->decode($json) };
    if (defined $d) { _strings_to_utf8($d); return $d }
    return eval { JSON::PP->new->utf8(0)->decode($json) };
}

# Turn every string in a decoded structure into UTF-8 bytes, in place.
sub _strings_to_utf8 {
    my ($x) = @_;
    require B;
    my @v = ref $x eq 'HASH' ? \(values %$x) : ref $x eq 'ARRAY' ? \(@$x) : ();
    for my $r (@v) {
        if (ref $$r eq 'HASH' || ref $$r eq 'ARRAY') { _strings_to_utf8($$r); next }
        next if !defined $$r || ref $$r;
        utf8::encode($$r) if B::svref_2object($r)->FLAGS & B::SVp_POK();
    }
    return $x;
}

# ---- hints ----------------------------------------------------------------

sub _uniq { my %s; grep { !$s{$_}++ } @_ }

sub norm_mac {
    my ($m) = @_;
    return undef unless defined $m;
    $m = lc $m;
    $m =~ s/^\s+|\s+$//g;
    $m =~ tr/-/:/;
    return undef unless $m =~ /\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/;
    return undef if $m eq '00:00:00:00:00:00' || $m eq 'ff:ff:ff:ff:ff:ff';
    return $m;
}

sub is_ipv4 { my ($s) = @_; defined $s && $s =~ /\A(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\z/ }
sub is_ipv6 { my ($s) = @_; defined $s && $s =~ /\A[0-9a-fA-F:.]{2,45}\z/ && $s =~ /:/ }

sub is_loopback_ip {
    my ($s) = @_;
    return 0 unless defined $s;
    return 1 if $s =~ /\A127\./ || $s eq '::1' || $s =~ /\A::ffff:127\./i;
    return 0;
}

# WHOAMI hostname=H macs=a,b ips=x,y → { hostname, fqdn, macs => [], ips => [] }.
# Invalid entries are dropped silently; lists are capped at $MAX_HINTS.
sub normalize_hints {
    my (%kv) = @_;
    my %h = (macs => [], ips => []);
    if (defined(my $n = $kv{hostname})) {
        $n = lc $n;
        $n =~ s/^\s+|\s+$//g;
        $n =~ s/\.\z//;
        if ($n =~ /\A[a-z0-9][a-z0-9._-]{0,252}\z/) {
            $h{fqdn} = $n if $n =~ /\./;
            ($h{hostname} = $n) =~ s/\..*//;
        }
    }
    my @macs = _uniq grep { defined } map { norm_mac($_) } split /[,\s]+/, ($kv{macs} // '');
    my @ips  = _uniq grep { is_ipv4($_) || is_ipv6($_) }
               map { my $x = lc $_; $x =~ s{/\d+\z}{}; $x } split /[,\s]+/, ($kv{ips} // '');
    splice @macs, $MAX_HINTS if @macs > $MAX_HINTS;
    splice @ips,  $MAX_HINTS if @ips  > $MAX_HINTS;
    $h{macs} = \@macs;
    $h{ips}  = \@ips;
    return \%h;
}

# The inverse, for the client: hashref of hints → kv list for WHOAMI.
sub hints_kv {
    my ($h) = @_;
    my %kv;
    $kv{hostname} = $h->{hostname} if defined $h->{hostname} && length $h->{hostname};
    $kv{macs} = join(',', @{ $h->{macs} }) if $h->{macs} && @{ $h->{macs} };
    $kv{ips}  = join(',', @{ $h->{ips} })  if $h->{ips}  && @{ $h->{ips} };
    return %kv;
}

# ---- key fingerprints -------------------------------------------------------

sub _ssh_string {
    my ($buf, $off) = @_;
    return (undef, $off) if $off + 4 > length $$buf;
    my $len = unpack('N', substr($$buf, $off, 4));
    return (undef, $off) if $off + 4 + $len > length $$buf;
    return (substr($$buf, $off + 4, $len), $off + 4 + $len);
}

sub _fp_of_blob {
    my ($blob) = @_;
    my $fp = MIME::Base64::encode_base64(Digest::SHA::sha256($blob), '');
    $fp =~ s/=+\z//;
    my ($type) = _ssh_string(\$blob, 0);
    return wantarray ? ("SHA256:$fp", $type) : "SHA256:$fp";
}

# Fingerprint of the key that made an SSHSIG signature. Accepts what the
# client sends in AUTH_RESPONSE sig= (base64 of the armored signature) or the
# armored text itself. Returns 'SHA256:…' (and the key type in list context),
# or undef for anything that is not a well-formed SSHSIG blob.
sub sshsig_fingerprint {
    my ($sig) = @_;
    return undef unless defined $sig && length $sig;
    my $armored = $sig =~ /-----BEGIN SSH SIGNATURE-----/
                ? $sig : MIME::Base64::decode_base64($sig);
    return undef unless defined $armored
        && $armored =~ /-----BEGIN SSH SIGNATURE-----\s*(.*?)\s*-----END SSH SIGNATURE-----/s;
    (my $body = $1) =~ s/\s+//g;
    my $bin = MIME::Base64::decode_base64($body);
    return undef unless length($bin) > 10 && substr($bin, 0, 6) eq 'SSHSIG';
    my ($pub) = _ssh_string(\$bin, 10);    # magic(6) + version(4), then publickey
    return undef unless defined $pub && length $pub;
    return _fp_of_blob($pub);
}

# Fingerprint of an OpenSSH public key line ("ssh-ed25519 AAAA… comment").
sub pubkey_fingerprint {
    my ($line) = @_;
    return undef unless defined $line;
    return undef unless $line =~ /(?:^|\s)((?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+))\s+([A-Za-z0-9+\/=]+)/;
    my $blob = MIME::Base64::decode_base64($2);
    return undef unless length $blob;
    return _fp_of_blob($blob);
}

# One line for $cli->{auth_failed} (set by Manager::_handle_auth_response):
# which allowlists refused the key, grouped by the refusal text.
sub auth_failure_summary {
    my ($f) = @_;
    my @t = @{ $f->{tiers} || [] };
    return $f->{reason} // 'AUTH failed' unless @t;
    my (%by, @order);
    for my $t (@t) {
        my ($list, $err) = $t =~ /\A([^:]+):\s*(.*)\z/s ? ($1, $2) : ('?', $t);
        $err =~ s/\Assh-keygen rc=\d+:\s*//;
        $err =~ s/\s+\z//;
        push @order, $err unless $by{$err};
        push @{ $by{$err} }, $list;
    }
    return 'refused by every list this daemon checks: '
        . join('; ', map { join(', ', @{ $by{$_} }) . " ($_)" } @order);
}

# ---- loopback transport -----------------------------------------------------
# A TCP connection from 127.0.0.1 gets full trust, but loopback only says the
# other socket is on this host — not that the person behind it is. An ssh
# -L/-R forward, socat or a port proxy turns a remote caller into a loopback
# one. On Linux the other end is in /proc/net/tcp{,6}; its inode leads to the
# owning process (readable for every process only as root).

sub _hex_port { hex($_[0]) }

sub _proc_addr_is_loopback {
    my ($hex) = @_;
    $hex = uc $hex;
    return 1 if length($hex) == 8  && substr($hex, 6, 2) eq '7F';           # 127.x.x.x (little-endian)
    return 1 if $hex eq '00000000000000000000000001000000';                  # ::1
    return 1 if length($hex) == 32 && substr($hex, 0, 16) eq '0000000000000000'
             && substr($hex, 16, 8) eq 'FFFF0000' && substr($hex, 30, 2) eq '7F'; # ::ffff:127.x
    return 0;
}

# Parse /proc/net/tcp or tcp6 text → list of hashrefs.
sub parse_proc_net_tcp {
    my ($text) = @_;
    my @out;
    for my $line (split /\n/, $text // '') {
        next unless $line =~ /^\s*\d+:\s+([0-9A-Fa-f]+):([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]+):([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]{2})\s+\S+\s+\S+\s+\S+\s+(\d+)\s+\d+\s+(\d+)/;
        push @out, {
            local_addr => $1, local_port => _hex_port($2),
            rem_addr   => $3, rem_port   => _hex_port($4),
            state      => $5, uid => $6 + 0, inode => $7 + 0,
        };
    }
    return @out;
}

# Find the process holding the client end of a loopback connection that
# arrived from 127.0.0.1:$peer_port on our port $local_port.
# Returns { uid, user, inode, pid?, comm? } or undef when not determinable
# (no /proc, not Linux, connection already gone).
sub loopback_peer_process {
    my (%a) = @_;
    my $proc = $a{proc} // '/proc';
    my ($pp, $lp) = ($a{peer_port}, $a{local_port});
    return undef unless $pp && $lp;
    my $hit;
    for my $f ("$proc/net/tcp", "$proc/net/tcp6") {
        open my $fh, '<', $f or next;
        local $/;
        my $text = <$fh>;
        close $fh;
        for my $r (parse_proc_net_tcp($text)) {
            next unless $r->{local_port} == $pp && $r->{rem_port} == $lp;
            next unless _proc_addr_is_loopback($r->{local_addr})
                     && _proc_addr_is_loopback($r->{rem_addr});
            $hit = $r; last;
        }
        last if $hit;
    }
    return undef unless $hit;
    my %p = (uid => $hit->{uid}, inode => $hit->{inode});
    $p{user} = $a{user_of} ? $a{user_of}->($hit->{uid})
                           : (scalar(getpwuid($hit->{uid})) // $hit->{uid});
    my $want = "socket:[$hit->{inode}]";
    my $budget = $a{max_pids} // 4000;
    if ($hit->{inode} && opendir(my $dh, $proc)) {
        PID: for my $pid (grep { /^\d+\z/ } readdir $dh) {
            last if --$budget < 0;
            opendir(my $fd, "$proc/$pid/fd") or next;
            for my $n (readdir $fd) {
                next if $n eq '.' || $n eq '..';
                my $t = readlink("$proc/$pid/fd/$n") // next;
                next unless $t eq $want;
                $p{pid} = $pid + 0;
                if (open my $cf, '<', "$proc/$pid/comm") {
                    chomp(my $c = <$cf> // ''); close $cf;
                    $p{comm} = $c if length $c;
                }
                # comm is cut to 15 characters (TASK_COMM_LEN), so also
                # keep the program's own name: the exe link and argv[0].
                if (defined(my $exe = readlink("$proc/$pid/exe"))) {
                    $exe =~ s/ \(deleted\)\z//;
                    (my $b = $exe) =~ s{.*/}{};
                    $p{exe} = $b if length $b;
                }
                if (open my $af, '<', "$proc/$pid/cmdline") {
                    local $/;
                    my $cmd = <$af> // ''; close $af;
                    my ($argv0) = split /\0/, $cmd;
                    $argv0 //= '';
                    $argv0 =~ s{.*/}{};
                    $p{argv0} = $argv0 if length $argv0;
                }
                last PID;
            }
        }
        closedir $dh;
    }
    return \%p;
}

# Programs that relay a connection for someone else. Matched against the
# exe basename, argv[0] and comm; comm is truncated by the kernel to 15
# characters, so a 15-character comm also matches a longer name it is the
# start of ('systemd-socket-' is systemd-socket-proxyd).
our @FORWARDERS = qw(sshd sshd-session sshd-auth ssh autossh socat stunnel ncat nc
    netcat nc.openbsd nc.traditional haproxy nginx rinetd redir xinetd inetd
    systemd-socket-proxyd tailscaled cloudflared ngrok frpc frps chisel openvpn
    VBoxHeadless VirtualBoxVM VBoxNetNAT slirp4netns pasta rootlessport
    docker-proxy conmon);
our $FORWARDER_RE = do {
    my $alt = join '|', map { $_ eq 'stunnel' ? 'stunnel\d*' : quotemeta } @FORWARDERS;
    qr/\A(?:$alt)\z/;
};
our $COMM_LEN = 15;

sub _is_forwarder_name {
    my ($n, $truncated) = @_;
    return 0 unless defined $n && length $n;
    return 1 if $n =~ $FORWARDER_RE;
    return 0 unless $truncated && length($n) == $COMM_LEN;
    return (grep { length($_) > $COMM_LEN && substr($_, 0, $COMM_LEN) eq $n } @FORWARDERS) ? 1 : 0;
}

# The name to show for a loopback peer process: comm (a script's own name,
# where exe would say 'perl'), or the full exe/argv[0] name when comm is that
# name cut at 15 characters.
sub process_name {
    my ($p) = @_;
    return undef unless $p;
    my $c = $p->{comm};
    if (defined $c && length($c) == $COMM_LEN) {
        for my $full (grep { defined && length > $COMM_LEN } @{$p}{qw(exe argv0)}) {
            return $full if substr($full, 0, $COMM_LEN) eq $c;
        }
    }
    return $c // $p->{argv0} // $p->{exe};
}

# 'forward' | 'local' | 'unknown'
sub classify_loopback_process {
    my ($p) = @_;
    return 'unknown' unless $p && grep { defined && length } @{$p}{qw(comm exe argv0)};
    return 'forward' if _is_forwarder_name($p->{exe}) || _is_forwarder_name($p->{argv0})
                     || _is_forwarder_name($p->{comm}, 1);
    return 'local';
}

# ---- permissions ---------------------------------------------------------------
# $f is gathered by Manager::_whoami_facts. Every `ok_*` / `*_refusal` value
# comes from the same predicate the handler calls; this function only adds
# the words. Every verb _handle_line dispatches and every OBSERVE kind
# _handle_observe dispatches must be in some entry's `covers` (t/whoami.t
# checks this against Manager.pm). `covers` grammar, read by parse_covers:
#   'OBSERVE kind=a,b,c; VERB VERB(qualifier) ...'  -- ';'-separated parts;
#   lower-case words and (...) qualifiers are notes, not verbs.

# Writes no handler checks: any connection, before HELLO, without a key or
# a name. Kept here so the report names them.
our @OPEN_KINDS = qw(ap_self isp_link isp_link_delete lost_device_delete forward
                     ap_exclude regen_dnsmasq regen_hosts);
# Writes that only check for an identity, which a remote caller supplies
# with an unverified as=NAME.
our @IDENTITY_KINDS = qw(dhcp_reservation dhcp_reservation_delete dhcp_reservation_move
                         dhcp_range dhcp_range_delete sms_contact sms_service sms_contact_delete);
our @CHAT_VERBS = qw(CHAT_OPEN CHAT_SET CHAT_CLOSE CHAT_DELETE CHAT_JOIN CHAT_LEAVE
                     CHAT_ALLOW CHAT_DENY CHAT_APPROVE CHAT_REJECT CHAT_PROMOTE
                     CHAT_DEMOTE CHAT_MEMBER_DELETE CHAT_PUT CHAT_GET CHAT_LS CHAT_RM
                     CHAT_KEYS);

# covers string -> { kinds => [...], verbs => [...] }
sub parse_covers {
    my ($c) = @_;
    my (@kinds, @verbs);
    for my $part (split /;/, $c // '') {
        (my $s = $part) =~ s/\([^)]*\)//g;
        if ($s =~ s/\bOBSERVE\s+kind=(\S+)//) {
            push @kinds, split /[,|]/, $1;
            push @verbs, 'OBSERVE';
        }
        push @verbs, $s =~ /\b([A-Z][A-Z0-9_]*[A-Z0-9])\b/g;
    }
    return { kinds => [ _uniq @kinds ], verbs => [ _uniq @verbs ] };
}

sub permissions {
    my ($f) = @_;
    my $lb   = $f->{loopback} ? 1 : 0;
    my $key  = $f->{verified} ? "key $f->{key_id}" : undef;
    my $lbwhy = 'loopback peer (127.0.0.1/::1 = full trust)';
    $lbwhy .= ', reached through a forward: the real caller is elsewhere'
        if $lb && ($f->{loopback_origin} // '') eq 'forward';
    my @p;
    my $add = sub {
        my ($name, $ok, $why, $covers) = @_;
        push @p, { name => $name, allowed => ($ok ? 1 : 0), why => $why, covers => $covers };
    };

    $add->('session', 1,
        'HELLO, AUTH, STATUS, WHOAMI and SUBSCRIBE of the open tables are open to every connection',
        'HELLO AUTH AUTH_RESPONSE STATUS WHOAMI SUBSCRIBE(open tables) UNSUB UNFORWARD(own slots) BYE');

    $add->('observe', 1,
        'OBSERVE of plain sightings (arp, host, lease, ping, port, link, association, ssh_host_key, event) is open to every connection',
        'OBSERVE kind=arp,host,lease,ping,port,link,association,ssh_host_key,event');

    $add->('open_writes', 1,
        'these writes check nothing, so every connection may send them: OBSERVE '
        . join(', ', @OPEN_KINDS) . '; GONE, TRIGGER, HEARTBEAT, FORWARD_TO (relays one verb to a mesh peer, which then sees this daemon as the caller),'
        . ' BITCHAT_PACKET_RELAY from a remote origin',
        'OBSERVE kind=' . join(',', @OPEN_KINDS)
        . '; GONE TRIGGER HEARTBEAT FORWARD_TO BITCHAT_PACKET_RELAY(remote origin)');

    $add->('update', $f->{ok_update},
        $lb ? $lbwhy
            : $f->{ok_update} ? "$key is on /etc/net-mgr/allowed_updaters"
            : $f->{verified} ? "$key is not on /etc/net-mgr/allowed_updaters"
            : 'needs loopback, or AUTH with a key on /etc/net-mgr/allowed_updaters',
        'OBSERVE kind=self_update,deploy,deploy_dnsmasq,push_aps,purge_stale,address_forget,'
        . 'write_config,mesh_tunnel,dnsmasq_switch,dhcp_cycle,reset_ble');

    my $rwhy;
    my $iwhat = 'DHCP reservations and ranges, SMS alarm contacts and services';
    if ($f->{ok_reserve}) {
        $rwhy = $lb ? $lbwhy
              : $f->{verified} ? "any verified key may ($key)"
              : "any identity passes, including an unverified as=NAME ($iwhat)";
    } elsif ($f->{reserve_unverified_ok}) {
        $rwhy = "only an identity is checked: add as=NAME (unverified, not tied to a key) and it is accepted ($iwhat)";
    } else {
        $rwhy = "needs loopback or a verified key ($iwhat)";
    }
    $add->('identity_only', ($f->{ok_reserve} || $f->{reserve_unverified_ok}), $rwhy,
        'OBSERVE kind=' . join(',', @IDENTITY_KINDS));

    $add->('full', $f->{ok_full},
        $lb ? $lbwhy
            : $f->{ok_full} ? "$key has full scope (allowed_signers / authorized_keys)"
            : $f->{verified} ? "$key has scope '$f->{scope}', not full"
            : 'needs loopback, or AUTH with a key on allowed_signers / the daemon\'s authorized_keys',
        'OBSERVE kind=isp_secret,peer_cap_set,peer_cap_clear; SUBSCRIBE(isp_secrets, chat_authorized_keys)');

    $add->('forward', $f->{ok_forward},
        $lb ? $lbwhy
            : $f->{ok_full} ? 'full-scope AUTH'
            : $f->{fwd_allow_match} ? 'your address is inside [forward] allow_peers'
            : 'needs loopback, full-scope AUTH, or an address inside [forward] allow_peers',
        'FORWARD NAT_MASQUERADE SET_GATEWAY');

    my $dr = $f->{debug_refusal};
    $add->('debug', !defined $dr,
        !defined $dr
            ? ($f->{debug_allowlist}
                ? ($lb ? $lbwhy : "$key is on /etc/net-mgr/allowed_debug")
                : 'POLL is open: /etc/net-mgr/allowed_debug does not exist')
            : $dr eq 'disabled' ? '[debug] enabled=off refuses everyone'
            : $f->{verified} ? "$key is not on /etc/net-mgr/allowed_debug"
            : 'needs loopback, or AUTH with a key on /etc/net-mgr/allowed_debug',
        'POLL; OBSERVE kind=selfcheck');

    $add->('internet', $f->{ok_internet},
        $lb ? $lbwhy
            : $f->{ok_internet} ? "$key is on /etc/net-mgr/allowed_internet"
            : 'needs loopback, or AUTH with a key on /etc/net-mgr/allowed_internet',
        'OBSERVE kind=he_net,he_update,he_diag,relay');

    my $rr = $f->{repair_refusal};
    my $repair_ok = !defined $rr && !$f->{repair_prohibit_all};
    my $rep_why = defined $rr ? $rr
                : $f->{repair_prohibit_all} ? 'all actions prohibited by [repair] prohibit_all'
                : $lb ? $lbwhy
                : 'REPAIR admits remote callers unless [repair] prohibit_remote/prohibit_unauth is set'
                  . ($f->{may_repair} ? '' : ' (may_repair is computed at AUTH but not checked)');
    $rep_why .= '; prohibited here: ' . join(',', @{ $f->{repair_prohibited} })
        if $repair_ok && $f->{repair_prohibited} && @{ $f->{repair_prohibited} };
    $add->('repair', $repair_ok, $rep_why,
        'REPAIR(wifi_cycle, ethernet_cycle, dhcp_cycle, conn_up, conn_down, add_public_dns)');

    my $tr = $f->{diag_refusal};
    $add->('traceroute', !defined $tr,
        defined $tr ? $tr : 'TRACEROUTE is open unless [diag] prohibit_* is set',
        'TRACEROUTE');

    $add->('publish_self', $f->{ok_publish},
        $lb ? $lbwhy
            : $f->{verified} ? "any verified key may ($key); it is not checked against the host it publishes"
            : length($f->{mesh_member} // '')
                ? "your address is a known mesh member ('$f->{mesh_member}' in the peers table): no key needed"
            : 'needs loopback, a verified key, or an address recorded as a mesh member',
        'OBSERVE kind=publish_self');

    $add->('control', $lb,
        $lb ? $lbwhy : 'loopback only',
        'CLUSTER_ROLE BITCHAT_PEER_UPSERT BITCHAT_LOC BITCHAT_PACKET_RELAY(local origin)');

    my $cwhy = !defined $f->{chat_kind} ? 'not authenticated: chat needs a key, loopback, or an unverified as=NAME (request-only)'
             : $f->{chat_kind} eq 'agent' ? "as $f->{chat_who} (verified key)"
             : $f->{chat_kind} eq 'human' ? "as $f->{chat_who} (loopback: self-declared name trusted)"
             : "as $f->{chat_who} (unverified)";
    $add->('chat', defined $f->{chat_kind}, $cwhy, join(' ', @CHAT_VERBS) . '; OBSERVE kind=chat_msg');

    return \@p;
}

# ---- records ---------------------------------------------------------------------
# A query is (table, cols, any => {col => [values]}, nocase => [cols],
# ages => [cols], order, limit): rows where ANY of the listed columns is IN
# its value list. Columns in `nocase` (names) compare case-insensitively.
# The daemon runs it as SQL (select_sql), where the tables' default
# utf8mb4 collation already ignores case; the client fallback runs it as a
# SUBSCRIBE snapshot WHERE (where_clause, LIKE for nocase columns) and then
# filter_rows. Both feed collect_records.

sub _ident_ok { defined $_[0] && $_[0] =~ /\A[A-Za-z_][A-Za-z0-9_]*\z/ }

sub select_sql {
    my (%q) = @_;
    die "select_sql: bad table\n" unless _ident_ok($q{table});
    my @cols = @{ $q{cols} || [] };
    die "select_sql: bad column\n" if grep { !_ident_ok($_) } @cols;
    my @sel = @cols ? @cols : ('*');
    for my $c (@{ $q{ages} || [] }) {
        die "select_sql: bad age column\n" unless _ident_ok($c);
        push @sel, "TIMESTAMPDIFF(SECOND, $c, NOW()) AS ${c}_age_s";
    }
    my (@or, @bind);
    for my $col (sort keys %{ $q{any} || {} }) {
        die "select_sql: bad where column\n" unless _ident_ok($col);
        my @v = @{ $q{any}{$col} };
        next unless @v;
        push @or, "$col IN (" . join(',', ('?') x @v) . ")";
        push @bind, @v;
    }
    die "select_sql: empty where\n" unless @or;
    my $sql = "SELECT " . join(', ', @sel) . " FROM $q{table} WHERE " . join(' OR ', @or);
    if (defined $q{order}) {
        die "select_sql: bad order\n" unless $q{order} =~ /\A[A-Za-z_][A-Za-z0-9_]*(?: (?:ASC|DESC))?\z/;
        $sql .= " ORDER BY $q{order}";
    }
    my $lim = $q{limit} // $ROW_LIMIT;
    $lim = $ROW_LIMIT unless $lim =~ /\A\d+\z/;
    $sql .= " LIMIT $lim";
    return ($sql, @bind);
}

# Same query as a NetMgr::Where clause (client-side fallback over SUBSCRIBE).
# NetMgr::Where's IN compares with `eq`; only its LIKE ignores case, so a
# nocase column becomes `col LIKE 'v'`. LIKE has no escape character, so an
# '_' or '%' in a value over-matches: filter_rows trims that afterwards.
sub where_clause {
    my (%q) = @_;
    my %nc = map { $_ => 1 } @{ $q{nocase} || [] };
    my @or;
    my $lit = sub { (my $x = $_[0]) =~ s/'/''/g; "'$x'" };
    for my $col (sort keys %{ $q{any} || {} }) {
        next unless _ident_ok($col);
        my @v = @{ $q{any}{$col} };
        next unless @v;
        if ($nc{$col}) {
            push @or, map { "$col LIKE " . $lit->($_) } @v;
            next;
        }
        my @l = map { /\A\d+\z/ ? $_ : $lit->($_) } @v;
        push @or, "$col IN (" . join(', ', @l) . ")";
    }
    return join(' OR ', @or);
}

# Re-apply a query's match exactly to rows a snapshot returned: ANY column
# IN its list, nocase columns compared case-insensitively.
sub filter_rows {
    my ($q, $rows) = @_;
    my %nc = map { $_ => 1 } @{ $q->{nocase} || [] };
    my %want;
    for my $col (keys %{ $q->{any} || {} }) {
        $want{$col} = { map { (($nc{$col} ? lc $_ : $_) => 1) } @{ $q->{any}{$col} } };
    }
    return [ grep {
        my $r = $_;
        grep { my $v = $r->{$_}; defined $v && $want{$_}{ $nc{$_} ? lc $v : $v } } keys %want
    } @{ $rows || [] } ];
}

# A collect_records select callback for a daemon without WHOAMI:
#   $snap->($table, $where) → arrayref of row hashrefs (a SUBSCRIBE snapshot).
# Applies the query's match (filter_rows), order, limit and columns
# client-side, as select_sql does in the daemon.
sub snapshot_select {
    my ($snap) = @_;
    return sub {
        my (%q) = @_;
        my $where = where_clause(%q);
        return [] unless length $where;
        my $rows = filter_rows(\%q, $snap->($q{table}, $where));
        if (defined $q{order} && $q{order} =~ /\A(\w+)(?: (ASC|DESC))?\z/) {
            my ($c, $dir) = ($1, $2 // 'ASC');
            @$rows = sort { (($a->{$c} // '') cmp ($b->{$c} // '')) * ($dir eq 'DESC' ? -1 : 1) } @$rows;
        }
        my $lim = $q{limit} // $ROW_LIMIT;
        splice @$rows, $lim if @$rows > $lim;
        if ($q{cols}) {
            my %keep = map { $_ => 1 } @{ $q{cols} };
            $rows = [ map { my $r = $_; +{ map { ($_ => $r->{$_}) } grep { $keep{$_} } keys %$r } } @$rows ];
        }
        return $rows;
    };
}

sub _rows {
    my ($select, $errs, %q) = @_;
    my $any = $q{any} || {};
    return [] unless grep { @{ $any->{$_} || [] } } keys %$any;
    my $rows = eval { $select->(%q) };
    if ($@) {
        my $e = $@; chomp $e; $e =~ s/ at \S+ line \d+.*//s;
        push @$errs, "$q{table}: $e";
        return [];
    }
    return $rows || [];
}

# Collect what the DB holds for the caller.
#   $select->(%query) → arrayref of row hashrefs
#   peer_ips => [...]  the address the daemon sees the connection from
#   self_ips  => [...] for a local caller: the daemon host's own addresses
#   self_macs => [...] ... and its own MACs (treated as the caller's MACs)
#   hints     => normalize_hints() result
# An address row ties its MAC (and that MAC's machine) to the caller only
# when the address is the observed peer address or the row's MAC is one the
# caller named. Hinted and self addresses are often not unique — docker0
# 172.17.0.1, virbr0 192.168.122.1, lxcbr0 10.0.3.1, VirtualBox NAT
# 10.0.2.15 are the same on many hosts — so another MAC at such an address
# is listed (other_mac => 1) but never followed.
sub collect_records {
    my ($select, %a) = @_;
    my $h = $a{hints} || { macs => [], ips => [] };
    my @errs;
    my $usable = sub { _uniq grep { defined && length && !is_loopback_ip($_) } @_ };
    my @peer_ips = $usable->(@{ $a{peer_ips} || [] });
    my @self_ips = $usable->(@{ $a{self_ips} || [] });
    my @ips  = _uniq @peer_ips, @{ $h->{ips} || [] }, @self_ips;
    my @hmac = @{ $h->{macs} || [] };
    my @self_macs = _uniq grep { defined } map { norm_mac($_) } @{ $a{self_macs} || [] };
    my %rec = (peer_ips => \@peer_ips, hints => $h);
    $rec{self_ips}  = \@self_ips  if @self_ips;
    $rec{self_macs} = \@self_macs if @self_macs;
    # The hinted MACs plus, for a local caller, this host's own.
    my @mymac = _uniq @hmac, @self_macs;

    my @acols = qw(mac family addr source last_seen last_observed);
    my $ip_rows = _rows($select, \@errs, table => 'addresses', cols => \@acols,
        any => { addr => \@ips }, ages => ['last_observed'], order => 'last_observed DESC');
    my $mac_rows = _rows($select, \@errs, table => 'addresses', cols => \@acols,
        any => { mac => \@mymac }, ages => ['last_observed'], order => 'last_observed DESC');
    $rec{ip_addresses} = $ip_rows;

    my %is_hmac = map { $_ => 1 } @mymac;
    my %is_peer = map { $_ => 1 } @peer_ips;
    my @tie_rows;
    for my $r (@$ip_rows) {
        if ($is_peer{ $r->{addr} // '' } || $is_hmac{ lc($r->{mac} // '') }) { push @tie_rows, $r }
        else { $r->{other_mac} = 1 }
    }
    my @macset = _uniq @mymac, map { lc($_->{mac} // '') } @tie_rows;
    @macset = grep { length } @macset;
    my @icols = qw(mac machine_id vendor kind last_seen last_observed online);
    my $ifaces = _rows($select, \@errs, table => 'interfaces', cols => \@icols,
        any => { mac => \@macset }, ages => ['last_observed']);
    my %iface = map { (lc $_->{mac} => $_) } @$ifaces;

    # The caller's hostname claim.
    my @names = _uniq grep { defined } ($h->{hostname}, $h->{fqdn});
    my @name_hits;
    if (@names) {
        for my $r (@{ _rows($select, \@errs, table => 'hostnames',
                     cols => [qw(machine_id name source last_seen)], any => { name => \@names },
                     nocase => ['name']) }) {
            push @name_hits, { machine_id => $r->{machine_id}, via => "hostname $r->{name} ($r->{source})" };
        }
        for my $r (@{ _rows($select, \@errs, table => 'machines',
                     cols => [qw(id primary_name)], any => { primary_name => \@names },
                     nocase => ['primary_name']) }) {
            push @name_hits, { machine_id => $r->{id}, via => "primary_name $r->{primary_name}" };
        }
        for my $r (@{ _rows($select, \@errs, table => 'aliases',
                     cols => [qw(name machine_id source)], any => { name => \@names },
                     nocase => ['name']) }) {
            push @name_hits, { machine_id => $r->{machine_id}, via => "alias $r->{name}" };
        }
        for my $r (@{ _rows($select, \@errs, table => 'friendly_names',
                     cols => [qw(machine_id name)], any => { name => \@names },
                     nocase => ['name']) }) {
            push @name_hits, { machine_id => $r->{machine_id}, via => "friendly name $r->{name}" };
        }
    }
    $rec{hostname_matches} = \@name_hits;

    # Leases and reservations at the caller's addresses or MACs.
    $rec{leases} = _rows($select, \@errs, table => 'dhcp_leases',
        cols => [qw(mac ip hostname expires last_seen)],
        any => { ip => \@ips, mac => \@macset }, order => 'last_seen DESC');
    $rec{reservations} = _rows($select, \@errs, table => 'dhcp_reservations',
        cols => [qw(ip mac name subnet_cidr grp updated_by updated_at)],
        any => { ip => \@ips, mac => \@macset });

    # Which machines, and why each one is "yours".
    my (%why, @order);
    my $link = sub {
        my ($id, $reason) = @_;
        return unless defined $id && length $id;
        push @order, $id unless $why{$id};
        push @{ $why{$id} }, $reason unless grep { $_ eq $reason } @{ $why{$id} || [] };
    };
    my %ip_of_mac;
    push @{ $ip_of_mac{ lc $_->{mac} } }, $_->{addr} for @tie_rows;
    for my $mac (@macset) {
        my $i = $iface{$mac} or next;
        next unless defined $i->{machine_id};
        $link->($i->{machine_id}, "your MAC $mac") if $is_hmac{$mac};
        $link->($i->{machine_id}, "address $_ (MAC $mac)") for _uniq @{ $ip_of_mac{$mac} || [] };
    }
    $link->($_->{machine_id}, $_->{via}) for @name_hits;
    splice @order, $MAX_MACHINES if @order > $MAX_MACHINES;

    my @machines;
    if (@order) {
        my $m = _rows($select, \@errs, table => 'machines',
            cols => [qw(id primary_name online first_seen last_seen)], any => { id => \@order });
        my %m = map { ($_->{id} => $_) } @$m;
        my $hn = _rows($select, \@errs, table => 'hostnames',
            cols => [qw(machine_id name source last_seen)], any => { machine_id => \@order }, limit => 200);
        my $fr = _rows($select, \@errs, table => 'friendly_names',
            cols => [qw(machine_id name)], any => { machine_id => \@order });
        my $al = _rows($select, \@errs, table => 'aliases',
            cols => [qw(name machine_id source)], any => { machine_id => \@order });
        my $mi = _rows($select, \@errs, table => 'interfaces', cols => \@icols,
            any => { machine_id => \@order }, ages => ['last_observed'], limit => 100);
        my @mmacs = _uniq map { lc $_->{mac} } @$mi;
        my $ma = _rows($select, \@errs, table => 'addresses', cols => \@acols,
            any => { mac => \@mmacs }, ages => ['last_observed'], order => 'last_observed DESC', limit => 200);
        my %addr_of;
        push @{ $addr_of{ lc $_->{mac} } }, $_ for @$ma, @$mac_rows;
        my %mine = map { $_ => 1 } @macset;
        my %ip_mine = map { $_ => 1 } @ips;
        for my $id (@order) {
            my $row = $m{$id} || { id => $id, primary_name => undef, missing => 1 };
            my %seen;
            my @if = map {
                my $mac = lc $_->{mac};
                my @ad = grep { !$seen{"$mac|$_->{addr}"}++ } @{ $addr_of{$mac} || [] };
                +{ %$_, mac => $mac, yours => ($mine{$mac} ? 1 : 0),
                   addresses => [ map { +{ %$_, yours => ($ip_mine{$_->{addr}} ? 1 : 0) } } @ad ] }
            } grep { ($_->{machine_id} // '') eq $id } @$mi;
            push @machines, {
                %$row,
                linked_by     => $why{$id},
                hostnames     => [ map { +{ name => $_->{name}, source => $_->{source}, last_seen => $_->{last_seen} } }
                                   grep { ($_->{machine_id} // '') eq $id } @$hn ],
                friendly_name => scalar((map { $_->{name} } grep { ($_->{machine_id} // '') eq $id } @$fr)[0]),
                aliases       => [ map { +{ name => $_->{name}, source => $_->{source} } }
                                   grep { ($_->{machine_id} // '') eq $id } @$al ],
                interfaces    => \@if,
            };
        }
    }
    $rec{machines} = \@machines;

    # Per-hint status, so "not known here" is explicit.
    $rec{hint_macs} = [ map {
        my $i = $iface{$_};
        +{ mac => $_, known => ($i ? 1 : 0),
           ($i ? (machine_id => $i->{machine_id}, kind => $i->{kind},
                  last_observed => $i->{last_observed},
                  last_observed_age_s => $i->{last_observed_age_s}) : ()) }
    } @hmac ];
    $rec{orphan_interfaces} = [ map { $iface{$_}{mac} } grep { $iface{$_} && !defined $iface{$_}{machine_id} } @macset ];
    $rec{errors} = \@errs if @errs;
    return \%rec;
}

# Human-readable problems with what the DB holds for the caller.
#   ctx: hints, peer_addr, is_loopback, daemon_member
sub mismatches {
    my ($rec, %c) = @_;
    my @out;
    my $h = $c{hints} || $rec->{hints} || {};
    my $say = sub { push @out, { code => $_[0], text => $_[1] } };
    my $mname = sub {
        my ($m) = @_;
        my $n = $m->{primary_name} // $m->{friendly_name} // '(no name)';
        return "m$m->{id} $n";
    };
    my %by_id = map { ($_->{id} => $_) } @{ $rec->{machines} || [] };

    # MACs → machines
    my %mac_machine;
    for my $hm (@{ $rec->{hint_macs} || [] }) {
        if (!$hm->{known}) {
            $say->('unknown_mac', "your MAC $hm->{mac} is not known here");
        } elsif (!defined $hm->{machine_id}) {
            $say->('orphan_mac', "your MAC $hm->{mac} has no machine record (interfaces.machine_id is NULL)");
        } else {
            $mac_machine{ $hm->{mac} } = $hm->{machine_id};
        }
    }
    my @ids = _uniq values %mac_machine;
    if (@ids > 1) {
        my @parts = map {
            my $mac = $_; my $m = $by_id{ $mac_machine{$mac} };
            "$mac is " . ($m ? $mname->($m) : "m$mac_machine{$mac}")
        } sort { $mac_machine{$a} <=> $mac_machine{$b} || $a cmp $b } keys %mac_machine;
        $say->('multi_machine', scalar(@ids) . " machine records for your MACs: " . join('; ', @parts));
    }

    # The name the caller claims vs the machines tied to its addresses/MACs.
    if (defined(my $n = $h->{hostname})) {
        my $carries = sub {
            my ($m) = @_;
            for my $x (($m->{primary_name} // ''), ($m->{friendly_name} // ''),
                       (map { $_->{name} } @{ $m->{hostnames} || [] }),
                       (map { $_->{name} } @{ $m->{aliases} || [] })) {
                (my $s = lc $x) =~ s/\..*//;
                return 1 if $s eq $n;
            }
            return 0;
        };
        my @tied = grep { grep { !/^(?:hostname|primary_name|alias|friendly name) / } @{ $_->{linked_by} || [] } }
                   @{ $rec->{machines} || [] };
        # Every machine tied to your address/MACs that does not carry the name.
        my @named = grep { !$carries->($_) } @tied;
        if (@named) {
            my $what = join('; ', map {
                my $m = $_;
                my ($r) = grep { /^address / } @{ $m->{linked_by} };
                $r //= $m->{linked_by}[0];
                $r =~ s/ \(MAC [^)]*\)//;
                "$r is " . $mname->($m)
            } @named);
            my $none = (grep { $carries->($_) } @tied) ? '' : '; no record tied to you carries that name';
            $say->('name_mismatch', "you say $n, but here $what$none");
        }
        my %tied = map { ($_->{id} => 1) } @tied;
        my @elsewhere = grep { !$tied{$_->{id}} } @{ $rec->{machines} || [] };
        if (@elsewhere && @tied) {
            $say->('name_elsewhere', "the name $n belongs to "
                . join(', ', map { $mname->($_) } @elsewhere)
                . ", which holds none of your addresses or MACs");
        }
        if (!@{ $rec->{hostname_matches} || [] }) {
            $say->('name_unknown', "no machine here is called $n");
        }
    }

    # Where the daemon sees the caller from.
    my $pa = $c{peer_addr};
    my @hips = @{ $h->{ips} || [] };
    if (defined $pa && length $pa && !$c{is_loopback} && @hips && !grep { $_ eq $pa } @hips) {
        $say->('peer_not_yours', "I see you as $pa, which is not one of the addresses you listed: NAT, a proxy or a forward is in between");
    }
    if (defined $pa && length $pa && !$c{is_loopback} && @{ $h->{macs} || [] }) {
        my %hm = map { $_ => 1 } @{ $h->{macs} };
        my @other = _uniq map { lc $_->{mac} } grep { $_->{addr} eq $pa && !$hm{ lc $_->{mac} } }
                    @{ $rec->{ip_addresses} || [] };
        $say->('peer_ip_other_mac', "my records put $pa on " . join(', ', @other)
            . ", which is none of your MACs (a stale record, or a NAT/proxy address)") if @other;
    }
    if (@{ $rec->{orphan_interfaces} || [] }) {
        my %said = map { ($_->{text} =~ /MAC (\S+) has no machine/ ? ($1 => 1) : ()) } @out;
        my @o = grep { !$said{$_} } @{ $rec->{orphan_interfaces} };
        $say->('orphan_iface', "interface(s) at your address with no machine record: " . join(', ', @o)) if @o;
    }
    if (!@{ $rec->{machines} || [] } && !@{ $rec->{ip_addresses} || [] }) {
        $say->('no_records', "no machine, interface or address record matches you");
    }
    return \@out;
}

# ---- local inventory (client side) ---------------------------------------------
# Self-contained parsers for this host's NICs; each returns
# [ { iface, mac, ips => [addr,...] }, ... ] (loopback and MAC-less links kept
# only when they carry an address, so tunnels show up too).

sub parse_ip_link {
    my ($text) = @_;
    my %mac;
    for my $line (split /\n/, $text // '') {
        next unless $line =~ /^\d+:\s+([^:@\s]+)[^:]*:.*?link\/(\S+)\s+([0-9a-f:]{17})/i;
        my ($if, $kind, $m) = ($1, $2, lc $3);
        next if $kind eq 'loopback';
        $mac{$if} = $m;
    }
    return \%mac;
}

sub parse_ip_addr {
    my ($text, $macs) = @_;
    my (%ips, @order);
    for my $line (split /\n/, $text // '') {
        next unless $line =~ /^\d+:\s+(\S+)\s+inet6?\s+(\S+)/;
        my ($if, $a) = ($1, $2);
        $if =~ s/@.*//;
        $a =~ s{/\d+\z}{};
        push @order, $if unless $ips{$if};
        push @{ $ips{$if} }, $a;
    }
    my %all = map { $_ => 1 } @order, keys %{ $macs || {} };
    my @out;
    for my $if (@order, sort grep { !$ips{$_} } keys %all) {
        push @out, { iface => $if, mac => ($macs || {})->{$if}, ips => $ips{$if} || [] };
    }
    return \@out;
}

sub parse_ifconfig {
    my ($text) = @_;
    my (@out, $cur);
    for my $line (split /\n/, $text // '') {
        if ($line =~ /^([A-Za-z0-9_.:-]+?):?\s+(?:flags=|Link encap)/) {
            $cur = { iface => $1, mac => undef, ips => [] };
            push @out, $cur;
        }
        next unless $cur;
        $cur->{mac} = lc $1 if $line =~ /\b(?:ether|HWaddr|lladdr)\s+([0-9a-fA-F:]{17})/;
        push @{ $cur->{ips} }, $1 if $line =~ /\binet (?:addr:)?(\d+\.\d+\.\d+\.\d+)/;
        if ($line =~ /\binet6 (?:addr:\s*)?([0-9a-fA-F:]+)/) { push @{ $cur->{ips} }, $1 }
    }
    return \@out;
}

# Windows `ipconfig /all` (Cygwin / MSYS / WSL interop). CRLF-safe.
sub parse_ipconfig {
    my ($text) = @_;
    my (@out, $cur);
    for my $line (split /\r?\n/, $text // '') {
        if ($line =~ /^\S.*adapter (.+?):\s*$/) {
            $cur = { iface => $1, mac => undef, ips => [] };
            push @out, $cur;
            next;
        }
        next unless $cur;
        if ($line =~ /Physical Address[ .]*:\s*([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})/) {
            ($cur->{mac} = lc $1) =~ tr/-/:/;
        }
        if ($line =~ /IPv4 Address[ .]*:\s*(\d+\.\d+\.\d+\.\d+)/) { push @{ $cur->{ips} }, $1 }
        if ($line =~ /IPv6 Address[ .]*:\s*([0-9A-Fa-f:]+)/)        { push @{ $cur->{ips} }, $1 }
    }
    return \@out;
}

# Virtual bridges and their ports (Docker, libvirt, LXC/LXD, VirtualBox and
# VMware host-only, container veths): their addresses (172.17.0.1,
# 192.168.122.1, 10.0.3.1, 192.168.56.1) and some of their MACs (lxcbr0's
# fixed 00:16:3e:00:00:00) are the same on many hosts, so they identify
# nothing. Same idea as HostDebug's bridge-port pattern.
our $VIRTUAL_IFACE_RE = qr/\A(?:docker\d*|br-[0-9a-f]{6,}|virbr\d+(?:-nic)?|lxcbr\d+|lxdbr\d+|vboxnet\d+|vmnet\d+|veth|vnet\d+|cni\d*|flannel|podman\d*|cali
                          |VirtualBox\ Host-Only|VMware\ Network\ Adapter|vEthernet\ )/x;   # last three: Windows ipconfig names

# Hints the client sends: the MACs and addresses of this host's real NICs
# (not loopback, link-local or virtual bridges).
sub hints_from_local {
    my ($local) = @_;
    my (@macs, @ips);
    for my $n (@{ $local->{nics} || [] }) {
        next if ($n->{iface} // '') =~ /^(?:lo|lo0|Loopback.*)\z/;
        next if ($n->{iface} // '') =~ $VIRTUAL_IFACE_RE;
        my $m = norm_mac($n->{mac});
        push @macs, $m if $m;
        for my $a (@{ $n->{ips} || [] }) {
            next if is_loopback_ip($a) || $a =~ /^fe80:/i || $a =~ /^169\.254\./;
            push @ips, $a;
        }
    }
    return normalize_hints(hostname => $local->{hostname},
                           macs => join(',', @macs), ips => join(',', @ips));
}

# ---- rendering (client side) -------------------------------------------------------
# A view is what net-whoami learned from one daemon:
#   endpoint, error, supported (WHOAMI answered), reconstructed (fallback),
#   sock_local / sock_peer (this socket's two ends as the client sees them),
#   status (STATUS kv), status_error, kv (WHOAMI flat kv), perms, records,
#   mismatches, hints_sent (0 for mesh members: they get none),
#   auth_attempt => { ok, error, key_id, fingerprint, scope },
#   auth_skipped (why --auth was not offered here), local => {...}

sub _age {
    my ($s) = @_;
    return undef unless defined $s && $s =~ /\A-?\d+\z/;
    return 'in the future' if $s < 0;
    return "${s}s ago" if $s < 120;
    return int($s / 60) . "m ago" if $s < 7200;
    return int($s / 3600) . "h ago" if $s < 172800;
    return int($s / 86400) . "d ago";
}

sub when {
    my ($row, $col) = @_;
    my $a = _age($row->{"${col}_age_s"});
    return $a if defined $a;
    return $row->{$col} // 'never';
}

# "your MAC m; addresses a, b; name x" from a machine's linked_by list.
sub linked_summary {
    my ($why) = @_;
    my (@macs, @addrs, @names);
    for my $w (@{ $why || [] }) {
        if    ($w =~ /\Ayour MAC (\S+)/)        { push @macs, $1 }
        elsif ($w =~ /\Aaddress (\S+)/)         { push @addrs, $1 }
        else                                    { push @names, $w }
    }
    my @p;
    push @p, (@macs > 1 ? 'your MACs ' : 'your MAC ') . join(', ', _uniq @macs) if @macs;
    push @p, (@addrs > 1 ? 'addresses ' : 'address ') . join(', ', _uniq @addrs) if @addrs;
    push @p, 'name: ' . join(', ', _uniq @names) if @names;
    return join('; ', @p);
}

# Canonical form of an IP literal (brackets, zone and case dropped,
# v4-mapped v6 as plain v4), or undef for anything that is not one.
sub canon_ip {
    my ($s) = @_;
    return undef unless defined $s && length $s;
    $s =~ s/\A\[(.*)\]\z/$1/;
    $s =~ s/%.*\z//;
    $s =~ s/\A::ffff:(\d+\.\d+\.\d+\.\d+)\z/$1/i;
    return $s if is_ipv4($s);
    return undef unless is_ipv6($s);
    require Socket;
    my $p = Socket::inet_pton(Socket::AF_INET6(), $s) or return undef;
    my $c = lc Socket::inet_ntop(Socket::AF_INET6(), $p);
    $c =~ s/\A::ffff:(\d+\.\d+\.\d+\.\d+)\z/$1/;
    return $c;
}

# Host part of the daemon's `via` ("%s:%d", so a v6 host is unbracketed).
sub _via_host {
    my ($via) = @_;
    return undef unless defined $via && length $via;
    return $1 if $via =~ /\A\[([^\]]+)\](?::\d+)?\z/;
    return $1 if $via =~ /\A(.+):\d+\z/;
    return $via;
}

# Did the connection reach the daemon at the address we dialed?
# Returns ('direct' | 'forward' | 'unknown', $dialed, $arrived_on).
#   dialed:  the address the socket really connected to (sock_peer, which
#            is the resolved form of a name), else the endpoint literal
#   arrived: the listener address that accepted it (WHOAMI via); for daemons
#            without WHOAMI, membership in the daemon's :self address rows
sub dialed_vs_daemon {
    my ($v) = @_;
    my ($eh) = NetMgr::Addr::split_hostport($v->{sock_peer} // $v->{endpoint} // '');
    my $d = canon_ip($eh);
    return ('unknown', $eh, undef) unless defined $d;
    my %own;
    if ($v->{supported}) {
        my $kv = $v->{kv} || {};
        my $via = canon_ip(_via_host($kv->{via}));
        return (($d eq $via ? 'direct' : 'forward'), $d, $kv->{via}) if defined $via;
        %own = map { ((canon_ip($_) // $_) => 1) } grep { length } split /,/, ($kv->{daemon_addrs} // '');
    } else {
        %own = map { ((canon_ip($_) // $_) => 1) } @{ $v->{daemon_self_addrs} || [] };
    }
    # Address lists never hold loopback, so they cannot judge a loopback dial.
    return ('unknown', $d, undef) if !%own || is_loopback_ip($d);
    return (($own{$d} ? 'direct' : 'forward'), $d, undef);
}

# The --auth attempt, when it did not end with the daemon verifying the key:
# 'refused' (the daemon answered AUTH failed) or 'local' (it never got that
# far: no key, signing failed or timed out, a protocol error).
sub auth_attempt_failure {
    my ($aa) = @_;
    return undef unless $aa && !$aa->{ok};
    return ($aa->{error} // '') =~ /\AAUTH failed\b/i ? 'refused' : 'local';
}

sub warnings {
    my ($v) = @_;
    my @w;
    my $kv = $v->{kv} || {};
    my $st = $v->{status} || {};
    my $loc = $v->{local} || {};
    my $member = $kv->{daemon_member} // $st->{cluster_member} // '';
    my $lhost = lc($loc->{hostname} // '');
    (my $lshort = $lhost) =~ s/\..*//;
    # Every address of this host (the hints leave out virtual bridges).
    my %mine = map { ((canon_ip($_) // $_) => 1) }
               @{ $loc->{addrs} || ($loc->{hints} || {})->{ips} || [] };
    my $aa = $v->{auth_attempt};
    my $aaf = auth_attempt_failure($aa);

    if ($v->{supported}) {
        my $pa = $kv->{peer_addr} // '';
        if ($kv->{is_loopback}) {
            my $origin = $kv->{loopback_origin} // 'unknown';
            if ($origin eq 'forward') {
                push @w, "the daemon sees you as $pa over TCP from "
                    . ($kv->{peer_process} // 'a relay process')
                    . (defined $kv->{peer_pid} ? " (pid $kv->{peer_pid})" : '')
                    . ": you are coming through a forward or tunnel and get loopback (full) trust";
            } elsif (length $member && length $lshort && lc($member) ne $lshort) {
                push @w, "the daemon ($member) sees you as $pa, but it is not this host ($lshort):"
                    . " you are coming through a forward or tunnel and get loopback (full) trust";
            } elsif ($origin eq 'unknown') {
                push @w, "the daemon sees you as $pa over TCP and gives you loopback (full) trust;"
                    . " it cannot tell whether a local process or a forward is behind it";
            }
        } elsif (length $pa && %mine && !$mine{ canon_ip($pa) // $pa }) {
            push @w, "the daemon sees you as $pa, which is none of this host's addresses:"
                . " NAT, a proxy or a forward is in between";
        }
        my ($how, $d, $arr) = dialed_vs_daemon($v);
        if ($how eq 'forward') {
            push @w, defined $arr
                ? "you dialed $d, but $member accepted the connection on $arr: a forward, NAT or proxy delivers this port"
                : "you dialed $d, which is not one of ${member}'s own addresses: a forward, NAT or proxy delivers this port";
        }
        if (length($kv->{mesh_member} // '')) {
            if (lc $kv->{mesh_member} eq lc $member) {
                push @w, "the daemon records your address $pa as itself ($member):"
                    . " that address is a forward to this daemon, and it trusts it as a mesh member (publish_self without a key)";
            } elsif (!length $lshort || lc $kv->{mesh_member} ne $lshort) {
                push @w, "the daemon trusts your address $pa as mesh member '$kv->{mesh_member}'"
                    . " (publish_self without a key)";
            }
        }
        if (($kv->{auth} // '') eq 'failed') {
            push @w, "your key " . ($kv->{auth_failed_key_id} // '?')
                . (defined $kv->{auth_failed_fingerprint} ? " ($kv->{auth_failed_fingerprint})" : '')
                . " is not accepted here: " . ($kv->{auth_failed_reason} // 'AUTH failed');
        } elsif ($aaf) {
            # The daemon only knows AUTH was started (pending) or not (none);
            # why it stopped is on this side.
            push @w, "your --auth sign-in did not finish"
                . (($kv->{auth} // '') eq 'pending' ? ' (the daemon shows AUTH pending)' : '')
                . ": " . ($aa->{error} // 'unknown error');
        }
        for my $p (@{ $v->{perms} || [] }) {
            next unless $p->{name} eq 'identity_only' && $p->{allowed} && !$kv->{is_loopback}
                     && ($kv->{auth} // '') ne 'verified';
            push @w, "DHCP reservations/ranges and SMS contacts here only check for an identity:"
                . " an unverified as=NAME is accepted";
        }
    } elsif ($aaf) {
        push @w, $aaf eq 'refused'
            ? "your key " . ($aa->{key_id} // '?')
              . (defined $aa->{fingerprint} ? " ($aa->{fingerprint})" : '')
              . " is not accepted here: " . ($aa->{error} // 'AUTH failed')
            : "your --auth sign-in did not finish: " . ($aa->{error} // 'unknown error');
    }
    if ($v->{reconstructed}) {
        my ($how, $d) = dialed_vs_daemon($v);
        if ($how eq 'forward') {
            push @w, "you dialed $d, which is not one of ${member}'s own (:self) addresses: a forward, NAT or proxy delivers this port";
        }
        my ($eh) = NetMgr::Addr::split_hostport($v->{sock_peer} // $v->{endpoint} // '');
        if (defined $eh && is_loopback_ip($eh) && length $member && length $lshort && lc($member) ne $lshort) {
            push @w, "$v->{endpoint} is answered by $member, not this host:"
                . " the port is a forward or tunnel, and if it ends on ${member}'s loopback you get full trust there";
        }
    }
    push @w, $_->{text} for @{ $v->{mismatches} || [] };
    return \@w;
}

sub join_peer {
    my ($h, $p) = @_;
    $h = '?' unless defined $h && length $h;
    return NetMgr::Addr::join_hostport($h, (defined $p && length $p) ? $p : undef);
}

sub render_text {
    my ($v, %o) = @_;
    my @L;
    my $kv = $v->{kv} || {};
    my $st = $v->{status} || {};
    my $ind = '  ';
    push @L, "Daemon at $v->{endpoint}";
    if ($v->{error}) {
        push @L, "${ind}unreachable: $v->{error}";
        return join("\n", @L) . "\n";
    }
    my $member  = $kv->{daemon_member} // $st->{cluster_member} // '?';
    my $role    = $kv->{daemon_role}   // $st->{cluster_role}   // '?';
    my $master  = $kv->{daemon_master} // $st->{cluster_master} // '';
    my $version = $kv->{daemon_version} // $st->{version} // '?';
    push @L, "${ind}is         $member"
        . (length($kv->{daemon_host} // '') && $kv->{daemon_host} ne $member ? " (host $kv->{daemon_host})" : '')
        . ", $role" . ($role ne 'master' && length $master ? " of $master" : '');
    push @L, "${ind}version    $version";
    push @L, "${ind}status     $v->{status_error}" if $v->{status_error};
    if (!$v->{supported}) {
        (my $why = $v->{unsupported_reason} // '') =~ s/ at \S+ line \d+\.?//;
        push @L, "${ind}WHOAMI     not supported by this daemon ($why)";
        push @L, "${ind}           below is a client-side RECONSTRUCTION from STATUS and table snapshots";
    }
    push @L, '';
    push @L, "How it sees you" . ($v->{supported} ? '' : ' (reconstructed: the daemon was not asked)');
    if ($v->{supported}) {
        my $from = join_peer($kv->{peer_addr}, $kv->{peer_port})
                 . (length($kv->{via} // '') ? " via $kv->{via}" : '');
        $from .= $kv->{is_loopback} ? '  (loopback: full trust)' : '';
        push @L, "${ind}from       $from";
        if ($kv->{is_loopback}) {
            my $o = $kv->{loopback_origin} // 'unknown';
            my $p = defined $kv->{peer_process}
                ? "$kv->{peer_process}" . (defined $kv->{peer_pid} ? " pid $kv->{peer_pid}" : '')
                  . (defined $kv->{peer_user} ? " user $kv->{peer_user}" : '')
                : (defined $kv->{peer_user} ? "user $kv->{peer_user}, process not visible" : 'not determinable');
            push @L, "${ind}peer       $p -> "
                . ($o eq 'forward' ? 'a forward/tunnel (the real caller is elsewhere)'
                 : $o eq 'local' ? 'a local process' : 'local process or forward: unknown');
        }
        push @L, "${ind}mesh       " . (length($kv->{mesh_member} // '')
            ? "your address is mesh member '$kv->{mesh_member}' ($kv->{mesh_row})" : 'not a mesh member address');
        push @L, "${ind}hints      not sent (a mesh member found through another daemon)"
            if defined $v->{hints_sent} && !$v->{hints_sent};
        push @L, "${ind}hello      " . (length($kv->{hello_kind} // '')
            ? $kv->{hello_kind} . (length($kv->{hello_ident} // '') ? " $kv->{hello_ident}" : '')
              . ($kv->{hop} ? " hop=$kv->{hop}" : '') : 'none');
    } else {
        push @L, "${ind}socket     $v->{sock_local} -> $v->{endpoint}"
            . "  (what the daemon sees may differ: NAT, forward or tunnel)" if $v->{sock_local};
        my ($eh) = NetMgr::Addr::split_hostport($v->{endpoint} // '');
        my $lh = lc(($v->{local} || {})->{hostname} // ''); $lh =~ s/\..*//;
        if (defined $eh && is_loopback_ip($eh) && length $lh && lc($member) eq $lh) {
            push @L, "${ind}guess      this host's own daemon over loopback: it sees 127.0.0.1 and gives full trust";
        }
        push @L, "${ind}mesh       your addresses are mesh member(s): "
            . join(', ', map { "$_->{cluster_member} ($_->{host}:$_->{port}, $_->{last_seen})" } @{ $v->{mesh_rows} })
            if $v->{mesh_rows} && @{ $v->{mesh_rows} };
    }

    push @L, '';
    push @L, 'Authentication';
    if ($v->{supported}) {
        my $a = $kv->{auth} // 'none';
        if ($a eq 'verified') {
            push @L, "${ind}verified   $kv->{auth_key_id}, scope $kv->{auth_scope}"
                . (defined $kv->{auth_fingerprint} ? ", $kv->{auth_fingerprint}" : '');
            push @L, "${ind}flags      " . join(' ', map { "$_=" . ($kv->{$_} ? 1 : 0) } qw(may_update may_debug may_internet may_repair));
        } elsif ($a eq 'failed') {
            push @L, "${ind}FAILED     $kv->{auth_failed_key_id}"
                . (defined $kv->{auth_failed_fingerprint} ? " ($kv->{auth_failed_fingerprint})" : '');
            push @L, "${ind}why        $kv->{auth_failed_reason}";
        } elsif ($a eq 'pending') {
            push @L, "${ind}pending    AUTH started for " . ($kv->{auth_key_id} // '?') . ", no AUTH_RESPONSE yet";
        } else {
            push @L, "${ind}none       not authenticated"
                . ($o{auth_hint} && !$v->{auth_skipped} ? ' (run with --auth to sign in)' : '');
        }
        # Why a --auth sign-in stopped is known only here (the daemon shows
        # just pending or none).
        if ($a ne 'failed' && auth_attempt_failure($v->{auth_attempt})) {
            push @L, "${ind}local      sign-in did not finish: " . ($v->{auth_attempt}{error} // 'unknown error');
        }
    } elsif (my $aa = $v->{auth_attempt}) {
        my $how = auth_attempt_failure($aa);
        push @L, !$how ? "${ind}verified   " . ($aa->{key_id} // '?')
                         . (defined $aa->{scope} ? ", scope $aa->{scope}" : '')
                         . (defined $aa->{fingerprint} ? ", $aa->{fingerprint}" : '')
               : $how eq 'refused' ? "${ind}FAILED     " . ($aa->{key_id} // '?') . ": " . ($aa->{error} // '')
               : "${ind}not done   sign-in did not finish: " . ($aa->{error} // 'unknown error');
    } else {
        push @L, "${ind}none       not authenticated"
            . ($o{auth_hint} && !$v->{auth_skipped} ? ' (run with --auth to sign in)' : '');
    }
    push @L, "${ind}not tried  $v->{auth_skipped}" if $v->{auth_skipped};

    push @L, '';
    if ($v->{supported}) {
        push @L, 'What this connection may do';
        for my $p (@{ $v->{perms} || [] }) {
            push @L, sprintf("%s%-4s %-13s %s", $ind, ($p->{allowed} ? 'yes' : 'no'), $p->{name}, $p->{why});
        }
    } else {
        push @L, 'What this connection may do';
        push @L, "${ind}unknown: the daemon predates WHOAMI. Loopback callers get full trust;"
               . " others need AUTH for update/full/internet/debug-allowlisted verbs.";
    }

    push @L, '';
    my $rec = $v->{records} || {};
    push @L, 'What it holds for you' . ($v->{reconstructed} ? ' (reconstructed from snapshots)' : '');
    if (my $e = $kv->{db_error} // ($rec->{errors} && join('; ', @{ $rec->{errors} }))) {
        push @L, "${ind}db_error   $e";
    }
    my @ia = @{ $rec->{ip_addresses} || [] };
    if (@ia) {
        push @L, "${ind}addresses  " . join("\n$ind           ", map {
            "$_->{addr} on $_->{mac} ($_->{source}, observed " . when($_, 'last_observed') . ")"
            . ($_->{other_mac} ? ' another MAC, not followed' : '') } @ia[0 .. ($#ia > 7 ? 7 : $#ia)]);
    }
    for my $m (@{ $rec->{machines} || [] }) {
        my $name = $m->{primary_name} // '(no primary name)';
        push @L, "${ind}machine    m$m->{id} $name" . ($m->{missing} ? ' (row missing)' : '')
            . ($m->{friendly_name} ? " \"$m->{friendly_name}\"" : '')
            . "  <- " . linked_summary($m->{linked_by});
        my @hn = map { "$_->{name}($_->{source})" } @{ $m->{hostnames} || [] };
        push @L, "${ind}  names    " . join(' ', @hn) if @hn;
        my @al = map { $_->{name} } @{ $m->{aliases} || [] };
        push @L, "${ind}  aliases  " . join(' ', @al) if @al;
        for my $i (@{ $m->{interfaces} || [] }) {
            my @ad = map { $_->{addr} . ($_->{yours} ? '*' : '') }
                     grep { $_->{addr} !~ /\Afe80:/i } @{ $i->{addresses} || [] };
            splice @ad, 6, @ad - 6, '...' if @ad > 6;
            push @L, sprintf("%s  nic      %s %-8s %s observed %s%s", $ind, $i->{mac}, ($i->{kind} // '?'),
                ($i->{yours} ? 'yours' : '     '), when($i, 'last_observed'),
                (@ad ? '  ' . join(' ', @ad) : ''));
        }
    }
    for my $r (@{ $rec->{reservations} || [] }) {
        push @L, "${ind}reserved   $r->{ip} for $r->{mac}" . (defined $r->{name} ? " as $r->{name}" : '')
            . (defined $r->{updated_by} ? " (by $r->{updated_by})" : '');
    }
    my @le = @{ $rec->{leases} || [] };
    for my $l (@le[0 .. ($#le > 4 ? 4 : $#le)]) {
        push @L, "${ind}lease      $l->{ip} for $l->{mac}" . (defined $l->{hostname} ? " ($l->{hostname})" : '')
            . (defined $l->{expires} ? ", expires $l->{expires}" : '');
    }
    if (!@ia && !@{ $rec->{machines} || [] } && !@{ $rec->{reservations} || [] } && !@le) {
        push @L, "${ind}nothing";
    }

    my $w = warnings($v);
    if (@$w) {
        push @L, '', 'Warnings';
        push @L, "${ind}! $_" for @$w;
    }
    return join("\n", @L) . "\n";
}

sub render_local {
    my ($loc) = @_;
    my @L = ('This host');
    push @L, "  hostname   " . ($loc->{hostname} // '?');
    for my $n (@{ $loc->{nics} || [] }) {
        next if ($n->{iface} // '') =~ /^(?:lo|lo0)\z/;
        next unless $n->{mac} || @{ $n->{ips} || [] };
        push @L, sprintf("  nic        %-10s %-17s %s", $n->{iface}, ($n->{mac} // '-'),
                         join(' ', grep { !/\Afe80:/i } @{ $n->{ips} || [] }));
    }
    my $k = $loc->{key} || {};
    if ($k->{file}) {
        push @L, "  key        $k->{file}" . ($k->{fingerprint} ? "  $k->{fingerprint}" : '')
            . ($k->{type} ? " ($k->{type})" : '') . "  signs as $k->{key_id}";
    } else {
        push @L, "  key        none (no ~/.ssh/id_ed25519, id_rsa or id_ecdsa): --auth cannot sign";
    }
    return join("\n", @L) . "\n";
}

# ---- fan-out (client side, --all-daemons) -------------------------------------------

# --skip. Tokens are addresses, host:port endpoints or names. Returns
#   sub ($host, $port, @names) → 1 when that target is to be left alone:
# the literal, any address it shares with a token ($o{resolve}->($host)
# gives a host's canonical addresses; the default only knows IP literals),
# or a member / [servers] name equal to a portless name token (short names
# compare too: nas3 = nas3.grfx.com).
sub skip_matcher {
    my ($tokens, %o) = @_;
    my $res = $o{resolve} || sub { my $c = canon_ip($_[0]); defined $c ? ($c) : () };
    my @skip;
    for my $tok (map { split /[,\s]+/ } grep { defined } @{ $tokens || [] }) {
        next unless length $tok;
        my ($h, $p) = NetMgr::Addr::split_hostport($tok);
        next unless defined $h && length $h;
        push @skip, { host => lc $h, port => $p, addrs => [ $res->($h) ] };
    }
    return sub { 0 } unless @skip;
    return sub {
        my ($host, $port, @names) = @_;
        my %a = map { $_ => 1 } ((defined $host && length $host) ? $res->($host) : ());
        for my $s (@skip) {
            next if defined $s->{port} && defined $port && $s->{port} != $port;
            return 1 if defined $host && lc $host eq $s->{host};
            return 1 if grep { $a{$_} } @{ $s->{addrs} };
            next if defined $s->{port} || defined canon_ip($s->{host});
            (my $ss = $s->{host}) =~ s/\..*//;
            for my $n (grep { defined && length } @names) {
                (my $sn = lc $n) =~ s/\..*//;
                return 1 if lc $n eq $s->{host} || $sn eq $ss;
            }
        }
        return 0;
    };
}

# Live mesh members (STATUS cluster_mesh "name:up") at their most recently
# seen peers address, as [{ ep, member, host, port }]. Each member's address
# comes from the first view that has a row for it (the nearest daemon:
# loopback/discovered first), never from a daemon's rows about itself (those
# are forwards or its own addresses as some sweep saw them, and may not be
# reachable from here). Not returned: members that already answered, at
# whatever address; endpoints in $o{asked}; targets $o{skip} matches (by
# address or member name).
sub mesh_targets {
    my ($views, %o) = @_;
    my $asked = $o{asked} || {};
    my $skip  = $o{skip}  || sub { 0 };
    my (%up, %best, %answered);
    my $mem = sub { my $v = $_[0]; ($v->{kv} || {})->{daemon_member} // ($v->{status} || {})->{cluster_member} };
    for my $v (@$views) {
        next if $v->{error};
        my $st = $v->{status} || {};
        my $me = $mem->($v) // '';
        $answered{ lc $me } = 1 if length $me;
        for my $tok (split ' ', $st->{cluster_mesh} // '') {
            my ($name, $state) = $tok =~ /\A([^:]+):(\w+)/ or next;
            $up{$name} = 1 if $state eq 'up';
        }
        my %mine;
        for my $r (@{ $v->{peers} || [] }) {
            my $m = $r->{cluster_member} // next;
            next unless length $m && defined $r->{host} && length $r->{host} && $m ne $me;
            next if $best{$m};                     # an earlier view already placed it
            my $cur = $mine{$m};
            $mine{$m} = $r if !$cur || ($r->{last_seen} // '') gt ($cur->{last_seen} // '');
        }
        $best{$_} = $mine{$_} for keys %mine;
    }
    my @out;
    for my $m (sort keys %up) {
        next if $answered{ lc $m };
        my $r = $best{$m} or next;
        my $port = $r->{port} || 7531;
        my $ep = NetMgr::Addr::join_hostport($r->{host}, $port);
        next if $asked->{$ep};
        next if $skip->($r->{host}, $port, $m);
        push @out, { ep => $ep, member => $m, host => $r->{host}, port => $port };
    }
    return @out;
}

# One word for a view's AUTH state in the comparison.
sub _auth_word {
    my ($v) = @_;
    return 'not tried' if $v->{auth_skipped};
    my $f = auth_attempt_failure($v->{auth_attempt});
    if ($v->{supported}) {
        my $a = ($v->{kv} || {})->{auth} // 'none';
        return $a eq 'failed' || !$f ? $a : "$a (sign-in did not finish)";
    }
    return 'none' unless $v->{auth_attempt};
    return !$f ? 'verified' : $f eq 'refused' ? 'failed' : 'not done';
}

# Side-by-side comparison for --all-daemons.
sub compare_views {
    my ($views) = @_;
    my @ok = grep { !$_->{error} } @$views;
    my @L;
    my @rows = map {
        my $v = $_; my $kv = $v->{kv} || {}; my $st = $v->{status} || {};
        my $seen = !$v->{supported} ? '(no WHOAMI)'
                 : ($kv->{peer_addr} // '?') . ($kv->{is_loopback} ? ' LOOPBACK' : '');
        my $mach = join(',', map { "m$_->{id}" . (defined $_->{primary_name} ? ":$_->{primary_name}" : '') }
                             @{ ($v->{records} || {})->{machines} || [] }) || '-';
        $mach .= ' (no hints)' if defined $v->{hints_sent} && !$v->{hints_sent};
        [ $v->{endpoint},
          $v->{error} ? 'unreachable' : ($kv->{daemon_member} // $st->{cluster_member} // '?'),
          $v->{error} ? '' : ($kv->{daemon_role} // $st->{cluster_role} // '?'),
          $v->{error} ? '' : $seen, $v->{error} ? '' : _auth_word($v), $v->{error} ? '' : $mach ]
    } @$views;
    my @hdr = ('endpoint', 'member', 'role', 'sees you as', 'auth', 'machines for you');
    my @w = map { my $i = $_; my $m = length $hdr[$i]; for (@rows) { $m = length $_->[$i] if length($_->[$i]) > $m } $m } 0 .. $#hdr;
    my $fmt = join('  ', map { "%-${_}s" } @w[0 .. $#w - 1]) . "  %s\n";
    push @L, map { (my $x = sprintf($fmt, @$_)) =~ s/[ \t]+\n\z/\n/; $x } \@hdr, @rows;

    my $mem = sub { my $v = $_[0]; ($v->{kv} || {})->{daemon_member} // ($v->{status} || {})->{cluster_member} };
    my @diff;
    # Same daemon reached at different endpoints. Only views that name their
    # daemon and its start time count (no '?' keys); an endpoint is called a
    # forward only when the address it reached is not where the daemon
    # accepted it (WHOAMI via, or the daemon's :self rows for old daemons).
    my %by;
    for my $v (@ok) {
        my $m = $mem->($v);
        my $s = ($v->{kv} || {})->{daemon_started_at} // ($v->{status} || {})->{started_at};
        next unless defined $m && length $m && defined $s && length $s;
        push @{ $by{"$m|$s"} }, $v;
    }
    for my $k (sort keys %by) {
        my @vs = @{ $by{$k} };
        next unless @vs > 1;
        my ($m) = split /\|/, $k;
        my (@fwd, %dialed, $unknown);
        for my $v (@vs) {
            my ($how, $d, $arr) = dialed_vs_daemon($v);
            $dialed{ $d // $v->{endpoint} } = 1;
            if ($how eq 'forward') {
                push @fwd, $v->{endpoint} . (defined $arr ? " (arrives on $arr)" : '');
            } elsif ($how eq 'unknown') {
                $unknown = 1;
            }
        }
        my $at = "one daemon ($m, same started_at) answers at " . join(' and ', map { $_->{endpoint} } @vs);
        if (@fwd) {
            push @diff, "$at: " . join(', ', @fwd) . (@fwd > 1 ? ' reach' : ' reaches')
                . " it through a forward, NAT or proxy";
        } elsif ($unknown && keys(%dialed) > 1) {
            push @diff, "$at: different addresses of one host, or forwards (this daemon does not say which)";
        }
    }
    my %seen_as;
    for my $v (grep { $_->{supported} } @ok) {
        my $kv = $v->{kv};
        push @{ $seen_as{ ($kv->{peer_addr} // '?') . ($kv->{is_loopback} ? ' (loopback, full trust)' : '') } },
             ($kv->{daemon_member} // '?') . " via $v->{endpoint}";
    }
    if (keys(%seen_as) > 1) {
        push @diff, "daemons see you from different addresses: "
            . join('; ', map { "$_ <- " . join(', ', @{ $seen_as{$_} }) } sort keys %seen_as);
    }
    # Machine records: compare only views asked the same way (a mesh member
    # gets no hints, so it can only report what it ties to your address).
    for my $hinted (1, 0) {
        my %mset;
        for my $v (grep { ($_->{hints_sent} // 1) == $hinted } @ok) {
            my $ms = join(',', sort map { "m$_->{id}" . (defined $_->{primary_name} ? "($_->{primary_name})" : '') }
                               @{ ($v->{records} || {})->{machines} || [] }) || 'none';
            push @{ $mset{$ms} }, $mem->($v) // '?';
        }
        if (keys(%mset) > 1) {
            push @diff, "daemons hold different machine records for you"
                . ($hinted ? '' : ' (asked without hints)') . ": "
                . join('; ', map { join(',', _uniq @{ $mset{$_} }) . " -> $_" } sort keys %mset);
        }
    }
    # Key: only daemons the key was offered to.
    my %auth;
    for my $v (grep { !$_->{auth_skipped} } @ok) {
        push @{ $auth{ _auth_word($v) } }, $mem->($v) // '?';
    }
    if (keys(%auth) > 1) {
        push @diff, "your key fares differently: "
            . join('; ', map { "$_ at " . join(',', _uniq @{ $auth{$_} }) } sort keys %auth);
    }
    if (@diff) {
        push @L, "\nDifferences\n";
        push @L, "  ! $_\n" for @diff;
    }
    return join('', @L);
}

# The --json report: { local, views => [...], comparison? }. Strings are the
# UTF-8 bytes they arrived as (see decode_blob), so the encoder must not add
# its own ->utf8 layer; the result prints as valid UTF-8.
sub report_json {
    my ($local, $views, %o) = @_;
    require JSON::PP;
    my @out = map {
        my $v = { %$_ };
        delete $v->{local};
        delete $v->{peers};
        $v->{warnings} = warnings($_) unless $v->{error};
        $v
    } @$views;
    return JSON::PP->new->canonical(1)->pretty->encode({
        local => $local,
        views => \@out,
        ($o{compare} ? (comparison => compare_views($views)) : ()),
    });
}

1;
