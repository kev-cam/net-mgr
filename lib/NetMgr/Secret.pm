package NetMgr::Secret;
# Minimal per-name secret store: read /etc/net-mgr/secrets/<name>, strip the
# trailing newline, return the content. Files must be root-owned mode 600 —
# we warn loudly otherwise (but still hand the secret back, because refusing
# would make the warning easy to ignore). Never logged: the secret itself never
# appears in the daemon's log, only its NAME does, so a leaked log doesn't leak
# the credential.
#
# Usage:
#   my $s = NetMgr::Secret::get('he_net');           # reads .../secrets/he_net
#   my ($u, $p) = NetMgr::Secret::get_userpass('he_net');  # parses "user:pass"
#
# The HE update key (per-tunnel, NOT your tunnelbroker login password) goes in
# the file as a single line `username:update_key`. Get the key from
# tunnelbroker.net -> your tunnel -> Advanced tab.
#
# Logins can also live in netrc form (see netrc_lookup): dir()/netrc first,
# then ~/.netrc, keyed by a machine name such as vpn-london.

use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw(get get_userpass dir netrc_lookup);

# NET_MGR_SECRETS_DIR is for tests; sudo's env_reset drops it.
sub dir { $ENV{NET_MGR_SECRETS_DIR} // '/etc/net-mgr/secrets' }

sub _path {
    my ($name) = @_;
    return undef unless defined $name && $name =~ m{\A[A-Za-z0-9._-]+\z};
    return dir() . "/$name";
}

my %_warned;
sub get {
    my ($name) = @_;
    my $p = _path($name) or return (undef, "bad secret name '$name'");
    return (undef, "secret '$name' not readable at $p") unless -r $p;
    my @st = stat $p;
    if (@st && !$_warned{$p}++) {
        my $mode = $st[2] & 07777;
        if ($mode & 077) {
            warn sprintf("net-mgr: WARNING secret '$p' is mode %04o — should be 0600 (chmod 600 %s)\n",
                         $mode, $p);
        }
    }
    open my $fh, '<', $p or return (undef, "open $p: $!");
    local $/; my $v = <$fh>; close $fh;
    $v //= ''; $v =~ s/\s+\z//;          # trailing whitespace only — body kept verbatim
    return (length $v ? $v : undef, length $v ? undef : "secret '$name' is empty");
}

# Parse a `user:password` (one line) secret. Returns ($user, $pass, $err).
sub get_userpass {
    my ($name) = @_;
    my ($v, $err) = get($name);
    return (undef, undef, $err) if defined $err;
    my ($u, $p) = split /:/, $v, 2;
    return (undef, undef, "secret '$name' is not 'user:password'")
        unless defined $u && length $u && defined $p && length $p;
    return ($u, $p, undef);
}

# ---------------------------------------------------------------- netrc
#
# The format ftp, curl and git read from ~/.netrc:
#   machine vpn-london login jdoe password s3cret
# Tokens are separated by any whitespace, so an entry may span lines.
# Machine names match exactly, as in Python's netrc. `default` matches any
# machine (netrc_lookup never uses it); `macdef NAME` skips to the next empty
# line; a token starting with '#' comments out the rest of its line. A value
# with blanks, quotes or backslashes, starting with '#', or spelled like a
# keyword is written double-quoted with backslash escapes, which Python's
# netrc and curl also read.

my $NETRC_KEYWORD = qr/\A(?:machine|default|login|password|account|macdef)\z/i;
my $NETRC_MAX     = 1 << 20;

sub netrc_path { dir() . '/netrc' }

# ~/.netrc, and under sudo the caller's own ~/.netrc as well: sudo usually
# sets HOME to root's.
sub user_netrc_paths {
    my @p;
    push @p, "$ENV{HOME}/.netrc" if length($ENV{HOME} // '');
    if (length(my $su = $ENV{SUDO_USER} // '')) {
        my $h = (getpwnam $su)[7];
        push @p, "$h/.netrc" if defined $h && length $h && !grep { $_ eq "$h/.netrc" } @p;
    }
    return @p;
}

# TEXT -> (entries, open_macro). Entries are [ {machine, login, password,
# account, start, end} ] in file order: machine is undef for `default`
# (default => 1), and start/end are the entry's span in TEXT, for netrc_set
# and netrc_remove. open_macro is true when TEXT ends inside a macdef body.
# Keywords count only where a keyword is due, and never quoted, so a
# password spelled "macdef" or "machine" is just a password.
sub _netrc_scan {
    my ($text) = @_;
    $text //= '';
    pos($text) = 0;
    my $next = sub {
        while (1) {
            $text =~ /\G\s+/gc;
            my $start = pos($text) // 0;
            return undef if $start >= length $text;
            next if $text =~ /\G#[^\n]*/gc;
            if ($text =~ /\G"((?:[^"\\]|\\.)*)"/gcs) {
                (my $v = $1) =~ s/\\(.)/$1/gs;
                return [ $v, $start, pos($text), 1 ];
            }
            $text =~ /\G(\S+)/gc or return undef;
            return [ $1, $start, pos($text), 0 ];
        }
    };
    my (@e, $cur, $open);
    while (my $t = $next->()) {
        my $w = $t->[3] ? '' : $t->[0];
        if ($w eq 'machine' || $w eq 'default') {
            push @e, $cur if $cur;
            $cur = { start => $t->[1], end => $t->[2] };
            if ($w eq 'default') {
                $cur->{default} = 1;
            } elsif (my $n = $next->()) {
                @$cur{qw(machine end)} = ($n->[0], $n->[2]);
            }
        } elsif ($w eq 'macdef') {
            push @e, $cur if $cur;
            $cur = undef;
            $next->();                                   # the macro's name
            # Its body runs to the first empty line, CRLF files included.
            unless ($text =~ /\G.*?\n\r?\n/gcs) {
                pos($text) = length $text;
                $open = 1;
            }
        } elsif ($cur && $w =~ /\A(?:login|password|account)\z/) {
            my $v = $next->() or last;
            @$cur{ $w, 'end' } = ($v->[0], $v->[2]);
        }
    }
    push @e, $cur if $cur;
    return (\@e, $open);
}

sub netrc_parse { my ($e) = _netrc_scan($_[0]); return $e }

sub _netrc_entries_for {
    my ($ents, $machine) = @_;
    return grep { defined $_->{machine} && $_->{machine} eq $machine } @$ents;
}

# The first entry for MACHINE, or undef.
sub netrc_find {
    my ($text, $machine) = @_;
    my ($e) = _netrc_entries_for(netrc_parse($text), $machine);
    return $e;
}

sub netrc_quote {
    my ($v) = @_;
    return $v if length $v && $v !~ /[\s"\\]/ && $v !~ /\A#/ && $v !~ $NETRC_KEYWORD;
    (my $q = $v) =~ s/(["\\])/\\$1/g;
    return qq("$q");
}

# TEXT with MACHINE's entry set to LOGIN/PASSWORD: the first one replaced in
# place, or one added at the end (after closing a macdef left open there).
# Everything else is kept as it was.
sub netrc_set {
    my ($text, $machine, $login, $password) = @_;
    $text //= '';
    my $line = join ' ', 'machine', netrc_quote($machine), 'login', netrc_quote($login),
                         'password', netrc_quote($password);
    my ($ents, $open) = _netrc_scan($text);
    if (my ($e) = _netrc_entries_for($ents, $machine)) {
        substr($text, $e->{start}, $e->{end} - $e->{start}) = $line;
        return $text;
    }
    $text .= "\n" if length $text && $text !~ /\n\z/;
    $text .= "\n" if $open;
    return "$text$line\n";
}

# TEXT without MACHINE's entries (and the rest of their lines when blank).
sub netrc_remove {
    my ($text, $machine) = @_;
    $text //= '';
    for my $e (reverse _netrc_entries_for(netrc_parse($text), $machine)) {
        my $end = $e->{end};
        $end += length $1 if substr($text, $end) =~ /\A([ \t]*(?:\r?\n|\z))/;
        my $start = $e->{start};
        $start-- while $start > 0 && substr($text, $start - 1, 1) =~ /[ \t]/;
        substr($text, $start, $end - $start) = '';
    }
    return $text;
}

# Contents of netrc FILE, or undef. A user's ~/.netrc must be a regular file
# that user owns (not a symlink, not someone else's): root reads it here for
# whoever ran sudo, and must not be pointed at another account's logins.
sub _netrc_read {
    my ($f, $user_file) = @_;
    require Fcntl;
    my $flags = Fcntl::O_RDONLY();
    $flags |= Fcntl::O_NOFOLLOW() if $user_file && defined &Fcntl::O_NOFOLLOW;
    sysopen(my $fh, $f, $flags) or return undef;
    my @st = stat $fh;
    return undef unless @st && -f _;
    if ($user_file) {
        my %own = map { $_ => 1 } grep { defined } $<,
            (length($ENV{SUDO_USER} // '') ? (getpwnam $ENV{SUDO_USER})[2] : ());
        unless ($own{ $st[4] }) {
            warn "net-mgr: WARNING ignoring $f: not owned by the user it belongs to\n"
                unless $_warned{"own:$f"}++;
            return undef;
        }
    }
    warn sprintf("net-mgr: WARNING '%s' is mode %04o — should be 0600 (chmod 600 %s)\n",
                 $f, $st[2] & 07777, $f)
        if ($st[2] & 077) && !$_warned{$f}++;
    my $t = '';
    read($fh, $t, $NETRC_MAX);
    close $fh;
    return $t;
}

# MACHINE's login from dir()/netrc, else the user_netrc_paths(): a hashref
# {login, password, account, file}, or undef. The first file holding an
# entry for MACHINE wins, complete or not; `default` entries are ignored, as
# an unrelated login could sit there.
sub netrc_lookup {
    my ($machine) = @_;
    my $own = netrc_path();
    for my $f ($own, user_netrc_paths()) {
        my $t = _netrc_read($f, $f ne $own) // next;
        my $e = netrc_find($t, $machine) or next;
        return { (map { ($_ => $e->{$_}) } grep { defined $e->{$_} } qw(login password account)),
                 file => $f };
    }
    return undef;
}

# Read-modify-write dir()/netrc with CODE (text -> text; may die with the
# reason), atomically, mode 0600 in a 0700 directory. Returns undef, or why
# it could not.
sub netrc_edit {
    my ($code) = @_;
    my $p = netrc_path();
    my $d = dir();
    unless (-d $d) {
        require File::Path;
        File::Path::make_path($d, { mode => 0700, error => \my $err });
        return "mkdir $d: failed" unless -d $d;
    }
    my $t = '';
    if (-e $p) {
        open my $fh, '<', $p or return "read $p: $!";
        local $/;
        $t = <$fh> // '';
        close $fh;
    }
    my $new = eval { $code->($t) };
    if ($@) { (my $why = $@) =~ s/\s+\z//; return $why }
    return undef if $new eq $t;
    require Fcntl;
    my $tmp = "$p.tmp.$$";
    unlink $tmp;
    sysopen(my $out, $tmp, Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL(), 0600)
        or return "write $tmp: $!";
    print $out $new;
    close $out or do { unlink $tmp; return "write $tmp: $!" };
    rename $tmp, $p or do { unlink $tmp; return "rename $tmp -> $p: $!" };
    return undef;
}

sub netrc_store {
    my ($machine, $login, $password) = @_;
    return netrc_edit(sub {
        my $new = netrc_set($_[0], $machine, $login, $password);
        my $e = netrc_find($new, $machine);
        die netrc_path() . ": machine $machine would not read back; not written\n"
            unless $e && ($e->{login} // '') eq $login && ($e->{password} // '') eq $password;
        return $new;
    });
}

sub netrc_delete {
    my ($machine) = @_;
    return netrc_edit(sub { netrc_remove($_[0], $machine) });
}

1;
