package NetMgr::Containers;
# The pod-mail containers of this machine, for the self-inventory a node
# publishes (Manager::_collect_self_inventory): the containers table tells
# find-xpra where each hub's Thunderbird desktop is, and people where its
# admin page is (net-show --containers).
#
# pod-mail (deploy/install.sh) runs its containers rootless, each as a Podman
# quadlet: ~/.config/containers/systemd/NAME.container of the user who
# installed it. Those files say what is published where; what runs is told
# from conmon, one per container, whose command line has the container's name
# (-n) and whose uid is its owner's. So nothing is run as another user, and
# podman is never waited for: the daemon has one thread.

use strict;
use warnings;
use Exporter 'import';
our @EXPORT_OK = qw(collect parse_quadlet clean_entry);

our @FIELDS = qw(owner name kind hub role image state ssh_addr ssh_port ssh_user display url);

# [ user, uid, home ] of those who may have containers: root and real users.
sub _users {
    my (@u, %seen);
    setpwent;
    while (my @p = getpwent) {
        my ($name, $uid, $home) = @p[0, 2, 7];
        next if $uid && ($uid < 1000 || $uid == 65534);
        next if $seen{$uid}++;
        push @u, [ $name, $uid, $home ];
    }
    endpwent;
    return @u;
}

# "uid name" => 1 of the containers that run.
sub _running {
    my ($proc) = @_;
    my %run;
    opendir my $dh, $proc or return \%run;
    for my $pid (grep { /\A\d+\z/ } readdir $dh) {
        open my $fh, '<', "$proc/$pid/cmdline" or next;
        my $cmd = do { local $/; <$fh> } // '';
        close $fh;
        my @a = split /\0/, $cmd;
        next unless @a && $a[0] =~ m{(?:\A|/)conmon\z};
        my $uid = (stat "$proc/$pid")[4];
        next unless defined $uid;
        for my $i (1 .. $#a - 1) {
            next unless $a[$i] eq '-n';
            $run{"$uid $a[$i + 1]"} = 1;
            last;
        }
    }
    closedir $dh;
    return \%run;
}

# ADDR:PORT:CONTAINERPORT, PORT:CONTAINERPORT, [V6]:PORT:CONTAINERPORT
# => (addr, port, container port); a port Podman picks itself is not known.
sub _publish {
    my ($v) = @_;
    $v =~ s{/tcp\z}{};
    return unless $v =~ /\A(?:(\[[0-9A-Fa-f:]+\]|[0-9.]*):)?(\d+):(\d+)\z/;
    my ($addr, $port, $cport) = ($1, $2, $3);
    $addr = '0.0.0.0' unless defined $addr && length $addr;
    $addr =~ s/\A\[|\]\z//g;
    return ($addr, $port + 0, $cport + 0);
}

# A quadlet's text => what the table keeps of it, or undef when it is not
# one of pod-mail's.
sub parse_quadlet {
    my ($text) = @_;
    return undef unless $text =~ /\A\s*#[^\n]*\bpod-mail\b/;
    my %c = (kind => 'pod-mail');
    my (%port, $section);
    for my $l (split /\r?\n/, $text) {
        if ($l =~ /\A\s*\[(\w+)\]/) { $section = $1; next }
        next unless ($section // '') eq 'Container' && $l =~ /\A\s*(\w+)\s*=\s*(.*?)\s*\z/;
        my ($k, $v) = ($1, $2);
        if    ($k eq 'ContainerName') { $c{name}  = $v }
        elsif ($k eq 'Image')         { $c{image} = $v }
        elsif ($k eq 'PublishPort')   { my ($a, $p, $cp) = _publish($v); $port{$cp} = [ $a, $p ] if $cp }
    }
    return undef unless defined $c{name} && $c{name} =~ /\A(.+)-([A-Za-z0-9]+)\z/;
    @c{qw(hub role)} = ($1, $2);
    if ($c{role} eq 'desktop' && $port{22}) {
        # the desktop: ssh as tb, its session on display 100
        @c{qw(ssh_addr ssh_port)} = @{ $port{22} };
        @c{qw(ssh_user display)} = ('tb', 100);
    }
    if ($c{role} eq 'admin' && $port{8080}) {
        my ($a, $p) = @{ $port{8080} };
        $c{url} = 'http://' . ($a =~ /:/ ? "[$a]" : $a) . ":$p/";
    }
    return \%c;
}

# The machine's pod-mail containers, as table rows less the host. (users and
# proc are for the tests.)
sub collect {
    my (%o) = @_;
    my $run;
    my @out;
    for my $u (@{ $o{users} // [ _users() ] }) {
        my ($user, $uid, $home) = @$u;
        next unless defined $home && length $home;
        my $dir = $uid ? "$home/.config/containers/systemd" : '/etc/containers/systemd';
        opendir my $dh, $dir or next;
        my @f = sort grep { /\A[^.].*\.container\z/ } readdir $dh;
        closedir $dh;
        for my $f (@f) {
            next unless -f "$dir/$f" && -s _ < 65536;     # (not a fifo someone put there)
            open my $fh, '<', "$dir/$f" or next;
            my $text = do { local $/; <$fh> } // '';
            close $fh;
            my $c = parse_quadlet($text) or next;
            $run //= _running($o{proc} // '/proc');
            $c = clean_entry({ %$c, owner => $user,
                               state => $run->{"$uid $c->{name}"} ? 'running' : 'stopped' });
            push @out, $c if $c;
        }
    }
    return @out;
}

# One entry of an inventory, which may be another machine's JSON: only the
# known fields, each of the right shape, or undef.
sub clean_entry {
    my ($e) = @_;
    return undef unless ref $e eq 'HASH';
    my %c = map { $_ => $e->{$_} } grep { defined $e->{$_} && !ref $e->{$_} && length $e->{$_} } @FIELDS;
    for (qw(owner name)) { return undef unless ($c{$_} // '') =~ /\A[A-Za-z0-9_][\w.-]{0,63}\z/a }
    for (qw(kind hub role ssh_user)) { delete $c{$_} if defined $c{$_} && $c{$_} !~ /\A[A-Za-z0-9_][\w.-]{0,63}\z/a }
    delete $c{image} if defined $c{image} && $c{image} !~ m{\A[\w./:\@-]{1,255}\z}a;
    delete $c{url}   if defined $c{url}   && $c{url}   !~ m{\Ahttps?://[\w.:\[\]-]{1,200}/\z}a;
    delete $c{ssh_addr} if defined $c{ssh_addr} && $c{ssh_addr} !~ /\A[0-9A-Fa-f:.]{2,45}\z/;
    delete $c{ssh_port} unless ($c{ssh_port} // '') =~ /\A\d{1,5}\z/a && $c{ssh_port} > 0 && $c{ssh_port} < 65536;
    delete $c{display}  unless ($c{display} // '')  =~ /\A\d{1,5}\z/a;
    $c{state} = 'unknown' unless ($c{state} // '') =~ /\A(?:running|stopped)\z/;
    $c{kind} //= 'container';
    return \%c;
}

1;
