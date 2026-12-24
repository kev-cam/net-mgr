#!/usr/bin/perl
# NetMgr::Secret's netrc support: parsing, editing in place, and the lookup
# order (net-mgr's own netrc, then ~/.netrc). No DB, no root.
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin;
use lib "$FindBin::Bin/../lib";
use NetMgr::Secret ();

my $text = <<'EOT';
# my logins
machine example.com login a password b
machine vpn-london
    login jdoe
    password "pa ss\"w"
macdef init
machine fake login x password y

default login anon password me
EOT

my $e = NetMgr::Secret::netrc_parse($text);
is(scalar @$e, 3, 'three entries; the macdef body is not one');
is_deeply([ map { $_->{machine} // '(default)' } @$e ], [ 'example.com', 'vpn-london', '(default)' ],
          'machines in file order');
is($e->[1]{login}, 'jdoe', 'an entry spanning lines');
is($e->[1]{password}, 'pa ss"w', 'quoted value with a blank and an escaped quote');
ok($e->[2]{default}, 'default entry');
ok(!NetMgr::Secret::netrc_find($text, 'fake'), 'words inside macdef are not entries');
ok(!NetMgr::Secret::netrc_find($text, 'VPN-London'), 'machine names match exactly (configs London and london differ)');
is(NetMgr::Secret::netrc_find($text, 'vpn-london')->{login}, 'jdoe', '...the exact name matches');

# Keywords count only where a keyword is due.
my $kw = "machine vpn-a login u1 password macdef\nmachine vpn-b login u2 password p2\n";
is(NetMgr::Secret::netrc_find($kw, 'vpn-a')->{password}, 'macdef', "a password spelled 'macdef' is a password");
is(NetMgr::Secret::netrc_find($kw, 'vpn-b')->{login}, 'u2', '...and hides nothing after it');
is(NetMgr::Secret::netrc_quote('macdef'), '"macdef"', 'keyword-shaped values are written quoted');
is(NetMgr::Secret::netrc_quote('Machine'), '"Machine"', '...whatever their case');
is(NetMgr::Secret::netrc_find('machine m login "default" password "machine"', 'm')->{password}, 'machine',
   'quoted keywords are values');

# macdef bodies end at an empty line, as curl and Python read them.
my $crlf = "macdef init\r\nbin\r\n\r\nmachine vpn-x login u password p\r\n";
is(NetMgr::Secret::netrc_find($crlf, 'vpn-x')->{password}, 'p', 'CRLF file: the macro ends at its empty line');
my $sp = "macdef init\nbin\n  \nmachine fake login f password f\n\nmachine vpn-y login u password p\n";
ok(!NetMgr::Secret::netrc_find($sp, 'fake'), 'a line of blanks does not end the macro');
is(NetMgr::Secret::netrc_find($sp, 'vpn-y')->{login}, 'u', '...the empty line does');
my $open = "machine a login b password c\nmacdef init\nbin\nprompt\n";
my $after = NetMgr::Secret::netrc_set($open, 'vpn-z', 'u', 'p');
is(NetMgr::Secret::netrc_find($after, 'vpn-z')->{login}, 'u', 'set after an unterminated macdef: the entry is visible');
like($after, qr/prompt\n\nmachine vpn-z /, '...the macro was closed first');
ok(!NetMgr::Secret::netrc_find($text, 'vpn-sanjose'), 'no default fallback in find');
is(NetMgr::Secret::netrc_find("machine m login u password p#q\n", 'm')->{password}, 'p#q',
   "'#' inside a token is part of it");
is(NetMgr::Secret::netrc_find("machine m login u # note\n password p\n", 'm')->{password}, 'p',
   "a token starting with '#' comments out the rest of the line");

my $t2 = NetMgr::Secret::netrc_set($text, 'vpn-london', 'u2', 'p w#2');
like($t2, qr/^machine vpn-london login u2 password "p w#2"$/m, 'set: replaced in place, quoted');
like($t2, qr/\A# my logins\nmachine example\.com login a password b\nmachine vpn-london /,
     'set: what came before is untouched');
like($t2, qr/macdef init\nmachine fake login x password y\n\ndefault login anon password me\n\z/,
     'set: what came after is untouched');
is(NetMgr::Secret::netrc_find($t2, 'vpn-london')->{password}, 'p w#2', 'set: reads back');
my $t3 = NetMgr::Secret::netrc_set($t2, 'vpn-sanjose', 'u3', '#hash');
like($t3, qr/\ndefault login anon password me\nmachine vpn-sanjose login u3 password "#hash"\n\z/,
     'set: a new machine is appended; a leading # is quoted');
is(NetMgr::Secret::netrc_find($t3, 'vpn-sanjose')->{password}, '#hash', 'leading # reads back');
is(NetMgr::Secret::netrc_set('', 'm', 'u', 'p'), "machine m login u password p\n", 'set on empty text');
is(NetMgr::Secret::netrc_set("machine a login b password c", 'm', 'u', 'p'),
   "machine a login b password c\nmachine m login u password p\n", 'set adds the missing newline');
for my $pw ('back\\slash', 'q"uote', "tab\there", 'x') {
    is(NetMgr::Secret::netrc_find(NetMgr::Secret::netrc_set('', 'm', 'u', $pw), 'm')->{password}, $pw,
       "round trip: " . ($pw =~ s/\t/\\t/r));
}

my $t4 = NetMgr::Secret::netrc_remove($t3, 'vpn-london');
ok(!NetMgr::Secret::netrc_find($t4, 'vpn-london'), 'remove: gone');
unlike($t4, qr/vpn-london|jdoe|u2/, 'remove: no trace of it');
like($t4, qr/\A# my logins\nmachine example\.com login a password b\nmacdef init\n/,
     'remove: takes its lines, leaves the neighbours');
is(NetMgr::Secret::netrc_remove($t4, 'nosuch'), $t4, 'remove: unknown machine changes nothing');
is(NetMgr::Secret::netrc_remove("machine a login b password c  \nmachine m login u password p\n", 'a'),
   "machine m login u password p\n", 'remove: trailing blanks of the line go too');

# ---- lookup order and the file writers
my $dir  = tempdir(CLEANUP => 1);
my $home = tempdir(CLEANUP => 1);
local $ENV{NET_MGR_SECRETS_DIR} = "$dir/secrets";
local $ENV{HOME} = $home;
local $ENV{SUDO_USER};
is(NetMgr::Secret::netrc_path(), "$dir/secrets/netrc", 'netrc_path under dir()');
ok(!NetMgr::Secret::netrc_lookup('vpn-london'), 'nothing anywhere');

sub put { my ($f, $c, $mode) = @_; open my $fh, '>', $f or die "$f: $!"; print $fh $c; close $fh; chmod $mode // 0600, $f }
put("$home/.netrc", "machine vpn-london login homeuser password homepass\n");
my $l = NetMgr::Secret::netrc_lookup('vpn-london');
is_deeply($l, { login => 'homeuser', password => 'homepass', file => "$home/.netrc" }, '~/.netrc is the fallback');

is(NetMgr::Secret::netrc_store('vpn-london', 'etcuser', 'etc pass'), undef, 'netrc_store');
ok(-d "$dir/secrets", 'store made the directory');
is((stat "$dir/secrets")[2] & 07777, 0700, 'directory is 0700');
is((stat "$dir/secrets/netrc")[2] & 07777, 0600, 'netrc is 0600');
$l = NetMgr::Secret::netrc_lookup('vpn-london');
is($l->{login}, 'etcuser', "net-mgr's own netrc wins over ~/.netrc");
is($l->{password}, 'etc pass', '...with its quoted password');
is($l->{file}, "$dir/secrets/netrc", '...and says where it came from');
is(NetMgr::Secret::netrc_store('vpn-sanjose', 'u2', 'p2'), undef, 'store a second machine');
is(NetMgr::Secret::netrc_lookup('vpn-sanjose')->{login}, 'u2', 'both readable');
is(NetMgr::Secret::netrc_store('vpn-sanjose', 'u2', 'p2'), undef, 'storing the same again is a no-op');
is(NetMgr::Secret::netrc_delete('vpn-london'), undef, 'netrc_delete');
is(NetMgr::Secret::netrc_lookup('vpn-london')->{file}, "$home/.netrc", 'after delete: back to ~/.netrc');
is(NetMgr::Secret::netrc_lookup('vpn-sanjose')->{login}, 'u2', 'the other entry survives');

put("$dir/secrets/netrc", "default login d password e\n");
is(NetMgr::Secret::netrc_lookup('vpn-london')->{login}, 'homeuser', 'a default entry is not a match');

# A ~/.netrc that is a symlink is not the user's own file.
{
    my $real = tempdir(CLEANUP => 1);
    put("$real/other", "machine vpn-link login stolen password s\n");
    rename "$home/.netrc", "$home/.netrc.saved";
    symlink "$real/other", "$home/.netrc" or die "symlink: $!";
    my @w;
    local $SIG{__WARN__} = sub { push @w, @_ };
    ok(!NetMgr::Secret::netrc_lookup('vpn-link'), '~/.netrc as a symlink is not read');
    unlink "$home/.netrc";
    rename "$home/.netrc.saved", "$home/.netrc";
}

# netrc_store refuses to write what would not read back.
{
    no warnings 'redefine';
    local *NetMgr::Secret::netrc_set = sub { "machine other login x password y\n" };
    like(NetMgr::Secret::netrc_store('vpn-q', 'u', 'p'), qr/would not read back; not written/,
         'store checks the entry reads back');
}
ok(!NetMgr::Secret::netrc_lookup('vpn-q'), '...and wrote nothing');

put("$home/.netrc", "machine vpn-x login w password z\n", 0644);
my @warn;
{
    local $SIG{__WARN__} = sub { push @warn, @_ };
    NetMgr::Secret::netrc_lookup('vpn-x');
    NetMgr::Secret::netrc_lookup('vpn-x');
}
is(scalar(grep { /should be 0600/ } @warn), 1, 'a readable-by-others netrc warns, once');

SKIP: {
    my $me = getpwuid($<);
    skip 'no passwd entry for this uid', 1 unless defined $me;
    local $ENV{HOME} = tempdir(CLEANUP => 1);
    local $ENV{SUDO_USER} = $me;
    my @p = NetMgr::Secret::user_netrc_paths();
    is($p[-1], (getpwnam $me)[7] . '/.netrc', "under sudo, the caller's ~/.netrc is searched too");
}

done_testing;
