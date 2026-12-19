package NetMgrTest;
# Shared helpers for the DB-backed tests.
use strict;
use warnings;
use Test::More ();
use NetMgr::DB;

# The MySQL defaults file to test with, found where the daemon looks for it
# (/etc/net-mgr/root.conf, then the deprecated ~/.my.cnf and /root/.my.cnf).
# Skips the whole test file, rather than dying, when none is readable or none
# connects - e.g. run as a normal user, whom unix_socket auth refuses as root.
sub db_defaults_or_skip {
    my @try = grep { -r } ('/etc/net-mgr/root.conf', "$ENV{HOME}/.my.cnf", '/root/.my.cnf');
    Test::More::plan(skip_all => 'no readable root.conf/.my.cnf with a [net-mgr] section')
        unless @try;
    for my $f (@try) {
        my $db = NetMgr::DB->new(defaults_file => $f, section => 'net-mgr', db => 'netmgr');
        my $ok = eval { local $SIG{__WARN__} = sub {}; $db->connect; 1 };
        if ($ok) { $db->disconnect; return $f }
    }
    Test::More::plan(skip_all => "cannot connect to MySQL with @try (run as root?)");
}

1;
