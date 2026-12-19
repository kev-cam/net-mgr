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
        next unless eval { local $SIG{__WARN__} = sub {}; _create_test_db($f); 1 };
        return $f;
    }
    Test::More::plan(skip_all => "cannot connect to MySQL with @try (run as root?)");
}

# The tests' own database: never the live netmgr one, which a test run used
# to write into (sentinel rows, and whatever a test that died left behind).
# NET_MGR_TEST_DB overrides the name; it is created and brought to the
# current schema on first use and kept between runs.
our $DB = $ENV{NET_MGR_TEST_DB} // 'netmgr_test';
die "NET_MGR_TEST_DB must not be the live database\n" if $DB eq 'netmgr';
die "NET_MGR_TEST_DB: bad name '$DB'\n" unless $DB =~ /\A\w+\z/;

sub _create_test_db {
    my ($f) = @_;
    require FindBin;
    my $srv = NetMgr::DB->new(defaults_file => $f, section => 'net-mgr', db => '');
    $srv->connect;
    $srv->dbh->do("CREATE DATABASE IF NOT EXISTS `$DB`");
    $srv->disconnect;
    my $db = NetMgr::DB->new(defaults_file => $f, section => 'net-mgr', db => $DB,
                             schema_dir => "$FindBin::Bin/../sql");
    $db->connect;
    $db->bootstrap_schema;
    $db->disconnect;
}

1;
