#!/usr/bin/perl
# What a node forwards to the master goes on unsigned when the master does not
# know its key: the master's own gate decides.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use NetMgr::Manager;
use NetMgr::Client;

my ($auth_err, $reply, @sent, @log);
{ no warnings 'redefine';
  *NetMgr::Client::new     = sub { bless {}, shift };
  *NetMgr::Client::hello   = sub { 1 };
  *NetMgr::Client::bye     = sub { 1 };
  *NetMgr::Client::auth    = sub { die "$auth_err\n" if $auth_err; 1 };
  *NetMgr::Client::observe = sub { my ($s, %kv) = @_; push @sent, $kv{kind}; $reply };
  *NetMgr::Manager::_log   = sub { push @log, $_[1] };
}
my $m  = bless {}, 'NetMgr::Manager';
my $go = sub { ($auth_err, $reply) = @_; @sent = @log = ();
               $m->_forward_observe_to_master('192.0.2.1:7531', kind => 'publish_self') };
is($go->('', 'OK'), 1, 'signed');
is($go->('auth: no key_file', 'OK'), 1, 'no key: sent unsigned');
is(scalar @log, 0, '... and nothing to say');
is($go->('auth: AUTH failed: no chat-key match', 'OK'), 1, 'a key the master does not know: sent unsigned');
is_deeply([ scalar @sent, scalar @log ], [ 1, 1 ], '... once, and said');
$go->('auth: AUTH failed: no chat-key match', 'OK');
is(scalar @log, 0, '... said once only');
is($go->('auth: AUTH failed: no chat-key match', 'ERR publish_self: not authorized'), 0, 'refused by the master: failed');
done_testing;
