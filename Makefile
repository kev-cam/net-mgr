# net-mgr install layout.
#
# Default target ('list') prints the file list — no changes made.
# Run 'make install' to actually copy.
# Override paths on the command line, e.g.  make install PREFIX=/opt
#
# Path-substitution at install time rewrites each script's
#   use lib "$FindBin::Bin/../lib";
# (and the daemon's schema_dir = "$FindBin::Bin/../sql") to the absolute
# install paths so the binaries don't depend on FindBin resolving back
# to a source tree.

PREFIX     ?= /usr/local
BINDIR     ?= $(PREFIX)/bin
SBINDIR    ?= $(PREFIX)/sbin
PERL5DIR   ?= $(PREFIX)/share/perl5

# Interface-qualified host names: gateway3-down is an ADDRESS for gateway3, not
# a different machine. Deploy targets are written that way ([deploy] hosts uses
# gateway2-down/gateway3-down), but the per-host config overlay belongs to the
# HOST, so these suffixes are stripped when looking one up. A list, not "any
# trailing -word": clevo-lx and workhorse are whole names, and collapsing them
# would hand a machine another machine's allowed_updaters.
OVERLAY_IFACE_SUFFIXES ?= down up dmz home air
SHAREDIR   ?= $(PREFIX)/share/net-mgr
RECOVERYDIR?= $(PREFIX)/lib/net-mgr/recovery
MANDIR     ?= $(PREFIX)/share/man
SYSCONFDIR ?= /etc
UNITDIR    ?= $(SYSCONFDIR)/systemd/system
# systemd only runs sleep hooks from its own lib dir, never from PREFIX.
SLEEPDIR   ?= $(shell d=$$(pkg-config --variable=systemdsleepdir systemd 2>/dev/null); echo $${d:-/usr/lib/systemd/system-sleep})
SLEEPHOOKS  = net-suspend
CGIDIR     ?= /usr/lib/cgi-bin
APACHE_CONF_DIR ?= $(SYSCONFDIR)/apache2/conf-available
DESTDIR    ?=

BINS  = net-add-public-dns net-alias net-bitchat-bridge net-bitchat-helper-wrap net-mgr-bitchat-setup net-mira net-chat net-chat-askpass net-chat-autoresponder net-poll-ap net-audit net-audit-aps net-cluster net-cluster-gui net-config-gui net-connect net-ddns net-ddnx net-dhcp-cycle net-diag net-discover net-find net-fw net-gen-apache-conf net-gen-dnsmasq net-gen-guacamole net-gen-hosts net-import-dhcp net-import-dnsmasq net-import-ssh-forwards net-fix net-ipv6 net-isp net-link-stats net-lookup net-mac net-name net-peer net-ping net-purge net-vlan net-kill-rogue-dhcp net-reserve net-roam net-router net-run-app net-scan net-report net-set net-show net-onvif net-range net-tp-scan net-tunnel net-he-tunnel net-uplink-probe net-var net-wakeup net-suspend net-vpn net-watch net-whoami net-wifi net-wifi-speed net-wifi-survey net-zones

# Symlinks installed pointing at net-run-app — each link picks its
# behavior from basename($0) so adding a new wrapper is a one-line
# entry in net-run-app's %SPEC + a name here.
RUN_APP_LINKS = net-ssh net-mosh net-sftp net-scp net-rsync net-vnc

# Symlinks installed pointing at net-find — each historical script name
# maps to a sub-command inside net-find (basename dispatch). Kept for
# backward compat; net-find emits a soft-deprecation warning when
# invoked via one of these names.
FIND_LINKS    = net-find-lost net-find-peers net-find-rogue-dhcp
SBINS = net-mgr net-mgr-setup net-dns net-mgr-relay net-mgr-self-update net-mgr-deploy net-mgr-netif-hook net-mgr-reset-ble net-mgr-dnsmasq-switch net-mgr-dnsmasq-install net-mgr-deploy-dnsmasq
# Recovery scripts live off PATH so net-find can enumerate them
# without polluting BINDIR. Each script must support --describe.
RECOVERYS = net-recover-tlsg2424
UNITS = net-mgr.service net-dns.service net-mgr-relay.service net-bitchat-bridge.service net-chat-autoresponder.service
MAN1S = net-alias.1 net-chat.1 net-connect.1 net-diag.1 net-discover.1 net-fix.1 \
        net-gen-dnsmasq.1 net-import-dhcp.1 net-import-dnsmasq.1 \
        net-import-ssh-forwards.1 net-name.1 net-ping.1 \
        net-poll-ap.1 net-report.1 net-reserve.1 net-roam.1 net-router.1 net-run-app.1 net-scan.1 \
        net-show.1 net-suspend.1 net-tp-scan.1 net-var.1 net-vpn.1 net-watch.1 net-whoami.1
MAN7S = net-mgr.7
LIBS  = NetMgr/Where.pm NetMgr/Protocol.pm NetMgr/Addr.pm NetMgr/Vlan.pm NetMgr/Wg.pm NetMgr/Vpn.pm NetMgr/Wol.pm NetMgr/Containers.pm NetMgr/Rank.pm NetMgr/LocalNet.pm NetMgr/Reach.pm NetMgr/WhoAmI.pm NetMgr/Tunnel.pm NetMgr/Ddns.pm NetMgr/Secret.pm NetMgr/HE.pm NetMgr/Config.pm NetMgr/DB.pm \
        NetMgr/Manager.pm NetMgr/Client.pm NetMgr/Multi.pm NetMgr/Mesh.pm \
        NetMgr/Election.pm NetMgr/AutoDiscover.pm NetMgr/Resolver.pm \
        NetMgr/Relay.pm NetMgr/Vendor.pm NetMgr/Subnets.pm \
        NetMgr/HostDebug.pm NetMgr/Auth.pm NetMgr/ChatArchive.pm NetMgr/Caps.pm \
        NetMgr/Producer/AP.pm NetMgr/Producer/Scan.pm \
        NetMgr/Producer/DhcpMaster.pm NetMgr/Producer/Fingerprint.pm \
        NetMgr/Producer/DnsmasqConf.pm

INSTALL ?= install

.PHONY: list install install-on deploy pod-image setup deps uninstall test check clean help .version

# --- dependency check (Debian/Ubuntu apt names) ----------------------
# Required deps must be present; optional deps print a hint but don't
# fail the install (e.g. Net::DNS only matters for sbin/net-dns).
#
# A client-only install (e.g. on Cygwin, where you only want the
# NetMgr::Client lib for find-xpra) doesn't need the server-side deps
# (MariaDB, DBI, DBD::mysql, fping, ip, ...).  Set FORCE=1 to skip the
# prompt; on a tty `make install` will offer to continue anyway.
FORCE ?=

define DEPS_CHECK_SH
miss=""; opt_miss=""; \
check() { \
  if /bin/sh -c "$$1" >/dev/null 2>&1; then \
    printf "  ok       %-20s %s\n" "$$2" "$$3"; \
  else \
    printf "  MISSING  %-20s %s\n" "$$2" "$$3"; \
    miss="$$miss $$2"; \
  fi; \
}; \
check_opt() { \
  if /bin/sh -c "$$1" >/dev/null 2>&1; then \
    printf "  ok       %-20s %s (optional)\n" "$$2" "$$3"; \
  else \
    printf "  optional %-20s %s\n" "$$2" "$$3"; \
    opt_miss="$$opt_miss $$2"; \
  fi; \
}; \
check 'command -v nmap'           nmap              'nmap (discovery sweep)'; \
check 'command -v fping'          fping             'fping (presence check)'; \
check 'command -v ssh'            openssh-client    'ssh client (AP polling)'; \
check 'command -v ip'             iproute2          'ip command (auto-detect networks)'; \
check 'command -v mysql'          mariadb-client    'mysql client (setup script)'; \
check '/usr/bin/perl -MDBI -e 1'        libdbi-perl       'Perl DBI'; \
check '/usr/bin/perl -MDBD::mysql -e 1' libdbd-mysql-perl 'Perl DBD::mysql'; \
check '{ dpkg -l mariadb-server 2>/dev/null | grep -q "^ii "; } \
    || { dpkg -l mysql-server 2>/dev/null | grep -q "^ii "; } \
    || { dpkg -l mysql-server-8.0 2>/dev/null | grep -q "^ii "; } \
    || { dpkg -l mysql-server-8.4 2>/dev/null | grep -q "^ii "; }' \
                                  mariadb-server    'MariaDB or MySQL server (either is fine)'; \
check_opt '/usr/bin/perl -MNet::DNS -e 1' libnet-dns-perl 'Net::DNS — only needed if you run sbin/net-dns'; \
check_opt 'command -v ethtool'    ethtool           'ethtool — net-suspend (Wake-on-LAN)'; \
check_opt 'command -v openvpn'    openvpn           'openvpn — net-vpn (add network-manager-openvpn on NM hosts)'; \
miss=$$(echo $$miss | tr ' ' '\n' | sort -u | tr '\n' ' '); \
miss=$${miss% }; miss=$${miss# }; \
opt_miss=$$(echo $$opt_miss | tr ' ' '\n' | sort -u | tr '\n' ' '); \
opt_miss=$${opt_miss% }; opt_miss=$${opt_miss# }
endef

deps:
	@$(DEPS_CHECK_SH); \
	if [ -n "$$miss" ]; then \
	  echo; \
	  echo "install missing required packages with:"; \
	  echo "  sudo apt install -y $$miss"; \
	  exit 1; \
	fi; \
	echo; \
	echo "all required dependencies present"; \
	if [ -n "$$opt_miss" ]; then \
	  echo "(optional, install if you want net-dns):"; \
	  echo "  sudo apt install -y $$opt_miss"; \
	fi

# --- default: dry-run listing ----------------------------------------
list:
	@echo "net-mgr install plan (no changes — run 'make install' to do it)"
	@echo
	@echo "binaries → $(DESTDIR)$(BINDIR):"
	@for f in $(BINS); do echo "  $$f"; done
	@echo
	@echo "daemon → $(DESTDIR)$(SBINDIR):"
	@for f in $(SBINS); do echo "  $$f"; done
	@echo
	@echo "recovery scripts (off PATH) → $(DESTDIR)$(RECOVERYDIR):"
	@for f in $(RECOVERYS); do echo "  $$f"; done
	@echo
	@echo "perl modules → $(DESTDIR)$(PERL5DIR):"
	@for f in $(LIBS); do echo "  $$f"; done
	@echo
	@echo "sql + sample config:"
	@echo "  $(DESTDIR)$(SHAREDIR)/sql/schema.sql"
	@echo "  $(DESTDIR)$(SYSCONFDIR)/net-mgr/config  (only if not already present)"
	@echo "  (legacy $(DESTDIR)$(SYSCONFDIR)/net-mgr.conf gets moved automatically)"
	@echo
	@echo "man pages → $(DESTDIR)$(MANDIR)/man1, man7:"
	@for f in $(MAN1S) $(MAN7S); do echo "  $$f"; done
	@echo
	@echo "systemd units → $(DESTDIR)$(UNITDIR):"
	@for f in $(UNITS); do echo "  $$f"; done
	@echo "systemd sleep hooks → $(DESTDIR)$(SLEEPDIR) (systemd hosts only):"
	@for f in $(SLEEPHOOKS); do echo "  $$f"; done
	@echo
	@echo "scripts will have their 'use lib' rewritten to:"
	@echo "  $(PERL5DIR)"
	@echo
	@echo "first-time DB bootstrap (auto-invoked from 'install' when root):"
	@echo "  creates MySQL database 'netmgr' and writes /etc/net-mgr/root.conf [net-mgr] section"
	@echo "  (run 'make setup' standalone to do just this step)"
	@echo
	@echo "vars: PREFIX=$(PREFIX)  DESTDIR=$(DESTDIR)  SYSCONFDIR=$(SYSCONFDIR)"
	@echo
	@echo "remote install: make install-on TARGET=host [SUDO=sudo] [SSHOPTS=..] [MAKEARGS='FORCE=1'] [KEEP=1]"
	@echo "  rsyncs this tree to /tmp/$$USER/net-mgr on the target,"
	@echo "  runs 'make install' there, then removes the tmp dir."
	@echo "fleet deploy:   make deploy   (installs on every host in [deploy] of $(DEPLOY_CONF))"
	@echo "  configure once: [deploy] hosts = nas3, bigsony, workhorse(FORCE=1,CYGWIN=1)"
	@echo "    per-host make args go in (..) and override the default make_args; sudo/ssh_opts optional"
	@echo
	@echo "--- dependency check ---"
	@$(MAKE) -s deps || true

# --- install ----------------------------------------------------------
# .version is regenerated from git on every invocation when run from a
# git checkout; on a host without .git/ (e.g. after install-on rsync'd
# us into /tmp) we leave whatever .version was rsync'd in place. The
# install banner reads from this file rather than calling git directly,
# so remote installs see the source tree's version, not '(no git)'.
#
# When 'sudo make install' is run on a build dir owned by a regular
# user, recent git refuses to operate ('detected dubious ownership in
# repository'). Drop to the build dir's owner via su for the git
# queries, then chown .version back so the user can rewrite it on the
# next build.
.version:
	@if [ -d .git ] && command -v git >/dev/null 2>&1; then \
	  OWNER=$$(stat -c %U .git); \
	  if [ "$$(id -un)" = "root" ] && [ "$$OWNER" != "root" ]; then \
	    AS="su -s /bin/sh $$OWNER -c"; \
	  else \
	    AS="sh -c"; \
	  fi; \
	  V=$$($$AS "git -C '$(CURDIR)' describe --tags --always --dirty" 2>/dev/null \
	       || $$AS "git -C '$(CURDIR)' rev-parse --short HEAD" 2>/dev/null \
	       || echo unknown); \
	  D=$$($$AS "git -C '$(CURDIR)' log -1 --format=%cd --date=format:%Y-%m-%d\ %H:%M" 2>/dev/null); \
	  printf '%s%s\n' "$$V" "$${D:+ ($$D)}" > .version; \
	  if [ "$$(id -un)" = "root" ] && [ "$$OWNER" != "root" ]; then \
	    chown "$$OWNER" .version 2>/dev/null || true; \
	  fi; \
	elif [ ! -f .version ]; then \
	  echo 'unknown' > .version; \
	fi

install: .version
	@printf '==> Installing net-mgr %s on %s from %s\n' \
	    "$$(cat .version)" \
	    "$$(hostname)" \
	    "$(CURDIR)"
	@$(DEPS_CHECK_SH); \
	if [ -n "$$miss" ]; then \
	  echo; echo "Missing required: $$miss"; \
	  echo "Install on Debian/Ubuntu:  sudo apt install -y $$miss"; \
	  if [ "$(FORCE)" = "1" ]; then \
	    echo "(FORCE=1: continuing despite missing dependencies)"; \
	  elif [ -t 0 ]; then \
	    printf "Continue install anyway? [y/N] "; \
	    read ans; \
	    case "$$ans" in [yY]*) ;; *) echo "Aborted."; exit 1 ;; esac; \
	  else \
	    echo "(non-interactive: aborting; rerun with FORCE=1 to override)" >&2; \
	    exit 1; \
	  fi; \
	fi
	$(INSTALL) -d $(DESTDIR)$(BINDIR)
	$(INSTALL) -d $(DESTDIR)$(SBINDIR)
	$(INSTALL) -d $(DESTDIR)$(RECOVERYDIR)
	$(INSTALL) -d $(DESTDIR)$(PERL5DIR)/NetMgr/Producer
	$(INSTALL) -d $(DESTDIR)$(SHAREDIR)/sql
	$(INSTALL) -d $(DESTDIR)$(SYSCONFDIR)/net-mgr
	$(INSTALL) -d $(DESTDIR)$(UNITDIR)
	@VERSION="$$(cat .version)"; \
	 for f in $(BINS); do \
	  echo "  bin/$$f → $(DESTDIR)$(BINDIR)/$$f"; \
	  sed -e 's|use lib .*FindBin.*|use lib "$(PERL5DIR)";|' \
	      -e 's|"\$$FindBin::Bin/../recovery"|"$(RECOVERYDIR)"|' \
	      -e "s|@NET_MGR_VERSION@|$$VERSION|g" \
	      bin/$$f > $(DESTDIR)$(BINDIR)/$$f.tmp && \
	  mv $(DESTDIR)$(BINDIR)/$$f.tmp $(DESTDIR)$(BINDIR)/$$f && \
	  chmod 755 $(DESTDIR)$(BINDIR)/$$f; \
	done
	@for l in $(RUN_APP_LINKS); do \
	  echo "  symlink $(DESTDIR)$(BINDIR)/$$l → net-run-app"; \
	  ln -sf net-run-app $(DESTDIR)$(BINDIR)/$$l; \
	done
	@for l in $(FIND_LINKS); do \
	  echo "  symlink $(DESTDIR)$(BINDIR)/$$l → net-find"; \
	  ln -sf net-find $(DESTDIR)$(BINDIR)/$$l; \
	done
	@for f in $(RECOVERYS); do \
	  echo "  recovery/$$f → $(DESTDIR)$(RECOVERYDIR)/$$f"; \
	  $(INSTALL) -m 755 recovery/$$f $(DESTDIR)$(RECOVERYDIR)/$$f; \
	done
	@for f in $(SBINS); do \
	  echo "  sbin/$$f → $(DESTDIR)$(SBINDIR)/$$f"; \
	  sed -e 's|use lib .*FindBin.*|use lib "$(PERL5DIR)";|' \
	      -e 's|"\$$FindBin::Bin/../sql"|"$(SHAREDIR)/sql"|' \
	      sbin/$$f > $(DESTDIR)$(SBINDIR)/$$f.tmp && \
	  mv $(DESTDIR)$(SBINDIR)/$$f.tmp $(DESTDIR)$(SBINDIR)/$$f && \
	  chmod 755 $(DESTDIR)$(SBINDIR)/$$f; \
	done
	@for f in $(LIBS); do \
	  echo "  lib/$$f → $(DESTDIR)$(PERL5DIR)/$$f"; \
	  $(INSTALL) -m 644 lib/$$f $(DESTDIR)$(PERL5DIR)/$$f; \
	done
	@echo "  sql/schema.sql → $(DESTDIR)$(SHAREDIR)/sql/schema.sql"
	@$(INSTALL) -m 644 sql/schema.sql $(DESTDIR)$(SHAREDIR)/sql/schema.sql
	@echo "  .version → $(DESTDIR)$(SHAREDIR)/version"
	@$(INSTALL) -m 644 .version $(DESTDIR)$(SHAREDIR)/version
	@if [ -f contrib/bitchat-jsonl/bitchat-jsonl.rs ]; then \
	  echo "  contrib/bitchat-jsonl/bitchat-jsonl.rs → $(DESTDIR)$(SHAREDIR)/bitchat-jsonl.rs"; \
	  $(INSTALL) -m 644 contrib/bitchat-jsonl/bitchat-jsonl.rs \
	             $(DESTDIR)$(SHAREDIR)/bitchat-jsonl.rs; \
	fi
	$(INSTALL) -d $(DESTDIR)$(MANDIR)/man1
	$(INSTALL) -d $(DESTDIR)$(MANDIR)/man7
	@for f in $(MAN1S); do \
	  echo "  man/$$f → $(DESTDIR)$(MANDIR)/man1/$$f"; \
	  $(INSTALL) -m 644 man/$$f $(DESTDIR)$(MANDIR)/man1/$$f; \
	done
	@for l in $(RUN_APP_LINKS); do \
	  ln -sf net-run-app.1 $(DESTDIR)$(MANDIR)/man1/$$l.1; \
	done
	@for f in $(MAN7S); do \
	  echo "  man/$$f → $(DESTDIR)$(MANDIR)/man7/$$f"; \
	  $(INSTALL) -m 644 man/$$f $(DESTDIR)$(MANDIR)/man7/$$f; \
	done
	@for f in $(UNITS); do \
	  echo "  systemd/$$f → $(DESTDIR)$(UNITDIR)/$$f"; \
	  $(INSTALL) -m 644 systemd/$$f $(DESTDIR)$(UNITDIR)/$$f; \
	done
	@if [ -n "$(DESTDIR)" ] || [ -d /run/systemd/system ]; then \
	  $(INSTALL) -d $(DESTDIR)$(SLEEPDIR); \
	  for f in $(SLEEPHOOKS); do \
	    echo "  systemd/$$f.sleep → $(DESTDIR)$(SLEEPDIR)/$$f"; \
	    sed -e 's|@BINDIR@|$(BINDIR)|g' systemd/$$f.sleep > $(DESTDIR)$(SLEEPDIR)/$$f.tmp && \
	    chmod 755 $(DESTDIR)$(SLEEPDIR)/$$f.tmp && \
	    mv $(DESTDIR)$(SLEEPDIR)/$$f.tmp $(DESTDIR)$(SLEEPDIR)/$$f; \
	  done; \
	fi
	@if [ -d $(DESTDIR)$(APACHE_CONF_DIR) ]; then \
	  $(INSTALL) -d $(DESTDIR)$(CGIDIR); \
	  echo "  web/net-mgr-web.cgi → $(DESTDIR)$(CGIDIR)/net-mgr-web.cgi"; \
	  $(INSTALL) -m 755 web/net-mgr-web.cgi $(DESTDIR)$(CGIDIR)/net-mgr-web.cgi; \
	  echo "  web/net-mgr.conf → $(DESTDIR)$(APACHE_CONF_DIR)/net-mgr.conf"; \
	  $(INSTALL) -m 644 web/net-mgr.conf $(DESTDIR)$(APACHE_CONF_DIR)/net-mgr.conf; \
	  echo "  (run: a2enmod cgid && a2enconf net-mgr && systemctl restart apache2)"; \
	else \
	  echo "  skip web/* (no apache at $(APACHE_CONF_DIR))"; \
	fi
	@if [ -f $(DESTDIR)$(SYSCONFDIR)/net-mgr.conf ] \
	     && [ ! -e $(DESTDIR)$(SYSCONFDIR)/net-mgr/config ]; then \
	  echo "  migrating $(DESTDIR)$(SYSCONFDIR)/net-mgr.conf → $(DESTDIR)$(SYSCONFDIR)/net-mgr/config"; \
	  mv $(DESTDIR)$(SYSCONFDIR)/net-mgr.conf $(DESTDIR)$(SYSCONFDIR)/net-mgr/config; \
	fi
	@if [ ! -f $(DESTDIR)$(SYSCONFDIR)/net-mgr/config ]; then \
	  echo "  etc/config.sample → $(DESTDIR)$(SYSCONFDIR)/net-mgr/config"; \
	  $(INSTALL) -m 644 etc/config.sample \
	             $(DESTDIR)$(SYSCONFDIR)/net-mgr/config; \
	  if [ -e .git ]; then \
	    repo="$${PWD:-$(CURDIR)}"; \
	    echo "  [manager] repo = $$repo (self_update pulls this checkout)"; \
	    sed -i "/^\[manager\]/a repo = $$repo" \
	        $(DESTDIR)$(SYSCONFDIR)/net-mgr/config; \
	  fi; \
	else \
	  echo "  skip $(DESTDIR)$(SYSCONFDIR)/net-mgr/config (already exists)"; \
	fi
	@if [ -f etc/bitchat-bridge.conf.sample ] \
	     && [ ! -f $(DESTDIR)$(SYSCONFDIR)/net-mgr/bitchat-bridge.conf ]; then \
	  echo "  etc/bitchat-bridge.conf.sample → $(DESTDIR)$(SYSCONFDIR)/net-mgr/bitchat-bridge.conf"; \
	  $(INSTALL) -m 644 etc/bitchat-bridge.conf.sample \
	             $(DESTDIR)$(SYSCONFDIR)/net-mgr/bitchat-bridge.conf; \
	fi
	@if [ -f etc/net-chat-autoresponder.conf.sample ] \
	     && [ ! -f $(DESTDIR)$(SYSCONFDIR)/net-mgr/net-chat-autoresponder.conf ]; then \
	  echo "  etc/net-chat-autoresponder.conf.sample → $(DESTDIR)$(SYSCONFDIR)/net-mgr/net-chat-autoresponder.conf"; \
	  $(INSTALL) -m 644 etc/net-chat-autoresponder.conf.sample \
	             $(DESTDIR)$(SYSCONFDIR)/net-mgr/net-chat-autoresponder.conf; \
	fi
	@$(INSTALL) -d $(DESTDIR)$(SYSCONFDIR)/net-mgr/net-chat-autoresponder.d
	@if [ -f etc/shared-wifi.conf.sample ] \
	     && [ ! -f $(DESTDIR)$(SYSCONFDIR)/net-mgr/shared-wifi.conf ]; then \
	  echo "  etc/shared-wifi.conf.sample → $(DESTDIR)$(SYSCONFDIR)/net-mgr/shared-wifi.conf"; \
	  $(INSTALL) -m 644 etc/shared-wifi.conf.sample \
	             $(DESTDIR)$(SYSCONFDIR)/net-mgr/shared-wifi.conf; \
	fi
	@$(INSTALL) -d $(DESTDIR)$(SYSCONFDIR)/net-mgr/shared-wifi.d
	@if [ -f etc/dnsmasq.conf.sample ] \
	     && [ ! -f $(DESTDIR)$(SYSCONFDIR)/net-mgr/dnsmasq.conf ]; then \
	  echo "  etc/dnsmasq.conf.sample -> $(DESTDIR)$(SYSCONFDIR)/net-mgr/dnsmasq.conf"; \
	  $(INSTALL) -m 644 etc/dnsmasq.conf.sample \
	             $(DESTDIR)$(SYSCONFDIR)/net-mgr/dnsmasq.conf; \
	fi
	@CFG=$(DESTDIR)$(SYSCONFDIR)/net-mgr/config; \
	  perl -Ilib -MNetMgr::Config -e 'my @d = NetMgr::Config::dead_keys($$ARGV[0]); exit unless @d; print STDERR "\nWARN: $$ARGV[0] has keys no longer read by the daemon:\n"; print STDERR "  $$_\n" for @d; print STDERR "(harmless, but you can delete them.)\n"' "$$CFG"
	@echo
	@echo "Files installed."
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" = "0" ]; then \
	  need_setup=0; \
	  if ! grep -q '^\[net-mgr\]' /etc/net-mgr/root.conf 2>/dev/null && ! grep -q '^\[net-mgr\]' /root/.my.cnf 2>/dev/null; then \
	    need_setup=1; \
	  fi; \
	  if [ $$need_setup = 1 ]; then \
	    if [ -t 0 ] && [ -t 1 ]; then \
	      echo; echo "Running first-time DB setup..."; \
	      if ! $(DESTDIR)$(SBINDIR)/net-mgr-setup; then \
	        echo; \
	        echo "*** net-mgr-setup did NOT complete. /etc/net-mgr/root.conf was not written."; \
	        echo "*** The daemon will fail to start until you re-run it:"; \
	        echo "***   sudo $(SBINDIR)/net-mgr-setup"; \
	      elif ! grep -q '^\[net-mgr\]' /etc/net-mgr/root.conf 2>/dev/null && ! grep -q '^\[net-mgr\]' /root/.my.cnf 2>/dev/null; then \
	        echo; \
	        echo "*** net-mgr-setup exited 0 but no [net-mgr] section in /etc/net-mgr/root.conf (or /root/.my.cnf)."; \
	        echo "*** Re-run it before starting the daemon:"; \
	        echo "***   sudo $(SBINDIR)/net-mgr-setup"; \
	      fi; \
	    else \
	      echo; \
	      echo "*** No TTY for interactive setup. /etc/net-mgr/root.conf is missing or"; \
	      echo "*** has no [net-mgr] section, so the daemon will fail to start."; \
	      echo "*** Run setup manually before starting the service:"; \
	      echo "***   sudo $(SBINDIR)/net-mgr-setup"; \
	    fi; \
	  else \
	    echo "(credentials present in /etc/net-mgr/root.conf or /root/.my.cnf — skipping setup)"; \
	  fi; \
	  if command -v systemctl >/dev/null 2>&1; then \
	    echo; \
	    systemctl daemon-reload; \
	    for u in $(UNITS); do \
	      if systemctl is-active --quiet "$$u"; then \
	        printf '  %-25s restarting (was running with previous binaries)\n' "$$u"; \
	        systemctl restart "$$u" \
	          || printf '  *** restart %s failed; check: systemctl status %s\n' "$$u" "$$u"; \
	      elif systemctl is-enabled --quiet "$$u" 2>/dev/null; then \
	        printf '  %-25s enabled but stopped — starting\n' "$$u"; \
	        systemctl start "$$u" \
	          || printf '  *** start %s failed; check: systemctl status %s\n' "$$u" "$$u"; \
	      elif [ "$$u" = "net-bitchat-bridge.service" ]; then \
	        printf '  %-25s default-on — enabling + starting\n' "$$u"; \
	        systemctl enable --now "$$u" \
	          || printf '  *** enable %s failed; ExecCondition will skip cleanly if BT/helper absent\n' "$$u"; \
	      else \
	        printf '  %-25s not enabled  — enable with: systemctl enable --now %s\n' "$$u" "$$u"; \
	      fi; \
	    done; \
	  fi; \
	  if ! command -v bitchat-jsonl >/dev/null 2>&1 && \
	     ! ls /home/*/src/bitchat-rust/target/release/bitchat-jsonl 2>/dev/null | grep -q .; then \
	    echo; \
	    echo "  Note: BitChat support requires a Rust helper that net-mgr does not"; \
	    echo "        ship pre-built. net-bitchat-bridge.service is enabled but its"; \
	    echo "        ExecCondition will keep it skipped (see journalctl) until the"; \
	    echo "        helper is built. To enable BitChat on this host, run AS YOUR"; \
	    echo "        LOGIN USER (not root — toolchain installs under ~/.cargo/):"; \
	    echo "          $(BINDIR)/net-mgr-bitchat-setup"; \
	    echo "        Then: sudo systemctl restart net-bitchat-bridge"; \
	  fi; \
	else \
	  echo; \
	  echo "Next: sudo make setup           (or: sudo $(SBINDIR)/net-mgr-setup)"; \
	  echo "Then: sudo systemctl enable --now net-mgr.service"; \
	fi

# --- install on a remote host via rsync + ssh ------------------------
# Examples:
#   make install-on TARGET=gateway3
#   make install-on TARGET=root@gateway3 KEEP=1
#   make install-on TARGET=gateway3 SUDO=sudo
#   make install-on TARGET=gateway3 SSHOPTS='-p 2222 -i ~/.ssh/firewall'
#   make install-on TARGET=gateway3 MAKEARGS='FORCE=1'
#
# Variables:
#   TARGET    [required] ssh-style target (host or user@host)
#   SSHOPTS   extra args passed to ssh and rsync (e.g. '-p 2222')
#   SUDO      command to prefix the remote 'make install' with
#             (e.g. SUDO=sudo for hosts where you don't ssh as root)
#   KEEP      set to 1 to leave /tmp/<user>/net-mgr in place
#   MAKEARGS  extra args appended to the remote 'make install'
# Public half of the identity this host presents to a deployed dnsmasq's
# event socket. Pushed to each target as /etc/net-mgr/allowed_dns
# by install-on; set EVENT_KEY_PUB= empty to skip pushing it entirely.
EVENT_KEY_PUB ?= /etc/ssh/ssh_host_rsa_key.pub

REMOTE_TMP ?= /tmp/$(USER)/net-mgr
SUDO       ?=
SSHOPTS    ?=
# Config file `make deploy` reads its [deploy] hosts from.
DEPLOY_CONF ?= $(if $(NET_MGR_CONF),$(NET_MGR_CONF),/etc/net-mgr/config)
MAKEARGS   ?=
# Tool used to resolve a deploy TARGET's host name to a fleet IP (net-mgr's own
# name->IP, independent of DNS) so a [deploy] host whose DNS name has gone stale
# is still reachable. Set NETLOOKUP= (empty) to disable and use DNS as before.
NETLOOKUP  ?= net-lookup

install-on: .version
	@if [ -z "$(TARGET)" ]; then \
	  echo "Usage: make install-on TARGET=host  [KEEP=1] [SUDO=sudo] [SSHOPTS='-p 2222'] [MAKEARGS='FORCE=1']"; \
	  exit 2; \
	fi
	@# When SUDO=sudo, force a remote TTY so sudo can prompt for a
	@# password from the user's terminal; rsync still uses the bare
	@# SSHOPTS so it doesn't get confused by the -t.
	$(eval RUNOPTS := $(if $(SUDO),-t $(SSHOPTS),$(SSHOPTS)))
	@# Resolve TARGET's host to a fleet IP via net-lookup so a [deploy] host
	@# whose DNS name has gone stale is still reachable. Keeps any user@ prefix;
	@# leaves IP-literal targets alone; on a miss retries with a trailing
	@# -<iface> suffix stripped (gateway2-down -> gateway2); falls back to the
	@# original TARGET (DNS) when net-lookup is empty/absent or finds nothing.
	$(eval SSHTGT := $(shell t='$(TARGET)'; h=$${t##*@}; pre=$${t%$$h}; nl='$(NETLOOKUP)'; [ -n "$$nl" ] && ! command -v "$$nl" >/dev/null 2>&1 && nl=./bin/net-lookup; if [ -z "$$nl" ] || printf '%s' "$$h" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$$|:'; then printf '%s' "$$t"; else ip=$$($$nl "$$h" 2>/dev/null | head -1); [ -z "$$ip" ] && ip=$$($$nl "$${h%-*}" 2>/dev/null | head -1); [ -n "$$ip" ] && printf '%s' "$$pre$$ip" || printf '%s' "$$t"; fi))
	@if [ "$(SSHTGT)" != "$(TARGET)" ]; then echo "==> $(TARGET): net-lookup -> $(SSHTGT)"; fi
	@echo "==> $(TARGET): preparing $(REMOTE_TMP)"
	@ssh $(SSHOPTS) $(SSHTGT) "mkdir -p $(REMOTE_TMP)"
	@echo "==> $(TARGET): rsync working tree"
	@rsync -az --delete \
	  --exclude='.git/' --exclude='*.swp' --exclude='*~' \
	  --exclude='/tmp' --exclude='blib/' \
	  -e "ssh $(SSHOPTS)" \
	  ./ $(SSHTGT):$(REMOTE_TMP)/
	@# Per-host config overlay: if /etc/net-mgr/deploy/<target>/ exists on
	@# THIS (deploying) host, rsync its contents under /etc/net-mgr/ on
	@# the target BEFORE the install runs. Lets the deployer (e.g. nas3)
	@# own a leaf node's net-mgr config without giving the leaf its own
	@# allowed_updaters/write_config trust. The overlay path is fixed —
	@# files under /etc/net-mgr/deploy/<host>/X.conf land at /etc/net-mgr/X.conf.
	@# Skipped silently when the overlay dir doesn't exist (normal case).
	@# Find the overlay dir. TARGET can carry a login (installer@gateway3) and
	@# an interface suffix (gateway2-down is how [deploy] hosts names a node
	@# whose DNS went stale), and the allowed_dns matcher below already strips
	@# the login, so match that here too.
	@#
	@# A KNOWN interface suffix is stripped too (OVERLAY_IFACE_SUFFIXES), because
	@# gateway3-down is an address for gateway3 rather than a machine of its own,
	@# so the overlay belongs under the host name. Only listed suffixes: matching
	@# any trailing -word would send clevo-lx to clevo's overlay - a DIFFERENT
	@# machine, handed another host's allowed_updaters. A miss now says what it
	@# looked for; skipping in silence is why a name mismatch here reads as
	@# nothing happening at all.
	@raw='$(TARGET)'; nouser=$${raw##*@}; base="$$nouser"; \
	for sfx in $(OVERLAY_IFACE_SUFFIXES); do \
	  case "$$nouser" in *-$$sfx) base=$${nouser%-$$sfx}; break ;; esac; \
	done; \
	overlay=; \
	for cand in "/etc/net-mgr/deploy/$$raw" "/etc/net-mgr/deploy/$$nouser" \
	            "/etc/net-mgr/deploy/$$base"; do \
	  [ -d "$$cand" ] || continue; overlay="$$cand"; break; \
	done; \
	if [ -z "$$overlay" ] && [ -d /etc/net-mgr/deploy ]; then \
	  echo "==> $(TARGET): no overlay (looked for $$raw, $$nouser, $$base under /etc/net-mgr/deploy)"; \
	fi; \
	if [ -n "$$overlay" ]; then \
	  echo "==> $(TARGET): overlay $$overlay -> /etc/net-mgr/"; \
	  rsync -az -e "ssh $(SSHOPTS)" --rsync-path="$(SUDO) rsync" \
	    "$$overlay/" $(SSHTGT):/etc/net-mgr/ \
	    || echo "  *** overlay rsync failed (continuing)"; \
	fi
	@# Our dnsmasq serves no lease state until the consumer proves who it is,
	@# and THIS FILE IS THE GATE: with no allowed_dns the socket stays open as
	@# before, so a gateway must be given the file before it will accept anyone.
	@# Deploying it here means the gate closes at the same moment the binary that
	@# honours it arrives - no ordering to get right, and no window where a
	@# freshly rebuilt gateway goes deaf.
	@#
	@# [updaters] gets this host's key alone: the master is the authority, and
	@# every other node receives lease data by replication instead. Keys to ADD
	@# live on THIS host as /etc/net-mgr/allowed_dns.<pattern>, where <pattern>
	@# is a target hostname in which '=' stands for '.*', the same shorthand
	@# net-lookup takes on the command line, matched against the whole name:
	@#
	@#     allowed_dns.gateway=   every host whose name starts "gateway"
	@#     allowed_dns.=gateway=  every host with "gateway" anywhere in it
	@#     allowed_dns.gateway3   that host alone (no '=', so exact)
	@#     allowed_dns.=          every target
	@#
	@# All files matching the target are appended verbatim, sorted, so a reader
	@# key can be scoped to the machines that should honour it instead of the
	@# whole fleet. Editing allowed_dns ON THE TARGET does not survive: this step
	@# rewrites it on every install, by design, so the fleet has one source.
	pub=$(EVENT_KEY_PUB); \
	[ -r "$$pub" ] || pub=/etc/ssh/ssh_host_ed25519_key.pub; \
	if [ -n "$$pub" ] && [ -r "$$pub" ]; then \
	  who=$$(hostname -s); \
	  tgt='$(TARGET)'; tgt=$${tgt##*@}; \
	  extras=; \
	  for x in /etc/net-mgr/allowed_dns.*; do \
	    [ -r "$$x" ] || continue; \
	    pat=$${x##*/allowed_dns.}; \
	    glob=`printf '%s' "$$pat" | tr '=' '*'`; \
	    case "$$tgt" in $$glob) : ;; *) continue ;; esac; \
	    extras="$$extras $$x"; \
	  done; \
	  echo "==> $(TARGET): allowed_dns <- [updaters] $$who$$([ -n "$$extras" ] && echo " +$$extras")"; \
	  { echo "# Managed by net-mgr install-on from $$who - local edits here are"; \
	    echo "# overwritten. authorized_keys format: <type> <key> [principal]."; \
	    echo "# Add keys on $$who as /etc/net-mgr/allowed_dns.<host>,"; \
	    echo "# or allowed_dns.<prefix>= to cover several (e.g. allowed_dns.gateway=)."; \
	    echo "[updaters]"; \
	    awk -v w="$$who" '{print $$1, $$2, "netmgr@" w}' "$$pub"; \
	    for x in $$extras; do echo; cat "$$x"; done; \
	    true; } \
	  | ssh $(SSHOPTS) $(SSHTGT) "$(SUDO) sh -c 'mkdir -p /etc/net-mgr && cat > /etc/net-mgr/allowed_dns && chmod 0644 /etc/net-mgr/allowed_dns && rm -f /etc/net-mgr/event-allowed_signers'" \
	    || echo "  *** allowed_dns push failed (continuing)"; \
	else \
	  echo "==> $(TARGET): no readable $$pub - event socket left ungated"; \
	fi
	@echo "==> $(TARGET): $(SUDO) make -C $(REMOTE_TMP) install $(MAKEARGS)"
	@ssh $(RUNOPTS) $(SSHTGT) "$(SUDO) make -C $(REMOTE_TMP) install $(MAKEARGS)"
	@# swap-dnsmasq - ship the fork's swap tool if THIS host has it.
	@# net-mgr-dnsmasq-switch calls $(DNSMASQ_DEST)/swap-dnsmasq, and that shim is
	@# what OBSERVE kind=dnsmasq_switch drives - the only remote lever for
	@# restarting dnsmasq on a gateway with no ssh. The BINARY has to be built on
	@# the target (remake reads its compile options from the target's own packaged
	@# dnsmasq, so it cannot be built here and copied), but the swap script is
	@# plain host-agnostic shell, so it can and should ride along with every
	@# deployment. gateway3 sat with /usr/local/sbin/dnsmasq present and no
	@# swap-dnsmasq, which turned the switch into a no-op that printed a TODO
	@# nobody was reading - the binary being there is what made it look fine.
	@# Best-effort: a net-mgr upgrade must not fail because this extra did not
	@# land, but it must not skip in silence either.
	@if [ -x "$(DNSMASQ_REPO)/swap-dnsmasq" ]; then \
	  echo "==> $(TARGET): swap-dnsmasq -> $(DNSMASQ_DEST)/"; \
	  ssh $(SSHOPTS) $(SSHTGT) "$(SUDO) mkdir -p $(DNSMASQ_DEST)" \
	    && rsync -az --rsync-path="$(SUDO) rsync" -e "ssh $(SSHOPTS)" \
	         "$(DNSMASQ_REPO)/swap-dnsmasq" $(SSHTGT):$(DNSMASQ_DEST)/ \
	    && ssh $(SSHOPTS) $(SSHTGT) "$(SUDO) chmod 755 $(DNSMASQ_DEST)/swap-dnsmasq" \
	    && ssh $(SSHOPTS) $(SSHTGT) "test -x $(DNSMASQ_DEST)/swap-dnsmasq" \
	    && echo "==> $(TARGET): swap-dnsmasq installed" \
	    || echo "  *** $(TARGET): swap-dnsmasq did NOT land - dnsmasq_switch variant=custom will have nothing to call on $(TARGET)"; \
	else \
	  echo "==> $(TARGET): no $(DNSMASQ_REPO)/swap-dnsmasq on this host - skipping (dnsmasq_switch variant=custom would have nothing to call)"; \
	fi
	@if [ "$(KEEP)" = "1" ]; then \
	  echo "==> $(TARGET): leaving $(REMOTE_TMP) in place (KEEP=1)"; \
	else \
	  echo "==> $(TARGET): cleaning up $(REMOTE_TMP)"; \
	  ssh $(SSHOPTS) $(SSHTGT) "rm -rf $(REMOTE_TMP)"; \
	fi
	@echo "==> $(TARGET): install-on done"

# --- deploy to the whole fleet from [deploy] in the config -----------
#   make deploy                         # uses [deploy] hosts in $(DEPLOY_CONF)
#   make deploy DEPLOY_CONF=./my.conf   # a different config file
# Reads hosts/sudo/ssh_opts/make_args from the [deploy] section and runs
# install-on for each host. Edit the config once; deploy with one command.
deploy: .version
	@command -v perl >/dev/null 2>&1 || { echo "perl required for 'make deploy'"; exit 1; }
	@cfg='$(DEPLOY_CONF)'; \
	[ -f "$$cfg" ] || { echo "config '$$cfg' not found (set DEPLOY_CONF=)"; exit 2; }; \
	get() { perl -Ilib -MNetMgr::Config -e \
	  'my $$c=NetMgr::Config->load($$ARGV[0]); my $$v=$$c->{deploy}{$$ARGV[1]}//q(); $$v=~s/^\s+|\s+$$//g; print $$v' \
	  "$$cfg" "$$1"; }; \
	entries=`perl -Ilib -MNetMgr::Config -e \
	  'my $$c=NetMgr::Config->load($$ARGV[0]); my $$h=$$c->{deploy}{hosts}//q(); while($$h=~/([^,()]+(?:\([^)]*\))?)/g){ my $$e=$$1; $$e=~s/\s+//g; print "$$e\n" if length $$e }' \
	  "$$cfg"`; \
	if [ -z "$$entries" ]; then \
	  echo "No [deploy] hosts in $$cfg. Add e.g.:"; \
	  echo "  [deploy]"; echo "  hosts = nas3, bigsony, workhorse(FORCE=1,CYGWIN=1)"; echo "  sudo  = sudo   # optional"; \
	  exit 2; \
	fi; \
	sudo_v=`get sudo`; sshopts_v=`get ssh_opts`; makeargs_v=`get make_args`; \
	echo "==> deploy (sudo='$$sudo_v' ssh='$$sshopts_v' default make_args='$$makeargs_v'; per-host (..) overrides)"; \
	failed=''; \
	for entry in $$entries; do \
	  h="$${entry%%(*}"; \
	  case "$$entry" in \
	    *\(*\)) a="$${entry#*(}"; a="$${a%)}"; margs=`echo "$$a" | tr ',' ' '`;; \
	    *)      margs="$$makeargs_v";; \
	  esac; \
	  echo; echo "===== $$h (make_args='$$margs') ====="; \
	  $(MAKE) --no-print-directory install-on TARGET="$$h" \
	      SUDO="$$sudo_v" SSHOPTS="$$sshopts_v" MAKEARGS="$$margs" \
	    || { echo "deploy: $$h FAILED — continuing"; failed="$$failed $$h"; }; \
	done; \
	if [ -n "$$failed" ]; then \
	  echo; echo "==> deploy finished with FAILURES:$$failed"; exit 1; \
	fi; \
	echo; echo "==> deploy complete"


# --- our patched dnsmasq to the DHCP servers -------------------------
#   make install-dnsmasq-on TARGET=gateway3            # dry run, shows the plan
#   make install-dnsmasq-on TARGET=gateway3 CONFIRM=1  # actually do it
#   make deploy-dnsmasq CONFIRM=1                      # every dnsmasq_hosts entry
#
# net-mgr's own deploy ships perl and leaves the DHCP server running. This
# ships the DHCP server binary itself. It installs to /usr/local/sbin/dnsmasq
# and does NOT touch the running server: that is the convention swap-dnsmasq
# already set, with the distro binary left at /usr/sbin/dnsmasq. Activation
# is a separate, reversible step: net-cluster dnsmasq-switch variant=custom
# (revert with variant=stock). Hosts must still be listed in [deploy]
# dnsmasq_hosts, never plain 'hosts', and CONFIRM=1 passed.
#
# The source is a checkout of our fork on THIS host ([deploy] dnsmasq_repo,
# default /usr/local/src/dnsmasq). It is rsynced to the target and built
# THERE, so the binary matches the target's libc and architecture instead of
# the hub's - the gateways have no checkout of their own and cannot self-build.
DNSMASQ_REPO   ?= /usr/local/src/dnsmasq
DNSMASQ_DEST   ?= /usr/local/src/dnsmasq
DNSMASQ_URL    ?= https://github.com/kev-cam/dnsmasq
DNSMASQ_BRANCH ?= aws

install-dnsmasq-on:
	@if [ -z "$(TARGET)" ]; then \
	  echo "Usage: make install-dnsmasq-on TARGET=host [CONFIRM=1] [SUDO=sudo]"; exit 2; \
	fi
	@# A missing repo is not an error: the fork is public, so the hub can fetch
	@# it itself (see install-dnsmasq-go). An EXISTING tree that is not the fork
	@# is refused, so a stock checkout can never be pushed over a patched build.
	@if [ -e "$(DNSMASQ_REPO)" ] && [ ! -f "$(DNSMASQ_REPO)/src/event-socket.c" ]; then \
	  echo "$(DNSMASQ_REPO) exists but is not our dnsmasq fork (no src/event-socket.c)"; \
	  exit 2; \
	fi
	$(eval SSHTGT := $(shell t='$(TARGET)'; h=$${t##*@}; pre=$${t%$$h}; nl='$(NETLOOKUP)'; [ -n "$$nl" ] && ! command -v "$$nl" >/dev/null 2>&1 && nl=./bin/net-lookup; if [ -z "$$nl" ] || printf '%s' "$$h" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$$|:'; then printf '%s' "$$t"; else ip=$$($$nl "$$h" 2>/dev/null | head -1); [ -z "$$ip" ] && ip=$$($$nl "$${h%-*}" 2>/dev/null | head -1); [ -n "$$ip" ] && printf '%s' "$$pre$$ip" || printf '%s' "$$t"; fi))
	@echo "==> $(TARGET) ($(SSHTGT)): dnsmasq fork from $(DNSMASQ_REPO)"
	@# The guard has to switch TARGETS, not just exit: each recipe line runs in
	@# its own shell, so an `exit 0` here would end only this line and make would
	@# carry on to the rsync. That is exactly how a dry run reached a live
	@# gateway during testing.
	@if [ "$(CONFIRM)" != "1" ]; then \
	  echo "    DRY RUN. This would rsync the tree, build it on $(TARGET),"; \
	  echo "    verify it, install to /usr/local/sbin/dnsmasq, and ensure"; \
	  echo "    netmgr= is set. The RUNNING DHCP server is left alone -"; \
	  echo "    activate separately with dnsmasq-switch variant=custom."; \
	  echo "    Re-run with CONFIRM=1 to proceed."; \
	else \
	  $(MAKE) --no-print-directory install-dnsmasq-go TARGET="$(TARGET)" \
	    SSHTGT="$(SSHTGT)" SUDO="$(SUDO)" SSHOPTS="$(SSHOPTS)" \
	    DNSMASQ_REPO="$(DNSMASQ_REPO)" DNSMASQ_DEST="$(DNSMASQ_DEST)"; \
	fi

# The steps that actually touch the target. Reachable only through
# install-dnsmasq-on with CONFIRM=1, which passes SSHTGT down already resolved.
install-dnsmasq-go:
	@[ -n "$(SSHTGT)" ] || { echo "install-dnsmasq-go: call install-dnsmasq-on, not this"; exit 2; }
	@# Fetch the fork if the hub has no copy. kev-cam/dnsmasq is public and its
	@# default branch IS the fork, so this needs no deploy key - the gateways
	@# having no checkout was the whole reason the patched build could only ever
	@# be made by hand. Refreshing an existing tree is opt-in (DNSMASQ_PULL=1)
	@# so a deploy never silently ships something newer than was reviewed.
	@if [ ! -d "$(DNSMASQ_REPO)/.git" ]; then \
	  echo "==> cloning $(DNSMASQ_URL) ($(DNSMASQ_BRANCH)) -> $(DNSMASQ_REPO)"; \
	  git clone --quiet --branch $(DNSMASQ_BRANCH) $(DNSMASQ_URL) $(DNSMASQ_REPO) \
	    || { echo "  *** clone failed"; exit 2; }; \
	elif [ "$(DNSMASQ_PULL)" = "1" ]; then \
	  echo "==> refreshing $(DNSMASQ_REPO)"; \
	  git -C $(DNSMASQ_REPO) pull --ff-only --quiet || { echo "  *** pull failed"; exit 2; }; \
	fi
	@[ -f "$(DNSMASQ_REPO)/src/event-socket.c" ] || { \
	  echo "  *** $(DNSMASQ_REPO) is not our dnsmasq fork after preparation"; exit 2; }
	@echo "==> source: $(DNSMASQ_REPO) @ `git -C $(DNSMASQ_REPO) log --oneline -1 2>/dev/null`"
	@# The tree goes to /usr/local/src/dnsmasq, not a scratch dir, for two
	@# reasons: it is where this fleet has always rsynced it (gateway2 still has
	@# such a tree, .git-less, from 2026-08-17), and net-mgr-dnsmasq-switch looks
	@# for /usr/local/src/dnsmasq/swap-dnsmasq. Put the source anywhere else and
	@# the binary installs fine but the SWITCH has nothing to call - gateway2 is
	@# in exactly that state today, with a tree but no swap-dnsmasq.
	@echo "==> $(TARGET): rsync $(DNSMASQ_REPO) -> $(DNSMASQ_DEST)"
	@ssh $(SSHOPTS) $(SSHTGT) "$(SUDO) mkdir -p $(DNSMASQ_DEST)" || exit 2
	@rsync -az --delete --exclude='.git/' --exclude='*.o' --exclude='src/dnsmasq' \
	  --rsync-path="$(SUDO) rsync" -e "ssh $(SSHOPTS)" \
	  $(DNSMASQ_REPO)/ $(SSHTGT):$(DNSMASQ_DEST)/ || exit 2
	@# Build with the fork's own ./remake, NOT plain make. remake reads the
	@# compile-time options out of the TARGET's /usr/sbin/dnsmasq --version and
	@# rebuilds with the same set, so swap-dnsmasq can run the local build with
	@# the packaged unit's argv (DNSSEC --trust-anchor= and friends) unfiltered.
	@# That is also why the build cannot be done on another machine and copied:
	@# the options are a property of the target, not of the builder.
	@echo "==> $(TARGET): ./remake install (options taken from the target's own dnsmasq)"
	@ssh $(SSHOPTS) $(SSHTGT) "$(SUDO) sh -c 'cd $(DNSMASQ_DEST) && ./remake install'" \
	  || { echo "  *** remake failed on $(TARGET) (no toolchain, or no packaged dnsmasq to read options from)"; exit 2; }
	@# Verify what landed, before anything is switched to it.
	@echo "==> $(TARGET): verifying /usr/local/sbin/dnsmasq"
	@ssh $(SSHOPTS) $(SSHTGT) "/usr/local/sbin/dnsmasq --version >/dev/null 2>&1" \
	  || { echo "  *** installed binary does not run on $(TARGET) - refusing to go further"; exit 3; }
	@ssh $(SSHOPTS) $(SSHTGT) "strings /usr/local/sbin/dnsmasq | grep -q 'AUTH-REQUIRED'" \
	  || { echo "  *** installed binary has no auth gate - wrong source?"; exit 3; }
	@ssh $(SSHOPTS) $(SSHTGT) "test -x $(DNSMASQ_DEST)/swap-dnsmasq" \
	  || { echo "  *** $(DNSMASQ_DEST)/swap-dnsmasq missing - dnsmasq-switch would fail"; exit 3; }
	@echo "==> $(TARGET): installing to /usr/local/sbin (running server untouched)"
	@rsync -az -e "ssh $(SSHOPTS)" sbin/net-mgr-dnsmasq-install $(SSHTGT):/tmp/
	@ssh $(SSHOPTS) $(SSHTGT) "$(SUDO) sh /tmp/net-mgr-dnsmasq-install $(DNSMASQ_DEST)"
	@echo "==> $(TARGET): dnsmasq install done"

# Every host in [deploy] dnsmasq_hosts. Kept separate from 'hosts' so that a
# routine `make deploy` can never restart a DHCP server as a side effect.
deploy-dnsmasq:
	@command -v perl >/dev/null 2>&1 || { echo "perl required for 'make deploy-dnsmasq'"; exit 1; }
	@cfg='$(DEPLOY_CONF)'; \
	[ -f "$$cfg" ] || { echo "config '$$cfg' not found (set DEPLOY_CONF=)"; exit 2; }; \
	get() { perl -Ilib -MNetMgr::Config -e \
	  'my $$c=NetMgr::Config->load($$ARGV[0]); my $$v=$$c->{deploy}{$$ARGV[1]}//q(); $$v=~s/^\s+|\s+$$//g; print $$v' \
	  "$$cfg" "$$1"; }; \
	hosts=`get dnsmasq_hosts | tr ',' ' '`; \
	if [ -z "$$hosts" ]; then \
	  echo "No [deploy] dnsmasq_hosts in $$cfg. Add e.g.:"; \
	  echo "  [deploy]"; echo "  dnsmasq_hosts = gateway3"; \
	  echo "(deliberately separate from 'hosts': installing dnsmasq restarts DHCP)"; \
	  exit 2; \
	fi; \
	sudo_v=`get sudo`; sshopts_v=`get ssh_opts`; repo_v=`get dnsmasq_repo`; \
	[ -n "$$repo_v" ] || repo_v='$(DNSMASQ_REPO)'; \
	echo "==> deploy-dnsmasq (repo='$$repo_v' confirm='$(CONFIRM)') hosts:$$hosts"; \
	failed=''; \
	for h in $$hosts; do \
	  echo; echo "===== $$h ====="; \
	  $(MAKE) --no-print-directory install-dnsmasq-on TARGET="$$h" \
	      SUDO="$$sudo_v" SSHOPTS="$$sshopts_v" DNSMASQ_REPO="$$repo_v" CONFIRM="$(CONFIRM)" \
	    || { echo "deploy-dnsmasq: $$h FAILED — continuing"; failed="$$failed $$h"; }; \
	done; \
	if [ -n "$$failed" ]; then echo; echo "==> deploy-dnsmasq FAILURES:$$failed"; exit 1; fi; \
	echo; echo "==> deploy-dnsmasq complete"

# --- xpra-pod net-mgr image -----------------------------------------
#   make pod-image                       # build for the host's flavor
#   make pod-image POD_FLAVOR=ubuntu-noble
# Builds xpra-pod:<flavor>+net-mgr: the generic xpra-pod base (built first if
# absent) plus the net-mgr client tools, Perl/Tk, and tmux (see pod/Containerfile).
# Run a pod whose app shows through Xpra with:
#   xpra-pod run nc --flavor <flavor>+net-mgr -c 'net-chat --gui --server <srv>'
pod-image:
	@command -v podman >/dev/null 2>&1 || { echo "podman required for pod-image"; exit 1; }
	@command -v xpra-pod-build >/dev/null 2>&1 \
	  || { echo "xpra-pod-build not found (install the xpra-pod toolset)"; exit 1; }
	@flavor='$(POD_FLAVOR)'; \
	[ -n "$$flavor" ] \
	  || flavor=`xpra-pod-build --help 2>&1 | sed -n 's/^Detected flavor on this host: //p'`; \
	[ -n "$$flavor" ] \
	  || { echo "couldn't detect flavor; pass POD_FLAVOR= (xpra-pod-build --list)"; exit 2; }; \
	podman image exists "xpra-pod:$$flavor" || xpra-pod-build --flavor "$$flavor"; \
	echo "==> building xpra-pod:$$flavor+net-mgr"; \
	podman build -t "xpra-pod:$$flavor+net-mgr" --build-arg FLAVOR="$$flavor" \
	    -f pod/Containerfile . || exit 1; \
	echo; echo "==> built xpra-pod:$$flavor+net-mgr. Launch (app shows via Xpra):"; \
	echo "    xpra-pod run nc --flavor $$flavor+net-mgr -c 'net-chat --gui --server <srv>'"

# --- setup (interactive DB + creds bootstrap) ------------------------
setup:
	@if [ "$$(id -u)" != "0" ]; then \
	  echo "setup must run as root (it writes /etc/net-mgr/root.conf)"; exit 1; \
	fi
	$(DESTDIR)$(SBINDIR)/net-mgr-setup

# --- uninstall (does not remove /etc/net-mgr/ or /root/.my.cnf) ---
uninstall:
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null 2>&1; then \
	  for u in $(UNITS); do \
	    systemctl disable --now "$$u" 2>/dev/null || true; \
	  done; \
	fi
	@for f in $(BINS);      do rm -fv $(DESTDIR)$(BINDIR)/$$f;      done
	@for f in $(SBINS);     do rm -fv $(DESTDIR)$(SBINDIR)/$$f;     done
	@for f in $(RECOVERYS); do rm -fv $(DESTDIR)$(RECOVERYDIR)/$$f; done
	-@rmdir $(DESTDIR)$(RECOVERYDIR) 2>/dev/null || true
	-@rmdir $(DESTDIR)$(PREFIX)/lib/net-mgr 2>/dev/null || true
	@for f in $(LIBS);  do rm -fv $(DESTDIR)$(PERL5DIR)/$$f; done
	@for f in $(UNITS); do rm -fv $(DESTDIR)$(UNITDIR)/$$f; done
	@for f in $(SLEEPHOOKS); do rm -fv $(DESTDIR)$(SLEEPDIR)/$$f; done
	@for f in $(MAN1S); do rm -fv $(DESTDIR)$(MANDIR)/man1/$$f; done
	@for l in $(RUN_APP_LINKS); do rm -fv $(DESTDIR)$(MANDIR)/man1/$$l.1; done
	@for f in $(MAN7S); do rm -fv $(DESTDIR)$(MANDIR)/man7/$$f; done
	@rm -fv $(DESTDIR)$(CGIDIR)/net-mgr-web.cgi 2>/dev/null || true
	@rm -fv $(DESTDIR)$(APACHE_CONF_DIR)/net-mgr.conf 2>/dev/null || true
	@rm -fv $(DESTDIR)$(SHAREDIR)/sql/schema.sql
	@rm -fv $(DESTDIR)$(SHAREDIR)/version
	-@rmdir $(DESTDIR)$(PERL5DIR)/NetMgr/Producer 2>/dev/null || true
	-@rmdir $(DESTDIR)$(PERL5DIR)/NetMgr          2>/dev/null || true
	-@rmdir $(DESTDIR)$(SHAREDIR)/sql             2>/dev/null || true
	-@rmdir $(DESTDIR)$(SHAREDIR)                 2>/dev/null || true
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null 2>&1; then \
	  systemctl daemon-reload; \
	fi
	@echo
	@echo "Kept: $(DESTDIR)$(SYSCONFDIR)/net-mgr/ (remove manually if desired)"

# --- tests / lint ----------------------------------------------------
test:
	prove -Ilib t/

check:
	@for f in $(LIBS);      do perl -Ilib -c lib/$$f      || exit 1; done
	@for f in $(BINS);      do perl -Ilib -c bin/$$f      || exit 1; done
	@for f in $(SBINS);     do perl -Ilib -c sbin/$$f     || exit 1; done
	@for f in $(RECOVERYS); do perl -Ilib -c recovery/$$f || exit 1; done
	@echo "compile: ok"

clean:
	@rm -f .version

help: list
