#!/usr/bin/env bash
#
# tests/cycle.sh PHASE - one step of a lockdown test. Runs INSIDE the test
# container or VM, as root, from the copy of the repo at /src. The host
# scripts (containers.sh, vms.sh) call the phases in order:
#
#   prep       install what lockdown would install and start sshd, so the
#              "before" snapshot already includes them (rollback never
#              uninstalls packages)
#   snapshot NAME   record the state lockdown may touch in $WORK/NAME
#   dryrun     lockdown --dry-run
#   apply      lockdown for real (keys only, port 443 opened)
#   check      assert the hardening is in place
#   rollback   lockdown --rollback
#   compare    diff the "before" and "after" snapshots
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=/var/tmp/lockdown-test
LOCKDOWN_ARGS=${LOCKDOWN_ARGS---skip-upgrade}   # set but empty: upgrade too
mkdir -p "$WORK"

. /etc/os-release
case " $ID ${ID_LIKE:-} " in
	*" debian "*|*" ubuntu "*) FAMILY=debian ;;
	*" arch "*)                FAMILY=arch ;;
	*)                         FAMILY=rhel ;;
esac
IN_CONTAINER=0
if systemd-detect-virt --container --quiet 2>/dev/null; then IN_CONTAINER=1; fi

FAILS=0
ok()   { echo "  ok   $*"; }
bad()  { echo "  FAIL $*"; FAILS=$((FAILS + 1)); }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }

prep() {
	case $FAMILY in
		rhel)
			local auto=dnf-automatic
			if [[ $(readlink -f "$(command -v dnf)") == *dnf5 ]]; then auto=dnf5-plugin-automatic; fi
			dnf -y -q install openssh-server firewalld "$auto"
			systemctl enable --now sshd ;;
		debian)
			apt-get -q update
			DEBIAN_FRONTEND=noninteractive apt-get -y -q install openssh-server ufw unattended-upgrades
			mkdir -p -m 0755 /run/sshd ;;   # lockdown creates it too; sshd -T needs it
		arch)
			pacman -Syu --needed --noconfirm openssh ufw
			systemctl enable --now sshd ;;
	esac
}

snapshot() {
	local out=$WORK/$1 f u
	{
		echo "## files"
		# ufw reset and firewalld keep their own timestamped/.old backups;
		# those are expected leftovers, not something lockdown restores.
		find /etc/ssh /etc/sysctl.d /etc/firewalld /etc/ufw /etc/default/ufw \
			/etc/apt/apt.conf.d /etc/dnf/automatic.conf -type f \
			! -name '*.old' ! -name '*.rules.[0-9]*' ! -name 'ssh_host_*' 2>/dev/null |
			sort | while read -r f; do sha256sum "$f"; done || true   # some paths are per-distro
		echo "## units"
		for u in sshd ssh ssh.socket firewalld ufw nftables iptables ip6tables \
			dnf-automatic.timer dnf5-automatic.timer; do
			echo "$u $(systemctl is-enabled "$u" 2>/dev/null || true) $(systemctl is-active "$u" 2>/dev/null || true)"
		done
		echo "## sysctl"
		sed -n 's/^\([a-z][a-z0-9_.]*\) = .*/\1/p' "$SRC/lib/linux-lockdown.sh" |
			while read -r f; do echo "$f=$(sysctl -n "$f" 2>/dev/null || echo '?')"; done
		echo "## sshd -T"
		sshd -T 2>/dev/null | sort || echo "sshd -T failed"
		echo "## firewall"
		if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
			firewall-cmd --list-all
		fi
		if command -v ufw >/dev/null; then ufw status verbose; fi
	} >"$out"
	echo "snapshot saved to $out"
}

do_check() {
	local t
	t=$(sshd -T | tr '[:upper:]' '[:lower:]')   # 10.6+ prints mixed case
	check "sshd: root login off"          grep -qx 'permitrootlogin no' <<<"$t"
	check "sshd: MaxAuthTries 3"          grep -qx 'maxauthtries 3' <<<"$t"
	check "sshd: password logins off"     grep -qx 'passwordauthentication no' <<<"$t"
	check "sshd: banner"                  grep -qx 'banner /etc/ssh/sshd-banner' <<<"$t"
	case $FAMILY in
		rhel)
			check "firewalld running"         firewall-cmd --state
			check "firewalld: 443/tcp open"   bash -c 'firewall-cmd --list-ports | grep -qw 443/tcp'
			check "auto-update timer enabled" bash -c 'systemctl is-enabled --quiet dnf-automatic.timer || systemctl is-enabled --quiet dnf5-automatic.timer' ;;
		debian|arch)
			check "ufw active"                bash -c 'ufw status | grep -q "Status: active"'
			check "ufw: 443 open"             bash -c 'ufw status | grep -q "^443"'
			check "ufw: ssh rate-limited"     bash -c 'ufw status | grep -q LIMIT' ;;
	esac
	if [[ $FAMILY == debian ]]; then
		check "unattended-upgrades on"     grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades
	fi
	if [[ $FAMILY == arch ]]; then
		check "ufw enabled at boot"        systemctl is-enabled --quiet ufw
	fi
	check "sysctl file installed"         test -s /etc/sysctl.d/90-lockdown.conf
	if ((IN_CONTAINER)); then
		echo "  skip kernel values (read-only /proc/sys in a container)"
	else
		check "sysctl: kptr_restrict = 2" test "$(sysctl -n kernel.kptr_restrict)" = 2
	fi
	check "run recorded"                  bash -c "bash '$SRC/lockdown.sh' --list-runs | grep -q active"
}

compare() {
	if diff -u "$WORK/before" "$WORK/after"; then
		ok "state after rollback matches state before lockdown"
	else
		bad "state after rollback differs (diff above)"
	fi
}

case ${1:-} in
	prep)     prep ;;
	snapshot) snapshot "${2:?snapshot NAME}" ;;
	dryrun)   bash "$SRC/lockdown.sh" --dry-run -p 443 -k ;;
	# shellcheck disable=SC2086
	apply)    bash "$SRC/lockdown.sh" --yes -p 443 -k $LOCKDOWN_ARGS ;;
	check)    do_check ;;
	rollback) bash "$SRC/lockdown.sh" --rollback --yes ;;
	compare)  compare ;;
	*)        echo "usage: $0 prep|snapshot NAME|dryrun|apply|check|rollback|compare" >&2; exit 2 ;;
esac
((FAILS == 0))
