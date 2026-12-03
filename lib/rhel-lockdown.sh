# shellcheck shell=bash
#
# lib/rhel-lockdown.sh - RHEL family support for lockdown.sh
# RHEL, Rocky, AlmaLinux, CentOS Stream 8+ and Fedora:
# dnf, firewalld, dnf-automatic, SELinux.
#
# Sourced by lockdown.sh after linux-lockdown.sh; see that file for the hooks.
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	echo "This file is part of lockdown; run lockdown.sh instead." >&2
	exit 1
fi

SSH_SERVICE=sshd
SSH_ENABLE_ON_APPLY=1
FIREWALL_PKGS=(firewalld)
# Fedora 41+ ships dnf5, whose automatic plugin is packaged separately.
if [[ $(readlink -f "$(command -v dnf 2>/dev/null || echo /nonexistent)") == *dnf5 ]]; then
	AUTOUPDATE_PKGS=(dnf5-plugin-automatic)
else
	AUTOUPDATE_PKGS=(dnf-automatic)
fi

distro_check() {
	local major=${OS_VERSION_ID%%.*}
	if [[ $OS_ID != fedora ]] && [[ $major =~ ^[0-9]+$ ]] && ((major < 8)); then
		die "$OS_NAME is end-of-life; RHEL-family 8 or newer is required"
	fi
	command -v dnf >/dev/null || die "dnf not found"
}

distro_pkg_install()   { run dnf -y install "$@"; }
distro_pkg_installed() { rpm -q "$1" >/dev/null 2>&1; }

platform_upgrade() {
	log "installing pending updates"
	run dnf -y upgrade --refresh
}

### firewalld ###

platform_firewall() {
	local zone="public" svc port keep_svcs=" dhcpv6-client " cur_svcs="" cur_ports=""
	local want_ports="" legacy

	# The original (2011) lockdown used the legacy iptables service.
	for legacy in iptables ip6tables; do
		if systemctl is-enabled --quiet "$legacy" 2>/dev/null; then
			log "disabling legacy $legacy service in favor of firewalld"
			save_unit "$legacy"
			run systemctl disable --now "$legacy"
		fi
	done

	save_unit firewalld
	run systemctl enable --now firewalld

	if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
		zone=$(firewall-cmd --get-default-zone)
		cur_svcs=$(firewall-cmd --permanent --zone="$zone" --list-services)
		cur_ports=$(firewall-cmd --permanent --zone="$zone" --list-ports)
	fi
	log "firewalld: default-deny inbound in zone '$zone'"
	# Permanent zone changes land here; if it doesn't exist yet the zone is
	# using the packaged default and rollback simply deletes our copy.
	save_file "/etc/firewalld/zones/$zone.xml"

	for port in $(ssh_ports); do
		if [[ $port == 22 ]]; then keep_svcs+="ssh "; else want_ports+=" $port/tcp"; fi
	done
	want_ports+=" ${EXTRA_PORTS[*]+${EXTRA_PORTS[*]}} "

	for svc in $cur_svcs; do
		if [[ $keep_svcs != *" $svc "* ]]; then
			log "closing service '$svc'"
			run firewall-cmd --permanent --zone="$zone" --remove-service="$svc"
		fi
	done
	for port in $cur_ports; do
		if [[ $want_ports != *" $port "* ]]; then
			log "closing port $port"
			run firewall-cmd --permanent --zone="$zone" --remove-port="$port"
		fi
	done
	for svc in $keep_svcs; do
		run firewall-cmd --permanent --zone="$zone" --add-service="$svc"
	done
	for port in $want_ports; do
		run firewall-cmd --permanent --zone="$zone" --add-port="$port"
	done
	run firewall-cmd --reload
}

### dnf-automatic ###

platform_auto_updates() {
	local conf=/etc/dnf/automatic.conf timer
	if [[ -f $conf ]] && grep -q '^\[commands\]' "$conf"; then
		save_file "$conf"
		run sed -i -E \
			-e 's/^#?[[:space:]]*upgrade_type[[:space:]]*=.*/upgrade_type = security/' \
			-e 's/^#?[[:space:]]*apply_updates[[:space:]]*=.*/apply_updates = yes/' "$conf"
		# Older files may not list the keys at all.
		grep -q '^upgrade_type' "$conf" || run sed -i '/^\[commands\]/a upgrade_type = security' "$conf"
		grep -q '^apply_updates' "$conf" || run sed -i '/^\[commands\]/a apply_updates = yes' "$conf"
	else
		printf '[commands]\nupgrade_type = security\napply_updates = yes\n' | write_file "$conf"
	fi
	timer=dnf-automatic.timer
	if unit_exists dnf5-automatic.timer; then timer=dnf5-automatic.timer; fi
	save_unit "$timer"
	run systemctl enable --now "$timer"
	log "automatic security updates enabled ($timer)"
}

platform_report() {
	command -v getenforce >/dev/null || return 0
	local mode
	mode=$(getenforce)
	if [[ $mode == Enforcing ]]; then
		log "SELinux: Enforcing"
	else
		warn "SELinux is $mode. Set SELINUX=enforcing in /etc/selinux/config (needs a relabel and reboot)."
	fi
}

### rollback ###

distro_restore_entry() { return 1; }   # nothing RHEL-specific in the manifest

distro_rollback_finish() {
	# Reload firewalld if its zone files were restored.
	if awk 'BEGIN { FS = "\t" } $1 == "file" && $2 ~ /^\/etc\/firewalld\// { f = 1 } END { exit !f }' "$1/manifest" &&
		systemctl is-active --quiet firewalld; then
		run firewall-cmd --reload
	fi
}
