# shellcheck shell=bash
#
# lib/debian-lockdown.sh - Debian family support for lockdown.sh
# Debian 11+, Ubuntu 20.04+: apt, ufw, unattended-upgrades, AppArmor.
#
# Sourced by lockdown.sh after linux-lockdown.sh and ufw-lockdown.sh; see
# linux-lockdown.sh for the hooks.
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	echo "This file is part of lockdown; run lockdown.sh instead." >&2
	exit 1
fi

export DEBIAN_FRONTEND=noninteractive
SSH_SERVICE=ssh
SSH_ENABLE_ON_APPLY=0   # the package enables it; Ubuntu 24.04+ uses socket activation
FIREWALL_PKGS=(ufw)
AUTOUPDATE_PKGS=(unattended-upgrades)
APT_UPDATED=0

distro_check() {
	command -v apt-get >/dev/null || die "apt-get not found"
	# With socket activation (Ubuntu 24.04+) ssh.service, which creates
	# /run/sshd, may not have run since boot, and sshd -t/-T refuse to work
	# without it. It is an empty runtime directory on tmpfs.
	if [[ ! -d /run/sshd ]] && command -v sshd >/dev/null; then
		mkdir -p -m 0755 /run/sshd
	fi
}

apt_update() {
	((APT_UPDATED)) && return 0
	run apt-get update
	APT_UPDATED=1
}

distro_pkg_install() {
	apt_update
	run apt-get -y install "$@"
}

distro_pkg_installed() {
	[[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null) == "install ok installed" ]]
}

platform_upgrade() {
	log "installing pending updates"
	apt_update
	run apt-get -y -o Dpkg::Options::=--force-confold upgrade
}

### ufw ###

platform_firewall() { ufw_firewall; }

### unattended-upgrades ###

platform_auto_updates() {
	write_file /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
	log "unattended-upgrades enabled (security origin by default)"
}

platform_report() {
	if command -v aa-enabled >/dev/null && aa-enabled --quiet 2>/dev/null; then
		log "AppArmor: enabled"
	else
		warn "AppArmor does not appear to be enabled"
	fi
}

### rollback ###

distro_restore_entry()   { ufw_restore_entry "$@"; }
distro_rollback_finish() { ufw_rollback_finish; }
