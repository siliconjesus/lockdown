# shellcheck shell=bash
#
# lib/debian-lockdown.sh - Debian family support for lockdown.sh
# Debian 11+, Ubuntu 20.04+: apt, ufw, unattended-upgrades, AppArmor.
#
# Sourced by lockdown.sh after linux-lockdown.sh; see that file for the hooks.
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
UFW_PREV=""             # ufw active state from the manifest, during rollback

distro_check() {
	command -v apt-get >/dev/null || die "apt-get not found"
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

platform_firewall() {
	local port f was_active=no
	if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then
		was_active=yes
		log "ufw: current rules (these will be replaced):"
		ufw status numbered | sed 's/^/    | /'
	fi
	# 'ufw default' edits /etc/default/ufw, 'ufw logging' edits ufw.conf, and
	# reset/allow/limit rewrite the rules files.
	for f in /etc/default/ufw /etc/ufw/ufw.conf /etc/ufw/*.rules; do
		if [[ -e $f ]]; then save_file "$f"; fi
	done
	record ufw "$was_active"
	# reset disables ufw (backing up its rule files), so nothing below can
	# lock us out until the final enable, by which point SSH is allowed.
	run ufw --force reset
	run ufw default deny incoming
	run ufw default allow outgoing
	run ufw default deny routed
	for port in $(ssh_ports); do
		run ufw limit "$port/tcp" comment 'ssh (lockdown)'
	done
	for port in ${EXTRA_PORTS[@]+"${EXTRA_PORTS[@]}"}; do
		run ufw allow "$port" comment 'lockdown'
	done
	run ufw logging low
	run ufw --force enable
}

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

distro_restore_entry() {
	case $1 in
		ufw) UFW_PREV=$2 ;;   # applied once the rules files are back
		*)   return 1 ;;
	esac
}

distro_rollback_finish() {
	case $UFW_PREV in
		yes) run ufw --force enable ;;
		no)  run ufw disable ;;
	esac
}
