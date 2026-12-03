# shellcheck shell=bash
#
# lib/ufw-lockdown.sh - ufw firewall support for lockdown.sh
# Shared by the Debian and Arch families.
#
# Provides ufw_firewall, ufw_restore_entry and ufw_rollback_finish for the
# distro file to call from its own hooks.
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	echo "This file is part of lockdown; run lockdown.sh instead." >&2
	exit 1
fi

UFW_PREV=""         # ufw active state from the manifest, during rollback

ufw_firewall() {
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

ufw_restore_entry() {
	case $1 in
		ufw) UFW_PREV=$2 ;;   # applied once the rules files are back
		*)   return 1 ;;
	esac
}

ufw_rollback_finish() {
	case $UFW_PREV in
		yes) run ufw --force enable ;;
		no)  run ufw disable ;;
	esac
}
