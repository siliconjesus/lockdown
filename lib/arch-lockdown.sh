# shellcheck shell=bash
#
# lib/arch-lockdown.sh - Arch Linux support for lockdown.sh
# Arch and derivatives (ID_LIKE=arch): pacman, ufw.
#
# Sourced by lockdown.sh after linux-lockdown.sh and ufw-lockdown.sh; see
# linux-lockdown.sh for the hooks.
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	echo "This file is part of lockdown; run lockdown.sh instead." >&2
	exit 1
fi

SSH_SERVICE=sshd
SSH_ENABLE_ON_APPLY=1   # Arch never enables services on install
LINUX_BASE_PKGS=(openssh)
FIREWALL_PKGS=(ufw)
AUTOUPDATE_PKGS=()      # see platform_auto_updates
AUTOUPDATE_DESC="explain why Arch gets no automatic updates (changes nothing)"

distro_check() {
	command -v pacman >/dev/null || die "pacman not found"
	[[ $OS_ID == arch ]] || log "$OS_NAME is an Arch derivative; using the Arch support"
}

# Arch does not support partial upgrades: installing from a stale package
# database can break the system, so every install syncs and upgrades too.
distro_pkg_install() { run pacman -Syu --needed --noconfirm "$@"; }
distro_pkg_installed() { pacman -Q "$1" >/dev/null 2>&1; }

platform_upgrade() {
	log "installing pending updates"
	# A long-unupdated system may not trust the current packagers' keys yet,
	# so refresh the keyring first (sync and upgrade back to back).
	if [[ $OS_ID == arch ]] && distro_pkg_installed archlinux-keyring; then
		run pacman -Sy --needed --noconfirm archlinux-keyring
		run pacman -Su --noconfirm
	else
		run pacman -Syu --noconfirm
	fi
}

### ufw ###

platform_firewall() {
	local svc
	# Only one firewall may own netfilter; nftables.service in particular
	# flushes the whole ruleset (ufw's included) whenever it restarts.
	for svc in firewalld nftables iptables ip6tables; do
		if systemctl is-enabled --quiet "$svc" 2>/dev/null ||
			systemctl is-active --quiet "$svc" 2>/dev/null; then
			log "disabling $svc in favor of ufw"
			save_unit "$svc"
			run systemctl disable --now "$svc"
		fi
	done
	# Unlike Debian, the package does not enable ufw at boot.
	save_unit ufw
	run systemctl enable ufw
	ufw_firewall
}

### updates ###

# Arch does not support unattended upgrades: some updates need a person to
# read the news or merge .pacnew files. Upgrading is left to the owner.
platform_auto_updates() {
	warn "Arch does not support unattended upgrades; nothing was changed for this step"
	warn "run 'pacman -Syu' regularly and read https://archlinux.org/news/ before you do"
	if ! command -v arch-audit >/dev/null; then
		log "tip: install arch-audit to list installed packages with known vulnerabilities"
	fi
}

platform_report() {
	local vuln
	if command -v aa-enabled >/dev/null && aa-enabled --quiet 2>/dev/null; then
		log "AppArmor: enabled"
	elif command -v getenforce >/dev/null && [[ $(getenforce) == Enforcing ]]; then
		log "SELinux: Enforcing"
	else
		log "no mandatory access control (AppArmor/SELinux) is enabled; that is the Arch default"
	fi
	if command -v arch-audit >/dev/null; then
		vuln=$(arch-audit --upgradable --quiet 2>/dev/null | wc -l) || vuln=0
		if ((vuln)); then
			warn "arch-audit: $vuln installed package(s) have security fixes available; run 'pacman -Syu'"
		else
			log "arch-audit: no vulnerable packages with fixes pending"
		fi
	fi
}

### rollback ###

distro_restore_entry()   { ufw_restore_entry "$@"; }
distro_rollback_finish() { ufw_rollback_finish; }
