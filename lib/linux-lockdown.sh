# shellcheck shell=bash
#
# lib/linux-lockdown.sh - shared Linux support for lockdown.sh
#
# Sourced by lockdown.sh before the distro file (rhel-, debian- or
# arch-lockdown.sh), which may override LINUX_BASE_PKGS.
# Implements the platform_* hooks common to every systemd distro and leaves
# these for the distro file to provide:
#
#   variables  SSH_SERVICE          systemd unit for sshd (sshd / ssh)
#              SSH_ENABLE_ON_APPLY  1 to enable+start sshd when hardening it
#              FIREWALL_PKGS AUTOUPDATE_PKGS   (arrays) packages to install
#   functions  distro_check  distro_pkg_install PKG...  distro_pkg_installed PKG
#              platform_upgrade  platform_firewall  platform_auto_updates
#              platform_report
#              distro_restore_entry TYPE A B C  (return 1 if unknown)
#              distro_rollback_finish RUN_DIR
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	echo "This file is part of lockdown; run lockdown.sh instead." >&2
	exit 1
fi

STATE_ROOT=/var/lib/lockdown
SYSTEM_DESC="kernel/network sysctl hardening"
FIREWALL_DESC="default-deny firewall (open: ssh ${EXTRA_PORTS[*]+${EXTRA_PORTS[*]}})"
readonly SYSCTL_FILE=/etc/sysctl.d/90-lockdown.conf
LINUX_BASE_PKGS=(openssh-server)
LINUX_UNITS=()      # unit entries collected during rollback

platform_check() {
	command -v systemctl >/dev/null || die "systemd is required"
	distro_check
}

### systemd units ###

# list-unit-files matches whole file names, so "sshd" must become "sshd.service".
unit_exists() {
	local u=$1
	[[ $u == *.* ]] || u=$u.service
	systemctl list-unit-files --no-legend "$u" 2>/dev/null | grep -q .
}

# save_unit UNIT: record whether a unit was enabled/active before we touch it.
save_unit() {
	local u=$1 enabled active
	((DRY_RUN)) && return 0
	in_manifest unit "$u" && return 0
	enabled=$(systemctl is-enabled "$u" 2>/dev/null) || true
	active=$(systemctl is-active "$u" 2>/dev/null) || true
	record unit "$u" "${enabled:-not-found}" "${active:-inactive}"
}

# restore_unit UNIT ENABLED_STATE ACTIVE_STATE
restore_unit() {
	local u=$1 enabled=$2 active=$3
	if ! unit_exists "$u"; then return 0; fi
	case $enabled in
		enabled)            run systemctl enable "$u" ;;
		disabled|not-found) run systemctl disable "$u" ;;
		masked)             run systemctl mask "$u" ;;
		*)                  ;;  # static, indirect, ...: nothing we changed
	esac
	if [[ $active == active ]]; then
		run systemctl start "$u"
	elif [[ $u == ssh* ]]; then
		# Never stop sshd remotely; that is how people lose their servers.
		warn "$u was not running before lockdown; leaving it running"
	else
		run systemctl stop "$u"
	fi
}

### users ###

platform_admin_users() {
	getent group wheel sudo admin 2>/dev/null | cut -d: -f4 | tr ',' '\n'
}

platform_user_home() { getent passwd "$1" | cut -d: -f6; }

### packages ###

platform_install_packages() {
	local pkgs=("${LINUX_BASE_PKGS[@]}") p
	if ((DO_FIREWALL)); then pkgs+=("${FIREWALL_PKGS[@]}"); fi
	if ((DO_AUTOUPDATE)); then pkgs+=("${AUTOUPDATE_PKGS[@]}"); fi
	for p in "${pkgs[@]}"; do
		if ! distro_pkg_installed "$p"; then record pkg "$p"; fi
	done
	log "installing: ${pkgs[*]}"
	distro_pkg_install "${pkgs[@]}"
}

### sshd ###

platform_ssh_reload() {
	if [[ $1 == apply ]] && ((SSH_ENABLE_ON_APPLY)); then
		save_unit "$SSH_SERVICE"
		run systemctl enable --now "$SSH_SERVICE"
	fi
	# try-: a socket-activated sshd (Ubuntu 24.04+) is not running, and the
	# next connection reads the new config anyway.
	run systemctl try-reload-or-restart "$SSH_SERVICE"
	log "sshd reloaded (existing sessions are unaffected)"
}

### sysctl ###

sysctl_content() {
	cat <<'EOF'
# Managed by lockdown.sh - local changes will be overwritten.

# Ignore ICMP redirects and source-routed packets; never send redirects.
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Reverse-path filtering. 2 (loose) is safe on multi-homed hosts;
# use 1 (strict, the CIS value) if this host has a single interface.
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2

net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1

# Kernel information leaks and attack surface.
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
# 2 blocks unprivileged BPF like 1 does, but 1 cannot be undone without a
# reboot, which would break --rollback.
kernel.unprivileged_bpf_disabled = 2
net.core.bpf_jit_harden = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
}

# Deleting our sysctl file on rollback would not undo values already applied
# to the running kernel, and 'ufw enable' applies its own sysctl file during
# the firewall step. So snapshot every live value before anything changes.
platform_begin() {
	((DRY_RUN)) && return 0
	sysctl -a 2>/dev/null | sed 's/ = /=/' >"$RUN_DIR/sysctl.prev" || true
}

# Keys lockdown may have changed: ours, plus ufw's (written key/with/slashes).
sysctl_touched_keys() {
	sysctl_content | awk '/^[a-z]/ { print $1 }'
	if [[ -r /etc/ufw/sysctl.conf ]]; then
		sed -n 's/^[[:space:]]*\([a-z][^=[:space:]]*\)[[:space:]]*=.*/\1/p' /etc/ufw/sysctl.conf | tr / .
	fi
}

platform_system_settings() {
	sysctl_content | write_file "$SYSCTL_FILE"
	if ((DRY_RUN)); then
		log "would apply with 'sysctl --system'"
	else
		sysctl --system >/dev/null || warn "some sysctl keys could not be applied on this kernel"
	fi
}

### rollback ###

platform_restore_entry() {
	case $1 in
		unit) LINUX_UNITS+=("$2 $3 $4") ;;   # applied in platform_rollback_finish
		*)    distro_restore_entry "$@" ;;
	esac
}

platform_rollback_finish() {
	local dir=$1 a b i

	# Running kernel values: only keys lockdown touches, only if they differ
	if [[ -s $dir/sysctl.prev ]]; then
		log "restoring previous kernel parameters"
		local key prev cur
		while read -r -u 3 key; do
			prev=$(awk -v k="$key" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' "$dir/sysctl.prev")
			[[ -n $prev ]] || continue
			cur=$(sysctl -n "$key" 2>/dev/null) || continue
			[[ $cur == "$prev" ]] && continue
			run sysctl -q -w "$key=$prev" || warn "could not restore $key"
		done 3< <(sysctl_touched_keys | sort -u)
	fi

	# Firewall picks up its restored files
	distro_rollback_finish "$dir"

	# Services, newest change first (e.g. stop firewalld before re-enabling
	# the legacy iptables service it replaced)
	for ((i = ${#LINUX_UNITS[@]} - 1; i >= 0; i--)); do
		# shellcheck disable=SC2086
		restore_unit ${LINUX_UNITS[i]}
	done
}
