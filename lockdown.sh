#!/usr/bin/env bash
#
# lockdown.sh - baseline security hardening for modern Linux servers
#
#    Copyright 2011-2026, Jon Mentzell <siliconjesus@gmail.com>
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# Supported:
#   RHEL family : RHEL, Rocky, AlmaLinux, CentOS Stream 8+ and Fedora
#                 (dnf, firewalld, dnf-automatic)
#   Debian family: Debian 11+, Ubuntu 20.04+
#                 (apt, ufw, unattended-upgrades)

set -euo pipefail

readonly VERSION="2.0.0"
readonly STAMP="$(date +%Y%m%d%H%M%S)"
readonly PROG="${0##*/}"

# Paths
readonly SSHD_CONFIG=/etc/ssh/sshd_config
readonly SSHD_DROPIN_DIR=/etc/ssh/sshd_config.d
# sshd uses the FIRST value it sees for most keywords, so sort early.
readonly SSHD_DROPIN="$SSHD_DROPIN_DIR/00-lockdown.conf"
readonly SSH_BANNER=/etc/ssh/sshd-banner
readonly SYSCTL_FILE=/etc/sysctl.d/90-lockdown.conf

# Everything lockdown changes is recorded here, one directory per run:
#   runs/<id>/info         when/where/how it ran
#   runs/<id>/manifest     tab-separated: file|unit|pkg|ufw entries
#   runs/<id>/files/...    pristine copies of changed files, full paths kept
#   runs/<id>/sysctl.prev  runtime kernel values before the change
#   runs/<id>/ROLLED_BACK  present once the run has been undone
readonly STATE_ROOT=/var/lib/lockdown
RUN_DIR=""
MANIFEST=""

# Options (set by parse_args)
MODE=apply          # apply | rollback | list
ARGS="$*"
DRY_RUN=0
ASSUME_YES=0
KEYS_ONLY=0
DO_UPGRADE=1
DO_FIREWALL=1
DO_SSH=1
DO_SYSCTL=1
DO_AUTOUPDATE=1
EXTRA_PORTS=()

# Filled in by detect_os
FAMILY=""
OS_NAME=""

### HELPERS ###

log()  { printf '[lockdown] %s\n' "$*"; }
warn() { printf '[lockdown] WARNING: %s\n' "$*" >&2; }
die()  { printf '[lockdown] ERROR: %s\n' "$*" >&2; exit 1; }

# run CMD...: execute, or just print it in dry-run mode.
run() {
	if ((DRY_RUN)); then
		printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
	else
		"$@"
	fi
}

### STATE (for --rollback) ###

# init_run: create this run's state directory. Nothing is recorded in dry-run.
init_run() {
	((DRY_RUN)) && return 0
	install -d -m 0700 "$STATE_ROOT" "$STATE_ROOT/runs"
	local id
	id=$(date +%Y%m%d-%H%M%S)
	while [[ -e $STATE_ROOT/runs/$id ]]; do sleep 1; id=$(date +%Y%m%d-%H%M%S); done
	RUN_DIR="$STATE_ROOT/runs/$id"
	install -d -m 0700 "$RUN_DIR" "$RUN_DIR/files"
	MANIFEST="$RUN_DIR/manifest"
	: >"$MANIFEST"
	{
		echo "version=$VERSION"
		echo "date=$(date -Is)"
		echo "os=$OS_NAME"
		echo "family=$FAMILY"
		echo "args=$ARGS"
	} >"$RUN_DIR/info"
	log "recording pre-change state in $RUN_DIR"
}

# in_manifest TYPE NAME: has this run already recorded NAME?
in_manifest() {
	awk -F'\t' -v t="$1" -v n="$2" '$1 == t && $2 == n { found = 1 } END { exit !found }' "$MANIFEST"
}

# save_file FILE: before the first change to FILE in this run, keep a copy
# (or note that it did not exist, so rollback deletes it).
save_file() {
	local f=$1 state=absent
	((DRY_RUN)) && return 0
	in_manifest file "$f" && return 0
	if [[ -e $f ]]; then
		cp -a --parents -- "$f" "$RUN_DIR/files"
		state=saved
	fi
	printf 'file\t%s\t%s\n' "$f" "$state" >>"$MANIFEST"
}

# save_unit UNIT: record whether a systemd unit was enabled/active.
save_unit() {
	local u=$1 enabled active
	((DRY_RUN)) && return 0
	in_manifest unit "$u" && return 0
	enabled=$(systemctl is-enabled "$u" 2>/dev/null) || true
	active=$(systemctl is-active "$u" 2>/dev/null) || true
	printf 'unit\t%s\t%s\t%s\n' "$u" "${enabled:-not-found}" "${active:-inactive}" >>"$MANIFEST"
}

record() {   # record TYPE VALUE: free-form manifest entry
	((DRY_RUN)) && return 0
	printf '%s\t%s\n' "$1" "$2" >>"$MANIFEST"
}

# write_file DEST [MODE] < content: install content atomically, saving
# the previous version first. Does nothing if the content is unchanged.
write_file() {
	local dest=$1 mode=${2:-0644} tmp
	tmp=$(mktemp)
	cat >"$tmp"
	if [[ -f $dest ]] && cmp -s "$tmp" "$dest"; then
		log "$dest already up to date"
		rm -f "$tmp"
		return 0
	fi
	if ((DRY_RUN)); then
		log "would write $dest:"
		sed 's/^/    | /' "$tmp"
		rm -f "$tmp"
		return 0
	fi
	save_file "$dest"
	install -D -m "$mode" -o root -g root "$tmp" "$dest"
	rm -f "$tmp"
	if command -v restorecon >/dev/null; then restorecon "$dest"; fi
	log "wrote $dest"
}

unit_exists() { systemctl list-unit-files --no-legend "$1" 2>/dev/null | grep -q .; }

usage() {
	cat <<EOF
Usage: $PROG [options]

Applies a baseline hardening profile: patches the system, enables a
default-deny host firewall, hardens sshd, sets kernel network/sysctl
protections and turns on automatic security updates.

Options:
  -n, --dry-run           Show what would change without changing anything
  -y, --yes               Do not prompt for confirmation
  -p, --allow-port PORTS  Also open these inbound ports, e.g. 443 or
                          80,443/tcp,51820/udp (repeatable). SSH is always
                          allowed. Anything else currently open is CLOSED.
  -k, --keys-only         Disable SSH password logins (public keys only).
                          Refused unless an admin user has authorized_keys.
      --skip-upgrade      Do not install pending package updates
      --skip-firewall     Leave the firewall alone
      --skip-ssh          Leave sshd alone
      --skip-sysctl       Leave kernel parameters alone
      --skip-auto-updates Do not enable automatic security updates

      --rollback          Undo the most recent run that has not been undone.
                          Repeat to step further back. Combine with -n / -y.
      --list-runs         List recorded runs and whether they were undone
  -h, --help              Show this help
  -V, --version           Show version

Before changing anything, each run saves the original files, service states
and kernel values under $STATE_ROOT/runs/<id>/.
Package installs and upgrades are recorded but never reverted.
EOF
}

add_ports() {
	local p
	IFS=',' read -ra _ports <<<"$1"
	for p in "${_ports[@]}"; do
		[[ $p =~ ^[0-9]{1,5}(/(tcp|udp))?$ ]] || die "invalid port '$p' (use N, N/tcp or N/udp)"
		((10#${p%%/*} >= 1 && 10#${p%%/*} <= 65535)) || die "port out of range: $p"
		[[ $p == */* ]] || p="$p/tcp"
		EXTRA_PORTS+=("$p")
	done
}

parse_args() {
	while (($#)); do
		case $1 in
			-n|--dry-run)        DRY_RUN=1 ;;
			-y|--yes)            ASSUME_YES=1 ;;
			-k|--keys-only)      KEYS_ONLY=1 ;;
			-p|--allow-port)     [[ $# -ge 2 ]] || die "$1 needs an argument"; add_ports "$2"; shift ;;
			--allow-port=*)      add_ports "${1#*=}" ;;
			--skip-upgrade)      DO_UPGRADE=0 ;;
			--skip-firewall)     DO_FIREWALL=0 ;;
			--skip-ssh)          DO_SSH=0 ;;
			--skip-sysctl)       DO_SYSCTL=0 ;;
			--skip-auto-updates) DO_AUTOUPDATE=0 ;;
			--rollback)          MODE=rollback ;;
			--list-runs)         MODE=list ;;
			-h|--help)           usage; exit 0 ;;
			-V|--version)        echo "$PROG $VERSION"; exit 0 ;;
			*)                   usage >&2; die "unknown option: $1" ;;
		esac
		shift
	done
}

### DETECTION ###

detect_os() {
	[[ -r /etc/os-release ]] || die "/etc/os-release not found; this system is too old or not supported"
	# shellcheck disable=SC1091
	. /etc/os-release
	OS_NAME=${PRETTY_NAME:-${ID:-unknown}}
	local ids=" ${ID:-} ${ID_LIKE:-} " major=${VERSION_ID:-}; major=${major%%.*}

	case $ids in
		*" rhel "*|*" fedora "*|*" centos "*)
			FAMILY=rhel
			if [[ ${ID:-} != fedora ]] && [[ $major =~ ^[0-9]+$ ]] && ((major < 8)); then
				die "$OS_NAME is end-of-life; RHEL-family 8 or newer is required"
			fi
			command -v dnf >/dev/null || die "dnf not found"
			;;
		*" debian "*|*" ubuntu "*)
			FAMILY=debian
			command -v apt-get >/dev/null || die "apt-get not found"
			export DEBIAN_FRONTEND=noninteractive
			;;
		*)
			die "unsupported OS: $OS_NAME. Get out your favorite editor and contribute support!"
			;;
	esac
	command -v systemctl >/dev/null || die "systemd is required"
}

# Ports sshd is configured to listen on (falls back to 22).
ssh_ports() {
	local ports
	ports=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' | sort -u) || true
	echo "${ports:-22}"
}

# Non-root members of the admin group (wheel on RHEL, sudo on Debian).
admin_users() {
	{
		getent group wheel sudo admin 2>/dev/null | cut -d: -f4 | tr ',' '\n'
		[[ -n ${SUDO_USER:-} ]] && echo "$SUDO_USER"
	} | grep -vx -e root -e '' | sort -u || true
}

### STEPS ###

pkg_install() {
	case $FAMILY in
		rhel)   run dnf -y install "$@" ;;
		debian) run apt-get -y install "$@" ;;
	esac
}

upgrade_system() {
	log "installing pending updates"
	case $FAMILY in
		rhel)   run dnf -y upgrade --refresh ;;
		debian) run apt-get update
		        run apt-get -y -o Dpkg::Options::=--force-confold upgrade ;;
	esac
}

install_packages() {
	local pkgs=(openssh-server)
	((DO_FIREWALL)) && case $FAMILY in rhel) pkgs+=(firewalld) ;; debian) pkgs+=(ufw) ;; esac
	if ((DO_AUTOUPDATE)); then
		case $FAMILY in
			rhel)
				# Fedora 41+ ships dnf5, whose automatic plugin is packaged separately.
				if [[ $(readlink -f "$(command -v dnf)") == *dnf5 ]]; then
					pkgs+=(dnf5-plugin-automatic)
				else
					pkgs+=(dnf-automatic)
				fi ;;
			debian) pkgs+=(unattended-upgrades) ;;
		esac
	fi
	[[ $FAMILY == debian ]] && ! ((DO_UPGRADE)) && run apt-get update
	local p
	for p in "${pkgs[@]}"; do
		if ! pkg_installed "$p"; then record pkg "$p"; fi
	done
	log "installing: ${pkgs[*]}"
	pkg_install "${pkgs[@]}"
}

pkg_installed() {
	case $FAMILY in
		rhel)   rpm -q "$1" >/dev/null 2>&1 ;;
		debian) [[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null) == "install ok installed" ]] ;;
	esac
}

firewall_rhel() {
	local zone="public" svc port keep_svcs=" dhcpv6-client " cur_svcs="" cur_ports=""
	local -a want_ports=()

	# The old version of this script used the legacy iptables service.
	local legacy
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
		if [[ $port == 22 ]]; then keep_svcs+="ssh "; else want_ports+=("$port/tcp"); fi
	done
	want_ports+=("${EXTRA_PORTS[@]}")

	for svc in $cur_svcs; do
		if [[ $keep_svcs != *" $svc "* ]]; then
			log "closing service '$svc'"
			run firewall-cmd --permanent --zone="$zone" --remove-service="$svc"
		fi
	done
	for port in $cur_ports; do
		if [[ " ${want_ports[*]} " != *" $port "* ]]; then
			log "closing port $port"
			run firewall-cmd --permanent --zone="$zone" --remove-port="$port"
		fi
	done
	for svc in $keep_svcs; do
		run firewall-cmd --permanent --zone="$zone" --add-service="$svc"
	done
	for port in "${want_ports[@]}"; do
		run firewall-cmd --permanent --zone="$zone" --add-port="$port"
	done
	run firewall-cmd --reload
}

firewall_debian() {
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
	for port in "${EXTRA_PORTS[@]}"; do
		run ufw allow "$port" comment 'lockdown'
	done
	run ufw logging low
	run ufw --force enable
}

configure_firewall() {
	case $FAMILY in
		rhel)   firewall_rhel ;;
		debian) firewall_debian ;;
	esac
}

harden_ssh() {
	local root_login=no admins user home has_keys=0 kbd_key

	# Older releases (e.g. RHEL 8) don't include sshd_config.d by default.
	if ! grep -Eqi '^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?sshd_config\.d/\*\.conf' "$SSHD_CONFIG"; then
		log "adding Include for $SSHD_DROPIN_DIR to $SSHD_CONFIG"
		save_file "$SSHD_CONFIG"
		run mkdir -p "$SSHD_DROPIN_DIR"
		run sed -i "1i Include $SSHD_DROPIN_DIR/*.conf" "$SSHD_CONFIG"
	fi

	admins=$(admin_users)
	if [[ -z $admins ]]; then
		warn "no non-root user in wheel/sudo: using 'PermitRootLogin prohibit-password' instead of 'no'"
		warn "create an admin user and re-run to disable root SSH logins entirely"
		root_login=prohibit-password
	fi

	if ((KEYS_ONLY)); then
		for user in $admins; do
			home=$(getent passwd "$user" | cut -d: -f6)
			[[ -s $home/.ssh/authorized_keys ]] && has_keys=1
		done
		((has_keys)) || die "refusing --keys-only: no admin user (${admins:-none}) has ~/.ssh/authorized_keys; you would be locked out"
	fi

	# OpenSSH 8.7 renamed ChallengeResponseAuthentication.
	if sshd -T 2>/dev/null | grep -q '^kbdinteractiveauthentication'; then
		kbd_key=KbdInteractiveAuthentication
	else
		kbd_key=ChallengeResponseAuthentication
	fi

	write_file "$SSH_BANNER" <<'EOF'
######################## W A R N I N G #########################
#                                                              #
# Use of this computing resource is restricted to authorized   #
# users.  Unauthorized access to this system is forbidden and  #
# will be prosecuted to the fullest extent of the law.  All    #
# information contained within this system is subject to       #
# review, monitoring and recording at any time.  DISCONNECT    #
# NOW IF YOU DO NOT AGREE TO THE ABOVE TERMS AND CONDITIONS.   #
# Users of this computing resource should have no expectation  #
# of privacy.                                                  #
#                                                              #
################################################################
EOF

	# Ciphers/MACs are deliberately not set: RHEL manages them through
	# crypto-policies, and current OpenSSH defaults are sound elsewhere.
	{
		echo "# Managed by lockdown.sh $VERSION - local changes will be overwritten."
		echo "PermitRootLogin $root_login"
		echo "PermitEmptyPasswords no"
		if ((KEYS_ONLY)); then
			echo "PasswordAuthentication no"
			echo "$kbd_key no"
		fi
		echo "MaxAuthTries 3"
		echo "LoginGraceTime 30"
		echo "X11Forwarding no"
		echo "ClientAliveInterval 300"
		echo "ClientAliveCountMax 2"
		echo "Banner $SSH_BANNER"
	} | write_file "$SSHD_DROPIN" 0600

	if ((DRY_RUN)); then
		log "would validate with 'sshd -t' and reload sshd"
		return 0
	fi

	if ! sshd -t; then
		warn "sshd rejected the new configuration; restoring the previous one"
		local t p s
		while IFS=$'\t' read -r -u 3 t p s _; do
			[[ $t == file ]] || continue
			case $p in "$SSHD_CONFIG"|"$SSHD_DROPIN"|"$SSH_BANNER") restore_file "$RUN_DIR" "$p" "$s" ;; esac
		done 3<"$MANIFEST"
		die "sshd configuration invalid; nothing was reloaded"
	fi

	if [[ $FAMILY == rhel ]]; then
		save_unit sshd
		run systemctl enable --now sshd
	fi
	# Debian/Ubuntu call the unit ssh; Ubuntu 24.04+ may be socket-activated,
	# in which case it is not running and the next connection reads the config.
	case $FAMILY in
		rhel)   run systemctl try-reload-or-restart sshd ;;
		debian) run systemctl try-reload-or-restart ssh ;;
	esac
	log "sshd hardened and reloaded (existing sessions are unaffected)"
}

harden_sysctl() {
	local content
	content=$(cat <<'EOF'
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
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
)
	# Deleting the file on rollback would not undo values already applied to
	# the running kernel, so remember those too.
	if ! ((DRY_RUN)) && [[ ! -e $RUN_DIR/sysctl.prev ]]; then
		local key val
		while read -r key _; do
			[[ -z $key || $key == \#* ]] && continue
			val=$(sysctl -n "$key" 2>/dev/null) || continue
			printf '%s=%s\n' "$key" "$val"
		done <<<"$content" >"$RUN_DIR/sysctl.prev"
	fi

	printf '%s\n' "$content" | write_file "$SYSCTL_FILE"
	if ((DRY_RUN)); then
		log "would apply with 'sysctl --system'"
	else
		sysctl --system >/dev/null || warn "some sysctl keys could not be applied on this kernel"
	fi
}

enable_auto_updates() {
	case $FAMILY in
		rhel)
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
			unit_exists dnf5-automatic.timer && timer=dnf5-automatic.timer
			save_unit "$timer"
			run systemctl enable --now "$timer"
			log "automatic security updates enabled ($timer)"
			;;
		debian)
			write_file /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
			log "unattended-upgrades enabled (security origin by default)"
			;;
	esac
}

report_mac() {
	case $FAMILY in
		rhel)
			if command -v getenforce >/dev/null; then
				local mode
				mode=$(getenforce)
				[[ $mode == Enforcing ]] && log "SELinux: Enforcing" ||
					warn "SELinux is $mode. Set SELINUX=enforcing in /etc/selinux/config (needs a relabel and reboot)."
			fi ;;
		debian)
			if command -v aa-enabled >/dev/null && aa-enabled --quiet 2>/dev/null; then
				log "AppArmor: enabled"
			else
				warn "AppArmor does not appear to be enabled"
			fi ;;
	esac
}

confirm() {
	((DRY_RUN || ASSUME_YES)) && return 0
	[[ -t 0 ]] || die "not running interactively; pass --yes to proceed"
	local steps=()
	((DO_UPGRADE))    && steps+=("install pending updates")
	((DO_FIREWALL))   && steps+=("default-deny firewall (open: ssh ${EXTRA_PORTS[*]})")
	((DO_SSH))        && steps+=("harden sshd$( ((KEYS_ONLY)) && echo ', disable password logins')")
	((DO_SYSCTL))     && steps+=("kernel/network sysctl hardening")
	((DO_AUTOUPDATE)) && steps+=("automatic security updates")
	echo "About to apply to $OS_NAME:"
	printf '  - %s\n' "${steps[@]}"
	local reply
	read -r -p "Continue? [y/N] " reply
	[[ $reply =~ ^[Yy]([Ee][Ss])?$ ]] || die "aborted"
}

### ROLLBACK ###

# restore_file RUN_DIR FILE saved|absent
restore_file() {
	local dir=$1 f=$2 state=$3
	if [[ $state == saved ]]; then
		log "restoring $f"
		run cp -a -- "$dir/files$f" "$f"
		if command -v restorecon >/dev/null; then run restorecon "$f"; fi
	elif [[ -e $f ]]; then
		log "removing $f (did not exist before)"
		run rm -f -- "$f"
	fi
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

# Newest run that has not been rolled back (run ids sort chronologically).
latest_run() {
	local d last=""
	for d in "$STATE_ROOT"/runs/*/; do
		if [[ -f $d/manifest && ! -e $d/ROLLED_BACK ]]; then last=${d%/}; fi
	done
	echo "$last"
}

info_field() { sed -n "s/^$2=//p" "$1/info" 2>/dev/null; }

list_runs() {
	local d status any=0
	for d in "$STATE_ROOT"/runs/*/; do
		[[ -f $d/manifest ]] || continue
		any=1
		d=${d%/}
		if [[ -e $d/ROLLED_BACK ]]; then status="rolled back $(cat "$d/ROLLED_BACK")"; else status=active; fi
		printf '%s  %-40s  args: %s\n' "${d##*/}" "$status" "$(info_field "$d" args)"
	done
	((any)) || log "no lockdown runs recorded in $STATE_ROOT/runs"
}

rollback() {
	local dir id t a b c i reply
	local -a units=() pkgs=()
	local ufw_state="" ssh_touched=0 fw_touched=0

	dir=$(latest_run)
	[[ -n $dir ]] || die "nothing to roll back (see --list-runs)"
	id=${dir##*/}
	log "rolling back run $id from $(info_field "$dir" date) (args: $(info_field "$dir" args))"
	if ((DRY_RUN)); then
		log "DRY RUN: no changes will be made"
	elif ! ((ASSUME_YES)); then
		[[ -t 0 ]] || die "not running interactively; pass --yes to proceed"
		read -r -p "Restore the system to its state before run $id? [y/N] " reply
		[[ $reply =~ ^[Yy]([Ee][Ss])?$ ]] || die "aborted"
	fi

	# 1. Files
	while IFS=$'\t' read -r -u 3 t a b c; do
		case $t in
			file)
				restore_file "$dir" "$a" "$b"
				case $a in /etc/ssh/*) ssh_touched=1 ;; /etc/firewalld/*) fw_touched=1 ;; esac ;;
			unit) units+=("$a $b $c") ;;
			pkg)  pkgs+=("$a") ;;
			ufw)  ufw_state=$a ;;
		esac
	done 3<"$dir/manifest"

	# 2. Running kernel values
	if [[ -s $dir/sysctl.prev ]]; then
		log "restoring previous kernel parameters"
		while IFS='=' read -r -u 3 a b; do
			run sysctl -q -w "$a=$b" || warn "could not restore $a"
		done 3<"$dir/sysctl.prev"
	fi

	# 3. Firewalls pick up their restored files
	if ((fw_touched)) && systemctl is-active --quiet firewalld; then
		run firewall-cmd --reload
	fi
	case $ufw_state in
		yes) run ufw --force enable ;;
		no)  run ufw disable ;;
	esac

	# 4. Services, newest change first (e.g. stop firewalld before
	#    re-enabling the legacy iptables service it replaced)
	for ((i = ${#units[@]} - 1; i >= 0; i--)); do
		# shellcheck disable=SC2086
		restore_unit ${units[i]}
	done

	# 5. sshd, only if what we restored is valid
	if ((ssh_touched)); then
		if ((DRY_RUN)); then
			log "would validate with 'sshd -t' and reload sshd"
		elif sshd -t; then
			case $FAMILY in
				rhel)   run systemctl try-reload-or-restart sshd ;;
				debian) run systemctl try-reload-or-restart ssh ;;
			esac
		else
			warn "restored sshd configuration does not validate; sshd was NOT reloaded. Fix it before restarting sshd."
		fi
	fi

	if ((${#pkgs[@]})); then
		log "packages that run installed were left in place: ${pkgs[*]}"
	fi
	if ! ((DRY_RUN)); then date -Is >"$dir/ROLLED_BACK"; fi
	log "rollback of $id complete. Package upgrades are not reverted."
	log "Test a NEW ssh login before closing this session."
}

### MAIN ###

main() {
	parse_args "$@"
	((EUID == 0)) || die "must be run as root (try: sudo $0 $*)"

	case $MODE in
		list)     list_runs; return 0 ;;
		rollback) detect_os; rollback; return 0 ;;
	esac

	detect_os
	log "lockdown $VERSION on $OS_NAME ($FAMILY family)"
	if ((DRY_RUN)); then log "DRY RUN: no changes will be made"; fi
	confirm
	init_run

	if ((DO_UPGRADE)); then upgrade_system; fi
	install_packages
	if ((DO_SSH)); then harden_ssh; fi            # before the firewall, so a bad sshd config aborts early
	if ((DO_FIREWALL)); then configure_firewall; fi
	if ((DO_SYSCTL)); then harden_sysctl; fi
	if ((DO_AUTOUPDATE)); then enable_auto_updates; fi
	report_mac

	if [[ -n $RUN_DIR ]]; then
		log "pre-change state saved in $RUN_DIR; undo with: $PROG --rollback"
	fi
	log "done. Test a NEW ssh login before closing this session."
}

main "$@"
