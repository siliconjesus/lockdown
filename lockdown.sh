#!/usr/bin/env bash
#
# lockdown.sh - baseline security hardening for Linux servers and macOS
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
# Layout:
#   lockdown.sh             options, OS detection, state/rollback engine,
#                           sshd hardening and the main flow (this file)
#   lib/linux-lockdown.sh   shared Linux: systemd, sysctl, users, packages
#   lib/rhel-lockdown.sh    RHEL/Rocky/Alma/CentOS Stream 8+, Fedora
#   lib/debian-lockdown.sh  Debian 11+, Ubuntu 20.04+
#   lib/arch-lockdown.sh    Arch Linux and derivatives
#   lib/ufw-lockdown.sh     ufw, shared by Debian and Arch
#   lib/macos-lockdown.sh   macOS 13+
#
# Platform contract. The lib files are sourced (not executed) after OS
# detection and must provide:
#   variables  STATE_ROOT     where run records live
#              FIREWALL_DESC  SYSTEM_DESC   one-line descriptions for the prompt
#              AUTOUPDATE_DESC   optional, same
#   functions  platform_check             verify tools / supported version
#              platform_upgrade           install pending updates
#              platform_install_packages  install what lockdown needs
#              platform_firewall          enable the host firewall
#              platform_system_settings   kernel / OS settings
#              platform_auto_updates      enable automatic security updates
#              platform_report            report MAC/SIP/disk-encryption state
#              platform_admin_users       list members of the admin group(s)
#              platform_user_home USER
#              platform_ssh_reload apply|rollback
#              platform_restore_entry TYPE A B C   undo one non-file manifest
#                                                  entry; return 1 if unknown
#              platform_rollback_finish RUN_DIR    after files are restored
#   optional   platform_begin   right after the run directory is created,
#                               before any change (e.g. snapshot live state)
#
# Portability: under sudo, macOS runs /bin/bash 3.2 with BSD userland. Keep
# this file and lib/macos-lockdown.sh 3.2-safe (no empty "${array[@]}" under
# set -u, no mapfile) and avoid GNU-only flags (install -D, cp --parents,
# sed -i, date -I).

set -euo pipefail

readonly LOCKDOWN_VERSION="2.3.0"
readonly PROG="${0##*/}"
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/lib"
readonly LIB_DIR

# sshd paths (the same on every supported platform)
readonly SSHD_CONFIG=/etc/ssh/sshd_config
readonly SSHD_DROPIN_DIR=/etc/ssh/sshd_config.d
# sshd uses the FIRST value it sees for most keywords, so sort early.
readonly SSHD_DROPIN="$SSHD_DROPIN_DIR/00-lockdown.conf"
readonly SSH_BANNER=/etc/ssh/sshd-banner

# Run records, one directory per run under $STATE_ROOT/runs/<id>/:
#   info         when/where/how it ran
#   manifest     tab-separated entries: file|pkg plus platform-specific types
#   files/...    pristine copies of changed files, full paths kept
#   ROLLED_BACK  present once the run has been undone
# Platforms may add their own files (Linux: sysctl.prev).
STATE_ROOT=""       # set by the platform script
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

# Filled in by detect_os / preflight_ssh
FAMILY=""           # rhel | debian | arch | macos
OS_NAME=""
OS_ID=""            # Linux only, from /etc/os-release
OS_ID_LIKE=""
OS_VERSION_ID=""
ROOT_LOGIN=no

### HELPERS (available to the lib files) ###

log()  { printf '[lockdown] %s\n' "$*"; }
warn() { printf '[lockdown] WARNING: %s\n' "$*" >&2; }
die()  { printf '[lockdown] ERROR: %s\n' "$*" >&2; exit 1; }

now_iso() { date '+%Y-%m-%dT%H:%M:%S%z'; }

# run CMD...: execute, or just print it in dry-run mode.
run() {
	if ((DRY_RUN)); then
		printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
	else
		"$@"
	fi
}

# prepend_line FILE LINE: portable replacement for GNU 'sed -i 1i'.
# Rewrites in place so ownership, mode and SELinux label are kept.
prepend_line() {
	local f=$1 line=$2 tmp
	if ((DRY_RUN)); then log "would prepend '$line' to $f"; return 0; fi
	tmp=$(mktemp)
	{ printf '%s\n' "$line"; cat "$f"; } >"$tmp"
	cat "$tmp" >"$f"
	rm -f "$tmp"
}

# Ports sshd is configured to listen on (falls back to 22).
ssh_ports() {
	local ports
	# OpenSSH 10.6+ prints keywords in mixed case ("Port"), older ones lowercase.
	ports=$(sshd -T 2>/dev/null | awk 'tolower($1) == "port" { print $2 }' | sort -u) || true
	echo "${ports:-22}"
}

# Non-root admins (from the platform) plus whoever invoked sudo.
admin_users() {
	{
		platform_admin_users
		if [[ -n ${SUDO_USER:-} ]]; then echo "$SUDO_USER"; fi
	} | grep -vx -e root -e '' | sort -u || true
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
		echo "version=$LOCKDOWN_VERSION"
		echo "date=$(now_iso)"
		echo "os=$OS_NAME"
		echo "family=$FAMILY"
		echo "args=$ARGS"
	} >"$RUN_DIR/info"
	log "recording pre-change state in $RUN_DIR"
}

# in_manifest TYPE NAME [NAME2]: has this run already recorded it?
in_manifest() {
	awk -v t="$1" -v n="$2" -v n2="${3:-}" '
		BEGIN { FS = "\t" }
		$1 == t && $2 == n && (n2 == "" || $3 == n2) { found = 1 }
		END { exit !found }' "$MANIFEST"
}

# record TYPE FIELD...: append a manifest entry (no-op in dry-run).
record() {
	((DRY_RUN)) && return 0
	local IFS=$'\t'
	printf '%s\n' "$*" >>"$MANIFEST"
}

# save_file FILE: before the first change to FILE in this run, keep a copy
# (or note that it did not exist, so rollback deletes it).
save_file() {
	local f=$1 state=absent
	((DRY_RUN)) && return 0
	in_manifest file "$f" && return 0
	if [[ -e $f ]]; then
		mkdir -p "$RUN_DIR/files${f%/*}"
		cp -a -- "$f" "$RUN_DIR/files$f"
		state=saved
	fi
	record file "$f" "$state"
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
	mkdir -p "${dest%/*}"
	install -m "$mode" -o 0 -g 0 "$tmp" "$dest"
	rm -f "$tmp"
	if command -v restorecon >/dev/null; then restorecon "$dest"; fi
	log "wrote $dest"
}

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

### OPTIONS ###

usage() {
	cat <<EOF
Usage: $PROG [options]

Applies a baseline hardening profile: patches the system, enables the host
firewall, hardens sshd, tightens kernel/system settings and turns on
automatic security updates. Runs on RHEL/Fedora, Debian/Ubuntu, Arch and
macOS.

Options:
  -n, --dry-run           Show what would change without changing anything
  -y, --yes               Do not prompt for confirmation
  -p, --allow-port PORTS  Linux: also open these inbound ports, e.g. 443 or
                          80,443/tcp,51820/udp (repeatable). SSH is always
                          allowed. Anything else currently open is CLOSED.
                          Ignored on macOS, whose firewall is per-application.
  -k, --keys-only         Disable SSH password logins (public keys only).
                          Refused unless an admin user has authorized_keys.
      --skip-upgrade      Do not install pending updates
      --skip-firewall     Leave the firewall alone
      --skip-ssh          Leave sshd alone
      --skip-sysctl       Leave kernel parameters alone
                          (macOS: leave guest-access settings alone)
      --skip-auto-updates Do not enable automatic security updates

      --rollback          Undo the most recent run that has not been undone.
                          Repeat to step further back. Combine with -n / -y.
      --list-runs         List recorded runs and whether they were undone
  -h, --help              Show this help
  -V, --version           Show version

Before changing anything, each run saves the original files, settings,
service states and kernel values under /var/lib/lockdown/runs/<id>/
(macOS: /var/db/lockdown/runs/<id>/).
Package installs and OS/package upgrades are recorded but never reverted.
EOF
}

add_ports() {
	local p
	IFS=',' read -ra _ports <<<"$1"
	for p in ${_ports[@]+"${_ports[@]}"}; do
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
			-V|--version)        echo "$PROG $LOCKDOWN_VERSION"; exit 0 ;;
			*)                   usage >&2; die "unknown option: $1" ;;
		esac
		shift
	done
}

### PLATFORM ###

# detect_os: work out FAMILY and OS_NAME. Version floors and tool checks
# live in each platform's platform_check.
detect_os() {
	if [[ $(uname -s) == Darwin ]]; then
		FAMILY=macos
		OS_NAME="macOS $(sw_vers -productVersion)"
		return 0
	fi

	[[ -r /etc/os-release ]] || die "/etc/os-release not found; this system is too old or not supported"
	# Read it in a clean subshell: os-release defines generic names such as
	# VERSION and NAME that must not leak into (or clash with) ours.
	local fields
	fields=$(env -i /bin/sh -c '. /etc/os-release; printf "%s\n%s\n%s\n%s\n" "${ID:-}" "${ID_LIKE:-}" "${VERSION_ID:-}" "${PRETTY_NAME:-}"')
	{ read -r OS_ID; read -r OS_ID_LIKE; read -r OS_VERSION_ID; read -r OS_NAME; } <<<"$fields"
	OS_NAME=${OS_NAME:-${OS_ID:-unknown}}
	case " $OS_ID $OS_ID_LIKE " in
		*" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel ;;
		*" debian "*|*" ubuntu "*)           FAMILY=debian ;;
		*" arch "*)                          FAMILY=arch ;;
		*) die "unsupported OS: $OS_NAME. Get out your favorite editor and contribute support!" ;;
	esac
}

# load_lib FILE: source a platform file, refusing ones others could have edited.
load_lib() {
	local f="$LIB_DIR/$1"
	[[ -r $f ]] || die "missing $f (keep the lib/ directory next to $PROG)"
	if [[ -n $(find "$f" \( -perm -020 -o -perm -002 \) -print) ]]; then
		die "$f is group- or world-writable; refusing to run it as root"
	fi
	# shellcheck source=/dev/null
	. "$f"
}

load_platform() {
	case $FAMILY in
		macos)  load_lib macos-lockdown.sh ;;
		rhel)   load_lib linux-lockdown.sh; load_lib rhel-lockdown.sh ;;
		debian) load_lib linux-lockdown.sh; load_lib ufw-lockdown.sh; load_lib debian-lockdown.sh ;;
		arch)   load_lib linux-lockdown.sh; load_lib ufw-lockdown.sh; load_lib arch-lockdown.sh ;;
	esac
	local fn
	for fn in platform_check platform_upgrade platform_install_packages \
		platform_firewall platform_system_settings platform_auto_updates \
		platform_report platform_admin_users platform_user_home \
		platform_ssh_reload platform_restore_entry platform_rollback_finish; do
		declare -F "$fn" >/dev/null || die "platform files for $FAMILY do not define $fn"
	done
	[[ -n $STATE_ROOT ]] || die "platform files for $FAMILY do not set STATE_ROOT"
	platform_check
}

### SSH (shared by every platform) ###

# preflight_ssh: lock-out checks, run before anything is changed.
preflight_ssh() {
	local admins user home has_keys=0
	admins=$(admin_users)
	if [[ -z $admins ]]; then
		warn "no non-root admin user found: using 'PermitRootLogin prohibit-password' instead of 'no'"
		warn "create an admin user and re-run to disable root SSH logins entirely"
		ROOT_LOGIN=prohibit-password
	fi

	if ((KEYS_ONLY)); then
		for user in $admins; do
			home=$(platform_user_home "$user")
			if [[ -n $home && -s $home/.ssh/authorized_keys ]]; then has_keys=1; fi
		done
		# shellcheck disable=SC2086
		((has_keys)) || die "refusing --keys-only: no admin user ($(echo ${admins:-none})) has ~/.ssh/authorized_keys; you would be locked out"
	fi
}

harden_ssh() {
	local kbd_key

	# Older releases (e.g. RHEL 8) don't include sshd_config.d by default.
	# macOS uses "Include /etc/ssh/sshd_config.d/*".
	if ! grep -Eqi '^[[:space:]]*Include[[:space:]]+(/etc/ssh/)?sshd_config\.d/\*(\.conf)?([[:space:]]|$)' "$SSHD_CONFIG"; then
		log "adding Include for $SSHD_DROPIN_DIR to $SSHD_CONFIG"
		save_file "$SSHD_CONFIG"
		run mkdir -p "$SSHD_DROPIN_DIR"
		prepend_line "$SSHD_CONFIG" "Include $SSHD_DROPIN_DIR/*.conf"
	fi

	# OpenSSH 8.7 renamed ChallengeResponseAuthentication.
	if sshd -T 2>/dev/null | grep -qi '^kbdinteractiveauthentication'; then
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
		echo "# Managed by lockdown.sh $LOCKDOWN_VERSION - local changes will be overwritten."
		echo "PermitRootLogin $ROOT_LOGIN"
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

	platform_ssh_reload apply
}

### FLOW ###

confirm() {
	((DRY_RUN || ASSUME_YES)) && return 0
	[[ -t 0 ]] || die "not running interactively; pass --yes to proceed"
	local steps=() ssh="harden sshd" reply
	if ((KEYS_ONLY)); then ssh="$ssh, disable password logins"; fi
	((DO_UPGRADE))    && steps+=("install pending updates")
	((DO_FIREWALL))   && steps+=("$FIREWALL_DESC")
	((DO_SSH))        && steps+=("$ssh")
	((DO_SYSCTL))     && steps+=("$SYSTEM_DESC")
	((DO_AUTOUPDATE)) && steps+=("${AUTOUPDATE_DESC:-automatic security updates}")
	((${#steps[@]})) || die "every step was skipped; nothing to do"
	echo "About to apply to $OS_NAME:"
	printf '  - %s\n' "${steps[@]}"
	read -r -p "Continue? [y/N] " reply
	[[ $reply =~ ^[Yy]([Ee][Ss])?$ ]] || die "aborted"
}

apply() {
	log "lockdown $LOCKDOWN_VERSION on $OS_NAME ($FAMILY family)"
	if ((DRY_RUN)); then log "DRY RUN: no changes will be made"; fi
	if ((DO_SSH)); then preflight_ssh; fi
	confirm
	init_run
	if declare -F platform_begin >/dev/null; then platform_begin; fi

	if ((DO_UPGRADE)); then platform_upgrade; fi
	platform_install_packages
	if ((DO_SSH)); then harden_ssh; fi       # before the firewall, so a bad sshd config aborts early
	if ((DO_FIREWALL)); then platform_firewall; fi
	if ((DO_SYSCTL)); then platform_system_settings; fi
	if ((DO_AUTOUPDATE)); then platform_auto_updates; fi
	platform_report

	if [[ -n $RUN_DIR && ! -s $MANIFEST ]]; then
		rm -rf -- "$RUN_DIR"   # nothing changed, nothing to roll back
		log "system was already locked down; nothing changed"
	elif [[ -n $RUN_DIR ]]; then
		log "pre-change state saved in $RUN_DIR; undo with: $PROG --rollback"
	fi
	log "done. Test a NEW ssh login before closing this session."
}

### ROLLBACK ###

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
	local dir id t a b c reply pkgs="" ssh_touched=0

	dir=$(latest_run)
	[[ -n $dir ]] || die "nothing to roll back (see --list-runs)"
	id=${dir##*/}
	[[ $(info_field "$dir" family) == "$FAMILY" ]] ||
		die "run $id was made on '$(info_field "$dir" family)', this is '$FAMILY'"
	log "rolling back run $id from $(info_field "$dir" date) (args: $(info_field "$dir" args))"
	if ((DRY_RUN)); then
		log "DRY RUN: no changes will be made"
	elif ! ((ASSUME_YES)); then
		[[ -t 0 ]] || die "not running interactively; pass --yes to proceed"
		read -r -p "Restore the system to its state before run $id? [y/N] " reply
		[[ $reply =~ ^[Yy]([Ee][Ss])?$ ]] || die "aborted"
	fi

	# 1. Files here; everything else is the platform's.
	while IFS=$'\t' read -r -u 3 t a b c; do
		case $t in
			file)
				restore_file "$dir" "$a" "$b"
				case $a in /etc/ssh/*) ssh_touched=1 ;; esac ;;
			pkg)
				pkgs="$pkgs $a" ;;
			*)
				platform_restore_entry "$t" "$a" "$b" "$c" || warn "unknown manifest entry '$t' ignored" ;;
		esac
	done 3<"$dir/manifest"

	# 2. Platform: kernel values, firewall reloads, services...
	platform_rollback_finish "$dir"

	# 3. sshd, only if what we restored is valid
	if ((ssh_touched)); then
		if ((DRY_RUN)); then
			log "would validate with 'sshd -t' and reload sshd"
		elif sshd -t; then
			platform_ssh_reload rollback
		else
			warn "restored sshd configuration does not validate; sshd was NOT reloaded. Fix it before restarting sshd."
		fi
	fi

	if [[ -n $pkgs ]]; then
		log "packages that run installed were left in place:$pkgs"
	fi
	if ! ((DRY_RUN)); then now_iso >"$dir/ROLLED_BACK"; fi
	log "rollback of $id complete. OS and package upgrades are not reverted."
	log "Test a NEW ssh login before closing this session."
}

### MAIN ###

main() {
	parse_args "$@"
	((EUID == 0)) || die "must be run as root (try: sudo $0 $*)"
	detect_os
	load_platform

	case $MODE in
		list)     list_runs ;;
		rollback) rollback ;;
		apply)    apply ;;
	esac
}

main "$@"
