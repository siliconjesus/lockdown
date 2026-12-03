# shellcheck shell=bash
#
# lib/macos-lockdown.sh - macOS support for lockdown.sh
# macOS 13+: softwareupdate, Application Firewall, defaults, SIP/FileVault.
#
# Sourced by lockdown.sh; see the platform contract at the top of that file.
# Must stay bash 3.2-safe and BSD-userland-safe (see lockdown.sh).
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	echo "This file is part of lockdown; run lockdown.sh instead." >&2
	exit 1
fi

STATE_ROOT=/var/db/lockdown
FIREWALL_DESC="Application Firewall on, stealth mode, logging"
SYSTEM_DESC="disable guest login and guest file sharing"
readonly SOCKETFILTERFW=/usr/libexec/ApplicationFirewall/socketfilterfw
ALF_PREV=""         # firewall state from the manifest, during rollback

platform_check() {
	local ver major
	ver=$(sw_vers -productVersion)
	major=${ver%%.*}
	((major >= 13)) || die "$OS_NAME is no longer supported by Apple; macOS 13 or newer is required"
}

### preferences ###

# save_default DOMAIN KEY: record a preference before changing it.
# (Plists are cached by cfprefsd, so copying files back is not reliable.)
save_default() {
	local domain=$1 key=$2 val
	((DRY_RUN)) && return 0
	in_manifest default "$domain" "$key" && return 0
	val=$(defaults read "$domain" "$key" 2>/dev/null) || val="<absent>"
	record default "$domain" "$key" "$val"
}

# set_default_bool DOMAIN KEY true|false
set_default_bool() {
	save_default "$1" "$2"
	run defaults write "$1" "$2" -bool "$3"
}

# restore_default DOMAIN KEY VALUE ("<absent>" means delete the key)
restore_default() {
	local domain=$1 key=$2 val=$3
	log "restoring $domain $key"
	case $val in
		"<absent>") run defaults delete "$domain" "$key" 2>/dev/null || true ;;
		1)          run defaults write "$domain" "$key" -bool true ;;
		0)          run defaults write "$domain" "$key" -bool false ;;
		*)          run defaults write "$domain" "$key" -string "$val" ;;
	esac
}

### users ###

platform_admin_users() {
	dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership://' | tr ' ' '\n'
}

platform_user_home() {
	dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | awk '{ print $2 }'
}

### steps ###

platform_upgrade() {
	log "installing pending updates"
	# Never reboots on its own. On Apple Silicon, macOS updates may need a
	# volume owner to approve them in System Settings.
	if ! run softwareupdate --install --all; then
		warn "softwareupdate did not finish; finish in System Settings > General > Software Update"
	fi
}

platform_install_packages() { :; }   # everything needed ships with macOS

# Application Firewall state as "GLOBAL STEALTH LOGGING", e.g. "1 on on".
alf_state() {
	local g s l
	g=$("$SOCKETFILTERFW" --getglobalstate 2>/dev/null | sed -n 's/.*State = \([0-9]\).*/\1/p')
	if "$SOCKETFILTERFW" --getstealthmode 2>/dev/null | grep -Eqi 'is on|enabled'; then s=on; else s=off; fi
	if "$SOCKETFILTERFW" --getloggingmode 2>/dev/null | grep -Eqi 'is on|enabled'; then l=on; else l=off; fi
	echo "${g:-unknown} $s $l"
}

platform_firewall() {
	local before g
	if ((${#EXTRA_PORTS[@]})); then
		warn "-p is ignored on macOS: the Application Firewall allows or blocks apps, not ports"
		warn "allow specific apps in System Settings > Network > Firewall > Options"
	fi
	[[ -x $SOCKETFILTERFW ]] || die "$SOCKETFILTERFW not found"
	before=$(alf_state)
	log "Application Firewall before (global stealth logging): $before"
	# shellcheck disable=SC2086
	record alf $before
	# Apple-signed services such as Remote Login stay reachable, so this
	# cannot cut off the SSH session running it.
	run "$SOCKETFILTERFW" --setglobalstate on
	run "$SOCKETFILTERFW" --setstealthmode on
	run "$SOCKETFILTERFW" --setloggingmode on
	if ! ((DRY_RUN)); then
		g=$(alf_state); g=${g%% *}
		[[ $g == 1 || $g == 2 ]] ||
			warn "firewall still reports state '$g'; it may be managed by an MDM configuration profile"
	fi
}

platform_ssh_reload() {
	# launchd starts sshd per connection: there is nothing to reload.
	[[ $1 == apply ]] || return 0
	if launchctl print system/com.openssh.sshd >/dev/null 2>&1; then
		log "sshd hardened; new Remote Login sessions use it immediately"
	else
		log "sshd hardened; Remote Login is off, settings apply when it is turned on"
	fi
}

# Apple's kernel defaults are already sound and protected by SIP, so the
# "system settings" step closes guest access instead.
platform_system_settings() {
	log "disabling guest login and guest file sharing"
	set_default_bool /Library/Preferences/com.apple.loginwindow GuestEnabled false
	set_default_bool /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess false
}

platform_auto_updates() {
	local su=/Library/Preferences/com.apple.SoftwareUpdate
	set_default_bool "$su" AutomaticCheckEnabled true
	set_default_bool "$su" AutomaticDownload true
	# "Install Security Responses and system files"
	set_default_bool "$su" CriticalUpdateInstall true
	set_default_bool "$su" ConfigDataInstall true
	set_default_bool /Library/Preferences/com.apple.commerce AutoUpdate true
	# Full macOS upgrades (AutomaticallyInstallMacOSUpdates) are left to the
	# owner because they reboot the machine.
	log "automatic security responses, system data files and App Store updates enabled"
}

platform_report() {
	if csrutil status 2>/dev/null | grep -q ': enabled'; then
		log "System Integrity Protection: enabled"
	else
		warn "System Integrity Protection is not fully enabled (re-enable from Recovery: csrutil enable)"
	fi
	if fdesetup status 2>/dev/null | grep -q 'FileVault is On'; then
		log "FileVault: on"
	else
		warn "FileVault is off. Turn it on in System Settings > Privacy & Security > FileVault"
	fi
	if spctl --status 2>/dev/null | grep -q 'assessments enabled'; then
		log "Gatekeeper: enabled"
	else
		warn "Gatekeeper is disabled. Re-enable it in System Settings > Privacy & Security"
	fi
}

### rollback ###

platform_restore_entry() {
	case $1 in
		default) restore_default "$2" "$3" "$4" ;;
		alf)     ALF_PREV="$2 $3 $4" ;;   # applied in platform_rollback_finish
		*)       return 1 ;;
	esac
}

# restore_alf GLOBAL STEALTH LOGGING
restore_alf() {
	local g=$1 s=$2 l=$3
	if [[ $g == unknown ]]; then
		warn "previous Application Firewall state was not readable; leaving it as is"
		return 0
	fi
	log "restoring Application Firewall (global=$g stealth=$s logging=$l)"
	# State 2 ("block all incoming") is a separate switch lockdown never
	# changes, so turning the firewall back on brings it back too.
	if [[ $g == 0 ]]; then
		run "$SOCKETFILTERFW" --setglobalstate off
	else
		run "$SOCKETFILTERFW" --setglobalstate on
	fi
	run "$SOCKETFILTERFW" --setstealthmode "$s"
	run "$SOCKETFILTERFW" --setloggingmode "$l"
}

platform_rollback_finish() {
	if [[ -n $ALF_PREV ]]; then
		# shellcheck disable=SC2086
		restore_alf $ALF_PREV
	fi
}
