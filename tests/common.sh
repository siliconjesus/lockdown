# shellcheck shell=bash
#
# tests/common.sh - shared by containers.sh and vms.sh (sourced, host side).
# The caller defines:
#   tx CMD...      run CMD as root inside the target
#                  (stdin must reach CMD; push_src pipes a tarball through it)
#   fresh_login    check a brand-new SSH login works (no-op for containers)
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/lockdown-tests
LOGS=$CACHE/logs
mkdir -p "$LOGS"

say() { printf '\033[1m==> %s\033[0m\n' "$*"; }

# targets [NAME...]: print "name container_image vm_url" lines.
targets() {
	local name img url want
	while read -r name img url; do
		[[ -z $name || $name == \#* ]] && continue
		if (($#)); then
			for want in "$@"; do [[ $want == "$name" ]] && echo "$name $img $url"; done
		else
			echo "$name $img $url"
		fi
	done <"$REPO/tests/targets.conf"
	return 0
}

# Test key used as the admin's authorized key in every target.
test_key() {
	[[ -f $CACHE/id_ed25519 ]] || ssh-keygen -q -t ed25519 -N '' -C lockdown-test -f "$CACHE/id_ed25519"
	echo "$CACHE/id_ed25519"
}

# push_src: copy lockdown into /src in the target, owned by root.
push_src() {
	tar -C "$REPO" -cf - lockdown.sh lib tests |
		tx sh -c 'rm -rf /src && mkdir -p /src && tar --no-same-owner -C /src -xf - && chmod -R go-w /src'
}

# sudo and podman exec drop the environment, so pass LOCKDOWN_ARGS along.
phase() { tx env "LOCKDOWN_ARGS=${LOCKDOWN_ARGS-}" bash /src/tests/cycle.sh "$@"; }

# full_cycle: apply, check, roll back, compare. Returns non-zero on failure.
full_cycle() {
	push_src &&
	say "prep"            && phase prep &&
	say "snapshot before" && phase snapshot before &&
	say "apply"           && phase apply &&
	fresh_login "after apply" &&
	say "check"           && phase check &&
	say "rollback"        && phase rollback &&
	fresh_login "after rollback" &&
	say "snapshot after"  && phase snapshot after &&
	say "compare"         && phase compare
}

dry_cycle() {
	push_src && say "dry run" && phase dryrun
}

# summary NAME=RESULT...
summary() {
	local r rc=0
	echo
	say "results (logs in $LOGS)"
	for r in "$@"; do
		printf '  %-12s %s\n' "${r%%=*}" "${r#*=}"
		[[ ${r#*=} == FAIL ]] && rc=1
	done
	return $rc
}
