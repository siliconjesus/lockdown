#!/usr/bin/env bash
#
# tests/containers.sh - run lockdown in podman containers that boot systemd.
#
#   tests/containers.sh [--apply] [--keep] [--refresh] [TARGET...]
#
# Default is a dry run on every target in targets.conf. --apply does a real
# apply, checks, rollback and before/after comparison. Containers share the
# host kernel, so kernel sysctl values cannot change and firewalls run in the
# container's own network namespace: use vms.sh for the full picture.
#
#   --keep      leave containers running (podman exec -it lockdown-NAME bash)
#   --refresh   pull base images again and rebuild
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

set -uo pipefail
. "$(dirname "$0")/common.sh"

MODE=dry KEEP=0 REFRESH=0
export LOCKDOWN_ARGS=--skip-upgrade
while (($#)); do
	case $1 in
		--apply)   MODE=apply ;;
		--keep)    KEEP=1 ;;
		--refresh) REFRESH=1 ;;
		-h|--help) sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		-*)        echo "unknown option $1" >&2; exit 2 ;;
		*)         break ;;
	esac
	shift
done
command -v podman >/dev/null || { echo "podman is required" >&2; exit 1; }

CTR=""
tx() { podman exec -i "$CTR" "$@"; }
fresh_login() { :; }   # no published SSH port; vms.sh covers this

build_image() {
	local name=$1 base=$2 ctx
	ctx=$(mktemp -d)
	cp "$(test_key).pub" "$ctx/key.pub"
	cat >"$ctx/Containerfile" <<'CF'
ARG BASE
FROM $BASE
COPY key.pub /tmp/key.pub
RUN . /etc/os-release; \
    case " $ID ${ID_LIKE:-} " in \
      *" debian "*|*" ubuntu "*) apt-get update && \
          DEBIAN_FRONTEND=noninteractive apt-get install -y systemd systemd-sysv openssh-server sudo procps iproute2 diffutils && g=sudo ;; \
      *" arch "*) pacman -Syu --noconfirm --needed systemd openssh sudo procps-ng iproute2 diffutils && g=wheel ;; \
      *) dnf -y install systemd openssh-server sudo procps-ng iproute findutils diffutils && g=wheel ;; \
    esac && \
    useradd -m -G "$g" tester && \
    install -d -m 700 -o tester -g tester /home/tester/.ssh && \
    install -m 600 -o tester -g tester /tmp/key.pub /home/tester/.ssh/authorized_keys
CMD ["/usr/lib/systemd/systemd"]
CF
	local opts=()
	if ((REFRESH)); then opts=(--pull=always --no-cache); fi
	podman build -q "${opts[@]}" --build-arg BASE="$base" -t "localhost/lockdown-test:$name" "$ctx"
	local rc=$?
	rm -rf "$ctx"
	return $rc
}

boot() {
	local i state
	podman rm -f "$CTR" >/dev/null 2>&1
	podman run -d --name "$CTR" --systemd=always --cap-add NET_ADMIN,NET_RAW \
		"localhost/lockdown-test:$1" >/dev/null || return 1
	for ((i = 0; i < 60; i++)); do
		state=$(podman exec "$CTR" systemctl is-system-running 2>/dev/null)
		case $state in running|degraded) return 0 ;; esac
		sleep 1
	done
	echo "systemd did not finish booting (state: $state)"
	return 1
}

results=()
# fd 3: podman exec -i would otherwise swallow the target list.
while read -r -u 3 name img _; do
	CTR=lockdown-$name
	log=$LOGS/container-$name-$MODE.log
	say "$name ($img): $MODE, log: $log"
	{
		build_image "$name" "$img" && boot "$name" &&
		if [[ $MODE == apply ]]; then full_cycle; else dry_cycle; fi
	} 2>&1 | tee "$log"
	if ((PIPESTATUS[0] == 0)); then results+=("$name=PASS"); else results+=("$name=FAIL"); fi
	if ! ((KEEP)); then podman rm -f "$CTR" >/dev/null 2>&1; fi
done 3< <(targets "$@")

summary "${results[@]}"
