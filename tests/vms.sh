#!/usr/bin/env bash
#
# tests/vms.sh - full lockdown test in throwaway KVM virtual machines.
#
#   tests/vms.sh [--upgrade] [--keep] [--refresh] [TARGET...]
#
# For each target with a cloud image in targets.conf: boot a copy-on-write VM
# (the downloaded image is never modified), apply lockdown, check it, confirm
# a NEW ssh login still works, roll back, confirm again, and compare the
# before/after state. Needs qemu-system-x86_64, qemu-img, /dev/kvm, curl,
# python3 and ssh. No libvirt and no root: cloud-init reads a CIDATA seed
# disk that qemu builds from a folder, and SSH is forwarded to 127.0.0.1.
#
#   --upgrade   let lockdown install pending updates (slow)
#   --keep      leave the VM running, print how to ssh in, and stop there
#   --refresh   download cloud images again
#
# Copyright 2011-2026, Jon Mentzell. GPL v3 or later; see COPYING.

set -uo pipefail
. "$(dirname "$0")/common.sh"

KEEP=0 REFRESH=0
export LOCKDOWN_ARGS=--skip-upgrade
while (($#)); do
	case $1 in
		--upgrade) LOCKDOWN_ARGS="" ;;
		--keep)    KEEP=1 ;;
		--refresh) REFRESH=1 ;;
		-h|--help) sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		-*)        echo "unknown option $1" >&2; exit 2 ;;
		*)         break ;;
	esac
	shift
done
for c in qemu-system-x86_64 qemu-img curl python3 ssh; do
	command -v "$c" >/dev/null || { echo "$c is required" >&2; exit 1; }
done
[[ -w /dev/kvm ]] || { echo "/dev/kvm is not usable by $(id -un)" >&2; exit 1; }

KEY=$(test_key)
VMDIR="" SSH_PORT="" QEMU_PID=""

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

ssh_opts() {
	echo -i "$KEY" -p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=10
}

# One multiplexed connection for the test itself, so ufw's rate limit
# (6 new connections in 30 s) never trips.
# shellcheck disable=SC2046
# ssh joins its arguments into one string for the remote shell: quote them.
tx() { ssh $(ssh_opts) -o ControlMaster=auto -o ControlPath="$VMDIR/cm" -o ControlPersist=900 tester@127.0.0.1 "sudo $(printf '%q ' "$@")"; }

# shellcheck disable=SC2046
fresh_login() {
	if ssh $(ssh_opts) -o ControlPath=none tester@127.0.0.1 true; then
		echo "  ok   new ssh login works $1"
	else
		echo "  FAIL new ssh login failed $1"
		return 1
	fi
}

fetch_image() {
	local name=$1 url=$2 img="$CACHE/images/$1.qcow2"
	mkdir -p "$CACHE/images"
	if [[ ! -s $img ]] || ((REFRESH)); then
		say "downloading $url" >&2
		curl -fL --retry 3 -o "$img.part" "$url" && mv "$img.part" "$img" || return 1
	fi
	echo "$img"
}

boot() {
	local name=$1 base=$2 i
	VMDIR=$(mktemp -d "$CACHE/vm-$name.XXXXXX")
	qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$VMDIR/disk.qcow2" 20G || return 1

	mkdir "$VMDIR/seed"
	printf 'instance-id: lockdown-%s-%s\nlocal-hostname: lockdown-%s\n' "$name" "$RANDOM" "$name" >"$VMDIR/seed/meta-data"
	# "user:" renames the image's default admin user, keeping its sudo/wheel groups.
	cat >"$VMDIR/seed/user-data" <<UD
#cloud-config
user: tester
ssh_authorized_keys:
  - $(cat "$KEY.pub")
ssh_pwauth: false
UD
	: >"$VMDIR/seed/vendor-data"

	SSH_PORT=$(free_port)
	qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -smp 2 -machine q35 \
		-drive "file=$VMDIR/disk.qcow2,if=virtio" \
		-nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
		-drive "if=virtio,format=raw,readonly=on,file.driver=vvfat,file.dir=$VMDIR/seed,file.label=CIDATA" \
		-display none -serial "file:$VMDIR/console.log" \
		-daemonize -pidfile "$VMDIR/qemu.pid" || return 1
	QEMU_PID=$(cat "$VMDIR/qemu.pid")

	echo "booting (console: $VMDIR/console.log)"
	# shellcheck disable=SC2046
	for ((i = 0; i < 90; i++)); do
		if ssh $(ssh_opts) -o ControlPath=none tester@127.0.0.1 true 2>/dev/null; then
			tx cloud-init status --wait >/dev/null 2>&1
			return 0
		fi
		sleep 5
	done
	cp "$VMDIR/console.log" "$LOGS/vm-$name.console.log"
	echo "VM did not come up within 7.5 minutes; console: $LOGS/vm-$name.console.log"
	return 1
}

teardown() {
	[[ -n $VMDIR ]] && ssh -o ControlPath="$VMDIR/cm" -O exit x 2>/dev/null
	[[ -n $QEMU_PID ]] && kill "$QEMU_PID" 2>/dev/null
	[[ -n $VMDIR ]] && rm -rf "$VMDIR"
	VMDIR="" QEMU_PID=""
}
trap teardown EXIT

results=()
# fd 3: ssh would otherwise swallow the target list.
while read -r -u 3 name _ url; do
	if [[ $url == - || -z $url ]]; then
		results+=("$name=SKIPPED (no cloud image URL)")
		continue
	fi
	log=$LOGS/vm-$name.log
	say "$name: full cycle, log: $log"
	{ base=$(fetch_image "$name" "$url") && boot "$name" "$base" && full_cycle; } > >(tee "$log") 2>&1
	if (($? == 0)); then results+=("$name=PASS"); else results+=("$name=FAIL"); fi
	if ((KEEP)); then
		say "left running: ssh $(ssh_opts) tester@127.0.0.1  (stop: kill $QEMU_PID)"
		VMDIR="" QEMU_PID=""   # skip teardown
		break
	fi
	teardown
done 3< <(targets "$@")

summary "${results[@]}"
