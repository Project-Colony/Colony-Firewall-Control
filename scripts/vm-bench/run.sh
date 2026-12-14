#!/usr/bin/env bash
# Build the guest and boot it. The guest's own output is the verdict.
#
#   ./scripts/vm-bench/run.sh              the latency bench
#   PLAN=smoke ./scripts/vm-bench/run.sh   the armed regression run
#
# Needs qemu-system-x86_64 and KVM. The host kernel image is copied once into
# the work directory; that takes one `sudo` only when neither /boot nor
# /usr/lib/modules/<release>/vmlinuz is readable. Everything else is assembled
# from this machine's own binaries; nothing is downloaded.
#
# Knobs, all optional:
#   KERNEL      the kernel image to boot (default: this machine's)
#   OUT         work directory (default: target/vm-bench)
#   SWEEP       flow counts to measure, e.g. "100 300 1000 3000" (the default)
#   DRAIN_SECS  seconds between states, so each starts on a comparable socket
#               table (default 70, which is one TIME_WAIT)
#   ALT_DAEMON  a second colony-firewalld to carry into the image, measured
#               beside the first. Used to attribute a cost to one constant:
#               build it, point at it, and the plan runs both.
#   PLAN        `bench` (the default) or `smoke`, the armed regression run in
#               smoke.sh. The smoke run exits non-zero when a check fails.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${OUT:-$REPO/target/vm-bench}"
KERNEL="${KERNEL:-/boot/vmlinuz-$(uname -r)}"
[ -e "$KERNEL" ] || KERNEL=/boot/vmlinuz-linux
# Arch also installs a world-readable copy beside the modules; prefer it when
# /boot cannot be read, so no sudo is needed.
[ -r "$KERNEL" ] || { [ -r "/usr/lib/modules/$(uname -r)/vmlinuz" ] && KERNEL="/usr/lib/modules/$(uname -r)/vmlinuz"; }
PLAN="${PLAN:-bench}"
case "$PLAN" in bench|smoke) ;; *) echo "PLAN must be bench or smoke" >&2; exit 2 ;; esac
mkdir -p "$OUT"
export REPO OUT

for f in build-guest.sh init; do
    install -m0755 "$REPO/scripts/vm-bench/$f" "$OUT/$f"
done
if [ "$PLAN" = smoke ]; then
    install -m0755 "$REPO/scripts/vm-bench/smoke.sh" "$OUT/plan.sh"
else
    install -m0755 "$REPO/scripts/vm-bench/plan.sh" "$OUT/plan.sh"
fi

if [ ! -r "$OUT/vmlinuz" ]; then
    echo "==> kernel ($KERNEL)"
    if [ -r "$KERNEL" ]; then
        install -m0644 "$KERNEL" "$OUT/vmlinuz"
    else
        # Arch ships /boot/vmlinuz-linux mode 0600 root:root; one sudo, once.
        sudo install -m0644 -o "$(id -u)" -g "$(id -g)" "$KERNEL" "$OUT/vmlinuz"
    fi
fi

"$OUT/build-guest.sh"

echo "==> boot"
START=$(date +%s)
RC=0
# The guest panics on purpose when its init exits, and -no-reboot turns that
# into a qemu exit: the marker below is the verdict, not this exit code.
timeout "${TIMEOUT:-2700}" qemu-system-x86_64 \
    -enable-kvm -cpu host -m "${MEM:-4G}" -smp "${SMP:-4}" \
    -kernel "$OUT/vmlinuz" -initrd "$OUT/rootfs.cpio.gz" \
    -append "rdinit=/init console=ttyS0 panic=1${SWEEP:+ cfc_sweep=${SWEEP// /,}}${DRAIN_SECS:+ cfc_drain=$DRAIN_SECS}" \
    -nographic -no-reboot > "$OUT/guest.log" 2>&1 || RC=$?
echo "==> qemu exit ${RC} (informational), $(( $(date +%s) - START ))s wall clock"

if ! grep -q 'CFC_DONE=' "$OUT/guest.log"; then
    echo "the guest never reached the end of the plan; see $OUT/guest.log" >&2
    exit 1
fi
if [ "$PLAN" = smoke ]; then
    grep -a '^CHECK ' "$OUT/guest.log" | tr -d '\r' | tee "$OUT/report.txt"
    echo
    echo "full guest console: $OUT/guest.log"
    ! grep -q ' FAIL$' "$OUT/report.txt" && grep -q ' PASS$' "$OUT/report.txt"
    exit
fi
python3 "$REPO/scripts/vm-bench/report.py" "$OUT/guest.log" | tee "$OUT/report.txt"
echo
echo "full guest console: $OUT/guest.log"
