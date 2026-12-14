#!/usr/bin/env bash
# Print the path of the cfc-daemon lib test binary, building it if needed.
#
# The root-only eBPF tests are `#[ignore]`d, so they are run by invoking the
# compiled test binary directly under sudo/setpriv rather than through
# `cargo test`. Finding that binary by globbing `target/*/deps/cfc_daemon-*`
# is a trap: the glob also matches binaries left over from earlier compiles,
# and running a stale one fails or - worse - passes, against code that is no
# longer in the tree. Ask cargo instead.
#
# Usage: scripts/ebpf-test-binary.sh
set -euo pipefail

if [[ $# -gt 0 ]]; then
    echo "usage: $0" >&2
    exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

# One build: json-render-diagnostics keeps compiler errors readable on stderr
# while stdout carries the JSON that says where the binary landed.
BIN="$(cargo test -p cfc-daemon --profile fast --locked --no-run \
    --message-format=json-render-diagnostics |
    python3 -c '
import json
import sys

for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    target = msg.get("target", {})
    if (
        msg.get("profile", {}).get("test")
        and target.get("kind") == ["lib"]
        and target.get("name") == "cfc_daemon"
    ):
        print(msg["executable"])
' | tail -1)"

if [[ -z "${BIN}" || ! -x "${BIN}" ]]; then
    echo "error: could not locate the cfc-daemon test binary" >&2
    exit 1
fi

printf '%s\n' "${BIN}"
