#!/usr/bin/env bash
# check-glibc.sh FOLDER: refuse programs that need a newer glibc than Ubuntu
# 24.04 has, the oldest system that the downloads support. A program asks for
# the glibc of the system it was built on (issue #138).
set -euo pipefail
have=GLIBC_2.39
for bin in cfc colony-firewalld colony-firewall colony-firewall-tray; do
    need="$(objdump -T "$1/${bin}" | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -n1)"
    echo "${bin}: ${need}"
    if [ "$(printf '%s\n%s\n' "${need}" "${have}" | sort -V | tail -n1)" != "${have}" ]; then
        echo "::error::${bin} needs ${need}, Ubuntu 24.04 has ${have}"
        exit 1
    fi
done
