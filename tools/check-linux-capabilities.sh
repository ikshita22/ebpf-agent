#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ "$(uname -m)" != x86_64 ]]; then
    echo "This initial capability probe supports x86_64 only." >&2
    exit 1
fi
if [[ "$EUID" -ne 0 ]]; then
    echo "Run this probe as root inside the isolated Linux VM." >&2
    exit 1
fi

uname -r
test -r /sys/kernel/btf/vmlinux
test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
cat /sys/kernel/security/lsm
if ! grep -Eq '(^|,)bpf(,|$)' /sys/kernel/security/lsm; then
    echo "BPF LSM is not active; the capability gate cannot pass." >&2
    exit 1
fi
docker info --format 'Docker {{.ServerVersion}}, cgroup {{.CgroupVersion}}'
test "$(docker info --format '{{.CgroupVersion}}')" = 2

build=.local-vm/probe-build
mkdir -p "$build"
clang -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
    -I"/usr/include/$(gcc -dumpmachine)" \
    -c tools/capability-probe.bpf.c -o "$build/capability-probe.bpf.o"
gcc -O2 -g -Wall -Wextra -Werror tools/capability-probe.c \
    -o "$build/capability-probe" $(pkg-config --cflags --libs libbpf)
"$build/capability-probe" "$build/capability-probe.bpf.o"
echo "Tracing and harmless file_open BPF LSM probes passed and detached."
