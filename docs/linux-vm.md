# Isolated Linux validation VM

The local eBPF Agent VM uses VirtualBox installed at `D:\VirtualBox`.
Its configuration, dynamic 40 GiB disk, cloud-init seed, downloads, and VM-only
SSH key live under `D:\PROJECTS\ebpf-agent\.local-vm`, excluded from Git.
It has 1 virtual CPU and 2 GiB RAM; this is a development environment, not
a performance benchmark configuration.

The image is Ubuntu 24.04 amd64, pinned to the official cloud image build
`20261215` and checked against its published SHA-256 checksum. First boot
installs Docker and BPF build dependencies, enables BPF LSM in the guest's
GRUB configuration, and reboots only the guest. Windows WSL configuration
and existing VMs are not changed.

On this host, early boots stalled in `raid6_choose_gen` with RCU/timer
warnings. The working VM configuration uses KVM paravirtualization, HPET
enabled, and the I/O APIC disabled with a single virtual CPU. This is a
guest-only workaround, not a reason to disable the Windows hypervisor.
The `capability-gate-passed` snapshot provides a recovery point.

## Access and lifecycle

Networking is NAT, with SSH forwarded only on `127.0.0.1:22222`.
Password login, shared clipboard, and drag-and-drop are disabled.
The VM-only private key must remain local and must never be committed.

From PowerShell:

```powershell
$env:VBOX_USER_HOME = 'D:\PROJECTS\ebpf-agent\.local-vm\virtualbox'
& 'D:\VirtualBox\VBoxManage.exe' showvminfo 'eBPF Agent'
ssh -F NUL -i 'D:\PROJECTS\ebpf-agent\.local-vm\ssh\id_ed25519' `
  -o 'UserKnownHostsFile=D:\PROJECTS\ebpf-agent\.local-vm\ssh\known_hosts' `
  -p 22222 ubuntu@127.0.0.1
```

For orderly shutdown, run `sudo shutdown -h now` inside the guest, or request
an ACPI shutdown from PowerShell:

```powershell
& 'D:\VirtualBox\VBoxManage.exe' controlvm 'eBPF Agent' acpipowerbutton
```

Start it again using the same `VBOX_USER_HOME`:

```powershell
& 'D:\VirtualBox\VBoxManage.exe' startvm 'eBPF Agent' --type headless
```

Do not force-power-off the VM while packages or files are being written.
Use a powered-off VirtualBox snapshot before privileged experiments, and
restore that snapshot if a guest configuration change prevents boot or access.
Snapshot restore discards subsequent guest changes; retain project source in
the D-drive repository. Do not delete other VMs or WSL distributions.

## Capability check

Copy the repository's `tools` directory into a guest project directory, then
run this from that directory:

```bash
sudo bash tools/check-linux-capabilities.sh
```

On 2026-12-18, the VM passed this check on Ubuntu kernel
`6.8.0-155-generic`, x86_64, with readable BTF, Docker `29.1.3`, cgroup v2,
and active LSMs `lockdown,capability,landlock,yama,apparmor,bpf`.
The probe observed both openat tracing and file_open BPF LSM hits and
detached successfully. These are observed local results, not guarantees
for other Linux hosts.

The check requires x86_64, readable kernel BTF, cgroup v2, active BPF LSM,
and a responsive Docker daemon using cgroup v2. It compiles, loads, and attaches
an openat tracepoint and a harmless file_open BPF LSM probe, then verifies
nonzero event counters while opening `/etc/os-release`. The LSM probe preserves
earlier LSM return values and installs no deny policy. Programs and maps are
released on exit; nothing is pinned.

These checks establish initial environment capabilities, not Phase 1 sensor
acceptance or proof of enforcement. No implementation phase is complete solely
because the VM boots.
