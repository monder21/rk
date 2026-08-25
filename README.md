# Rootkits

Delivered and tested on a QEMU-KVM testbed (Debian Trixie, Linux v6.12).

| Directory | Description | Layer |
|-----------|-------|-------|
| [`horsepill-initramfs-backdoor/`](horsepill-initramfs-backdoor) | Boot-level rootkit: initramfs hijacking with PID/mount-namespace backdoor isolation, bind shell on 4444, kernel-update re-infection | Boot / initramfs |
| [`userspace/`](userspace) | Basic`LD_PRELOAD` libc hooking | Userspace |
| [`linker-quine/`](linker-quine) | Supply-chain worm self-replicating via LLVM linker, exploiting trust in the toolchain | Supply chain |
| [`dll-injection/`](dll-injection) | Win32 DLL injector with IAT-patching for runtime WinAPI call monitoring | Windows userspace |
| [`lkm/`](lkm) | Kernel-space rootkit via ftrace hooking: privilege escalation, remote keylogging, file/process/open-file/module/socket/packet hiding | Kernel |
| [`bluepill-hypervisor/`](bluepill-hypervisor) | Hypervisor backdoor via Intel VT-x / AMD-V VM-exits: syscall emulation and spoofed MSRs to hide `rootkit.*` files | Hypervisor |
| [`forensics-hook-detection/`](forensics-hook-detection) | VM-introspection GDB plugin: defeat KASLR to resolve `vmlinux` symbols and detects malicious hooks | Forensics (defense) |
| [`lkm-patcher/`](lkm-patcher) | Patch a pre-compiled object file into a loadable `.ko` (ELF relocations, module metadata) | Hand-built LKM |

# Overview

## horsepill-initramfs-backdoor
A persistent, boot-level rootkit (Horsepill-style) that infects the initramfs by
replacing `bin/run-init`. At boot, the original init task is relaunched
inside new PID and mount namespaces (the PID namespace gives the fake init
PID 0, the mount namespace hides temporary directories via an overlay over an
unused folder), isolating the backdoor from the rest of the system. A bind
shell listens on port 4444, and an inotify watcher on `/boot` automatically
**re-infects the new copy** whenever the initramfs is regenerated (e.g. after
`update-initramfs -u`). Because the initramfs is wiped from RAM at the end of
boot, re-infection relies on the persistent payload left on disk. Built
statically (musl/klibc or raw syscalls) since it runs before the system libc
is available, the secluded PID namespace can be sanity-checked via `ps aux`
(no kthreads visible).

## userspace
Hides files/directories from directory listings by hooking libc through the
dynamic loader's `LD_PRELOAD` mechanism. `ls` and friends are intercepted at
the `readdir`/`readdir64`/`readdir_r`/`readdir64_r`/`scandir`/`scandirat`
level, any entry carrying the `user.rootkit` extended attribute is filtered
out. `ltrace` was used to discover which libc calls `ls` performs. Note the
trace this leaves in `/etc/ld.so.preload` and that direct syscall issuers
bypass it *(a limitation that motivated the kernel-space port)*.

## linker-quine
A complete supply-chain worm that self-replicates through the LLVM linker, exploiting
the trust maintainers place in their toolchain. A Thompson-Hack attack on
`lld`: an infected `lld` injects the rootkit into the kernel whenever it links
the kernel, and re-infects itself whenever it links a new `lld`, so the
infection persists through the toolchain without needing root on the
build host. Includes a quine payload plus read-spoofing so reading an infected
binary returns a clean copy.

## dll-injection
A Win32 DLL injector with **IAT-patching** for runtime WinAPI call monitoring.
Two techniques are combined to instrument the memory-management of a *remote*
process:

- **Remote DLL injection** (`injector.exe <dll-path> <pid>`): opens the target
  via `OpenProcess`, writes the DLL path into it with `VirtualAllocEx` +
  `WriteProcessMemory`, and runs `LoadLibraryA` in the target with
  `CreateRemoteThread` (kernel32 is mapped at the same base in every process,
  so `GetProcAddress(LoadLibraryA)` is valid there). The injected thread only
  needs to be position-independent because the OS relocates the DLL and calls
  its `DllMain`.
- **IAT patching** (`MallocDebugDLL`): on `DLL_PROCESS_ATTACH` the DLL walks the
  import descriptors of every loaded module (`IMAGE_IMPORT_DESCRIPTOR` /
  `IMAGE_IMPORT_BY_NAME`) and patches the addresses of `malloc`/`calloc`/
  `realloc`/`free` in the Import Address Table to its own logging substitution
  functions. The original pointers are saved and invoked to actually perform
  the allocation, the IAT page is unlocked with `VirtualProtect` before
  writing, and everything is reference-counted and restored on
  `DLL_PROCESS_DETACH`. Unfreed blocks are reported on unload (`main.c`
  deliberately leaks a block to verify this).

This lets a debugger-like allocator monitor operate inside another application
rather than within the instrumented program itself.

## lkm
A malicious LKM built on a custom ftrace-based hooking framework that can hook
any kernel function. `kallsyms_lookup_name` is recovered via a kprobe, hooks
are installed through the ftrace patch points. The rootkit and its userspace
control program (`rkctl`) communicate over a procfs file via `ioctl`. 
Features:
- **Privilege escalation**: three backdoors raising any unprivileged user to root via `commit_creds`/`prepare_kernel_cred`: a hidden userspace program (`./rkctl backdoor <cmd>`), a hook on the `read` syscall (`make_me_root`), and a TTY/PTY hook in `drivers/tty/tty_io.c` (`./rkctl backdoor-use-tty <0|1>`)
- **File hiding**: hides `user.rootkit` entries from `getdents`/`getdents64` (`fs/readdir.c`), SMAP-safe, no hooking warnings (`dmesg`)
- **Process hiding**: hides a PID (and its whole child tree) from procfs via RCU-safe `task_struct` traversal, still scheduled, `./rkctl hide-pid add|rm <PID>`
- **Open file hiding**: hides `user.rootkit` files from `lsof`/`fuser` (data source found via `strace`)
- **Module hiding**: unlinks the module from `/sys/module`, `/proc/modules`, `/proc/kallsyms`, `./rkctl unload` cleanly removes all hooks with no leaked memory
- **Socket hiding**: hides TCP/UDP sockets (any port, in/out, IPv4/IPv6) from `netstat` (net-tools) and `ss` (iproute2, which uses netlink), `./rkctl hide-socket add|rm [tcp|udp] <port>`
- **Network keylogging**: `keylog_me` trigger on the hooked `read` and TTY/PTY handlers, sends intercepted stdin (tagged with the originating PID) as UDP packets to a configurable IPv4/IPv6 server, `./rkctl net-keylog <ip> <port>`
- **Packet hiding**: hides TCP/UDP traffic to/from a specified IPv4/IPv6 address from libpcap sniffers (AF_PACKET socket, e.g. `tcpdump`/`wireshark`), `./rkctl packet-hiding <ip>`

## bluepill-hypervisor
A hypervisor backdoor (Blue Pill) built on Intel VT-x / AMD-V VM-exits with
Bareflank. It disables the `SCE` bit in the EFER MSR so every `syscall`/`sysret`
triggers an `#UD` exception, which is caught via the VMCS exception bitmap and then emulated to
preserve a stable running system. `rdmsr`/`wrmsr` of EFER are also intercepted
(processor controls / MSR bitmap) to **spoof the tampered MSR**, presenting the
illusion of an untouched EFER. On `getdents64` it records guest state and, at
the matching `sysret`/`iret` (forced via a non-canonical return address), walks
the guest page tables from `GUEST_CR3` to filter out any file starting with
`rootkit.`. Handles guest memory by traversing the guest page table (Bareflank
v3.0 only maps physical addresses).

## forensics-hook-detection
A VM-introspection mitigation: a GDB Python plugin (prefix command `forensic`)
that works against a **live** QEMU VM: in contrast to memory-dump-only
frameworks like Volatility, it can run code in the context of the VM.
- `forensic virt-addr`: resolves a kernel symbol's virtual address via the IDT or an injected `RDMSR` (LSTAR) method, with kernel-context checking
- `forensic kaslr-base`: defeats KASLR to compute the `.text` address / KASLR base from a `vmlinux`
- `forensic load-symbols`: relocates `vmlinux` debug symbols into GDB (`p`/`bt` then resolve correctly)
- `forensic integrity-check`: detects malicious ftrace-based hooks: outputs kernel functions with a modified patch point, filtering out `nop` fills and unloaded functions to avoid false positives

Uses `pyelftools` to parse ELF/vmlinux metadata and the Capstone disassembler
to inspect patch-point instructions.

## lkm-patcher
Takes a pre-compiled, non-loadable ELF object file and patches it into a valid
kernel object (`.ko`). LKMs are ELF objects with special sections plus a
`struct module` (referenced via `THIS_MODULE`) generated by `modpost`, this
task reproduces that by hand: adds the required module metadata sections,
resolves the `module_init`/`module_exit` relocations so the kernel's
`init_module` syscall (`kernel/module/main.c`) can execute
`bastelrk_init`/`bastelrk_exit`, and emits the correct ELF layout. Implemented
with `pyelftools` and `objcopy` (and deliberately *not* the buggy LIEF
library).

### Note: 
See the individual `README.md` files for per-assignment build and
usage instructions.