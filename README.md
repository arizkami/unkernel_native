# unkernel native

This project runs the Linux kernel inside an ordinary Windows x64 process, with no VM and no WSL. It is the Windows-native counterpart of [unkernel](https://unkernel.dev), and it works the same way as LKL.

```
PS> .bin\unkernel.exe -d .bin\ubuntu.img -r /dev/vda
[  OK  ] Started Linux 6.18.0-unkernel+ (lkl, 31G RAM on demand) (195 ms)
[  OK  ] Unpacked D:\unkernel_native\.bin\initramfs.img (27 entries, 4 KiB) (3 ms)
[  OK  ] Mounted /proc /sys /dev /dev/pts /tmp /run (0 ms)
[  OK  ] Attached .bin\ubuntu.img as /dev/vda (2.0G)
[  OK  ] Switched root to /dev/vda (ext4) (14 ms)
[  OK  ] Network eth0 10.0.2.15/24, gateway 10.0.2.2, DNS 10.0.2.3 (user-mode NAT)
root@ubuntu:~# cat /etc/os-release | head -n 1
PRETTY_NAME="Ubuntu 26.04.1 LTS"
root@ubuntu:~# apt list --installed 2>/dev/null | head -3
Listing...
apt/now 3.2.0 amd64 [installed,local]
base-files/now 14ubuntu6.2 amd64 [installed,local]
root@ubuntu:~# bash -c 'echo $BASH_VERSION'
5.3.9(1)-release
```

## Outputs (`.bin\`)

| File | What it is |
|---|---|
| `unkernel.exe` | A PE32+ x64 console program. It contains the whole Linux kernel (`lkl.o`), the Windows host layer and the `ush` shell. |
| `initramfs.img` | The root file system, in cpio "newc" format. It is unpacked into the kernel's rootfs at boot. |
| `ubuntu.img` | A 2 GiB ext4 disk image (sparse on NTFS) holding Ubuntu Base 26.04.1. Attach it with `-d`. |
| `mkinitramfs.exe` | A Windows tool that writes `initramfs.img` from `initramfs\initramfs.list`. |
| `lkl.o`, `kernel.config` | The kernel as a single COFF object, and the config it was built with. |
| `llvm\` | The LLVM toolchain the build uses: `clang++`, `lld-link`, `ld.lld` and others. |

## How it works

```
 unkernel.exe (PE32+)
 ┌───────────────────────────────────────────────────────────────┐
 │ Ubuntu ELF     bash, apt, dpkg, coreutils, perl ... run as    │
 │ programs       native x64 code in this process                │
 ├──────────────── syscall sites patched to call ────────────────┤
 │ src/linux/     ELF loader, mmap/brk, fork, signals, futex;    │
 │                every other syscall forwarded to lkl_syscall() │
 ├───────────────────────────────────────────────────────────────┤
 │ ush (C++)      shell = Linux init, pid 1; every builtin is    │
 │                openat/getdents64/mount/... via lkl_syscall()  │
 ├───────────────────────────────────────────────────────────────┤
 │ lkl.o          Linux 6.18, ARCH=lkl: scheduler, VFS, tmpfs,   │
 │                ext4, proc/sysfs, devtmpfs, TCP/IP, ...        │
 ├───────────────────────────────────────────────────────────────┤
 │ host_nt.cpp    lkl_host_operations on Win32: threads, sems,   │
 │                FLS, on-demand RAM, high-res waitable timer    │
 │ virtio.cpp     virtio-mmio: virtio-blk over a Windows file,   │
 │                virtio-net into unet.cpp (user-mode NAT)       │
 │ context_x64.S  jmp_buf switch (no SEH unwinding)              │
 └───────────────────────────────────────────────────────────────┘
```

- **The kernel.** `kernel/build-remote.sh` runs on the Linux build host over `ssh code@10.201.0.2`. It builds `ARCH=lkl` from [lkl/linux](https://github.com/lkl/linux) with `clang --target=x86_64-pc-cygwin`, which emits COFF code with the LP64 data model. The kernel needs `long` to be 64 bits, and MinGW's LLP64 model breaks that. The mingw-w64 binutils then do the `ld -r`, because lld's COFF linker has no `-r`. Two post-link fixes make the object linkable by `lld-link`:
  - The `.exit`/`.modinfo` symbols that the link discarded are stripped.
  - `kernel/fix-coff-weak.py` repairs the weak-external TagIndex values that GNU `ld -r` leaves unmapped. Each one is pointed at its `.weak.X.default` symbol, or at `sys_ni_syscall` for `cond_syscall`. The same script moves `__start_/__stop_` symbols out of empty sections.
- **The ABI.** The host is LLP64 (MSVC ABI) and the kernel is LP64. Both use the Microsoft x64 calling convention. `src/lkl_abi.hpp` restates `lkl_host_operations` and the UAPI structs with fixed-width types. Syscall numbers are generated from the kernel build.
- **No stack probes and no unwind tables in `lkl.o`.** Every thread that enters the kernel gets a fully committed stack. LKL's `setjmp/longjmp` host ops use hand-written assembly, because the MSVC `longjmp` would try to SEH-unwind through kernel frames.
- **RAM on demand.** By default the kernel is told it has all of the host's physical RAM (`mem=`), but the region is only *reserved* with `VirtualAlloc(MEM_RESERVE)`. The first touch of each 1 MiB chunk raises an access violation; a vectored exception handler commits that chunk and resumes the instruction. `-m` can go past the host's RAM. The one fixed cost is the kernel's `struct page` array, which is about 1.6% of `mem=` and is touched at boot (about 500 MiB for 31 GiB). Use `-m 1G`, say, to shrink it. `free` shows a `Host:` line with what Windows has actually committed. Memory the kernel frees stays committed, since LKL has no way to hand pages back.
- **Disks.** `virtio.cpp` implements the virtio-mmio v2 transport and a virtio-blk device on a Windows file handle. The kernel finds it through `virtio_mmio.device=SIZE@BASE:IRQ` on its command line. BASE is a fake bus address, and every `readl`/`writel` to it is routed back through `iomem_access`. Rings and buffers are ordinary kernel RAM. A request is served synchronously inside the `QUEUE_NOTIFY` write (`ReadFile`/`WriteFile` at an offset, `FlushFileBuffers` for flush), and completion is signalled with `lkl_trigger_irq`. Buffers are committed before Win32 I/O touches them, because `ReadFile` into an uncommitted page fails rather than faulting. On power-off, disk file systems are unmounted, or remounted read-only for `/`, so ext4 is left clean.
- **Network.** See [Networking](#networking).
- **Entropy.** LKL has no hardware random source, so at boot the host credits the kernel's RNG with 64 bytes from `BCryptGenRandom` (`RNDADDENTROPY`). Without that, `getrandom()` would never become ready, and every `/dev/urandom` reader (perl, gpgv, ...) would wait seconds for jitter entropy.
- **initramfs.** LKL has no initrd support, so the host unpacks the cpio archive into rootfs through syscalls (`mkdirat`, `mknodat`, `symlinkat`, ...), the same way `populate_rootfs()` does.

## Running Linux programs (the ELF loader)

LKL has no user mode of its own, so `src/linux/` supplies one. It runs unmodified x86-64 Linux binaries (static, PIE, or dynamic through `ld-linux-x86-64.so.2`) as ordinary code inside `unkernel.exe`, with LKL as their kernel.

- **Loading.** `lx_elf.cpp` reads the ELF from the kernel's VFS and maps its `PT_LOAD` segments, then does the same for `PT_INTERP`. `#!` scripts are handled too. It builds the initial stack (argv, envp, and an auxv with `AT_PHDR`, `AT_RANDOM` and the rest) and jumps to the entry point. Memory comes from a 256 GiB reserved arena.
  - Executables linked at a fixed address (non-PIE `ET_EXEC`, such as `bun` at `0x200000`) are mapped where they were linked. `main()` first reserves the free parts of the low 2 GiB (`lx::hold_low_zone`), so Windows puts nothing of its own there later. Windows also needs `unkernel.exe` to be relocatable to place it high: `build.ps1` rewrites the base relocation table after linking (lld leaves an invalid entry from the kernel object, which makes Windows load the image at its preferred base with bottom-up ASLR off, and its stack and heap end up in the low megabytes).
  - All Linux processes live in one Windows address space, so two instances of a fixed-address executable want the same addresses (`bun init` runs `bun install` as a child, `bun run` starts scripts that call `bun`). The second one joins the first one's fork domain over the addresses outside the arena (image, brk, stub pools), and the two take turns there like fork domain members (`mm::dom_share`). Processes of fixed-address executables always release residency in blocking calls, so a parent waiting for its child does not hold it back.
- **Catching `syscall`.** Windows has no way to deliver a Linux `syscall` instruction to us, so each executable mapping is swept with an x86 decoder before it runs. When the instruction before a `syscall` is at least 5 bytes long, it is moved into a 64-byte stub and replaced with a `jmp` to it. Stubs live in 64 KiB pools within rel32 reach of the code, so the loader leaves free room after every image and file mapping for them. The stub switches to the thread's host stack and calls `lx_dispatch`. All other sites become `ud2`, which a vectored exception handler routes to the same entry. The FS base (TLS) is rewritten with `wrfsbase` on every return to Linux code.
- **Syscalls.** `lx_syscalls.cpp` translates the x86-64 numbers. Process and memory calls are done in the host: `mmap`/`munmap`/`mprotect`/`mremap`/`brk`, `clone` (threads), `fork`/`vfork`, `execve`, `wait4`, `kill`, signals (`rt_sigaction`, `rt_sigprocmask`, a real `rt_sigframe` and `rt_sigreturn`), `futex` (on `WaitOnAddress`) and `arch_prctl`. Legacy calls (`open`, `stat`, `poll`, `select`, ...) are rewritten to their `*at`/`p*` forms. Everything else, including files, pipes, sockets, ttys and `/proc`, goes straight to `lkl_syscall`. Each Linux process is a real LKL task with its own pid, fd table, cwd and process group, so `ps`, `/proc/self` and `kill` behave.
  - LKL tasks have no `mm`, so the kernel cannot produce `/proc/PID/maps`. Opening it returns an unlinked file with the text of the process's region map instead: glibc's `pthread_getattr_np` reads it to find the main thread's stack, and JavaScriptCore and V8 abort without it.
  - `io_uring_setup` returns `ENOSYS`: its rings are kernel pages shared with the process, which a host copy cannot be. libuv falls back to epoll.
  - LKL tasks are kernel threads, so LKL queues no siginfo with a signal: what `signalfd` or `sigtimedwait` returns has no sender or code. For SIGCHLD to a process that blocks it in every thread, the runtime records the child's exit, sends the signal into LKL, and fills in `CLD_*`, pid and status when it is read back. `script` (util-linux) relies on this to notice that its child exited. `rt_sigtimedwait` gives up residency while it waits, like other blocking calls of fork-domain members.
  - A SIGCHLD for a parent with a handler must also interrupt the call it may be blocked in. LKL ignores SIGCHLD (its own tasks send it), so the runtime sends another signal the thread does not block and drops it when it is collected. These signals come from a host thread whose LKL task keeps root credentials, since the exiting child may have dropped them.
  - LKL tasks start with the host's root credentials: forked processes and threads get their creator's uid, gid and supplementary groups right after they are created, so `sudo -u`, `setpriv` and daemons that drop privileges keep them in their children.
- **fork.** Windows gives one address space, so a forked child lives at the same addresses as its parent. Processes that share addresses this way form a *domain*, and one member at a time is *resident*: its pages are the ones in memory. The others keep a *view*: their mappings plus private copies of the pages that differ.
  - After `fork`, the domain's private writable memory is made read-only. The first write to a page faults, every non-resident member that still relies on that page gets its own copy, and the write goes ahead (copy-on-write, in `mm::cow_fault`).
  - Stacks cannot be read-only, because Windows writes exception frames below `rsp`. Each member keeps full copies of the stack pages instead, shared between members, and write watching (`GetWriteWatch`) finds the few pages a swap must rewrite. Stacks are committed whole, but the pages write watching has never seen written are recorded as zero without being read, so forking a process with many 8 MiB thread stacks (Node) stays cheap.
  - A thread needs its process resident only while it runs Linux code. Blocking calls (`read`, `write`, `poll`, `wait4`, `accept`, futex waits, sleeps, ...) give residency up: `lx_bounce.cpp` runs them on host copies of their buffers, so the parent and the child take turns instead of deadlocking. In a process that has ever had a second thread, blocking calls go this way even before any fork, because a sibling thread may fork while they wait.
  - When a child calls `execve` or exits it leaves the domain, and a domain of one member dissolves back into a plain process. `vfork` and `CLONE_VM` keep the cheaper borrow-the-parent's-memory model.
- **Terminals.** When ush runs a program on the Windows console, it opens a pseudo-terminal (`/dev/ptmx`, devpts on `/dev/pts`) and makes the slave the program's controlling tty. Keystrokes are fed in as VT input, and Ctrl-C, Ctrl-\ and Ctrl-Z become signals through the line discipline, so `bash` line editing and job control work. When the output is a pipe or a file, plain pipes are used instead.
- **Tracing.** Set `UNKERNEL_STRACE=1` to print every Linux syscall (`ms [tid] name(args) = ret`, where `ms` counts from the first traced call, plus the path for path calls) to the console, or `UNKERNEL_STRACE=C:\some\file.txt` to write the trace to a file.

Tested on the Ubuntu 26.04 disk: `bash` (pipelines, subshells, `$(...)`, traps, `timeout`, background jobs next to their parent), the uutils coreutils, `perl`, `ps`, `dpkg -l`, `dpkg-deb -b`, `dpkg -i`, `apt update`, and `apt install` from the Ubuntu archive.

JavaScript runtimes work, JIT included: Node.js 22 (`apt install nodejs`) and Bun 1.4 (the official non-PIE build) run scripts with `fs`, `child_process` (`execSync`, spawn), timers, and an `http` server and client over loopback. `bun init` and `bun install`, `bun run` and `Bun.spawn` of further `bun` processes work too.

## Networking

`unkernel.exe` gives the kernel a virtio-net device (`eth0`) whose other end is `unet.cpp`, a user-mode NAT in the style of QEMU's slirp. No driver, TAP adapter or admin rights are needed: guest traffic leaves through ordinary Winsock sockets.

```
 guest (Linux TCP/IP)                     unet.cpp                       Windows
 eth0 10.0.2.15 ── virtio-net frames ──▶  ARP, IPv4, TCP/UDP/ICMP  ──▶  Winsock sockets
                                          10.0.2.2  gateway = host 127.0.0.1
                                          10.0.2.3  DNS relay to the host's resolver
```

- The kernel configures itself at boot (`ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off:10.0.2.3`), and `/etc/resolv.conf` on the root disk gets `nameserver 10.0.2.3`.
- **TCP** is terminated in unet: a guest SYN becomes a nonblocking `connect()`, and the byte streams are relayed with retransmission and FIN/RST handling.
- **UDP** gets one host socket per guest source port. DNS to 10.0.2.3 goes to the first DNS server Windows uses.
- **ICMP echo** (`ping`) uses `IcmpSendEcho`, which needs no raw sockets.
- **Port forwarding:** `-p 8080:80` makes host `127.0.0.1:8080` reach guest port 80. `-p any:8080:80` listens on all interfaces.
- `--no-net` leaves the device out; only `lo` is brought up.
- **Slow mirrors:** `archive.ubuntu.com` can be slow or unreachable from some networks (apt sits at "Waiting for headers"). `unkernel-setup MIRROR...` in the guest (from `kernel/ubuntu-setup.sh`, installed by the image build) makes apt try the given mirrors first and `archive.ubuntu.com` last, then installs `sudo`, the network tools (`ping`, `ip`, `ifconfig`, `curl`, `wget`, `dig`, `nc`, `traceroute`) and common utilities (`htop`, `lsof`, `file`, `less`, `nano`, `vim.tiny`, `zip`/`unzip`, ...).

```powershell
.\.bin\unkernel.exe -d .bin\ubuntu.img -r /dev/vda -c "unkernel-setup http://mirror1.ku.ac.th/ubuntu/"
.\.bin\unkernel.exe -d .bin\ubuntu.img -r /dev/vda -c "apt update"
.\.bin\unkernel.exe -d .bin\ubuntu.img -r /dev/vda -p 8080:80     # then serve on port 80 inside
```

## The shell (`ush`)

- **Syntax:** quotes, `$VAR`, `${VAR}`, `$?`, globs, `|`, `&&`, `||`, `;`, `< > >> 2> 2>&1`. A backslash escapes only shell-special characters, so Windows paths work without quotes.
- **Builtins:** `ls cat cp mv rm mkdir ln stat chmod chown mknod truncate mount umount chroot switch_root lsblk df free uptime uname hostname dmesg ps kill sync date sleep wc head tail grep hexdump tee tree find sysctl env export sh source`. Run `help` for the full list.
- **Programs:** any other command is looked up in `$PATH`. An ELF binary, or a `#!` script whose interpreter is one, runs under the ELF loader (see above). When the root file system has a real program with the same name as a builtin such as `ls`, `head` or `ps`, the real program wins. Shell-state builtins (`cd`, `export`, `exit`, `source`, `mount`, `chroot`, ...) always stay builtins. `builtin NAME args` runs ush's own version.
- **Windows bridge:** `win2lx C:\path\file /linux/dir` copies a file into the kernel, and `lx2win /proc/meminfo D:\out.txt` copies one out.
- **Raw syscalls:** `syscall NAME|NR args...` takes integers, strings, or `@N` for an N-byte output buffer, which is hexdumped afterwards.
- **Scripts:** `#!/bin/sh` scripts stored in the initramfs run directly (`/bin/sysinfo`, for example). `/etc/rcS` runs at boot.
- **Mounting:** `mount /dev/vdb /mnt` detects the file system type from `/proc/filesystems`. A read-only device is mounted read-only.

Options:

| Option | Meaning |
|---|---|
| `-d FILE[,ro]` | Attach a disk image as `/dev/vda`, `/dev/vdb`, and so on. Repeatable. `,ro` opens the file read-only. |
| `-r DEV` | Mount `DEV` (for example `/dev/vda`) and `switch_root` into it. `/proc /sys /dev /tmp /run` move along. |
| `--rootfstype FS` | File system type for `-r`. The default is to probe. |
| `-m SIZE` | Kernel RAM, such as `512M` or `64G`. The default is the host's physical RAM. It is committed only as the kernel uses it. |
| `-i FILE` | The initramfs. The default is `initramfs.img` next to the exe. |
| `-a "args"` | Extra kernel command line. |
| `-c "cmd"` | Run a command, then power off. Repeatable. The exit code is passed through. |
| `-p H:G` | Forward TCP port `H` on host 127.0.0.1 to guest port `G`. `any:H:G` listens on all interfaces. Repeatable. |
| `--no-net` | No network device. |
| `-v` / `-q` | Show printk / hide the boot status lines. |

## Ubuntu root file system

`.\build.ps1 -Ubuntu` has the Linux build host download `ubuntu-base-26.04.1-base-amd64.tar.gz` from cdimage.ubuntu.com and check it against `SHA256SUMS`. The host extracts it under `fakeroot`, so files keep uid 0 and their modes without real root. `mkfs.ext4 -d` then turns that tree into an ext4 image (`kernel/build-ubuntu.sh`). The image comes back gzipped and is unpacked as a sparse file at `.bin\ubuntu.img`: 2 GiB logical, about 100 MiB on disk. `-UbuntuRelease` and `-DiskSize 8G` change the release and the size. A plain `.\build.ps1` unpacks the image again only if `.bin\ubuntu.img` is missing, so changes made inside the disk survive rebuilds.

`ubuntu.cmd` in the project root does the first line below for you. It works from cmd.exe, PowerShell, or a double-click, and passes extra options through (`ubuntu.cmd -m 2G`, `ubuntu.cmd -c "ls /etc"`). Set `UBUNTU_IMG` to boot another image, or `UBUNTU_RO=1` to open it read-only.

```powershell
.\.bin\unkernel.exe -d .bin\ubuntu.img -r /dev/vda          # Ubuntu as /
.\.bin\unkernel.exe -d .bin\ubuntu.img,ro                   # then: mount /dev/vda /mnt
```

The files are real Ubuntu: `/etc`, `/usr/lib`, the dpkg database, and so on. Writes persist in the image, and `e2fsck -f` on the Linux host reports it clean after a session. Ubuntu's own programs run on it: type `bash` for a real Ubuntu shell, or run `apt`, `dpkg`, `perl` and the coreutils straight from ush.

## Milestones

| | Milestone | State |
|---|---|---|
| M1 | **Kernel in a PE32+.** LKL-style Linux kernel linked into `unkernel.exe`, Win32 host ops, on-demand RAM. | done |
| M2 | **Shell and initramfs.** `ush` as pid 1, cpio initramfs, devtmpfs/proc/sys, pseudo-terminals. | done |
| M3 | **Disks.** virtio-mmio and virtio-blk on Windows files, an Ubuntu Base 26.04 ext4 image, `switch_root`, `ubuntu.cmd`. | done |
| M4 | **ELF loader.** Unmodified x86-64 Linux binaries: syscall patching, signals, futex, threads, `execve`. | done |
| M5 | **Real fork.** Copy-on-write address-space domains, so a parent runs alongside its forked child: `dpkg -i`, `dpkg-deb`, pipelines of forks. | done |
| M6 | **Virtual networking.** virtio-net and the `unet` user-mode NAT: TCP, UDP, DNS relay, ping, port forwarding. `apt update` and `apt install` work. | done |
| M7 | **GUI: SDL3 rendering.** A display for the guest, drawn in a Windows window with SDL3 (details below). | planned |
| M8 | **Performance.** Cheaper fork-domain swaps, a faster syscall path, a vDSO for clocks, signals delivered to busy threads without waiting for a syscall. | planned |
| M9 | **Compatibility.** SysV IPC, `ptrace`, JIT code (patching generated `syscall` instructions on the fly), more of `/proc`. | planned |

### M7: GUI with SDL3

- **Display device.** `src/gpu.cpp`, a virtio-gpu 2D device on the existing virtio-mmio transport (resources, `TRANSFER_TO_HOST_2D`, `SET_SCANOUT`, `RESOURCE_FLUSH`). The kernel side is `CONFIG_DRM_VIRTIO_GPU` with fbdev emulation, so `/dev/dri/card0` and `/dev/fb0` both exist.
- **Rendering.** A window thread owns an `SDL_Renderer` and one streaming `SDL_Texture` per scanout. Each flush uploads the dirty rectangle with `SDL_UpdateTexture` and presents. Resizing the window sends a display-change event to the guest.
- **Input.** `src/input.cpp`, virtio-input keyboard and tablet devices fed from SDL3 keyboard and mouse events. The pointer is absolute, so no mouse grab is needed.
- **Option.** `--gui` opens the window. Without it nothing changes and the console stays text-only.
- **Goal.** `weston` or `Xorg` from the Ubuntu disk drawing into the window, then GTK and Qt applications.

## License

GPL-2.0. See [LICENSE](LICENSE). The Linux kernel linked into `unkernel.exe` is GPL-2.0 as well.

## Build

Requirements:
- Visual Studio with the C++ workload (MSVC and the Windows SDK).
- The LLVM toolchain in `.bin\llvm`.
- `ssh` and `scp` access to the Linux build host, which needs clang, mingw-w64-binutils, python3 and the usual kernel build dependencies.

```powershell
.\build.ps1            # reuse build\kernel\lkl.o if present
.\build.ps1 -Kernel    # rebuild the kernel on the remote host
.\build.ps1 -Clean
.\build.ps1 -Ubuntu    # (re)build .bin\ubuntu.img from Ubuntu Base; overwrites it
```

To change the root file system, edit `initramfs\initramfs.list` (the `gen_init_cpio` format, plus a `tree` entry for whole directories) or `initramfs\rootfs\`, then rebuild.

## Limits

- One CPU (LKL is `!SMP`).
- The network is NAT only: the guest is not reachable from outside except through `-p` forwards, and there is no IPv6, raw IP or ICMP other than echo.
- ELF programs are x86-64 only. Processes forked from one another take turns running Linux code (one resident member per domain), so a parent and a child that has not exec'd do not compute in parallel. A process may fork while its other threads wait in system calls (as Node's do), but a thread that keeps computing holds the child back until it blocks. The same goes for instances of one fixed-address executable (Bun): several of them running at once take turns, which is slow when all of them compute.
- A signal sent to a program that is busy computing is delivered at its next syscall, not immediately.
- No SysV shared memory, no `ptrace`, no vDSO. Code generated at run time (JIT compilers) is not patched, so its `syscall` instructions fail.
- RAM the kernel has used stays committed until exit. The kernel keeps it as page cache.
- `tmpfs` is backed by ramfs, so `df` shows no size for it.
