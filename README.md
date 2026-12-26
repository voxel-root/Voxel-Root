# Lantern 3S — Quest 3S root for Horizon OS `4183210031400610`

A single-file, runtime-only root exploit for the **Meta Quest 3S (`panther`)**
on firmware build **`4183210031400610`**.

The active chain is **CVE-2026-52910**: a use-after-free of a
`SO_ATTACH_REUSEPORT_CBPF` `struct bpf_prog`. The 3140 kernel still replaces the
reuseport program and frees the old one without an RCU grace period, so a packet
reader can call a freed `bpf_func()`. The exploit turns that call into
`commit_creds()` with a forged cred page and drops into a root shell.

> **Status: NOT TESTED ON A HEADSET.**
> The 3140 symbol addresses come from a clean rebuild of Meta's public
> `418321.3140.610` kernel source (`19cf300ecf`). The bug is present in that
> source and the layout was checked against the rebuilt vmlinux. The race has
> not been run on a Quest 3S, and the 2450 reuseport port it is based on was
> also not hardware-tested. Treat this as research code: expect to tune the
> race timings and report results before trusting it.
>
> This is a **runtime** exploit. It does not unlock the bootloader, patch boot,
> or write a partition. A reboot removes everything it changes.

---

## Target

| | |
|---|---|
| Device | Meta Quest 3S (`panther`), 6 CPUs, arm64, 4 KiB pages, 39-bit VA |
| OS build | `4183210031400610` (Horizon OS, Android 14) |
| Kernel | `5.10.252` (public source build `418321.3140.610`, commit `19cf300ecf`) |
| Result | `uid=0(root)` with full caps and SELinux kernel SID, from an app/shell uid |
| Persistence | None. Runtime only; reboot restores the original state |

The payload refuses to run unless all three gate checks pass:

1. `ro.product.device` is `panther`
2. `ro.build.version.incremental` is `4183210031400610`
3. `uname -r` starts with `5.10.252`

On any mismatch it exits before touching tracefs or sockets. The exact `g…`
suffix of the official 3140 kernel is not assumed: it was not published with
the source, and a matching `5.10.252` image built from the same source is what
the profile is calibrated against.

---

## Why this chain (and not Tiramisu)

The earlier public chains are fixed in 3140:

| Chain | 3140 status |
|---|---|
| Tiramisu — `IPV6_ADDRFORM` / TCPv6 UAF (CVE-2026-143466) | **Fixed.** `IPV6_ADDRFORM` and its `getsockopt` case are removed in 3140. |
| Tiramisu — TCP listener/hash transitions (CVE-2026-143204) | **Fixed.** 3140 adds `unhashed_state` validation. |
| Lantern — POSIX CPU timer UAF (CVE-2026-98260) | **Fixed since build 2250.** `posix_cpu_timers_exit()` now runs before `exec_mmap()`. |
| GhostLock — rtmutex waiter UAF (CVE-2026-43499) | **Fixed.** `remove_waiter()` now reads `waiter->task`, not `current`. |
| **Reuseport cBPF UAF (CVE-2026-52910)** | **Open in 3140.** `reuseport_attach_prog()` still calls `sk_reuseport_prog_free(old_prog)` with no RCU grace period. Upstream fixed it in 5.10.259. |

`net/core/sock_reuseport.c` in the 3140 tree still has the vulnerable sequence:

```c
old_prog = rcu_dereference_protected(reuse->prog, ...);
rcu_assign_pointer(reuse->prog, new_prog);
if (old_prog)
    sk_reuseport_prog_free(old_prog);   /* no synchronize_rcu() */
```

`reuseport_select_sock()` reads `reuse->prog` with
`rcu_dereference_protected()` and calls it without taking a reference. A reader
that loaded `old_prog` just before the swap can therefore call
`prog->bpf_func()` after the program's `vmalloc()` page has been freed.

---

## How it works

1. **Arm the reuseport socket.** Two `SO_REUSEPORT` UDP sockets share a
   `struct sock_reuseport`. A small cBPF program is attached with
   `SO_ATTACH_REUSEPORT_CBPF`.
2. **Race the replacement.** One worker thread repeatedly swaps the cBPF
   program (`SO_ATTACH_REUSEPORT_CBPF` with a second program) while packet
   sends drive `reuseport_select_sock()`. The replaced program is destroyed
   without an RCU grace period.
3. **Reclaim the freed page.** The `struct bpf_prog` lives in a `vmalloc()` page
   and the free is lazy (`free_vmap_area_noflush`), so the reader's TLB entry
   still maps the physical page. Writes into pipes reclaim that page with a
   forged cred page (`kn_fake`).
4. **Call the gadget.** When the stale reader calls `prog->bpf_func()`, the
   forged page makes it jump to a `__do_sys_capset` tail gadget:
   `mov x0, x20; bl commit_creds`. The cred page has `usage` raised, full
   capability masks, a static SELinux `task_security_struct` with `sid=1`
   (kernel), and `root_user` / `init_user_ns` / `init_groups`.
5. **Become root.** The process now has `uid=21` (the forged uid used to detect
   success), so it calls `setuid(0)`, which installs a real copied cred, and
   `execve("/system/bin/sh")` with the root cred.

The fake page is kept pinned by the open pipe fds across `execve()`, so the
forged `->security` pointer is never passed to `kfree()`.

The exact gadget, fake-cred layout and addresses are documented in the
`CVE-2026-52910` section of [`panther.c`](panther.c).

### Limitations

- This is a race. The default loop runs up to 4000 iterations with a swept
  timer interval and can be tuned with environment variables (below).
- If the race is won, the new shell has `uid 0` with the kernel SELinux SID and
  full capability masks. It is not a Magisk install and does not patch boot.
- A failed attempt can leave a parked helper process; reboot to clean up.
- The legacy CVE-2026-98260 timer code is still in `panther.c` for reference.
  It is not reachable on 3140: `target_gate()` always selects the reuseport
  chain.

---

## Quick start

```sh
# build (see Build below)
./build.sh

adb push lantern-3s /data/local/tmp/
adb shell chmod 755 /data/local/tmp/lantern-3s

# default: interactive root shell
adb shell /data/local/tmp/lantern-3s
# or run one command
adb shell /data/local/tmp/lantern-3s run 'id; getenforce'
# or just verify and exit
adb shell /data/local/tmp/lantern-3s verify
```

Expected output on a successful run:

```
[+] target=panther (Quest 3S) build=4183210031400610 kernel=5.10.252-… verified=1 profile=CVE-2026-52910-reuseport-3140
[+] pid=… cpu=…
[+] slide=0x… target=0x…
[+] packet tap ready (shared skb path)
[+] racing timer=… step=… worker_delay=… max_iter=4000
[+] CVE-2026-52910 won after … rounds (timer=…ns)
[+] uid=0 euid=0
uid=0(root) gid=0(root) …
u:r:kernel:s0
```

`getenforce` may still print `Enforcing`; the root shell has the kernel SID, so
it is not confined by the app/shell policy. Check `/proc/self/attr/current` for
the context.

### Modes

| Command | Behavior |
|---|---|
| `lantern-3s` | Interactive root shell (default) |
| `lantern-3s shell` | Interactive root shell |
| `lantern-3s run 'CMD'` | Run one command with the root cred |
| `lantern-3s verify` | Win, `setuid(0)`, print `id` + SELinux context, exit |
| `lantern-3s 52910` | Explicit reuseport mode (same as default on 3140) |
| `lantern-3s caps` | Run the 2450 caps-path command with the 3140 root cred |
| `lantern-3s wait …` | Internal child mode; not normally used directly |

### Tuning the race

The reuseport loop accepts environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `KN_TMIN` | `2000` | Minimum timer interval in ns |
| `KN_TMAX` | `30000` | Maximum timer interval in ns |
| `KN_STEP` | `50` | Sweep step in ns |
| `KN_WDELAY` | `40000` | Worker delay |
| `KN_ITER` | `4000` | Maximum race rounds |

Example:

```sh
adb shell KN_TMIN=1500 KN_TMAX=40000 KN_ITER=20000 /data/local/tmp/lantern-3s verify
```

The exploit prints a progress line every 200 iterations and
`[-] no UAF hit after N iterations` if it does not win. Reboot if a parked
helper remains after a partial attempt.

---

## Build

Requires the **Android NDK r27+** (API 34 clang; API 21 links but breaks TLS
alignment for a static binary).

```sh
ANDROID_NDK_ROOT=/path/to/android-ndk-r27c ./build.sh
```

or manually:

```sh
aarch64-linux-android34-clang -static -O2 -Wall -pthread -o lantern-3s panther.c
```

The output is a static arm64 Android PIE (`lantern-3s`, ~2.2 MB). The prebuilt
`lantern-3s` in this repository, if present, was produced with this command.

---

## 3140 kernel profile

The 3140 addresses were taken from a clean rebuild of Meta's public kernel
source, not from a 2450 image:

- Source: `oculus-kernel` at `19cf300ecf` (the `418321.3140.610` kernel tree).
- Config: merged `vendor/oculus_anorak_defconfig` + `vendor/oculus_panther_defconfig`.
- Toolchain: AOSP clang `r487747c` (17.0.2), AOSP GCC 4.9 for the compat
  toolchain, `LLVM=1 LLVM_IAS=1`.
- Output: `vmlinux` (arm64, 5.10.252, LTO, 39-bit VA).

@@ADDRESSES@@

### Verification performed

- `reuseport_attach_prog()` in the 3140 source calls
  `sk_reuseport_prog_free(old_prog)` without `synchronize_rcu()`; the upstream
  fix (present in 5.10.259) is absent.
- The gadget at `KN_TARGET` was checked in the disassembly of
  `__do_sys_capset` in the rebuilt `vmlinux`: it is the `mov x0, x20; bl
  commit_creds` pair, and its epilogue matches the frame size of
  `bpf_prog_run_save_cb`.
- The forged-cred field offsets (`cap_permitted` at `+0x30`, `security` at
  `+0x78`, `user` at `+0x80`, `user_ns` at `+0x88`, `group_info` at `+0x90`)
  were checked with `pahole` against the rebuilt `vmlinux`.
- The static SELinux blob is a 24-byte `.rodata` sequence `{0, 1, 0, 0, 0, 0}`
  located at `KN_SELINUX_BLOB`.

### Not verified

- **No run on a Quest 3S.** The race outcome, timing window and stability on
  real 3140 hardware are unknown.
- The official 3140 OTA was not available to compare `uname -r`; the gate uses
  the `5.10.252` prefix and the exact build incremental instead.
- Meta could ship a 3140 kernel built with a different toolchain or config that
  moves the addresses. If the gate passes but `slide` calibration or the
  `commit_creds` call misbehaves, rebuild/re-derive the profile from the OTA's
  own vmlinux before running it.

---

## Safety

- No partition is written. No boot image is modified. No persistent file is
  installed by this exploit.
- A wrong-jump or lost race can crash the kernel and reboot the headset. Save
  your work first.
- Reboot after use to remove all runtime changes, including any parked helper
  processes.
- Only run this on hardware you own and with a backup/recovery path (the
  headset must still be able to boot and be reset via the normal tools).
- The payload is device- and build-gated. Do not bypass the gate to run it on
  another firmware; the addresses will be wrong.

---

## Repository layout

```
panther.c      single-file exploit (active 3140 chain + legacy timer chain)
build.sh       NDK r27+ build script
index.html     GitHub Pages landing page
README.md      this file
LICENSE        MIT
lantern-3s     optional prebuilt arm64 binary (built from panther.c)
```

---

## Credits

- **Rootbeer group** — No Signal (founder), Eclipse, Jammantech, boytt8 — for
  the Lantern timer chain and the public research.
- **mlsplays / ROOTBEER-Lantern** and **byteful0xFF / Pisces-Lantern** (PR #21)
  — for the CVE-2026-52910 reuseport port that this 3140 profile is adapted
  from.
- **woshigenm/CVE-2026-98260** — original POSIX CPU-timer UAF research.
- **NebuSec** and other public CVE-2026-52910 researchers.
- **Meta** — for publishing the `oculus-kernel` source used to derive the 3140
  addresses.
- The Tiramisu authors — the reference point for the earlier IPV6_ADDRFORM
  chain that is fixed in 3140.

This project is MIT-licensed. See [`LICENSE`](LICENSE).
