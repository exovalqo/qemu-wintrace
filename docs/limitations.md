# Limitations

`qemu-wintrace` 0.1.0 is a pre-alpha tracer. The list below is deliberately
explicit so results are not over-trusted. Items marked **roadmap** are planned
work, not hidden behaviour.

## Validation status

* The Python host side, PE parser, symbolizer (including host `ntdll.dll` and
  DbgHelp integration tests), QMP client, session orchestration, guest module
  collector and PowerShell parser checks are tested on this machine.
* The TCG plugin (`plugin/qemu_wintrace.c`) has **not been compiled or run
  against a live QEMU/Windows guest yet**. It was written against the vendored
  QEMU v9.2.0 header and statically checked only (callback names, opcodes,
  options, balanced delimiters). Its first real build and smoke test are
  roadmap work; expect compile warnings or runtime issues until then.
* Only QEMU 9.x plugin API v4 (header from v9.2.0) is targeted. Other 9.x
  point releases or downlevel QEMU may have a different API and are untested.
* QEMU must be a full-system x86_64 build with TCG plugin support and working
  `-plugin`. QEMU user-mode, KVM, WHPX and other accelerators are not
  supported for plugins; `qemu-wintrace` always forces `-accel tcg`.

## Architecture and Windows coverage

* **x86-64 only.** 32-bit x86 guests, 32-bit user processes on 64-bit Windows
  (WoW64), ARM64 guests and 32-bit host QEMU are not supported. WoW64
  transitions and 32-bit syscall paths (`sysenter`, `int 2e`/`int 2c`, the
  WoW64 CPU helper) are not decoded, so syscalls issued by 32-bit processes
  are missing. **roadmap**
* **Instruction-level `syscall`/`sysret` only.** `syscall` is logged only
  from ring 3 and `sysret` only from ring 0. Kernel-mode use of those
  instructions, `sysenter`/`sysexit`, `int 0x2e`, `int 0x80`, far calls and
  exceptions/interrupt-driven transitions are not traced.
* **No live process/thread attribution.** The plugin observes vCPU
  instructions and cannot associate an event with a PID/TID or process image.
  `pc`/`target` identify the code (often `ntdll.dll`), not the caller. Module
  resolution in `symbolize` therefore uses `pid=None` and kernel modules win
  over user modules when ranges overlap. Correlating with Windows ETW
  process/thread events, or adding a guest agent, is **roadmap** work.
* **`.dll` and `.sys` execution coverage depends on how code is entered.** A
  DLL's code is only seen when it actually executes (via a loader EXE,
  `rundll32`, a service, or a loaded kernel driver). There is no injection or
  forcing of calls. Kernel driver work needs a disposable VM with test signing
  (or equivalent) and test-signed drivers; normal Windows driver signature
  enforcement blocks arbitrary unsigned drivers.
* **Windows versions and builds.** Syscall numbers, stub layouts, exports and
  driver internals differ between Windows releases. Nothing here hard-codes
  a specific build; syscall names come from the DLLs you supply, and an
  export whose stub layout differs sufficiently from the scan heuristic will
  simply be missing from the table.

## Syscall and sysret semantics

* Events are instruction boundaries, not full syscall records. A `syscall`
  and its `sysret` are correlated heuristically: newest pending entry with
  equal `(rcx, rsp)` first, then newest with equal `rcx`. The pending queue
  is global across vCPUs (capacity 1024, oldest dropped). Context switches,
  non-returning syscalls, callbacks, or two threads returning through the same
  stub with the same stack pointer can mismatch or leave `num: -1`.
* `num` is the raw `rax` value passed in the stub. It is not assigned a name
  until `symbolize` uses a syscall table extracted from a DLL; kernel32 /
  ntdll wrapper calls are not mapped to higher-level Win32 APIs.
* `args` are raw register/stack values at the `syscall` instruction. They are
  not validated as pointers, not decoded (no strings, structures or
  `UNICODE_STRING` contents), and stack arguments are limited to four extra
  values read from `[rsp+0x28]`..`[rsp+0x40]`. Reads can fail (for example
  invalid `rsp` or unmapped memory) and are silently truncated.
* `sysret.ret` is `rax` at the `sysret` instruction. It is typically the low
  32-bit NTSTATUS but is not interpreted, and paths returning through a
  different instruction (for example a shared user-mode return trampoline)
  may not produce the `sysret` event you expect.
* `win32u.dll` syscall stubs sometimes pre-filter arguments in user mode and
  use a slightly different calling convention for `win32k` services; the
  tracer only reports the raw registers/stack and the service number.
* Timestamps (`t`, `host_time_us`) use the host monotonic clock sampled inside
  the callback. They are useful for ordering/duration estimates, not for
  precise guest-time accounting, and `seq` is host emission order under the
  plugin mutex. `vcpu` events interleave arbitrarily across vCPUs.

## Call/return instrumentation

With `calls=on` the plugin decodes a deliberately small x86-64 subset in C:

* Traced: `E8 rel32` (near direct call), `FF /2` near indirect call via
  register or memory, and `C3` / `C2 iw` near returns.
* Not traced: far calls (`FF /3`, `9A`), far returns (`CB`, `CA`), `FF /5`
  far jumps, `jmp`-based tail calls and import thunks, `iret`/`iretq`,
  interrupts/exceptions returning with `iret`, `syscall`/`sysret`,
  `sysenter`/`sysexit`, and obfuscated control flow (`push`+`ret`, synthetic
  frames, SEH/VEH tricks).
* Memory-indirect calls (`FF /2` memory) are resolved using ModRM/SIB,
  displacement, REX and RIP-relative addressing. `0x67` address-size
  overrides and `FS`/`GS` segment overrides are **not** evaluated; such calls
  are still emitted but with `"target": null`. Failed memory reads also give
  `"target": null`. Returns always read `[rsp]`; if that fails, `null`.
* The tiny decoder does not implement all prefix rules: it skips legacy
  prefixes until the opcode, allows REX in any prefix position, does not
  validate redundant prefixes, and only recognizes unprefixed `0F 05` /
  `0F 07` as system calls. Instructions longer than 15 bytes or shorter than
  2 bytes are skipped by the translation hook. Unusual encodings may be
  missed; typical MSVC/Clang/Windows system code works.
* Calls and returns are recorded in **both user and kernel mode**. Kernel call
  traffic (scheduler, DPCs, drivers) dominates a trace quickly. There is no
  ring filter or module/range filter yet. **roadmap**
* Events record only `pc` and `target` (plus `t`/`vcpu`). There is no call
  depth, argument capture, return value or matched call/ret pairing. Since
  callbacks run before the instruction executes, `pc`+instruction length
  semantics such as `call [mem]` use the memory contents at that moment.
* Overhead is high: every translated instruction is decoded at translation
  time, every call/ret runs a host callback with register reads, and every
  emitted line is formatted under a global mutex and written to the log.
  `-smp > 1` increases lock contention. Traces can grow to gigabytes within
  seconds; always bound runs with `--seconds` and keep free disk space.

## Session, VM and environment

* Only TCG is supported. Guests run much slower than native or WHPX; heavy
  workloads may take a long time to reach the code of interest. Boot time is
  not compensated by `--seconds` (the timer starts after `cont`), so pick a
  budget that includes the boot or use a snapshot restored with `loadvm`.
* `--snapshot NAME` loads a QEMU VM snapshot saved in the disk image (for
  example via `savevm`). The name must exist or the run fails. The default
  `vm.snapshot: true` adds `-snapshot`, which discards all disk writes when
  QEMU exits. Writes you want to keep (test-signed driver installs, guest
  output files) require `vm.snapshot: false` or a second disk.
* `quit` over QMP is an immediate VM stop, not an ACPI shutdown; the guest
  file system is not flushed. Use snapshots or disposable images. QEMU
  stdout/stderr are redirected to per-run log files; if QEMU hangs past
  `quit_timeout` it is terminated or killed.
* QMP listens on `127.0.0.1` on a dynamically chosen free port with no
  authentication. The port is picked before QEMU binds it, so a local race is
  theoretically possible. Do not run on a shared multi-user host if that
  matters.
* Configuration is intentionally small: one IDE disk, no CD-ROM/floppy/USB
  helpers, no TPM/Secure Boot setup, no virtio-fs/9p sharing helper, no VM
  creation or Windows installation automation. Use `vm.extra_args` /
  `qemu.extra_args` for extra devices (for example a FAT shared folder to
  move guest-collected files); tracer-owned options (`-accel`, `-plugin`,
  `-d`, `-D`, `-qmp`) are rejected there.
* Collecting `modules.jsonl`, `ntdll.dll` and `win32u.dll` from the guest is
  manual. The snapshot is point-in-time and misses modules loaded later.
  Guest-to-host file transfer must be arranged by the user (shared folder,
  second disk, network `hostfwd`). The guest script requires 64-bit Windows
  PowerShell; on a 32-bit PowerShell process it refuses to run.
* `vm.cpus > 1` works with TCG (multi-threaded TCG on x86_64 guests), but
  event ordering across vCPUs is only the global `seq` order; no per-vCPU
  reconstruction or happens-before analysis is provided. Very high vCPU
  counts are untested.
* Python 3.9+ is required. DbgHelp symbolization needs 64-bit Windows Python
  and images/PDBs available on the host; on other hosts `--dbghelp` warns and
  falls back to PE exports.

## Symbolization and PE parsing

* Module resolution is address-range based with the snapshot's `size`.
  Overlapping ranges (shared DLLs, ASLR, stale snapshots) resolve by kernel
  preference then sort order, not by the actual process. Re-collect after any
  reboot or significant module churn.
* The PE export resolver picks the nearest preceding export RVA, with no
  function size or symbol bounds. Addresses after the last export in a
  section, or in data between functions, are attributed to the preceding
  export plus an offset. Forwarded exports and ordinal-only exports are not
  resolved by name. Export names must be ASCII; malformed PE tables raise
  `PeFormatError`, and unreadable/malformed module images simply yield module
  offsets (`module+0x...`).
* PE images are looked up through `module.image` or `module.path`. Guest
  paths such as `C:\Windows\System32\ntdll.dll` only resolve when the file
  exists at that path on the host (or you edit/provide `image` paths in
  `modules.jsonl`).
* DbgHelp is an opt-in, host-local resolver for PDBs. PDBs are not downloaded
  automatically unless your symbol path uses `srv*`; symbol matching depends
  on the exact image/PDB GUID; on some systems DbgHelp initialization may
  conflict with other tooling in the same process. Exports always run first,
  so PDB names appear only for addresses without a preceding export.
* Syscall tables are extracted heuristically from stubs within the first 32
  bytes of each export: a `0F 05` preceded by a `B8 imm32` with immediate ≤
  `0xFFFF`. Exports that are not syscall stubs may accidentally match;
  exotic stub layouts or very large service numbers may be missed. The
  canonical spelling prefers `Nt*` over `Zw*`; argument names/types are not
  included. `syscalls` exits `1` when no stubs are found.

## Privacy and data handling

Traces, `session.json` and `qemu-command.json` contain local paths, command
lines, guest memory addresses, syscall arguments and module lists. Config
files may contain local paths and custom QEMU arguments. These artifacts
(`config.json`, `traces/`, `images/`, `*.jsonl`, `*.log`) are git-ignored by
default: do not publish raw traces, module snapshots, VM images or local
configuration. The test suite writes only to temporary directories.
