# Roadmap

This is a working roadmap, not a commitment. Ordering reflects dependencies:
the first item gates every live claim about the plugin.

## 1. Build and validate the plugin against real QEMU

* Install MSYS2 MinGW-w64 (GCC, binutils/`dlltool`, GLib 2.0 dev), run
  `plugin/build_plugin.ps1`, fix any compile/link issues, and add a CI job
  that at least compiles the plugin under MSYS2.
* Load the DLL into QEMU 9.x for Windows (`-plugin help`, bad-option and
  non-x86_64 failures) and boot a licensed Windows 10/11 guest.
* Capture a baseline trace: `hello`, boot-time `syscall`/`sysret`, `summary`;
  verify service numbers against `qemu-wintrace syscalls ntdll.dll`.
* Validate `calls=on` on a small test executable (direct, register, memory,
  RIP-relative calls; `ret`; `calls=off` purity; multi-vCPU `seq` integrity).
* Decide whether the vendored header must be refreshed for each QEMU 9.x
  point release and document the supported QEMU versions.

## 2. Live process/thread attribution

The plugin sees vCPU instructions but not Windows processes. Options:

* **ETW first:** collect a matching `Microsoft-Windows-Kernel-Process` (and
  optionally `-Thread`, `-Image`) ETW session inside the guest, align its
  timestamps with the host monotonic trace using a guest/host clock anchor,
  and annotate events with PID/TID/image names offline. Add an `--etw` input
  to `symbolize` and per-process module snapshots.
* Keep the snapshot collection script as the fallback when ETW is unavailable
  or on editions where the needed providers are restricted.
* Explore whether a small guest helper can emit synchronized markers (for
  example a harmless syscall pattern with a nonce in `rax`) that the plugin
  can recognize as timestamp anchors without modifying the guest kernel.

## 3. 32-bit and alternative syscall paths

* Detect 32-bit code segments (CS, compatibility/legacy mode) and WoW64
  processes; decode `sysenter`/`sysexit` (32-bit and 64-bit MSRs),
  `int 0x2e`/`int 0x2c` and the WoW64 CPU helper transitions.
* Model the 32-bit Windows syscall ABI (arguments on the user stack, different
  service tables such as `ntdll` WoW64 and `win32u`) and emit a mode/target
  field in a schema v2 event so offline resolution can choose the right
  table.
* Consider x86-64 kernels other than Windows only as a side effect; the stack
  argument ABI is Windows-specific.

## 4. Call/return decoder and trace depth

* Move the instruction decoder into a small C module with host unit tests
  (compiled with any C compiler, including a Python-driven table of byte
  sequences) so edge cases are testable without QEMU.
* Cover far calls/returns (`FF /3`, `9A`, `CB`, `CA`), address-size (`0x67`)
  and FS/GS-relative memory operands, correct prefix ordering rules, and
  validate instruction length/REX combinations against a reference decoder.
* Optional `jmp`-thunk/tail-call reporting, call-depth or return-address
  stack tracking (bounded), and matching call/return pairs in the trace
  (with stack-pointer heuristics) for call-tree views.
* Ring/module/range filters for call tracing to cut kernel noise, plus a
  maximum-events/ring-buffer mode to bound log size.

## 5. Richer offline tooling

* Pure-Python PDB (PDB 7.0) reader or automatic symbol enrichment so Windows
  hosts without `--dbghelp` can still resolve internal symbols; optional
  symbol-server download via DbgHelp symbol paths.
* Function sizes/bounds from PDBs or unwind data so export resolution does not
  attribute unrelated addresses to the preceding export.
* Syscall argument schemas (names/pointers/structures) for common `Nt*`
  calls, with optional guarded memory reads, and a call-tree / syscall
  histogram / timeline report subcommand.
* Per-process module snapshot support in `collect-modules.ps1` (target PID
  filters) and automatic mapping of guest module paths to host image folders.

## 6. Session and UX improvements

* Optional guest/host shared folder helper (`-drive file=fat:rw:...`) and a
  documented guest workflow that does not require manual file copying.
* Safer shutdown: optional ACPI powerdown or guest agent request before QMP
  `quit`, and cleanly handling QEMU snapshot state.
* Trace output options: gzip-compressed JSONL, rotation, event counters during
  the run, and an estimated log size warning when `calls=on`.
* VM creation helper (`create-disk`, install guidance) without bundling any
  Microsoft media. Support for additional disk interfaces (virtio-blk) and
  common CD-ROM/ISO arguments through first-class config.
* QMP port allocation without the pick-then-bind race (for example let QEMU
  bind port 0 or report the chosen port through a QMP file descriptor).

## 7. Optional high-overhead mode

* Full instruction tracing was explicitly left optional. If added, it should
  be a separate plugin mode behind a clear flag, with translation-block
  edges or per-instruction records, its own schema version, and strong
  warnings about size/overhead.

## Non-goals

* KVM/WHPX plugin support (QEMU TCG plugins do not run there).
* Bundling or distributing Windows images, drivers or symbol files.
* Stealth, anti-cheat evasion or hiding the tracer from the guest: the VM is
  a normal QEMU VM and the guest can detect emulation if it tries.
* Publishing raw traces, module snapshots, VM identifiers or local config.
