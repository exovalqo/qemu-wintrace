# qemu-wintrace TCG plugin

`qemu_wintrace.c` is a QEMU TCG plugin that logs guest `syscall`/`sysret`
boundaries and, optionally, near `call`/`ret` instructions from a full-system
x86-64 guest as JSON Lines. It only observes: no guest state is modified.

Target: **QEMU 9.x on Windows**, plugin API v4 (`QEMU_PLUGIN_VERSION` as
defined in the vendored `third_party/qemu-plugin.h` from QEMU v9.2.0). The
plugin refuses non-system emulation and non-x86_64 targets.

> **Not yet built or run against live QEMU.** The source, import-library
> generator and build script exist and the Python host side is tested, but
> this plugin still needs its first MinGW compile and live guest smoke test.
> See "Verification checklist" below.

## Files

| File | Purpose |
| --- | --- |
| `qemu_wintrace.c` | Plugin implementation (`qemu_plugin_install` and callbacks) |
| `third_party/qemu-plugin.h` | Vendored QEMU v9.2.0 plugin API header |
| `gen_plugin_api.py` | Builds a `.def` and a MinGW delay-load import library from the header |
| `win32_linker.c` | QEMU's delay-load failure hook: resolves the import library's `qemu.exe` to the running host executable (LGPL-2.1-or-later) |
| `build_plugin.ps1` | Build script (GCC + `dlltool`, GLib 2.0) |

## Why a generated import library?

On Windows, QEMU exports the plugin API symbols from the main
`qemu-system-x86_64.exe` and the plugin imports them through a delay-load
import library named `libqemu_plugin_api.a` (with `--dllname qemu.exe`). An
installed QEMU package does not always ship that library, so
`gen_plugin_api.py` recreates it from the vendored header, mirroring QEMU's
`plugins/meson.build`:

```powershell
python gen_plugin_api.py --header third_party/qemu-plugin.h `
    --def build/qemu_plugin_api.def --out-lib build/libqemu_plugin_api.a
python gen_plugin_api.py --list        # print the 57 extracted symbols
```

The `.def` lists the 57 `qemu_plugin_*` functions declared in the header,
excluding `qemu_plugin_install` (exported by the plugin, not imported) and
function-like macros. The delay-load library references `qemu.exe`; at
runtime `win32_linker.c`'s `__pfnDliFailureHook2` hook returns the top-level
module when Windows cannot find a file literally named `qemu.exe`, so the DLL
works with any renamed QEMU host executable.

`dlltool` must be on `PATH` (or pass `--dlltool`). If you point
`build_plugin.ps1 -QemuLibDir` at a directory that already contains
`libqemu_plugin_api.a`, the script reuses it instead of generating one.

## Building on Windows

Prerequisites:

* MSYS2 with `mingw-w64-x86_64-gcc`, `mingw-w64-x86_64-binutils`
  (`dlltool`) and GLib 2.0 development files. `pkg-config` for `glib-2.0`
  makes flags automatic; otherwise pass `-GlibInclude` and `-GlibLibDir`.
  GLib should be the same ABI your QEMU build uses.
* Python 3.9+ for `gen_plugin_api.py`.

From an **MSYS2 MINGW64** (or UCRT64) shell, in the `qemu-wintrace` root:

```powershell
powershell -File plugin\build_plugin.ps1
```

With explicit paths if `pkg-config` is unavailable:

```powershell
powershell -File plugin\build_plugin.ps1 `
    -GlibInclude C:\msys64\mingw64\include\glib-2.0 `
    -GlibLibDir C:\msys64\mingw64\lib
```

Script parameters: `-Gcc`, `-Dlltool`, `-PkgConfig`, `-Python`, `-GlibInclude`,
`-GlibLibDir`, `-QemuLibDir`, `-BuildDir` (default `plugin\build`),
`-OutFile` (default `plugin\qemu_wintrace.dll`).

The compile line is equivalent to:

```
gcc -shared -O2 -std=gnu11 -Wall -Wextra -fvisibility=hidden \
    -I plugin/third_party <glib cflags> \
    plugin/qemu_wintrace.c plugin/win32_linker.c \
    -o plugin/qemu_wintrace.dll \
    -L plugin/build -lqemu_plugin_api <glib libs>
```

MSVC is not supported by the current script.

## Using the plugin

`qemu-wintrace run` builds this argument for you. To invoke QEMU manually:

```
qemu-system-x86_64.exe ... -accel tcg \
    -plugin C:\path\to\qemu_wintrace.dll,syscalls=on,calls=off,stack_args=on \
    -d plugin -D C:\path\to\trace.jsonl
```

Options are comma-separated `name=value` booleans (QEMU-style `on/off`,
`true/false`, `yes/no`, `1/0` are accepted by `qemu_plugin_bool_parse`).
Commas inside the DLL path must be doubled. Defaults: `syscalls=on`,
`calls=off`, `stack_args=on`. Unknown options, malformed booleans, both
`syscalls=off` and `calls=off`, a non-x86_64 target or non-system emulation
make `qemu_plugin_install` return `-1`.

`-d plugin -D <path>` is required; without it `qemu_plugin_outs()` output is
discarded by QEMU.

## How it works

* **Translation hook.** `vcpu_tb_trans` walks each translated basic block,
  reads the instruction bytes with `qemu_plugin_insn_data` and runs a small
  decoder. Decoded instructions get an `InsnMeta` and a
  `qemu_plugin_register_vcpu_insn_exec_cb(..., QEMU_PLUGIN_CB_R_REGS, meta)`
  callback. All `InsnMeta` objects are owned by `all_meta` and freed on a
  translation-cache flush and at exit.
* **Why not the syscall callbacks?** In QEMU 9.2's x86 system emulation the
  `qemu_plugin_register_vcpu_syscall_cb` hook is never called, so the plugin
  decodes `0F 05` (`syscall`) and `0F 07` (`sysret`) itself.
* **Registers.** `vcpu_init_cb` calls `qemu_plugin_get_registers` once per
  vCPU and records handles for `rax`, `rcx`, `rdx`, `rbx`, `rsp`, `rbp`,
  `rsi`, `rdi`, `r8`–`r15` and `cs`. Reads use
  `qemu_plugin_read_register` into a cleared scratch `GByteArray` and decode
  little-endian bytes. `cs & 3` distinguishes ring 3 from ring 0.
* **Syscall.** On `syscall` executed in ring 3, the plugin logs `rax` as
  `num`, the Windows x64 argument registers `r10, rdx, r8, r9` and, when
  `stack_args=on`, up to four more arguments from `[rsp+0x28]` upwards (via
  `qemu_plugin_read_memory_vaddr`). Stack reads stop at the first failure. A
  pending entry `(return_rip = pc+2, rsp, num, vcpu)` is queued (capacity
  1024; oldest dropped).
* **Sysret.** On `sysret` (logged only from ring 0), the plugin matches the
  most recent pending entry by `(rcx, rsp)` first, then by `rcx` alone. The
  matched entry supplies `num` and is removed; an unmatched `sysret` logs
  `num: -1`. `pc` is `rcx` (the user-mode return address) and `ret` is `rax`
  at the time of the `sysret` instruction.
* **Calls.** With `calls=on`:
  * `E8 rel32`: direct near call, target = `pc + insn_len + rel32`.
  * `FF /2` with `mod=3`: indirect register call; the target register is read
    from the ModRM/REX bits.
  * `FF /2` memory operand: the effective address is computed from ModRM,
    SIB, displacement and registers (RIP-relative supported), then the
    8-byte target is read from guest memory. `0x67` address-size overrides
    and `FS`/`GS` segment overrides are not evaluated; such calls are logged
    with `target: null`.
  * `C3` / `C2 iw`: near return; target is the 8-byte value at `[rsp]`.
  * Far calls/returns, `FF /3`, `FF /5`, interrupts, exceptions, `sysenter`
    and `sysexit` are not instrumented.
* **Output.** `emit_event` formats one JSON object per line under a global
  `GMutex`, assigns the global `seq`, updates counters and writes through
  `qemu_plugin_outs` (goes to QEMU's `-D` file). `t` is
  `g_get_monotonic_time()` in microseconds. A `hello` event is emitted at
  install and a `summary` at exit with counters and remaining pending
  syscalls. Per-vCPU buffers are `GByteArray`s freed at exit.
* **Threading.** Per-vCPU state is accessed only from that vCPU's callbacks;
  the mutex protects emission, `seq`, counters, `all_meta`, and the pending
  syscall queue.

Event schema, field meanings and validation rules are documented in
[docs/trace-format.md](../docs/trace-format.md). Known gaps are listed in
[docs/limitations.md](../docs/limitations.md).

## Verification checklist

Before relying on the plugin, complete these steps on a machine with the
toolchain, QEMU 9.x with plugins, and a disposable Windows VM:

1. `powershell -File plugin\build_plugin.ps1` completes and
   `plugin\qemu_wintrace.dll` exists.
2. `qemu-system-x86_64.exe -plugin help` lists the plugin options; loading
   `qemu_wintrace.dll` with a non-x86_64 target or `syscalls=off,calls=off`
   fails with a clear message.
3. Boot the Windows guest with the plugin and confirm `trace.jsonl` begins
   with `hello`, contains `syscall`/`sysret` events while user programs run
   and ends with `summary` after `quit`.
4. Confirm `syscall` `num` values match `qemu-wintrace syscalls ntdll.dll`
   (for example `NtClose = 0xf`, `NtCreateFile = 0x55` in the Windows 11
   `ntdll.dll` tested on the development host) and that symbolized traces
   resolve to `ntdll.dll!Nt*`.
5. With `calls=on`, confirm direct/indirect calls and returns in a small test
   executable resolve to the expected exports, and watch for events with
   `target: null` (unsupported addressing forms).
6. Run with `cpus > 1` and confirm `seq` is strictly increasing and events are
   never interleaved within a line.

## Static checks in the test suite

`tests/test_plugin_sources.py` checks the vendored header, the symbol
extractor and its 57-symbol `.def` output, the delay-load `dlltool` command,
key callbacks/opcodes/options in `qemu_wintrace.c`, the linker hook, the build
script strings, balanced delimiters in the C source, and PowerShell syntax of
`build_plugin.ps1` and `guest/collect-modules.ps1` when PowerShell is
available. These are smoke checks, not a compile.
