# Architecture

`qemu-wintrace` has three cooperating parts:

1. a **TCG plugin** (`plugin/qemu_wintrace.c`) loaded into QEMU on the host,
2. a **Python host controller** (`src/qemu_wintrace/`) that launches QEMU,
   drives it over QMP and collects the trace, and
3. **offline tools** (in the same package) that validate traces, resolve
   modules/exports/syscalls/PDB symbols and extract syscall tables from DLLs.

The guest is not modified. The only guest-side helper is
`guest/collect-modules.ps1`, which snapshots loaded modules for offline
symbolization and is run manually inside the guest.

## Components

| Module | Responsibility |
| --- | --- |
| `config.py` | JSON config loading/validation, path resolution, reserved-option checks, starter config |
| `qemu.py` | QEMU argv construction, plugin option escaping, binary resolution, `--version` / `-plugin help` probing |
| `qmp.py` | Small synchronous QMP client over TCP: greeting, `qmp_capabilities`, command execution, asynchronous event queue, retrying connect |
| `session.py` | Session orchestration: preconditions, run directory, launch, QMP sequencing, timing, cleanup, `session.json` |
| `trace.py` | Trace schema v1 validation, strict/non-strict JSONL iterator, summary statistics |
| `pe.py` | Bounds-checked PE32/PE32+ parser: export table and syscall-stub extraction |
| `modules.py` | `modules.jsonl` model and address→module resolution |
| `symbolizer.py` | PE export resolver, opt-in DbgHelp resolver, event annotation, syscall-table merge |
| `doctor.py` | Environment readiness checks |
| `cli.py` | `argparse` CLI, human/JSON output, exit codes |
| `util.py` | UTC timestamp and free loopback TCP port helpers |
| `plugin/qemu_wintrace.c` | Instruction instrumentation and JSONL emission inside QEMU |
| `plugin/gen_plugin_api.py` | Generates `.def` and `libqemu_plugin_api.a` delay-load import library from the vendored header |
| `plugin/build_plugin.ps1` | MinGW-w64 build orchestration |
| `guest/collect-modules.ps1` | Guest-side module/driver snapshot and ntdll/win32u copy |

## Session lifecycle

`session.run_session(config, options)` performs:

1. **Resolve effective trace options.** `RunOptions` overrides `syscalls`,
   `calls`, `stack_args` and `seconds` on top of `config.trace`. Turning both
   recorders off is rejected. Runtime QEMU args are validated for
   tracer-owned options before any directory is created.
2. **Preconditions.** QEMU binary must resolve (bare name via `PATH`,
   path-like value as a file), plugin DLL must exist, guest disk must exist.
3. **Run directory.** `traces/<vm.name>-<UTC timestamp>/` (with `-2`, `-3`, …
   on collision) is created. Inside it: `trace.jsonl` is the plugin log,
   `qemu-stdout.log` / `qemu-stderr.log` capture QEMU stdio, and
   `qemu-command.json` records the exact argv.
4. **Launch.** A free loopback TCP port is chosen and the argv built by
   `qemu.build_qemu_argv`. QEMU starts paused (`-S`) with `-accel tcg`,
   `-qmp tcp:127.0.0.1:<port>,server=on,wait=off`, and
   `-plugin <dll>,<options> -d plugin -D <run_dir>/trace.jsonl`.
5. **QMP handshake.** `connect_qmp` retries until the socket accepts, the
   greeting is valid, `trace.wait_timeout_s` elapses, or the QEMU process
   exits (then the stderr tail is reported). After the greeting:
   `qmp_capabilities`, optional `loadvm {"name": snapshot}`, then `cont`.
6. **Run.** With `run_seconds > 0`, wait until that host monotonic deadline or
   until QEMU exits; with `run_seconds == 0`, wait for QEMU to exit
   (`Ctrl+C` is caught and still goes through cleanup).
7. **Cleanup.** If QEMU is alive, send `quit` (5 s timeout), then wait up to
   `quit_timeout`, then `terminate()`, then `kill()`. The trace is scanned
   leniently (`iter_events(strict=False)`) for stats.
8. **Report.** `session.json` is written with timestamps, argv, return code,
   trace byte size, stats, QMP events seen and effective options. Errors are
   re-raised as `SessionError` including the QEMU stderr tail and log path;
   `KeyboardInterrupt` propagates (CLI returns `130`).

`format_command(config, options)` runs the same option/argv logic without
touching the filesystem and is what `run --print-command` prints.

The guest is never resumed before QMP is connected, so the plugin's startup
`hello` event is always written while paused and cannot be missed because of
the QMP handshake.

## Plugin execution model

* QEMU calls `qemu_plugin_install` when the plugin is loaded. The plugin
  validates system emulation, `x86_64`, and its options, then registers
  vCPU-init, TB-translation, flush and at-exit callbacks and emits `hello`.
* `vcpu_tb_trans` receives one callback per translated basic block. It
  decodes each instruction's bytes and, for matching `syscall`/`sysret`
  (if enabled) and near `call`/`ret` (if enabled), attaches an instruction
  execution callback with `QEMU_PLUGIN_CB_R_REGS`. Unrelated instructions are
  not instrumented.
* At execution time the callback reads the registers it needs through
  handles obtained from `qemu_plugin_get_registers()` in `vcpu_init_cb`.
  Memory operands and stack arguments/targets are read with
  `qemu_plugin_read_memory_vaddr`; failed reads degrade to `null` targets or
  fewer stack arguments.
* Events are formatted under a global `GMutex`; the lock also assigns the
  global `seq` and updates summary counters. `qemu_plugin_outs()` writes the
  line to QEMU's `-D` file.
* On a translation-cache flush (all vCPUs stopped) all `InsnMeta` objects are
  freed; on exit a `summary` event is emitted and all plugin allocations and
  arrays are released.

This design exists because QEMU 9.2's x86 system emulation never calls the
`qemu_plugin_register_vcpu_syscall_cb` hook, so the usual plugin route for
syscall tracing is unavailable.

## Offline pipeline

### Trace validation and inspection

`trace.py` defines schema v1 (`v: 1`, `ev`, positive `seq`, type-specific
required fields, address strings as `"0x..."`). `iter_events` reads binary
lines, strips a UTF-8 BOM on line 1, skips blank lines, and in strict mode
reports the file and 1-based line number for invalid UTF-8, invalid JSON or
schema errors. `inspect` uses strict mode and prints summary counters;
`--json` emits stats, the `hello` event and the last `summary` event.

### Module snapshot and address resolution

`guest/collect-modules.ps1` enumerates user-mode modules per process
(`Process.Modules`) and kernel drivers (`EnumDeviceDrivers`, with image size
from the PE optional header and a gap-to-next-driver fallback). It writes one
JSON object per line:

```json
{"pid":1234,"name":"ntdll.dll","path":"C:\\Windows\\System32\\ntdll.dll","base":"0x7ffb12340000","size":2015232,"kind":"user"}
{"pid":null,"name":"ntoskrnl.exe","path":"C:\\Windows\\System32\\ntoskrnl.exe","base":"0xfffff80000000000","size":10485760,"kind":"kernel"}
```

`ModuleTable` sorts modules by base and scans those whose `[base, base+size)`
range contains the address. Since the trace does not carry a PID, resolution
uses `pid=None`: kernel drivers win over user modules, otherwise the first
candidate in sorted order. If a PID is supplied programmatically, modules of
that process win first.

### PE parsing and syscall tables

`pe.py` parses DOS/PE headers, the optional header (PE32 and PE32+), section
table, and export directory with bounds checks on every read. Forwarded
exports (RVAs inside the export directory) are skipped. `extract_syscall_table`
scans each exported function's first 32 bytes for `0F 05` and looks backward
for the nearest `B8 imm32`; an immediate ≤ `0xFFFF` is taken as the service
number. Several export names sharing one stub collapse to one canonical name,
preferring `Nt*`. `load_syscall_tables` merges tables in argument order so
`ntdll.dll` passed first wins over `win32u.dll` on collisions.

### Symbolization

`Symbolizer.annotate(event, pid=None)` copies the event and adds:

* `pc_symbol` for `syscall`, `sysret`, `call`, `ret` when `pc` resolves to a
  module in the snapshot;
* `target_symbol` for `call`/`ret` when `target` is non-null and resolves;
* `syscall_name` for `syscall`/`sysret` when `num` is in the merged syscall
  table (an unmatched `num: -1` never has a name).

A symbol is formatted as `module.dll!Symbol` (export/PDB name, with `+0xN`
offset when applicable) or `module.dll+0xN` when no export/PDB name applies.
The default resolver chain is the PE export resolver; `--dbghelp` appends
`DbgHelpResolver.resolve` after it. Resolver exceptions are swallowed so a
bad or missing image only degrades symbol quality. `DbgHelpResolver` uses
`SymInitializeW`, `SymLoadModuleExW` and `SymFromAddrW` via `ctypes`, reads
the variable-length symbol name from an over-allocated `SYMBOL_INFOW` buffer,
and maps the module's guest base address into DbgHelp so offsets match the
trace. It requires 64-bit Windows Python and image files reachable at
`module.image` or `module.path`.

## Testing architecture

* `tests/pe_builder.py` builds synthetic PE32/PE32+ images in memory with
  arbitrary exports, aliases, forwarders and syscall stubs, giving the PE and
  symbolizer tests deterministic fixtures.
* `tests/fake_qemu.py` is a stand-in QEMU process: it parses the tracer's
  argv, serves a scripted QMP endpoint on loopback, records commands for
  assertions and writes plugin-style JSONL after `cont`. Environment
  variables select failure modes (`exit-early`, `no-qmp`, `refuse-loadvm`,
  `exit-midrun`, `hang-after-quit`). Pointing `qemu.binary` at
  `sys.executable` with `qemu.extra_args: ["tests/fake_qemu.py"]` exercises
  the full `run_session` path without QEMU.
* `test_qmp.py` includes a scripted QMP server thread for greeting, events,
  command errors, timeouts, disconnects and connect retries.
* Host-only integration tests read the local Windows `ntdll.dll` (exports,
  syscall stubs, DbgHelp symbol resolution) and are skipped on other
  platforms.
* `test_plugin_sources.py` performs static checks on the plugin source,
  vendored header, generator, build script and PowerShell syntax (PowerShell
  parser is invoked when available).

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or doctor found no failures) |
| `1` | Doctor check failed; QEMU exited nonzero during `run`; `syscalls` found no stubs |
| `2` | Expected error: config, missing files, invalid trace/modules, launch/QMP/session failure, bad CLI args |
| `130` | Interrupted with Ctrl+C |
