# qemu-wintrace

A QEMU TCG based execution tracer for full-system Windows guests. It records
x86-64 `syscall`/`sysret` boundaries and (optionally) near `call`/`ret`
instructions executed by `.exe`, `.dll` and `.sys` code, then annotates the
trace offline with module names, PE exports, syscall names and (optionally)
PDB symbols.

`qemu-wintrace` is a standalone project. It is unrelated to `vm-command-mcp`
and is not a QEMU user-mode tool: it drives a real QEMU full-system VM.

Project page: <https://exovalqo.github.io/qemu-wintrace/>

> **Status: 0.1.0 (pre-alpha).** The host-side controller, CLI, parser,
> symbolizer, PE helpers, guest module collector and test suite are complete
> and run on this machine (178 tests, including end-to-end sessions against a
> fake QEMU process). The TCG plugin source and MinGW build script are
> included, but the plugin has **not yet been compiled or run against a live
> QEMU/Windows guest** here, because MinGW-w64 and a licensed Windows disk
> image are not installed yet. See [docs/roadmap.md](docs/roadmap.md).

## How it works

```
 Windows host
 ┌──────────────────────────────┐          ┌─────────────────────────────┐
 │ qemu-wintrace (Python)       │  QMP     │ QEMU 9.x, full system, TCG  │
 │  session.py ────────────────►│─────────►│  qemu-system-x86_64.exe     │
 │  qemu.py / qmp.py            │  TCP     │   └─ qemu_wintrace.dll      │
 │  trace.py / pe.py            │          │       (TCG plugin, C)       │
 │  modules.py / symbolizer.py  │◄─────────│  guest RAM + disk image     │
 └──────────────────────────────┘  -D log  └─────────────────────────────┘
        │                                          │
        │ traces/<name>-<ts>/trace.jsonl           │  guest/collect-modules.ps1
        ▼                                          ▼
 offline inspect / symbolize ◄──────────── modules.jsonl + ntdll/win32u
```

* The host launches QEMU paused (`-S`) with `-accel tcg`, a loopback-only QMP
  socket and `-plugin <dll>,syscalls=…,calls=…,stack_args=… -d plugin -D
  <trace.jsonl>`.
* It connects over QMP, optionally calls `loadvm <snapshot>`, then `cont`s the
  guest. When the run time elapses it sends `quit` (with terminate/kill
  fallback) and scans the resulting trace.
* The plugin is a QEMU TCG plugin. It instruments translated basic blocks,
  decodes a small subset of x86-64 instructions, and uses `QEMU_PLUGIN_CB_R_REGS`
  instruction callbacks to read registers/memory. Events are emitted as JSON
  Lines through `qemu_plugin_outs()`.
* Why not `qemu_plugin_register_vcpu_syscall_cb`? In QEMU 9.2's x86 system
  emulation those callbacks are never invoked, so the plugin recognizes the
  `0F 05` (`syscall`) and `0F 07` (`sysret`) opcodes itself.
* Offline tools are pure Python (standard library only). PE exports are parsed
  in pure Python; DbgHelp/PDB symbols are opt-in via `--dbghelp`.

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/qemu_wintrace/` | Host controller, CLI, QMP client, trace parser, PE parser, module table, symbolizer |
| `plugin/qemu_wintrace.c` | TCG plugin implementation |
| `plugin/gen_plugin_api.py` | Recreates the MinGW delay-load import library from the vendored header |
| `plugin/build_plugin.ps1` | MinGW-w64 build script for `qemu_wintrace.dll` |
| `plugin/win32_linker.c` | QEMU's delay-load failure hook (resolves `qemu.exe` to the running host) |
| `plugin/third_party/qemu-plugin.h` | Vendored QEMU v9.2.0 plugin API header (API v4) |
| `guest/collect-modules.ps1` | Guest-side snapshot of user modules and kernel drivers |
| `tests/` | `unittest` suite, synthetic PE builder, fake QEMU process |
| `config.example.json` | Starter configuration written by `qemu-wintrace init` |
| `docs/` | Architecture, trace format, limitations, roadmap |

## Quick start

Requirements:

* Windows 10/11 x64 host, Python 3.9+ (no third-party Python packages).
* QEMU 9.x for Windows, full-system `qemu-system-x86_64.exe`, built with TCG
  plugin support. Verify with `qemu-system-x86_64.exe -plugin help`.
* MinGW-w64 GCC + `dlltool` and GLib 2.0 development files (MSYS2 `mingw64` or
  `ucrt64`) to build the plugin DLL.
* A licensed Windows 10/11 guest disk image (qcow2 recommended) that you
  install yourself. For driver (`.sys`) tracing use a disposable VM with test
  signing enabled and test-signed drivers only.

### 1. Get the CLI

```powershell
cd qemu-wintrace
python -m pip install -e .
qemu-wintrace --version
# or, without installing:
$env:PYTHONPATH = "src"
python -m qemu_wintrace --version
```

### 2. Create a config

```powershell
qemu-wintrace init
notepad config.json
```

At minimum set `qemu.binary` (if `qemu-system-x86_64.exe` is not on `PATH`)
and `vm.disk` to your Windows disk image. Relative paths are resolved against
the directory containing `config.json`. `config.json`, images and traces are
git-ignored.

### 3. Build the plugin DLL

From an MSYS2 MINGW64 (or UCRT64) shell where `gcc`, `dlltool` and
`pkg-config` are on `PATH`:

```powershell
powershell -File plugin\build_plugin.ps1
```

This produces `plugin/qemu_wintrace.dll`. See [plugin/README.md](plugin/README.md)
for details, options and troubleshooting.

### 4. Prepare the guest

1. Install Windows in QEMU (temporarily set `vm.display` to `sdl`, boot from a
   Windows ISO with your own `-drive`/`-cdrom` extras, install, then switch
   back to `"display": "none"`). Shut down cleanly and keep the qcow2 image.
   Take a QEMU snapshot of the clean desktop (for example `savevm clean` from
   the monitor or a QMP `human-monitor-command`) if you want repeatable runs
   with `run --snapshot clean`.
2. For `.sys` driver work, enable test signing in a disposable VM
   (`bcdedit /set testsigning on`, reboot) and only load test-signed drivers.
3. Inside the guest, open **64-bit PowerShell** and run
   `guest/collect-modules.ps1` (copy it in with a second disk/ISO or a shared
   folder configured through `vm.extra_args`):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\collect-modules.ps1 -OutputDir C:\trace-out
   ```

   This writes `C:\trace-out\modules.jsonl` and copies `ntdll.dll` and
   `win32u.dll` there. Copy those files back to the host (for example via the
   same shared folder, or an SSH/RDP `hostfwd`). The snapshot is a point in
   time: re-run the script right before collecting a trace if the target loads
   modules later.

### 5. Check the environment

```powershell
qemu-wintrace doctor --config config.json
qemu-wintrace doctor --config config.json --json
```

`doctor` checks QEMU (version and `-plugin` support), the plugin DLL, the
guest disk, free space and the forced-TCG reminder. Exit code is `0` when no
check fails, `1` otherwise.

### 6. Run a tracing session

```powershell
qemu-wintrace run --config config.json --seconds 30 --quiet
```

The guest boots under TCG with the plugin loaded. Every run creates
`traces/<vm.name>-<UTC timestamp>/` containing:

| File | Contents |
| --- | --- |
| `trace.jsonl` | plugin events (schema v1) |
| `session.json` | start/end time, argv, exit code, trace stats, QMP events, options |
| `qemu-command.json` | exact QEMU argv used |
| `qemu-stdout.log`, `qemu-stderr.log` | QEMU output |

Use `--snapshot NAME` to restore a saved VM snapshot before resuming, and
`--output DIR` to change the output base directory. `--print-command` prints
the planned QEMU command line without creating files.

Tracing options can be overridden per run: `--no-syscalls`, `--calls`,
`--no-calls`, `--stack-args`, `--no-stack-args`. At least one of syscalls or
calls must stay enabled. Call tracing is high overhead; use short
`--seconds` budgets.

### 7. Inspect and symbolize offline

```powershell
qemu-wintrace inspect traces\win-trace-20260101T000000Z\trace.jsonl
qemu-wintrace inspect traces\win-trace-20260101T000000Z\trace.jsonl --json

qemu-wintrace symbolize traces\win-trace-20260101T000000Z\trace.jsonl `
    --modules modules.jsonl `
    --syscall-dll ntdll.dll --syscall-dll win32u.dll `
    -o annotated.jsonl

qemu-wintrace syscalls ntdll.dll
qemu-wintrace syscalls ntdll.dll --json
```

`symbolize` adds `pc_symbol`, `target_symbol` and `syscall_name` keys only
when a resolution succeeds; all original fields are preserved. Resolution
prefers the module snapshot (`module+offset`), then PE export names parsed
from module paths that exist on the host (NTFS paths like
`C:\Windows\System32\ntdll.dll` work when analyzing on the same machine or an
image with the same layout), then optional PDB symbols with `--dbghelp
--symbol-path <dir-or-srv*path>`. Exports are tried before DbgHelp and prefer
canonical `Nt*` names over `Zw*` aliases. `--syscall-dll` is repeatable and
earlier files win on service-number collisions, so pass `ntdll.dll` first.

## CLI reference

| Command | Description |
| --- | --- |
| `init [--config PATH] [--force]` | Write starter `config.json`; refuses to overwrite without `--force` |
| `doctor [--config PATH] [--json]` | Check host readiness |
| `run [--config PATH] [--out DIR] [--seconds N] [--snapshot NAME] [--qemu-arg ARG]... [--print-command] [--quiet] [--syscalls\|--no-syscalls] [--calls\|--no-calls] [--stack-args\|--no-stack-args]` | Launch QEMU under the tracer and collect a trace |
| `inspect TRACE [--json]` | Validate a trace and print summary counters |
| `symbolize TRACE --modules MODULES [--syscall-dll DLL]... [--dbghelp] [--symbol-path PATH] [-o OUT]` | Annotate a trace with module/export/syscall/PDB symbols |
| `syscalls DLL [--json]` | Extract syscall numbers from ntdll-style stubs in a DLL |
| `--version` | Print version |

Exit codes: `0` success, `1` for `doctor` failures, nonzero QEMU exit in
`run`, or no syscall stubs found in `syscalls`; `2` for expected errors
(config, missing files, invalid trace, launch failure, QMP setup errors);
`130` on Ctrl+C.

`--qemu-arg` is repeatable and its value may start with `-` (for example
`--qemu-arg -usb`). Tracer-owned QEMU options (`-accel`, `-plugin`, `-d`,
`-D`, `-qmp`) are rejected in `qemu.extra_args`, `vm.extra_args` and
`--qemu-arg`.

## Configuration reference

```json
{
  "qemu": {
    "binary": "qemu-system-x86_64.exe",
    "plugin": "plugin/qemu_wintrace.dll",
    "extra_args": []
  },
  "vm": {
    "name": "win-trace",
    "disk": "images/windows.qcow2",
    "disk_format": "qcow2",
    "disk_interface": "ide",
    "memory_mb": 4096,
    "cpus": 1,
    "machine": "q35",
    "cpu": "max",
    "display": "none",
    "vga": "std",
    "network": true,
    "hostfwd": [],
    "snapshot": true,
    "extra_args": []
  },
  "trace": {
    "output_dir": "traces",
    "syscalls": true,
    "calls": false,
    "stack_args": true,
    "wait_timeout_s": 15.0,
    "run_seconds": 0.0
  }
}
```

| Key | Default | Notes |
| --- | --- | --- |
| `qemu.binary` | `qemu-system-x86_64.exe` | Bare names are searched on `PATH`; values containing `/`, `\\`, a leading `.` or a drive letter are resolved against the config directory |
| `qemu.plugin` | `plugin/qemu_wintrace.dll` | Path to the built plugin DLL |
| `qemu.extra_args` | `[]` | Inserted immediately after the QEMU binary, before tracer arguments |
| `vm.name` | `win-trace` | Letters, digits, `.`, `_`, `-`; used in run directory names |
| `vm.disk` | *(required)* | Guest disk image |
| `vm.disk_format` | `qcow2` | `qcow2`, `qcow`, `raw`, `vmdk`, `vhdx`, `vdi` |
| `vm.disk_interface` | `ide` | `ide` only for now |
| `vm.memory_mb` | `4096` | 256–1048576 |
| `vm.cpus` | `1` | 1–64 |
| `vm.machine` | `q35` | Machine type passed as `-machine` |
| `vm.cpu` | `max` | Single CPU model name (no feature lists yet) |
| `vm.display` | `none` | `none` or `sdl` |
| `vm.vga` | `std` | `std`, `virtio`, `qxl`, `none` |
| `vm.network` | `true` | `false` adds `-nic none` |
| `vm.hostfwd` | `[]` | Each entry `tcp:<addr>:<hostport>-:<guestport>` or `udp:...`; appended to the user NIC |
| `vm.snapshot` | `true` | Adds `-snapshot` (writes go to a temporary overlay, discarded on exit) |
| `vm.extra_args` | `[]` | Appended after the tracer's `-D <log>` |
| `trace.output_dir` | `traces` | Base directory for run directories |
| `trace.syscalls` | `true` | Record `syscall`/`sysret` events |
| `trace.calls` | `false` | Record near `call`/`ret` events (high overhead) |
| `trace.stack_args` | `true` | Read up to 4 stack arguments on `syscall` |
| `trace.wait_timeout_s` | `15.0` | Seconds to wait for QMP to become available after launch |
| `trace.run_seconds` | `0.0` | Stop QEMU after N seconds; `0` waits until the guest exits |

Generated command line shape:

```
<qemu.binary> <qemu.extra_args...> -name <name> -machine <machine> -accel tcg
  -cpu <cpu> -smp <cpus> -m <memory_mb>
  -drive file=<disk>,format=<disk_format>,if=<disk_interface>
  -rtc base=localtime -display <display> -vga <vga> -nic <...>
  [-snapshot] -S -qmp tcp:<host>:<port>,server=on,wait=off
  -plugin <escaped dll>,syscalls=on|off,calls=on|off,stack_args=on|off
  -d plugin -D <run_dir>/trace.jsonl
  <vm.extra_args...> <--qemu-arg values...>
```

Commas in the disk and plugin paths are doubled for QEMU's option parser. The
QMP port is chosen from a free loopback TCP port at session start.

## Trace and plugin options

Plugin argument: `-plugin file=<dll>,syscalls=on|off,calls=on|off,stack_args=on|off`.
Defaults: `syscalls=on`, `calls=off`, `stack_args=on`. Both `syscalls=off` and
`calls=off` is rejected. The plugin refuses non-x86_64 targets and non-system
emulation.

Events are JSON Lines with `v` (schema version, `1`), `ev`, `seq` and
type-specific fields (`hello`, `syscall`, `sysret`, `call`, `ret`, `summary`).
See [docs/trace-format.md](docs/trace-format.md) for every field and its
guarantees, and [docs/limitations.md](docs/limitations.md) for what the
instrumentation does not cover.

## Testing

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -t . -v
```

The suite uses only the standard library. It includes a synthetic PE builder,
a fake QEMU/QMP server for end-to-end `run`/`doctor` tests, host integration
tests against the local `ntdll.dll` (Windows only), static checks of the
plugin source and build script, and PowerShell parser checks of the `.ps1`
files. No real QEMU, VM image or network access is needed.

## Limitations and roadmap

Highlights: traces are x86-64 only (32-bit/WoW64 syscall paths are not
handled yet); the plugin sees instructions, not processes, so live process
and thread attribution is deferred to a roadmap integration; `call`/`ret`
tracing covers near direct/indirect forms and reports some rare forms without
a target; stack arguments are limited to four; syscall numbers are resolved
offline from the DLLs you supply. Full details are in
[docs/limitations.md](docs/limitations.md) and [docs/roadmap.md](docs/roadmap.md).

## License

GPL-2.0-or-later. See [LICENSE](LICENSE). `plugin/third_party/qemu-plugin.h`
is from QEMU (GPL-2.0) and `plugin/win32_linker.c` is from QEMU's
`contrib/plugins/win32_linker.c` (LGPL-2.1-or-later; see the header comment in
that file). You are responsible for complying with Microsoft's licensing terms
for any Windows installation media or images you use with this tool.
