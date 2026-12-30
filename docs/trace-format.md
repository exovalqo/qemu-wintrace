# Trace format (schema v1)

`trace.jsonl` is UTF-8 JSON Lines: one JSON object per line, `\n` terminated.
The plugin writes it through `qemu_plugin_outs()` into QEMU's `-D` file.
Every event has:

| Field | Type | Meaning |
| --- | --- | --- |
| `v` | integer | Schema version, currently `1` |
| `ev` | string | `hello`, `syscall`, `sysret`, `call`, `ret` or `summary` |
| `seq` | positive integer | Global emission order assigned by the plugin under its mutex (starts at 1) |

Addresses are lowercase `"0x..."` strings in plugin output; the validator also
accepts non-negative integers and decimal/hex strings when reading. Extra
keys are allowed (for example `pc_symbol`, `target_symbol`, `syscall_name`
added by `symbolize`) and are preserved.

## `hello`

Emitted once from `qemu_plugin_install`. No `t` field.

```json
{"v":1,"ev":"hello","plugin":"qemu-wintrace","plugin_version":"0.1.0","api":4,"target":"x86_64","vcpus":1,"syscalls":true,"calls":false,"stack_args":true,"host_time_us":123456,"seq":1}
```

| Field | Meaning |
| --- | --- |
| `plugin` | Plugin name (`qemu-wintrace`) |
| `plugin_version` | Plugin version |
| `api` | `QEMU_PLUGIN_VERSION` the plugin was compiled against (4 here) |
| `target` | QEMU target name (`x86_64`) |
| `vcpus` | Configured maximum vCPU count (`-smp`) |
| `syscalls`, `calls`, `stack_args` | Effective boolean options |
| `host_time_us` | Host monotonic clock in microseconds (`g_get_monotonic_time()`) |

## `syscall`

Emitted when a `syscall` instruction (`0F 05`) executes in ring 3.

```json
{"v":1,"ev":"syscall","t":123500,"vcpu":0,"pc":"0x7ffb80101234","num":85,"args":["0x0","0x1","0x2","0x3"],"seq":2}
```

| Field | Meaning |
| --- | --- |
| `t` | Host monotonic time in microseconds at the callback |
| `vcpu` | vCPU index |
| `pc` | Guest virtual address of the `syscall` instruction (the stub in `ntdll.dll`/`win32u.dll`) |
| `num` | `rax` at entry: Windows x64 syscall/service number (not yet resolved to a name) |
| `args` | Hex strings: always `r10`, `rdx`, `r8`, `r9`; with `stack_args=on`, up to four more from `[rsp+0x28]`, `[rsp+0x30]`, `[rsp+0x38]`, `[rsp+0x40]` while reads succeed |

Notes:

* `args` order follows the Windows x64 calling convention, not the raw
  register order: the fourth argument is `r9` and the first is `r10` (the
  `syscall` instruction clobbers `rcx`).
* Stack reads start after the return address slot and the 32-byte shadow
  space. If `rsp` is 0 or a read fails, the list simply stops early; it never
  contains fewer than four entries.
* A pending entry (`return_rip = pc + 2`, `rsp`, `num`, `vcpu`) is queued for
  `sysret` correlation. The queue holds at most 1024 entries; the oldest is
  dropped first.
* If the `cs` register is unavailable the plugin assumes ring 3; if it reads
  a ring-0 `cs`, the `syscall` is not logged (kernel-mode `syscall`
  instruction use is out of scope).

## `sysret`

Emitted when a `sysret` instruction (`0F 07`) executes in ring 0.

```json
{"v":1,"ev":"sysret","t":123600,"vcpu":0,"pc":"0x7ffb80101236","num":85,"ret":0,"seq":3}
```

| Field | Meaning |
| --- | --- |
| `t` | Host monotonic time in microseconds |
| `vcpu` | vCPU index |
| `pc` | `rcx` at `sysret`: the user-mode return instruction pointer (stub address + 2 for the standard stub) |
| `num` | Syscall number from the matched pending `syscall`, or `-1` if unmatched |
| `ret` | `rax` at `sysret` (signed 64-bit in JSON; typically an NTSTATUS in the low 32 bits) |

Matching scans pending entries newest-first, first for equal `(rcx, rsp)`,
then for `rcx` alone; a match removes that entry. The pending queue is global
across vCPUs (an entry records its originating `vcpu` for diagnostics, but
matching is by return address/stack). `sysret` itself is not counted as a
`call`/`ret` event.

## `call`

Emitted immediately before a traced near call executes (only with
`calls=on`; both user and kernel mode).

```json
{"v":1,"ev":"call","t":123700,"vcpu":0,"pc":"0x140001020","kind":"direct","target":"0x7ffb80101000","seq":4}
```

| Field | Meaning |
| --- | --- |
| `t` | Host monotonic time in microseconds |
| `vcpu` | vCPU index |
| `pc` | Address of the call instruction |
| `kind` | `direct` (`E8 rel32`), `reg` (`FF /2` with `mod=3`), `mem` (`FF /2` memory operand), or `unknown` (allowed by the schema; not emitted by the current plugin) |
| `target` | Resolved target address, or `null` if it could not be determined |

`mem` calls resolve the target through ModRM/SIB/displacement/RIP-relative
addressing, except `0x67` address-size and `FS`/`GS` segment overrides, which
yield `target: null`. `reg` calls read the register selected by ModRM plus
`REX.B`. `direct` targets are computed at translation time as
`pc + instruction_length + rel32`.

## `ret`

Emitted immediately before a traced near return executes (only with
`calls=on`; both user and kernel mode).

```json
{"v":1,"ev":"ret","t":123800,"vcpu":0,"pc":"0x7ffb80101005","target":"0x140001025","seq":5}
```

| Field | Meaning |
| --- | --- |
| `t` | Host monotonic time in microseconds |
| `vcpu` | vCPU index |
| `pc` | Address of the `ret` (`C3` or `C2 iw`) instruction |
| `target` | The 8-byte value at `[rsp]` before the return executes, or `null` if `rsp`/memory could not be read |

## `summary`

Emitted at plugin exit (process teardown), after all trace events.

```json
{"v":1,"ev":"summary","host_time_us":124000,"syscalls":1,"sysrets":1,"calls":1,"rets":1,"pending_syscalls":0,"seq":6}
```

| Field | Meaning |
| --- | --- |
| `host_time_us` | Host monotonic time in microseconds |
| `syscalls`, `sysrets`, `calls`, `rets` | Totals of events emitted in this run |
| `pending_syscalls` | Pending `syscall` entries never matched by `sysret` when the summary was written |

The validator requires only `v`, `ev` and `seq` for `summary`; counters are
optional for forward compatibility.

## Validation rules (`trace.py`)

`validate_event(obj)` raises `ValueError` when:

* `obj` is not an object, `v` is not exactly integer `1`, `ev` is unknown, or
  `seq` is missing, not an integer, or `< 1`;
* `hello`: `plugin` (str), `api` (int), `target` (str), `vcpus` (int),
  `syscalls`/`calls`/`stack_args` (bool) are missing or wrong type;
* `syscall`: `vcpu` (int), `pc` (address), `num` (int), `args` (non-empty list
  of addresses) are missing or invalid;
* `sysret`: `vcpu`, `pc`, `num` (int, `-1` allowed), `ret` (int) are missing or
  invalid;
* `call`: `vcpu`, `pc`, `kind` (one of `direct`, `reg`, `mem`, `unknown`),
  `target` (address or `null`) are missing or invalid;
* `ret`: `vcpu`, `pc`, `target` (address or `null`) are missing or invalid;
* `summary`: a present `syscalls`/`sysrets`/`calls`/`rets` counter is not an int.

Booleans are rejected where integers are expected. The validator deliberately
does not require `t` on events, so hand-written traces without timestamps
still validate.

`iter_events(path, strict=True)` reads bytes, strips a leading UTF-8 BOM from
line 1 and blank lines, and raises `TraceFormatError` naming the path and
1-based line number for invalid UTF-8, invalid JSON, or a schema error. With
`strict=False` malformed lines are skipped; `run_session` uses that mode only
to compute stats for a possibly truncated trace, while `inspect`,
`symbolize` and `session` scan output still validate strictly.

## `session.json`

Written next to `trace.jsonl` by `run_session`:

| Field | Meaning |
| --- | --- |
| `schema` | `1` |
| `tool`, `tool_version` | `qemu-wintrace`, package version |
| `started_at`, `ended_at` | UTC timestamps (`YYYY-MM-DDTHH:MM:SSZ`) |
| `duration_s` | Host monotonic duration in seconds (rounded to 3 decimals) |
| `argv` | Exact QEMU argv used |
| `returncode` | QEMU process return code (`-1` if unknown) |
| `trace_file`, `trace_bytes` | `trace.jsonl` and its size |
| `trace_stats` | Counts from the lenient scan (same fields as `inspect --json`) |
| `qmp_events` | Asynchronous QMP events received while connected |
| `options` | Effective `syscalls`, `calls`, `stack_args`, `run_seconds`, `snapshot`, `qmp_host`, `qmp_port` |

## Annotation keys added by `symbolize`

`pc_symbol` (resolved `pc` on `syscall`, `sysret`, `call`, `ret`),
`target_symbol` (`call`/`ret` with non-null resolved target) and
`syscall_name` (`syscall`/`sysret` with a matching `num`). Keys are added only
when resolution succeeds; an event is never removed or rewritten otherwise.
