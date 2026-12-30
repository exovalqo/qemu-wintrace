# Watching Windows from the outside: introducing qemu-wintrace

When a Windows program runs, it looks like one thing happening. Underneath it is a stream of calls: the program calls into a DLL, the DLL asks the kernel for something through a `syscall`, the kernel does the work and returns. If a driver gets involved, some of that code runs in ring 0, where user-mode debuggers cannot see it at all.

I wanted a way to watch that stream for everything running in a VM, without trusting the guest to tell me the truth.

Existing tools each miss something. API monitors and debuggers hook the target process, so the target can unhook them, and kernel drivers are mostly out of reach. Procmon and ETW are valuable, but they live inside the guest: you are asking the observed OS to report on itself. QEMU user-mode emulation cannot boot the OS or see kernel code, and hardware trace is awkward to set up per CPU.

The idea behind `qemu-wintrace` is to move observation down a layer. When QEMU runs a guest under TCG, it translates guest instructions into its own intermediate code. A TCG plugin can hook that translation, inspect the instruction bytes, and get callbacks with the guest's registers and memory whenever a matching instruction executes. No agent inside the guest, no hooks, no debugger. The guest sees what looks like a normal (if slow) CPU.

## Architecture

The project has three parts plus one small guest helper.

**The TCG plugin** (`plugin/qemu_wintrace.c`, C). QEMU loads it with `-plugin`. At translation time it walks each basic block, decodes a small slice of x86-64, and attaches an execution callback to the few instructions it cares about: `syscall` (`0F 05`), `sysret` (`0F 07`), and optionally near `call` and `ret`. When one of those executes, the callback reads the registers and stack it needs and writes one JSON object through `qemu_plugin_outs()`, which QEMU appends to the file given by `-D`.

**The host controller** (`src/qemu_wintrace/`, Python). It starts QEMU paused (`-S`) with TCG forced on, a loopback-only QMP socket, and the plugin. Then it connects over QMP, optionally restores a snapshot, runs the guest for a set number of seconds or until it exits, and shuts it down. It keeps the exact QEMU command, stdout/stderr logs, and a session summary next to the trace.

**The offline tools** (same Python package). A trace is JSONL, so it can be inspected without QEMU. `inspect` validates the format and counts events. `symbolize` resolves addresses to modules, PE exports, and optionally PDB symbols. `syscalls` extracts service numbers from the syscall stubs in `ntdll.dll`-style DLLs.

**The guest helper** (`guest/collect-modules.ps1`) is a short PowerShell script you run once inside the guest to dump loaded user modules and kernel drivers, and copy out `ntdll.dll` and `win32u.dll`.

```
host
  qemu-wintrace run ---> qemu-system-x86_64.exe (TCG) + qemu_wintrace.dll
        QMP <------------------'
                                   |
                                   +---> trace.jsonl

guest
  collect-modules.ps1 ------------> modules.jsonl, ntdll.dll, win32u.dll

offline
  inspect / symbolize / syscalls <--- trace.jsonl + modules.jsonl + DLLs
```

## One catch along the way

QEMU has a plugin callback meant exactly for this: `qemu_plugin_register_vcpu_syscall_cb`. It looks like the obvious route. It does not work here: in QEMU 9.2's x86 system emulation nothing ever calls it. So the plugin decodes `syscall` and `sysret` instructions itself. Less elegant than a dedicated hook, but it gives us the raw `rax` service number and the exact stub address, which is what we wanted in the first place.

## What it does

Every `syscall` from ring 3 becomes an event with the address of the stub, the service number, and its arguments: the four register arguments plus up to four more read from the stack. The matching `sysret` carries the same service number and the return value from `rax`. With call tracing turned on, near `call` and `ret` instructions add `pc` and target address events.

One line looks roughly like this:

```json
{"v":1,"ev":"syscall","t":123500,"vcpu":0,"pc":"0x7ffb80101234","num":85,"args":["0x0","0x1","0x2","0x3"],"seq":2}
```

From there:

```powershell
qemu-wintrace inspect trace.jsonl
qemu-wintrace symbolize trace.jsonl --modules modules.jsonl `
    --syscall-dll ntdll.dll --syscall-dll win32u.dll -o annotated.jsonl
qemu-wintrace syscalls ntdll.dll
```

`symbolize` turns `num: 85` into `NtCreateFile` (on the Windows 11 `ntdll.dll` tested here), and addresses into names like `ntdll.dll!NtClose`. On the dev machine the stub scanner found 472 syscalls in `ntdll.dll` and 1318 in `win32u.dll`.

## Where it stands

This is a pre-alpha codebase, so here is the honest status.

The Python side is done and tested: config handling, QEMU command construction, QMP client, session orchestration, trace validation, PE parser, module resolution, symbolizer, and a 178-test suite that includes end-to-end runs against a fake QEMU process and integration checks against the local `ntdll.dll` and DbgHelp.

The C plugin is not yet proven. It was written against QEMU 9.2's plugin API and passes static checks, but the dev machine does not have MinGW-w64 installed, so it has not been compiled, and it has not run against a real Windows guest. That is the immediate next step.

Known gaps, in no particular order:

- 64-bit only. No WoW64 or 32-bit syscall paths yet.
- Events have no PID/TID. Module snapshots handle address resolution, but per-process attribution needs ETW or a guest helper later.
- The syscall/sysret pairing is heuristic and can leave an unmatched `sysret` with `num: -1`.
- Call tracing is high overhead and noisy, since it covers kernel mode too.
- Arguments are raw values. No strings, handles, or structures are decoded.

The repo README, `docs/`, and roadmap cover the rest. If you want to poke at it, the code is at [github.com/exovalqo/qemu-wintrace](https://github.com/exovalqo/qemu-wintrace), under GPL-2.0-or-later. Feedback is welcome, especially from anyone who has built a TCG plugin on Windows.
