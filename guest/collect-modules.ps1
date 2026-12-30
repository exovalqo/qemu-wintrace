<#
.SYNOPSIS
Collect a snapshot of loaded user-mode modules and kernel drivers.

.DESCRIPTION
Run this inside the Windows guest (in a 64-bit PowerShell) to produce
modules.jsonl for 'qemu-wintrace symbolize'.  Each JSON line has:

  {"pid":1234,"name":"ntdll.dll","path":"C:\\Windows\\System32\\ntdll.dll",
   "base":"0x7ffb12340000","size":2015232,"kind":"user"}

Kernel drivers use "pid":null and "kind":"kernel".  By default the script
also copies ntdll.dll and win32u.dll to the output directory so the host
can extract syscall-number tables with 'qemu-wintrace syscalls'.

NOTE: this is a point-in-time snapshot.  Modules loaded after the script
runs are not included; restart the script right before collecting a trace
(or export it through a shared folder).

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File .\collect-modules.ps1 -OutputDir C:\trace-out
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,
    [switch]$NoKernelDrivers,
    [switch]$NoCopySystemDlls
)

$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess) {
    throw "Run this script from 64-bit PowerShell; 32-bit PowerShell cannot enumerate kernel driver addresses on 64-bit Windows."
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class WtNative {
    [DllImport("psapi.dll", SetLastError = true)]
    public static extern bool EnumDeviceDrivers(IntPtr[] lpImageBase, uint cb, out uint lpcbNeeded);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetDeviceDriverBaseName(IntPtr imageBase, StringBuilder baseName, uint size);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetDeviceDriverFileName(IntPtr imageBase, StringBuilder fileName, uint size);
}
'@

function ConvertTo-HexAddress([int64]$Value) {
    return ('0x{0:x}' -f $Value)
}

function Resolve-NtPath([string]$NtPath) {
    if ([string]::IsNullOrEmpty($NtPath)) { return '' }
    if ($NtPath.StartsWith('\SystemRoot\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return (Join-Path $env:SystemRoot $NtPath.Substring('\SystemRoot\'.Length))
    }
    if ($NtPath.StartsWith('\??\')) {
        return $NtPath.Substring(4)
    }
    if ($NtPath.StartsWith('\\?\')) {
        return $NtPath.Substring(4)
    }
    return $NtPath
}

function Get-PeImageSize([string]$Path) {
    # SizeOfImage from the optional header (works for PE32 and PE32+).
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $reader = New-Object System.IO.BinaryReader($stream)
            $length = $stream.Length
            if ($length -lt 0x40) { return 0 }
            $stream.Position = 0x3C
            $peOffset = $reader.ReadInt32()
            if ($peOffset -lt 0 -or ($peOffset + 0x100) -gt $length) { return 0 }
            $stream.Position = $peOffset
            if ($reader.ReadUInt32() -ne 0x00004550) { return 0 } # "PE\0\0"
            $stream.Position = $peOffset + 24 + 56
            return [int64]$reader.ReadUInt32()
        } finally {
            $stream.Dispose()
        }
    } catch {
        return 0
    }
}

$lines = New-Object System.Collections.Generic.List[string]
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$userCount = 0
$kernelCount = 0

# --- user-mode modules -----------------------------------------------------
foreach ($process in @(Get-Process -ErrorAction SilentlyContinue)) {
    if ($process.Id -le 4) { continue }
    try {
        $modules = $process.Modules
    } catch {
        continue  # protected or exiting process
    }
    foreach ($module in $modules) {
        try {
            $base = $module.BaseAddress.ToInt64()
            $size = [int64]$module.ModuleMemorySize
        } catch {
            continue
        }
        if ($size -le 0) { $size = 0x1000 }
        $key = '{0}|{1}' -f $process.Id, $base
        if (-not $seen.Add($key)) { continue }
        $record = [ordered]@{
            pid  = $process.Id
            name = [string]$module.ModuleName
            path = [string]$module.FileName
            base = (ConvertTo-HexAddress $base)
            size = $size
            kind = 'user'
        }
        $lines.Add(($record | ConvertTo-Json -Compress))
        $userCount++
    }
}

# --- kernel drivers --------------------------------------------------------
if (-not $NoKernelDrivers) {
    $needed = [uint32]0
    [void][WtNative]::EnumDeviceDrivers($null, 0, [ref]$needed)
    $slots = [int]($needed / [IntPtr]::Size)
    if ($slots -gt 0) {
        $addresses = New-Object IntPtr[] $slots
        if ([WtNative]::EnumDeviceDrivers($addresses, [uint32]($slots * [IntPtr]::Size), [ref]$needed)) {
            $drivers = New-Object System.Collections.Generic.List[object]
            foreach ($address in $addresses) {
                if ($address -eq [IntPtr]::Zero) { continue }
                $baseName = New-Object System.Text.StringBuilder 260
                $fileName = New-Object System.Text.StringBuilder 520
                [void][WtNative]::GetDeviceDriverBaseName($address, $baseName, [uint32]$baseName.Capacity)
                [void][WtNative]::GetDeviceDriverFileName($address, $fileName, [uint32]$fileName.Capacity)
                $path = Resolve-NtPath $fileName.ToString()
                $size = 0
                if ($path -and (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue)) {
                    $size = Get-PeImageSize $path
                }
                $drivers.Add([pscustomobject]@{
                    Base = $address.ToInt64()
                    Name = $baseName.ToString()
                    Path = $path
                    Size = $size
                })
            }
            $sorted = @($drivers | Sort-Object Base)
            for ($i = 0; $i -lt $sorted.Count; $i++) {
                $driver = $sorted[$i]
                $size = [int64]$driver.Size
                if ($size -le 0) {
                    # Fall back to the gap up to the next driver (upper bound).
                    if ($i + 1 -lt $sorted.Count) {
                        $size = [int64]$sorted[$i + 1].Base - [int64]$driver.Base
                    } else {
                        $size = 0x100000
                    }
                }
                if ($size -le 0) { $size = 0x1000 }
                if (-not $seen.Add(('kernel|{0}' -f $driver.Base))) { continue }
                $record = [ordered]@{
                    pid  = $null
                    name = [string]$driver.Name
                    path = [string]$driver.Path
                    base = (ConvertTo-HexAddress ([int64]$driver.Base))
                    size = $size
                    kind = 'kernel'
                }
                $lines.Add(($record | ConvertTo-Json -Compress))
                $kernelCount++
            }
        }
    }
}

$moduleFile = Join-Path $OutputDir 'modules.jsonl'
$encoding = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($moduleFile, [string[]]$lines, $encoding)

if (-not $NoCopySystemDlls) {
    foreach ($dll in @('ntdll.dll', 'win32u.dll')) {
        $source = Join-Path $env:SystemRoot (Join-Path 'System32' $dll)
        if (Test-Path -LiteralPath $source) {
            Copy-Item -LiteralPath $source -Destination (Join-Path $OutputDir $dll) -Force
        }
    }
}

Write-Host ("wrote {0} modules ({1} user, {2} kernel)" -f $lines.Count, $userCount, $kernelCount)
Write-Host ("snapshot: {0}" -f $moduleFile)
if (-not $NoCopySystemDlls) {
    Write-Host ("copied ntdll.dll / win32u.dll to {0}" -f $OutputDir)
}
