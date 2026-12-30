<#
.SYNOPSIS
Build the qemu-wintrace TCG plugin DLL with a MinGW-w64 toolchain.

.DESCRIPTION
QEMU's Windows TCG plugin loader expects a DLL that imports the plugin API
from the running QEMU executable through a MinGW delay-load import library
(libqemu_plugin_api.a).  This script compiles qemu_wintrace.c together with
QEMU's win32_linker.c hook and links against GLib.

Requirements (see plugin/README.md):
  * MinGW-w64 gcc and dlltool (MSYS2 mingw64 or ucrt64 environment)
  * GLib 2.0 development files matching the GLib used by your QEMU build
  * Python 3 (for gen_plugin_api.py)

.EXAMPLE
# From an MSYS2 MINGW64 shell where gcc, dlltool and pkg-config are on PATH:
powershell -File plugin\build_plugin.ps1

.EXAMPLE
powershell -File plugin\build_plugin.ps1 -QemuLibDir C:\qemu\build\plugins `
    -GlibInclude C:\msys64\mingw64\include\glib-2.0 -GlibLibDir C:\msys64\mingw64\lib
#>
[CmdletBinding()]
param(
    [string]$Gcc = 'gcc',
    [string]$Dlltool = 'dlltool',
    [string]$PkgConfig = 'pkg-config',
    [string]$Python = 'python',
    [string]$GlibInclude,
    [string]$GlibLibDir,
    [string]$QemuLibDir,
    [string]$BuildDir,
    [string]$OutFile
)

$ErrorActionPreference = 'Stop'
$pluginDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $BuildDir) { $BuildDir = Join-Path $pluginDir 'build' }
if (-not $OutFile) { $OutFile = Join-Path $pluginDir 'qemu_wintrace.dll' }
$BuildDir = [System.IO.Path]::GetFullPath($BuildDir)
$OutFile = [System.IO.Path]::GetFullPath($OutFile)

$source = Join-Path $pluginDir 'qemu_wintrace.c'
$linker = Join-Path $pluginDir 'win32_linker.c'
$headerDir = Join-Path $pluginDir 'third_party'
$header = Join-Path $headerDir 'qemu-plugin.h'
$generator = Join-Path $pluginDir 'gen_plugin_api.py'

foreach ($f in @($source, $linker, $header, $generator)) {
    if (-not (Test-Path $f)) { throw "Missing required file: $f" }
}
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
$outParent = Split-Path -Parent $OutFile
if ($outParent) { New-Item -ItemType Directory -Force -Path $outParent | Out-Null }

# --- 1. Delay-load import library for the QEMU plugin API ------------------
$haveQemuLib = $false
$qemuLibSearchDirs = @()
if ($QemuLibDir) {
    $qemuLibSearchDirs += [System.IO.Path]::GetFullPath($QemuLibDir)
    if (Test-Path (Join-Path $QemuLibDir 'libqemu_plugin_api.a')) {
        $haveQemuLib = $true
    } else {
        Write-Warning "libqemu_plugin_api.a not found in $QemuLibDir; generating one instead"
    }
}
if (-not $haveQemuLib) {
    $dlltoolCmd = Get-Command $Dlltool -ErrorAction SilentlyContinue
    if (-not $dlltoolCmd) {
        throw ("dlltool not found. Run this script from an MSYS2 MinGW shell or pass " +
               "-QemuLibDir pointing at a QEMU build's plugins directory.")
    }
    $defPath = Join-Path $BuildDir 'qemu_plugin_api.def'
    $libPath = Join-Path $BuildDir 'libqemu_plugin_api.a'
    & $Python $generator --header $header --def $defPath --out-lib $libPath --dlltool $dlltoolCmd.Source
    if ($LASTEXITCODE -ne 0) { throw "gen_plugin_api.py failed with exit code $LASTEXITCODE" }
    $qemuLibSearchDirs = @($BuildDir)
}

# --- 2. GLib compile / link flags ------------------------------------------
$glibCflags = @()
$glibLibs = @()
$pkgConfigCmd = Get-Command $PkgConfig -ErrorAction SilentlyContinue
if ($pkgConfigCmd) {
    $cflagsOut = & $pkgConfigCmd.Source --cflags glib-2.0 2>$null
    $libsOut = & $pkgConfigCmd.Source --libs glib-2.0 2>$null
    if ($LASTEXITCODE -eq 0 -and $cflagsOut) {
        $glibCflags = @(($cflagsOut -join ' ').Trim() -split '\s+' | Where-Object { $_ })
        $glibLibs = @(($libsOut -join ' ').Trim() -split '\s+' | Where-Object { $_ })
    }
}
if (-not $glibCflags -or -not $glibLibs) {
    if (-not $GlibInclude -or -not $GlibLibDir) {
        throw ("GLib flags unavailable: pkg-config for glib-2.0 failed and " +
               "-GlibInclude / -GlibLibDir were not supplied.")
    }
    $glibCflags = @('-I' + [System.IO.Path]::GetFullPath($GlibInclude))
    $glibLibs = @('-L' + [System.IO.Path]::GetFullPath($GlibLibDir), '-lglib-2.0')
}

# --- 3. Compile and link ---------------------------------------------------
$gccCmd = Get-Command $Gcc -ErrorAction SilentlyContinue
if (-not $gccCmd) { throw "C compiler '$Gcc' not found on PATH" }

$arguments = @(
    '-shared',
    '-O2',
    '-std=gnu11',
    '-Wall',
    '-Wextra',
    '-fvisibility=hidden',
    ('-I' + $headerDir)
) + $glibCflags + @(
    $source,
    $linker,
    '-o', $OutFile
)
foreach ($dir in $qemuLibSearchDirs) { $arguments += ('-L' + $dir) }
$arguments += @('-lqemu_plugin_api') + $glibLibs

Write-Host ("gcc " + ($arguments -join ' '))
& $gccCmd.Source @arguments
if ($LASTEXITCODE -ne 0) { throw "gcc failed with exit code $LASTEXITCODE" }
if (-not (Test-Path $OutFile)) { throw "Build reported success but $OutFile is missing" }
$item = Get-Item $OutFile
Write-Host ("Built {0} ({1:N0} bytes)" -f $item.FullName, $item.Length)
