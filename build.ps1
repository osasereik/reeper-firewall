# Build Reeper Firewall and Traffic Management.  Usage:  .\build.ps1 [-Release] [-Run]
#
# Works with either the MSVC or the GNU Rust toolchain. For the GNU toolchain it
# puts a MinGW-w64 `bin` directory on PATH (needed for dlltool/as), looking in
# %LOCALAPPDATA%\winlibs\mingw64\bin and the toolchain's self-contained folder.
param([switch]$Release, [switch]$Run)

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $cargoBin) { $env:Path = "$cargoBin;$env:Path" }

$sysroot = (& rustc --print sysroot).Trim()
$selfContained = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"
if (Test-Path $selfContained) { $env:Path = "$selfContained;$env:Path" }
$winlibs = Join-Path $env:LOCALAPPDATA "winlibs\mingw64\bin"
if (Test-Path $winlibs) { $env:Path = "$winlibs;$env:Path" }

$cargoArgs = @("build")
if ($Release) { $cargoArgs += "--release" }
& cargo @cargoArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Run) {
    $exe = if ($Release) { ".\target\release\reeper.exe" } else { ".\target\debug\reeper.exe" }
    Start-Process -FilePath $exe
}
