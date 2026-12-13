# HyNetFlex

A small, fast Windows firewall and network-usage monitor written in Rust.
One executable, no driver, no background service.

What it shows

- **Overview**: live download/upload speed, today's and this session's totals, a
  two-minute speed graph, the busiest apps right now and the top destinations.
- **Apps**: every program that has a socket or has moved data, with its current
  speed, data received/sent today, session total, open connection count and
  full path. One click on **Allowed / Blocked** toggles the firewall for it.
- **Connections**: every TCP/UDP socket with the owning process, PID, local and
  remote address, host name and state.
- **Destinations**: where your traffic goes: each remote host with bytes
  received/sent and which apps talked to it. Names come from the Windows DNS
  client (what the app actually asked for) with reverse DNS as a fallback.
- **Rules**: blocked programs, a file picker to block any .exe, a **Lockdown**
  kill switch that blocks all new outbound connections, and a reset button.
- **Usage**: per-app data usage by day, kept on disk for 400 days.

How it works

| Piece | Windows API | Needs admin |
|---|---|---|
| Connection table | `GetExtendedTcpTable` / `GetExtendedUdpTable` | no |
| Per-app byte counts | ETW provider `Microsoft-Windows-Kernel-Network` | yes |
| Host names | ETW provider `Microsoft-Windows-DNS-Client` + reverse DNS | yes (ETW part) |
| Blocking | Windows Filtering Platform user-mode API (`FwpmFilterAdd0`) | yes |

Blocks are persistent WFP filters on the ALE connect and accept layers for
IPv4 and IPv6, so they stay in force after a reboot or if HyNetFlex is closed.
They are identified by HyNetFlex's own provider GUID, and "Remove all
HyNetFlex rules" deletes exactly those.

On launch HyNetFlex asks for administrator rights through UAC. If you decline,
it still opens in a view-only mode that lists connections but cannot count
bytes or block anything.

Data lives in `%LOCALAPPDATA%\HyNetFlex\` (`rules.json`, `usage.json`).

## Building

Rust (stable) is required. Then:

```powershell
.\build.ps1 -Release        # builds target\release\hynetflex.exe
.\build.ps1 -Release -Run   # builds and launches it elevated
```

`build.ps1` is a thin wrapper around `cargo build`. With the MSVC toolchain
(`stable-x86_64-pc-windows-msvc`, needs Visual Studio Build Tools with the
Windows SDK) plain `cargo build --release` works too.

With the GNU toolchain (`stable-x86_64-pc-windows-gnu`) a MinGW-w64
installation must be on PATH, because the `windows-sys` crate generates import
libraries with `dlltool`, which needs `as`. The script looks in
`%LOCALAPPDATA%\winlibs\mingw64\bin` (a portable WinLibs install) and the
toolchain's self-contained directory.

## Command line

```
hynetflex.exe                 launch the GUI (asks for administrator rights)
hynetflex.exe --no-elevate    launch without the UAC prompt (view only)
hynetflex.exe --tab apps      start on a tab: overview, apps, connections, destinations, rules, usage
hynetflex.exe --snapshot      print the current connection table and exit (debug builds only)
```

## Layout

```
src/main.rs            entry point, UAC relaunch, --snapshot
src/app.rs             egui user interface
src/state.rs           shared state between monitor threads and the UI
src/store.rs           rules.json / usage.json persistence
src/firewall/mod.rs    Windows Filtering Platform wrapper
src/monitor/mod.rs     1 s poll loop: merges sockets, ETW bytes, DNS names
src/monitor/conns.rs   TCP/UDP table with owning PIDs
src/monitor/procs.rs   PID -> executable path cache
src/monitor/etw.rs     ETW session (kernel network + DNS client events)
src/monitor/dns.rs     reverse DNS worker threads
src/util.rs            formatting, wide strings, admin check
```
