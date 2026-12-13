# Reeper Firewall and Traffic Management

A small, fast Windows firewall and network-usage monitor written in Rust.
One executable, no driver, no background service.

What it shows

- **Overview**: live download/upload speed, today's and this session's totals, a
  two-minute speed graph, the busiest apps right now and the top destinations.
- **Apps**: every program that has a socket or has moved data, with its current
  speed, data received/sent today, session total, open connection count and
  full path. One click on **Allowed / Blocked** toggles the firewall for it.
  Tick several rows and use **Block selected**, **Allow selected** or
  **Limit speed…** to act on all of them at once. The **Speed limit**
  column sets per-program upload and download caps.
- **Connections**: every TCP/UDP socket with the owning process, PID, local and
  remote address, host name and state.
- **Destinations**: where your traffic goes: each remote host with bytes
  received/sent and which apps talked to it. Names come from the Windows DNS
  client (what the app actually asked for) with reverse DNS as a fallback.
  Every row has **IP** and **domain** block buttons.
- **Rules**: blocked programs, addresses, ranges and domains (type any of them
  into the box), a file picker to block any .exe, a **Lockdown** kill switch
  that blocks all new outbound connections, speed limits (per program and for
  the whole PC, upload and download), and a reset button.
- **Usage**: per-app data usage by day, kept on disk for 400 days.

How it works

| Piece | Windows API | Needs admin |
|---|---|---|
| Connection table | `GetExtendedTcpTable` / `GetExtendedUdpTable` | no |
| Per-app byte counts | ETW provider `Microsoft-Windows-Kernel-Network` | yes |
| Host names | ETW provider `Microsoft-Windows-DNS-Client` + reverse DNS | yes (ETW part) |
| Blocking | Windows Filtering Platform user-mode API (`FwpmFilterAdd0`) | yes |
| Upload speed limits | Policy-based QoS via the `NetQos` PowerShell module | yes |
| Download speed limits | ETW byte counts + temporary WFP inbound-transport filters | yes |
| Address / domain blocks | WFP `IP_REMOTE_ADDRESS` filters, hosts file, DNS-client events | yes |

Blocks are persistent WFP filters on the ALE connect and accept layers for
IPv4 and IPv6, so they stay in force after a reboot or if Reeper is closed.
They are identified by Reeper's own provider GUID, and "Remove all
Reeper rules" deletes exactly those.

On launch Reeper asks for administrator rights through UAC. If you decline,
it still opens in a view-only mode that lists connections but cannot count
bytes or block anything.

Upload limits are Windows QoS policies (`Get-NetQosPolicy` lists them, all
named `Reeper-…`) and are precise. Windows has no user-mode API to shape
inbound traffic, so download limits are a token bucket: every 100 ms the bytes
each limited program received (from ETW) are charged against its budget, and
while it is over budget its inbound packets are dropped by a temporary WFP
filter until it is back under. TCP senders back off and the average settles
near the limit; it is less smooth than the upload cap and tight caps make
real-time traffic stutter. Throttle filters live in a dynamic WFP session and
disappear when Reeper exits. Limits persist until removed in the app.

An address block adds persistent WFP filters on the remote address (single IP
or CIDR range) at the connect and accept layers. A domain block resolves the
name (and `www.`) immediately and blocks those addresses, writes
`0.0.0.0 name # Reeper` lines to the hosts file, and from then on blocks any
address the Windows DNS client resolves for the domain or a subdomain.
Unblocking removes the filters and the hosts lines. Browsers using DNS over
HTTPS bypass the hosts file and Windows DNS, so for them only the addresses
known at block time are covered.

Data lives in `%LOCALAPPDATA%\Reeper\` (`rules.json`, `usage.json`).

## Building

Rust (stable) is required. Then:

```powershell
.\build.ps1 -Release        # builds target\release\reeper.exe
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
reeper.exe                 launch the GUI (asks for administrator rights)
reeper.exe --no-elevate    launch without the UAC prompt (view only)
reeper.exe --tab apps      start on a tab: overview, apps, connections, destinations, rules, usage
reeper.exe --snapshot      print the current connection table and exit (debug builds only)
```

## Layout

```
src/main.rs            entry point, UAC relaunch, --snapshot
src/app.rs             egui user interface
src/state.rs           shared state between monitor threads and the UI
src/store.rs           rules.json / usage.json persistence
src/shaper.rs          upload limits via Windows QoS policies (PowerShell NetQos)
src/throttle.rs        download limiter: token bucket + temporary WFP inbound filters
src/domains.rs         domain blocking helpers: lookup, hosts file, DNS flush
src/firewall/mod.rs    Windows Filtering Platform wrapper
src/monitor/mod.rs     1 s poll loop: merges sockets, ETW bytes, DNS names
src/monitor/conns.rs   TCP/UDP table with owning PIDs
src/monitor/procs.rs   PID -> executable path cache
src/monitor/etw.rs     ETW session (kernel network + DNS client events)
src/monitor/dns.rs     reverse DNS worker threads
src/util.rs            formatting, wide strings, admin check
```
