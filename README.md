# Reeper Firewall and Traffic Management

A small, fast firewall and network-usage monitor written in Rust, for
Windows 10/11 and Linux (developed against Fedora). One executable, no
kernel driver, no separate service. The user interface is identical on both
systems; only the engine underneath differs.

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
  received/sent and which apps talked to it. Names come from the DNS answers
  programs actually received, with reverse DNS as a fallback. Every row has
  **IP** and **domain** block buttons.
- **Rules**: startup options, blocked programs, addresses, ranges and domains
  (type any of them into the box), a file picker to block any program, a
  **Lockdown** kill switch that blocks all new connections, speed limits (per
  program and for the whole PC, upload and download), and a reset button.
- **Usage**: per-app data usage for today, yesterday, this or last week, this or last
  month, the last 7 or 30 days, all time, or any custom date range; a per-day
  breakdown with a "View" button for each day, and a hover on the Days column
  showing one app's daily split. Kept on disk for 400 days.

Every table sorts by any column: click a header, click again to flip the
direction.

## Background service (Windows)

Reeper can run as a Windows service so the firewall is always on:

- **Install service** on the Rules tab registers `ReeperFirewall` (one
  administrator prompt). It runs as SYSTEM, starts automatically at boot
  right after the Base Filtering Engine, before anyone signs in and before
  the network is up, and Windows restarts it if it ever crashes. Program,
  address and domain blocks, speed limits and per-app usage accounting all
  happen in the service, so closing or quitting the window changes nothing.
- With the service installed the window is a plain client: it opens without
  an administrator prompt and talks to the service over a named pipe
  (`\\.\pipe\ReeperFirewall`, open to the signed-in user, administrators
  and SYSTEM). The status bar shows "Service: running".
- Program blocks are persistent Windows Filtering Platform filters, so they
  are enforced by Windows itself from the moment the filtering engine starts,
  even before the service is up.
- Installing copies the rules and usage history to `%ProgramData%\Reeper\`;
  **Remove service** stops it, unregisters it and copies the data back to the
  user's folder. The window relaunches itself after either change. The
  service writes a log to `%ProgramData%\Reeper\service.log`.
- Without the service, Reeper works as before: the window itself runs
  elevated and enforces everything while it is open.

## Startup and staying running

On the Rules tab:

- **Start Reeper when I sign in** registers Reeper to start with full rights
  and no prompt. On Windows that is a scheduled task (logon trigger, highest
  run level, restart on failure); with the background service installed it
  is instead a per-user startup entry that just opens the window, since the
  service already runs. On Linux it is a desktop autostart entry
  that runs `reeper --autostart`, a small launcher that starts the root
  instance through `pkexec` and restarts it if it dies, plus a polkit policy
  (`/usr/share/polkit-1/actions/com.reeper.firewall.policy`) that lets the
  active desktop user do that without a password.
- **Keep running when the window is closed** turns the close button into
  minimize. Use **Quit Reeper** to stop it.
- Only one Reeper runs at a time. Launching it again brings the existing
  window back.

## How it works

### Windows

| Piece | API | Needs admin |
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
disappear when Reeper exits.

An address block adds persistent WFP filters on the remote address (single IP
or CIDR range). A domain block resolves the name (and `www.`) immediately and
blocks those addresses, writes `0.0.0.0 name # Reeper` lines to the hosts
file, and from then on blocks any address the Windows DNS client resolves for
the domain or a subdomain. Browsers using DNS over HTTPS bypass the hosts file
and Windows DNS, so for them only the addresses known at block time are covered.

Data lives in `%LOCALAPPDATA%\Reeper\` (`rules.json`, `usage.json`), or in
`%ProgramData%\Reeper\` once the background service is installed. Set
`REEPER_DATA_DIR` to keep it somewhere else (useful for testing).

### Linux

Linux firewalls match packets, not programs, so Reeper uses the packet-queue
approach (the same idea as OpenSnitch): the kernel hands the first packet of
every new connection to Reeper, which looks up the owning socket and process
in `/proc` and answers accept or drop.

| Piece | Mechanism | Needs root |
|---|---|---|
| Connection table | `/proc/net/{tcp,tcp6,udp,udp6}` joined with `/proc/<pid>/fd` | no (partial) |
| Per-app byte counts | conntrack accounting (`/proc/net/nf_conntrack`, `nf_conntrack_acct=1`) | yes |
| Host names | DNS replies copied to a netfilter queue and parsed, + reverse DNS | yes |
| Program blocking | nftables `ct state new queue` + `NFQUEUE` verdicts by program | yes |
| Address blocks | nftables sets (`blocked4` / `blocked6`, CIDR aware) | yes |
| Domain blocks | the sets above, `/etc/hosts` entries, parsed DNS replies | yes |
| Upload speed limits | `tc` HTB classes per program, chosen by connection mark | yes |
| Download speed limits | ingress redirected to an IFB device (`reeper0`) with the same HTB tree | yes |

Reeper owns one nftables table, `inet reeper`, and never touches firewalld's
rules. The queue rules carry the `bypass` flag, so if Reeper is not running
every packet is simply accepted; program blocks therefore apply only while
Reeper runs, which is what the autostart option is for. Address blocks and
lockdown are plain nftables rules and stay until reboot or "Remove all".

When a program is limited, the queue puts a mark on its new connections and
nftables saves it on the conntrack entry; `tc` filters pick the HTB class by
that mark. Connections that already existed when a rule was added are killed
(blocks, via `ss -K`) or re-marked (limits, via `conntrack -U`, needs
`conntrack-tools`) within a second by the monitor loop.

Reeper starts itself as root through `pkexec` and passes the session's
display variables through, so the window opens on Wayland or X11. The root
instance keeps its data in `/var/lib/reeper/`; a plain user run (view only)
uses `~/.local/share/reeper/`.

Packages needed at run time on Fedora:

```bash
sudo dnf install nftables iproute iproute-tc polkit      # required
sudo dnf install conntrack-tools                         # optional, see above
```

## Building

### Windows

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

### Linux (Fedora)

```bash
sudo dnf install cargo rust gcc        # or rustup
./build.sh --release                   # -> target/release/reeper
./build.sh --install                   # also copies it to /usr/local/bin and adds a menu entry
```

The GUI loads libwayland / libX11 at run time, so there are no `-devel`
packages to install for the build. The binary runs on either session type.

## Command line

```
reeper                 launch the GUI (asks for administrator / root rights)
reeper --no-elevate    launch without the elevation prompt (view only)
reeper --minimized     start with the window minimized (used by autostart)
reeper --autostart     Linux only: launcher that keeps a root instance running
reeper --tab apps      start on a tab: overview, apps, connections, destinations, rules, usage
reeper --snapshot      print the current connection table and exit

Windows service:
reeper --install-service    register and start the background service (administrator)
reeper --uninstall-service  stop and remove it (administrator)
reeper --service            what Windows runs; not for use by hand
reeper --service-console    run the engine in the current console instead (testing)
```

Environment: `REEPER_DATA_DIR` moves the data folder; `REEPER_ALLOW_SECOND_INSTANCE=1`
lets a second window open beside a running one (for checking UI changes).

## Layout

```
src/main.rs              entry point, elevation, single instance, service/--autostart launchers
src/app.rs               egui user interface (shared by both platforms)
src/engine.rs            enforcement core: rules, blocks, limits (in the window or the service)
src/service.rs           Windows service: SCM entry point, install/uninstall/status
src/ipc.rs               Windows: named pipe between the window and the service
src/state.rs             shared state between monitor threads and the UI (serializable)
src/store.rs             rules.json / usage.json persistence
src/dates.rs             date-range presets for the Usage tab
src/autostart.rs         scheduled task (Windows) / autostart entry + polkit policy (Linux)
src/single.rs            one-instance lock and "raise the window" request
src/domains.rs           domain blocking helpers: lookup, hosts file, DNS flush
src/util.rs              formatting, date, privilege check, platform wording
src/firewall/mod.rs      Firewall API + shared types; windows.rs = WFP, linux.rs = nftables + queue
src/shaper/              upload limits: windows.rs = QoS policies, linux.rs = tc
src/throttle/            download limits: windows.rs = pulsed WFP block, linux.rs = tc on IFB
src/monitor/mod.rs       1 s poll loop: merges sockets, byte counts, DNS names
src/monitor/conns.rs     TCP/UDP table with owning PIDs (both platforms)
src/monitor/procs.rs     PID -> executable path cache (both platforms)
src/monitor/windows.rs   ETW session (kernel network + DNS client events)
src/monitor/linux.rs     conntrack accounting + enforcement on existing connections
src/monitor/dns.rs       reverse DNS worker threads
src/linux/procfs.rs      /proc socket table, inode -> PID, interface list
src/linux/conntrack.rs   nf_conntrack parser
src/linux/nft.rs         nftables ruleset generation
src/linux/queue.rs       NFQUEUE handlers (verdicts, marks, DNS parsing)
src/linux/tc.rs          HTB / IFB shaping
src/linux/enforce.rs     kill or re-mark existing connections
src/linux/dnsparse.rs    minimal DNS reply parser
```
