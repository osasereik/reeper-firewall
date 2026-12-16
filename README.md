# Reeper Firewall and Traffic Management

A small, fast firewall and network-usage monitor written in Rust, for
Windows 10/11 and Linux (developed against Fedora). One executable, no
kernel driver; an optional background service (the same executable) keeps
the rules enforced from boot. The user interface is identical on both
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
- **Inbound**: every listening port with the program behind it, whether it is
  reachable from the network or bound to this PC only, and a hint for well
  known ports (Remote Desktop, SMB, …). Below it, the inbound connection
  attempts the firewall refused (Reeper's rules and, on Windows, Windows
  Firewall's), with the source address and the port they aimed at.
- **Rules**: programs Ask mode is holding, blocked programs, addresses, ranges
  and domains (type any of them into the box), a file picker to block any
  program, a **Lockdown** kill switch that blocks all new connections, speed
  limits (per program and for the whole PC, upload and download), the list
  of allowed programs Ask mode remembers, and a reset button.
- **Automation**: network profiles, schedules and block-list subscriptions
  (see below).
- **Alerts**: a log of new programs, held programs, blocked programs that
  keep trying, refused inbound attempts, data caps and profile/schedule
  changes, each with Allow/Block buttons where that makes sense.
- **Usage**: data usage for today, yesterday, this or last week, this or last
  month, the last 7 or 30 days, all time, or any custom date range, either
  **by app** (with a per-day breakdown, a "View" button for each day, and a
  hover on the Days column showing one app's daily split) or **by
  destination** (host names, the 300 busiest per day). **Export CSV…** saves
  the current table. Kept on disk for 400 days.
- **Settings**: background service, startup, tray icon, Ask mode, alert
  preferences, data caps, who may change rules, and where the data lives.

Every table sorts by any column: click a header, click again to flip the
direction.

## Ask mode

With **Ask me before a program I have never used connects** on (Settings
tab), any program Reeper has not seen before is blocked the moment it first
reaches the network and a pop-up asks what to do: **Allow** or **Block**,
permanently or only until Reeper restarts. Programs that were already in use
when the option was switched on are allowed automatically; "Forget" on the
Rules tab makes Reeper ask about one again. Programs that are part of the
operating system are let through unless **Also ask about programs that are
part of the operating system** is on.

Reeper does not interpose itself on every connection (that would need a
driver, and a mistake there would take the network down); it reacts to the
first sighting from the monitor loop, within about a second, so a program's
very first packets may get through before the block lands.

## Alerts and the tray icon

The Alerts tab logs: a program connecting for the first time, a program held
by Ask mode, a blocked program that keeps trying (at most one alert per
program every ten minutes), someone connecting in from outside and being
refused (noisy discovery ports and broadcasts are left out), a data cap being
reached, and profile / schedule / block-list changes. Which kinds are raised
is chosen on the Settings tab; the log is kept in `alerts.json` (last 300).

On Windows a tray icon shows the live speeds in its tooltip, flags new alerts
as notifications when the window is hidden, and offers **Lockdown**, **Ask
mode** and **Quit** on its right-click menu. With the tray icon on, closing
the window hides it to the tray (while **Keep running** is on). On Linux
alerts go through `notify-send` when it is installed.

## Network profiles, schedules and block lists

- **Profiles** (Automation tab) are rule sets keyed on the network you are
  on: the Wi-Fi name, or the adapter name on a wired connection (`*` matches
  any). A profile can block a set of programs, turn lockdown on, replace the
  PC-wide speed limits and set its own **daily data cap** for a metered
  connection. Reeper checks the network every few seconds and switches
  profiles by itself; you can also pick one by hand. Only one profile is
  active at a time.
- **Schedules** block a set of programs, or turn lockdown on, during a time
  window on chosen days. End times earlier than the start run past
  midnight. Several schedules may be active at once.
- **Block lists** are subscriptions to public domain lists (ads, trackers,
  malware; presets include StevenBlack, HaGeZi, URLhaus and OISD). They are
  downloaded with `curl` once a day, cached under `lists/`, and their domains
  are written to the hosts file (`0.0.0.0 name` inside a `# Reeper lists`
  section) so every program using the system resolver gets no answer for
  them. The number of hosts-file entries is capped (default 60 000, large
  hosts files slow Windows name lookups down); the whole list is still used
  to count how many lookups matched. Programs doing their own DNS over HTTPS
  (some browsers) bypass this.

Blocks that come from a profile or schedule are tagged as such on the Rules
tab and disappear when it stops applying; blocks you add by hand always stay.

## Data caps

A daily and/or monthly cap (Settings tab) compares the bytes Reeper has
counted against the limit. When one is reached you get an alert, and
optionally Reeper turns lockdown on until the next day or month (or until you
turn it off). A profile's daily cap replaces the global one while it is
active.

## Background service (Windows)

Reeper can run as a Windows service so the firewall is always on:

- **Install service** on the Settings tab registers `ReeperFirewall` (one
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
  elevated and enforces everything while it is open (the enforcement loop
  runs on its own thread, so a hidden or minimized window changes nothing).

### Linux

The same **Install service** button writes `/etc/systemd/system/reeper.service`
(`reeper --service`, `After=local-fs.target`, `Before=network-pre.target`,
`Restart=always`), runs `systemctl enable --now reeper` through `pkexec`,
and copies the data to `/var/lib/reeper/`. The window then talks to it over
`/run/reeper.sock`. Program blocks on Linux depend on the queue handler, so
the service is what makes them hold from boot.

## Who may change rules

By default anyone signed in to the PC can change rules through the window
(the pipe / socket admits the signed-in user). **Only administrators may
change rules through the window** (Settings tab) restricts it to
administrators / root; the window then asks for elevation before it
connects. Rules are stored under `%ProgramData%` / `/var/lib`, which plain
users cannot write.

The executable is not code-signed, so SmartScreen warns on first run and
anyone with administrator rights could replace it. If you distribute builds,
sign them: on Windows `signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256
/f cert.pfx target\release\reeper.exe` with a code-signing certificate, or
at least publish SHA-256 hashes of each release.

## Startup and staying running

On the Settings tab:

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
  minimize, or hide-to-tray when the tray icon is on. Use **Quit Reeper** to
  stop it.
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

Data lives in `%LOCALAPPDATA%\Reeper\` (`rules.json`, `usage.json`,
`alerts.json`, downloaded block lists under `lists\`), or in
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
reeper --tab apps      start on a tab: overview, apps, connections, inbound, destinations,
                       rules, automation, alerts, usage, settings
reeper --snapshot      print the current connection table and exit

Background service:
reeper --install-service    register and start the background service (administrator / root)
reeper --uninstall-service  stop and remove it (administrator / root)
reeper --service            what the service manager runs; not for use by hand
reeper --service-console    run the engine in the current console instead (testing)
```

Environment: `REEPER_DATA_DIR` moves the data folder; `REEPER_ALLOW_SECOND_INSTANCE=1`
lets a second window open beside a running one (for checking UI changes).

## Layout

```
src/main.rs              entry point, elevation, single instance, service/--autostart launchers
src/app.rs               egui user interface (shared by both platforms)
src/app/panels.rs        Inbound, Automation, Alerts and Settings tabs, Ask pop-up, tray glue, CSV export
src/engine.rs            enforcement core: rules, blocks, limits, Ask mode, profiles/schedules/caps/lists
src/service.rs           background service: Windows SCM / systemd unit, install/uninstall/status
src/ipc.rs               named pipe (Windows) / Unix socket (Linux) between the window and the service
src/tray.rs              Windows tray icon, menu and balloon notifications
src/sched.rs             schedule time-window logic
src/lists.rs             block-list download (curl), parsing, cache and hosts-file section
src/network.rs           current Wi-Fi / adapter name (profiles)
src/state.rs             shared state between monitor threads and the UI (serializable)
src/store.rs             rules.json / usage.json / alerts.json persistence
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
