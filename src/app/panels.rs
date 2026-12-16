//! The newer tabs (Inbound, Automation, Alerts, Settings), the Ask-mode
//! pop-up, the profile / schedule editors, tray glue and CSV export.

use super::*;
use crate::engine::Decision;
use crate::state::{Alert, DropEvent};
use crate::store::{AlertPrefs, Blocklist, Profile, Schedule};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UsageView {
    Apps,
    Hosts,
}

/// Form state for a profile being created or changed.
pub struct ProfileEditor {
    original: Option<String>,
    p: Profile,
    networks: String,
    up_on: bool,
    up: LimitInput,
    down_on: bool,
    down: LimitInput,
    cap_on: bool,
    cap_gb: f64,
}

impl ProfileEditor {
    pub fn new(p: Option<&Profile>) -> Self {
        let p = p.cloned().unwrap_or_default();
        Self {
            original: if p.name.is_empty() {
                None
            } else {
                Some(p.name.clone())
            },
            networks: p.networks.join(", "),
            up_on: p.up_limit.is_some(),
            up: LimitInput::from_bytes(p.up_limit),
            down_on: p.down_limit.is_some(),
            down: LimitInput::from_bytes(p.down_limit),
            cap_on: p.daily_cap.is_some(),
            cap_gb: p.daily_cap.map_or(2.0, |c| c as f64 / GB),
            p,
        }
    }

    fn result(&self) -> Profile {
        let mut p = self.p.clone();
        p.name = p.name.trim().to_string();
        p.networks = self
            .networks
            .split([',', ';', '\n'])
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect();
        p.up_limit = if self.up_on { Some(self.up.to_bytes()).filter(|b| *b > 0) } else { None };
        p.down_limit = if self.down_on { Some(self.down.to_bytes()).filter(|b| *b > 0) } else { None };
        p.daily_cap = if self.cap_on { Some((self.cap_gb * GB) as u64).filter(|b| *b > 0) } else { None };
        p
    }
}

/// Form state for a schedule being created or changed.
pub struct ScheduleEditor {
    original: Option<String>,
    s: Schedule,
    start_h: u16,
    start_m: u16,
    end_h: u16,
    end_m: u16,
}

impl ScheduleEditor {
    pub fn new(s: Option<&Schedule>) -> Self {
        let s = s.cloned().unwrap_or_default();
        Self {
            original: if s.name.is_empty() {
                None
            } else {
                Some(s.name.clone())
            },
            start_h: s.start / 60,
            start_m: s.start % 60,
            end_h: s.end / 60,
            end_m: s.end % 60,
            s,
        }
    }

    fn result(&self) -> Schedule {
        let mut s = self.s.clone();
        s.name = s.name.trim().to_string();
        s.start = (self.start_h % 24) * 60 + self.start_m % 60;
        s.end = (self.end_h % 24) * 60 + self.end_m % 60;
        s
    }
}

/// The "add a block list" form.
#[derive(Default)]
pub struct ListInput {
    pub name: String,
    pub url: String,
}

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

fn port_hint(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        80 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        123 => "NTP",
        135 => "RPC",
        137 | 138 | 139 => "NetBIOS",
        143 => "IMAP",
        161 => "SNMP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB (file sharing)",
        548 => "AFP",
        554 => "RTSP",
        631 => "IPP (printing)",
        1433 => "SQL Server",
        1900 => "SSDP (UPnP)",
        3306 => "MySQL",
        3389 => "Remote Desktop",
        3702 => "WS-Discovery",
        5040 => "Windows CDP",
        5353 => "mDNS",
        5355 => "LLMNR",
        5357 => "WSD",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        8080 | 8000 | 8888 => "HTTP (alt)",
        8443 => "HTTPS (alt)",
        27017 => "MongoDB",
        _ => "",
    }
}

fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn kind_color(k: AlertKind) -> Color32 {
    match k {
        AlertKind::Pending => C_WARN,
        AlertKind::Blocked | AlertKind::Inbound => C_BAD,
        AlertKind::Cap => C_WARN,
        AlertKind::NewApp => C_DOWN,
        AlertKind::Info => C_DIM,
    }
}

fn fmt_epoch_ago(epoch: u64) -> String {
    if epoch == 0 {
        return "never".into();
    }
    let now = crate::util::epoch_secs();
    fmt_ago(now.saturating_sub(epoch))
}

impl App {
    // ------------------------------------------------------------- window

    /// Hide to the tray when there is one, otherwise minimize.
    pub(super) fn hide_window(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        {
            let want_tray = self.shared.lock().rules.tray;
            if want_tray {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.hidden = true;
                return;
            }
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
    }

    pub(super) fn show_window(&mut self, ctx: &egui::Context) {
        if self.hidden {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            self.hidden = false;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    /// Once a frame: keep the tray icon in step, act on its clicks, and
    /// announce new alerts outside the window.
    pub(super) fn tray_frame(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let (tray_on, lockdown, ask, down, up, fresh): (bool, bool, bool, f64, f64, Vec<Alert>) = {
            let s = self.shared.lock();
            (
                s.rules.tray,
                s.lockdown,
                s.rules.ask_mode,
                s.total_down_rate,
                s.total_up_rate,
                s.alerts
                    .iter()
                    .filter(|a| a.seq > self.alerts_announced)
                    .cloned()
                    .collect(),
            )
        };
        let announce = |a: &Alert| {
            matches!(
                a.kind,
                AlertKind::Pending
                    | AlertKind::Blocked
                    | AlertKind::Cap
                    | AlertKind::NewApp
                    | AlertKind::Inbound
            )
        };
        #[cfg(windows)]
        {
            use crate::tray::{self, TrayEvent};
            if tray_on && !tray::active() {
                tray::start(ctx.clone());
            } else if !tray_on && tray::active() {
                tray::stop();
                if self.hidden {
                    self.show_window(ctx);
                }
            }
            if tray::active() {
                if self.last_tray_update.elapsed() >= Duration::from_secs(1) {
                    self.last_tray_update = Instant::now();
                    let mut tip = format!("Reeper  ↓ {}  ↑ {}", fmt_rate(down), fmt_rate(up));
                    if lockdown {
                        tip.push_str("\nLOCKDOWN on");
                    }
                    if ask {
                        tip.push_str("\nAsk mode on");
                    }
                    tray::set_tooltip(&tip);
                    tray::set_menu(lockdown, ask);
                }
                for e in tray::take_events() {
                    match e {
                        TrayEvent::Show => self.show_window(ctx),
                        TrayEvent::ToggleLockdown => actions.push(Action::Lockdown(!lockdown)),
                        TrayEvent::ToggleAsk => actions.push(Action::SetAskMode(!ask)),
                        TrayEvent::OpenAlerts => {
                            self.show_window(ctx);
                            self.tab = Tab::Alerts;
                        }
                        TrayEvent::Quit => actions.push(Action::Quit),
                    }
                }
                if self.inputs_seeded {
                    for a in fresh.iter().filter(|a| announce(a)) {
                        if self.hidden || self.tab != Tab::Alerts {
                            let body = a.body.lines().next().unwrap_or("");
                            tray::balloon(&a.title, body);
                        }
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (ctx, &mut *actions, tray_on, lockdown, ask, down, up);
            if self.inputs_seeded {
                for a in fresh.iter().filter(|a| announce(a)) {
                    if self.tab != Tab::Alerts {
                        crate::util::desktop_notify(&a.title, a.body.lines().next().unwrap_or(""));
                    }
                }
            }
        }
        if let Some(m) = fresh.iter().map(|a| a.seq).max() {
            self.alerts_announced = self.alerts_announced.max(m);
        }
    }

    // -------------------------------------------------------------- export

    fn usage_range(&self, s: &State) -> (String, String) {
        let today = dates::today();
        let first = s.usage.first_day().and_then(dates::parse);
        let (from, to) = dates::resolve(
            self.usage_period,
            today,
            (self.usage_from, self.usage_to),
            first,
        );
        (from.to_string(), to.to_string())
    }

    /// Save the Usage tab's current table as CSV.
    pub(super) fn export_usage(&mut self) {
        let (from, to) = {
            let s = self.shared.lock();
            self.usage_range(&s)
        };
        let suffix = if self.usage_view == UsageView::Hosts { "destinations" } else { "apps" };
        let picked = rfd::FileDialog::new()
            .set_title("Save usage as CSV")
            .set_file_name(format!("reeper-usage-{suffix}-{from}-to-{to}.csv"))
            .add_filter("CSV", &["csv"])
            .save_file();
        let Some(path) = picked else {
            return;
        };
        let mut out = String::new();
        {
            let s = self.shared.lock();
            match self.usage_view {
                UsageView::Apps => {
                    out.push_str("app,path,received_bytes,sent_bytes,total_bytes,days,from,to\n");
                    let mut rows = s.usage.range_apps(&from, &to);
                    rows.sort_by_key(|r| std::cmp::Reverse(r.down + r.up));
                    for r in rows {
                        out.push_str(&format!(
                            "{},{},{},{},{},{},{from},{to}\n",
                            csv_cell(&r.name),
                            csv_cell(&r.path),
                            r.down,
                            r.up,
                            r.down + r.up,
                            r.days
                        ));
                    }
                }
                UsageView::Hosts => {
                    out.push_str("host,received_bytes,sent_bytes,total_bytes,days,from,to\n");
                    let mut rows = s.usage.range_hosts(&from, &to);
                    rows.sort_by_key(|r| std::cmp::Reverse(r.down + r.up));
                    for r in rows {
                        out.push_str(&format!(
                            "{},{},{},{},{},{from},{to}\n",
                            csv_cell(&r.host),
                            r.down,
                            r.up,
                            r.down + r.up,
                            r.days
                        ));
                    }
                }
            }
        }
        match std::fs::write(&path, out) {
            Ok(()) => self.notify(format!("Saved {}", path.display()), false),
            Err(e) => self.notify(format!("Could not save CSV: {e}"), true),
        }
    }

    /// Usage by destination for the period (the Usage tab's second view).
    pub(super) fn usage_hosts_table(&mut self, ui: &mut Ui, s: &State, from: &str, to: &str) {
        let mut rows = s.usage.range_hosts(from, to);
        let sort = self.usage_sort;
        // Columns: 0 Host, 1 Received, 2 Sent, 3 Total, 4 Share, 5 Days.
        rows.sort_by(|a, b| {
            let ord = match sort.col {
                0 => a.host.to_lowercase().cmp(&b.host.to_lowercase()),
                1 => a.down.cmp(&b.down),
                2 => a.up.cmp(&b.up),
                5 => a.days.cmp(&b.days),
                _ => (a.down + a.up).cmp(&(b.down + b.up)),
            };
            sort.apply(ord)
                .then_with(|| (b.down + b.up).cmp(&(a.down + a.up)))
                .then_with(|| a.host.cmp(&b.host))
        });
        let total = rows.iter().map(|u| u.down + u.up).sum::<u64>().max(1) as f32;
        let sort = &mut self.usage_sort;
        ui.label(
            RichText::new(format!(
                "{} destinations with traffic. Names come from the DNS answers programs received; the biggest 300 per day are kept, the rest count as \"(other)\".",
                rows.len()
            ))
            .color(C_DIM)
            .small(),
        );
        if rows.is_empty() {
            ui.label(
                RichText::new("No destination data for this period yet (recording started with this version).")
                    .color(C_DIM),
            );
            return;
        }
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(340.0))
            .column(Column::initial(100.0))
            .column(Column::initial(100.0))
            .column(Column::initial(100.0))
            .column(Column::initial(160.0))
            .column(Column::remainder())
            .header(22.0, |mut h| {
                sort_header(
                    &mut h,
                    &[
                        ("Destination", false),
                        ("Received", true),
                        ("Sent", true),
                        ("Total", true),
                        ("Share", true),
                        ("Days", true),
                    ],
                    0,
                    sort,
                );
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row| {
                    let u = &rows[row.index()];
                    row.col(|ui| {
                        ui.label(RichText::new(&u.host).strong());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(fmt_bytes(u.down)).color(C_DOWN).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(fmt_bytes(u.up)).color(C_UP).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(fmt_bytes(u.down + u.up)).monospace());
                    });
                    row.col(|ui| {
                        let frac = (u.down + u.up) as f32 / total;
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(140.0)
                                .text(format!("{:.0}%", frac * 100.0)),
                        );
                    });
                    row.col(|ui| {
                        ui.label(u.days.to_string());
                    });
                });
            });
    }

    // ----------------------------------------------------------- Ask mode

    fn decision_buttons(ui: &mut Ui, path: &str, actions: &mut Vec<Action>) {
        if ui
            .add(egui::Button::new("Allow").fill(C_OK.gamma_multiply(0.5)))
            .on_hover_text("Let it connect from now on")
            .clicked()
        {
            actions.push(Action::Decide(path.to_string(), Decision::Allow));
        }
        if ui
            .button("Allow once")
            .on_hover_text("Let it connect until Reeper restarts, then ask again")
            .clicked()
        {
            actions.push(Action::Decide(path.to_string(), Decision::AllowOnce));
        }
        if ui
            .add(egui::Button::new("Block").fill(C_BAD.gamma_multiply(0.5)))
            .on_hover_text("Keep it blocked (shows under Blocked programs)")
            .clicked()
        {
            actions.push(Action::Decide(path.to_string(), Decision::Block));
        }
        if ui
            .button("Block once")
            .on_hover_text("Keep it blocked until Reeper restarts, then ask again")
            .clicked()
        {
            actions.push(Action::Decide(path.to_string(), Decision::BlockOnce));
        }
    }

    /// Programs Ask mode is holding, at the top of the Rules tab.
    pub(super) fn held_section(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        if s.pending.is_empty() {
            return;
        }
        ui.label(
            RichText::new(format!("Waiting for your decision ({})", s.pending.len()))
                .strong()
                .color(C_WARN),
        );
        for p in &s.pending {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_width(ui.available_width());
                    Self::decision_buttons(ui, &p.path, actions);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&p.name).strong());
                        ui.label(
                            RichText::new(format!(
                                "first tried {} at {} · {} attempt(s)",
                                p.remote, p.since, p.attempts
                            ))
                            .color(C_DIM)
                            .small(),
                        );
                        ui.label(RichText::new(&p.path).color(C_DIM).small());
                    });
                });
            });
        }
        ui.add_space(12.0);
        ui.separator();
    }

    /// Pop-up shown on any tab while programs are waiting.
    pub(super) fn pending_window(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        if self.tab == Tab::Rules {
            return;
        }
        self.ask_dismissed
            .retain(|k| s.pending.iter().any(|p| p.path.eq_ignore_ascii_case(k)));
        let waiting: Vec<_> = s
            .pending
            .iter()
            .filter(|p| !self.ask_dismissed.contains(&p.path.to_lowercase()))
            .collect();
        if waiting.is_empty() {
            return;
        }
        let mut dismiss: Vec<String> = Vec::new();
        egui::Window::new("Program wants to connect")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-12.0, 12.0))
            .show(ui.ctx(), |ui| {
                ui.set_max_width(520.0);
                for p in waiting.iter().take(5) {
                    ui.label(RichText::new(&p.name).strong().size(15.0));
                    ui.label(RichText::new(&p.path).color(C_DIM).small());
                    ui.label(
                        RichText::new(format!("Wants to reach {} ({} attempt(s))", p.remote, p.attempts))
                            .small(),
                    );
                    ui.horizontal(|ui| {
                        Self::decision_buttons(ui, &p.path, actions);
                        if ui.small_button("Later").on_hover_text("Keep it held; decide on the Rules tab").clicked() {
                            dismiss.push(p.path.to_lowercase());
                        }
                    });
                    ui.separator();
                }
                if waiting.len() > 5 {
                    ui.label(
                        RichText::new(format!("…and {} more on the Rules tab", waiting.len() - 5))
                            .color(C_DIM),
                    );
                }
            });
        for d in dismiss {
            self.ask_dismissed.insert(d);
        }
    }

    /// Programs that are allowed (Ask mode remembers them), at the bottom of Rules.
    pub(super) fn known_section(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        let known = &s.rules.known;
        egui::CollapsingHeader::new(format!("Allowed programs ({})", known.len()))
            .id_salt("known_programs")
            .default_open(false)
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Programs you allowed, or that were already in use when Ask mode was switched on. \"Forget\" makes Ask mode ask again the next time one connects.")
                        .color(C_DIM)
                        .small(),
                );
                ui.horizontal(|ui| {
                    if ui.button("Allow a program…").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .set_title("Choose a program to allow")
                            .add_filter("Programs", &["exe"])
                            .pick_file()
                        {
                            let path = p.to_string_lossy().into_owned();
                            let name = crate::util::file_name_of(&path);
                            actions.push(Action::Trust(path, name));
                        }
                    }
                    ui.label("Search:");
                    ui.add(egui::TextEdit::singleline(&mut self.search).desired_width(200.0));
                });
                let q = self.search.to_lowercase();
                let mut list: Vec<_> = known
                    .iter()
                    .filter(|k| q.is_empty() || k.name.to_lowercase().contains(&q) || k.path.to_lowercase().contains(&q))
                    .collect();
                list.sort_by_key(|k| k.name.to_lowercase());
                egui::ScrollArea::vertical()
                    .id_salt("known_scroll")
                    .max_height(300.0)
                    .show(ui, |ui| {
                        for k in list {
                            ui.horizontal(|ui| {
                                if ui.small_button("Forget").clicked() {
                                    actions.push(Action::Forget(k.path.clone()));
                                }
                                if ui.small_button("Block").clicked() {
                                    actions.push(Action::Block(k.path.clone(), k.name.clone()));
                                }
                                ui.label(RichText::new(&k.name).strong());
                                ui.label(RichText::new(&k.path).color(C_DIM).small());
                                if !k.first_seen.is_empty() {
                                    ui.label(RichText::new(format!("since {}", k.first_seen)).color(C_DIM).small());
                                }
                            });
                        }
                    });
            });
    }

    // ------------------------------------------------------------ Inbound

    pub(super) fn inbound_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(220.0)
                    .hint_text("app, port or address"),
            );
            ui.checkbox(&mut self.inbound_show_udp, "show UDP sockets")
                .on_hover_text("UDP sockets are listed as listening even when they only send (DNS lookups, games, calls)");
        });
        ui.label(RichText::new(crate::util::text::INBOUND_NOTE).color(C_DIM).small());
        ui.add_space(4.0);

        let name_of: HashMap<&str, &AppInfo> =
            s.apps.values().map(|a| (a.key.as_str(), a)).collect();
        let q = self.search.to_lowercase();
        struct Row<'a> {
            app: Option<&'a AppInfo>,
            name: String,
            c: &'a crate::state::Conn,
            exposure: &'static str,
            exposed: bool,
            hint: &'static str,
        }
        let mut rows: Vec<Row> = s
            .conns
            .iter()
            .filter(|c| c.remote.is_none())
            .filter(|c| self.inbound_show_udp || c.proto == crate::state::Proto::Tcp)
            .map(|c| {
                let app = name_of.get(c.app_key.as_str()).copied();
                let name = app.map(|a| a.name.clone()).unwrap_or_else(|| "?".into());
                let ip = c.local.ip();
                let (exposure, exposed) = if ip.is_unspecified() {
                    ("reachable from network (any address)", true)
                } else if ip.is_loopback() {
                    ("this PC only", false)
                } else {
                    ("reachable from network", true)
                };
                Row {
                    app,
                    name,
                    c,
                    exposure,
                    exposed,
                    hint: port_hint(c.local.port()),
                }
            })
            .filter(|r| {
                q.is_empty()
                    || r.name.to_lowercase().contains(&q)
                    || r.c.local.to_string().contains(&q)
                    || r.hint.to_lowercase().contains(&q)
            })
            .collect();
        let sort = self.inbound_sort;
        // Columns: 0 App, 1 Proto, 2 Port, 3 Exposure, 4 Address, 5 PID, 6 Path.
        rows.sort_by(|a, b| {
            let ord = match sort.col {
                0 => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                1 => a.c.proto.label().cmp(b.c.proto.label()),
                2 => a.c.local.port().cmp(&b.c.local.port()),
                3 => a.exposed.cmp(&b.exposed),
                4 => a.c.local.ip().cmp(&b.c.local.ip()),
                5 => a.c.pid.cmp(&b.c.pid),
                _ => a.app.map(|x| x.path.to_lowercase()).cmp(&b.app.map(|x| x.path.to_lowercase())),
            };
            sort.apply(ord)
                .then_with(|| b.exposed.cmp(&a.exposed))
                .then_with(|| a.c.local.port().cmp(&b.c.local.port()))
        });
        let exposed = rows.iter().filter(|r| r.exposed).count();
        ui.label(
            RichText::new(format!(
                "{} listening socket(s), {exposed} reachable from the network",
                rows.len()
            ))
            .strong(),
        );
        let table_h = (ui.available_height() * 0.55).max(120.0);
        let sort = &mut self.inbound_sort;
        ui.push_id("inbound_table", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .max_scroll_height(table_h)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(90.0))
                .column(Column::initial(170.0))
                .column(Column::initial(50.0))
                .column(Column::initial(130.0))
                .column(Column::initial(230.0))
                .column(Column::initial(150.0))
                .column(Column::initial(60.0))
                .column(Column::remainder())
                .header(22.0, |mut h| {
                    h.col(|ui| {
                        ui.label(RichText::new("Block").strong());
                    });
                    sort_header(
                        &mut h,
                        &[
                            ("App", false),
                            ("Proto", false),
                            ("Port", true),
                            ("Exposure", true),
                            ("Bound to", false),
                            ("PID", true),
                            ("Path", false),
                        ],
                        0,
                        sort,
                    );
                })
                .body(|body| {
                    body.rows(22.0, rows.len(), |mut row| {
                        let r = &rows[row.index()];
                        row.col(|ui| {
                            if let Some(a) = r.app {
                                let blocked = s.blocked.contains(&a.key);
                                block_button_src(ui, a, blocked, s.rules.source_of(&a.path), actions);
                            }
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&r.name).strong());
                        });
                        row.col(|ui| {
                            ui.label(r.c.proto.label());
                        });
                        row.col(|ui| {
                            let port = r.c.local.port();
                            let text = if r.hint.is_empty() {
                                port.to_string()
                            } else {
                                format!("{port} {}", r.hint)
                            };
                            ui.label(RichText::new(text).monospace());
                        });
                        row.col(|ui| {
                            let color = if r.exposed { C_WARN } else { C_DIM };
                            ui.label(RichText::new(r.exposure).color(color).small());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(r.c.local.ip().to_string()).monospace());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(r.c.pid.to_string()).monospace());
                        });
                        row.col(|ui| {
                            let path = r.app.map(|a| a.path.as_str()).unwrap_or("");
                            ui.label(RichText::new(path).color(C_DIM).small());
                        });
                    });
                });
        });

        ui.add_space(8.0);
        ui.separator();
        let drops: Vec<&DropEvent> = s.drops.iter().rev().filter(|d| d.inbound).collect();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Blocked inbound attempts (last {}, {} dropped connections in all)",
                    drops.len(),
                    s.drops_total
                ))
                .strong(),
            );
            if ui.small_button("Clear").clicked() {
                actions.push(Action::ClearDrops);
            }
        });
        ui.label(
            RichText::new("Connections from outside that the firewall refused: Reeper's rules and, on Windows, Windows Firewall's. Broadcast and discovery chatter is left out.")
                .color(C_DIM)
                .small(),
        );
        if drops.is_empty() {
            ui.label(RichText::new("None recorded since Reeper started.").color(C_DIM));
            return;
        }
        ui.push_id("inbound_drops", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::initial(150.0))
                .column(Column::initial(220.0))
                .column(Column::initial(130.0))
                .column(Column::initial(60.0))
                .column(Column::initial(170.0))
                .column(Column::remainder())
                .header(22.0, |mut h| {
                    for t in ["When", "From", "To port", "Proto", "Listening app", "Blocked by"] {
                        h.col(|ui| {
                            ui.label(RichText::new(t).strong());
                        });
                    }
                })
                .body(|body| {
                    body.rows(20.0, drops.len(), |mut row| {
                        let d = drops[row.index()];
                        row.col(|ui| {
                            ui.label(RichText::new(&d.time).monospace().small());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&d.remote).monospace());
                        });
                        row.col(|ui| {
                            let hint = port_hint(d.local_port);
                            let text = if hint.is_empty() {
                                d.local_port.to_string()
                            } else {
                                format!("{} {hint}", d.local_port)
                            };
                            ui.label(RichText::new(text).monospace());
                        });
                        row.col(|ui| {
                            ui.label(&d.proto);
                        });
                        row.col(|ui| {
                            ui.label(if d.name.is_empty() { "—" } else { d.name.as_str() })
                                .on_hover_text(&d.path);
                        });
                        row.col(|ui| {
                            ui.label(if d.ours { "Reeper rule" } else { "system firewall" });
                        });
                    });
                });
        });
    }

    // --------------------------------------------------------- Automation

    pub(super) fn automation_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            self.profiles_section(ui, s, actions);
            ui.add_space(12.0);
            ui.separator();
            self.schedules_section(ui, s, actions);
            ui.add_space(12.0);
            ui.separator();
            self.lists_section(ui, s, actions);
        });
        self.profile_editor_window(ui, s, actions);
        self.sched_editor_window(ui, s, actions);
    }

    fn programs_summary(block: &[(String, String)]) -> String {
        if block.is_empty() {
            return "no program blocks".to_string();
        }
        let names: Vec<&str> = block.iter().take(4).map(|(_, n)| n.as_str()).collect();
        let more = if block.len() > 4 {
            format!(" +{}", block.len() - 4)
        } else {
            String::new()
        };
        format!("blocks {}{more}", names.join(", "))
    }

    fn profiles_section(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.label(RichText::new("Network profiles").strong().size(16.0));
        ui.label(RichText::new(crate::util::text::PROFILES_NOTE).color(C_DIM).small());
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let net = if s.network.is_empty() {
                "unknown".to_string()
            } else {
                s.network.clone()
            };
            ui.label("Current network:");
            ui.label(RichText::new(net).strong());
            ui.separator();
            ui.label("Active profile:");
            let active = if s.profile.is_empty() {
                "none".to_string()
            } else {
                s.profile.clone()
            };
            ui.label(RichText::new(active).strong().color(C_WARN));
            ui.separator();
            ui.label("Choose:");
            let current = s
                .rules
                .profile_override
                .clone()
                .unwrap_or_else(|| "By network (automatic)".into());
            egui::ComboBox::from_id_salt("profile_override")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    if ui.selectable_label(s.rules.profile_override.is_none(), "By network (automatic)").clicked() {
                        actions.push(Action::SelectProfile(None));
                    }
                    for p in &s.rules.profiles {
                        let sel = s.rules.profile_override.as_deref() == Some(p.name.as_str());
                        if ui.selectable_label(sel, &p.name).clicked() {
                            actions.push(Action::SelectProfile(Some(p.name.clone())));
                        }
                    }
                });
            if ui.button("New profile…").clicked() {
                self.profile_editor = Some(ProfileEditor::new(None));
            }
        });
        if s.rules.profiles.is_empty() {
            ui.label(RichText::new("No profiles yet. Example: a \"Public Wi-Fi\" profile with lockdown or a 1 GB daily cap, or a \"Work\" profile that blocks games.").color(C_DIM));
        }
        for p in &s.rules.profiles {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_width(ui.available_width());
                    if ui.button("Edit…").clicked() {
                        self.profile_editor = Some(ProfileEditor::new(Some(p)));
                    }
                    if ui.button("Delete").clicked() {
                        actions.push(Action::RemoveProfile(p.name.clone()));
                    }
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&p.name).strong());
                            if s.profile == p.name {
                                ui.label(RichText::new("active").color(C_WARN).small());
                            }
                        });
                        let nets = if p.networks.is_empty() {
                            "chosen by hand only".to_string()
                        } else {
                            format!("on: {}", p.networks.join(", "))
                        };
                        let mut parts = vec![nets, Self::programs_summary(&p.block)];
                        if p.lockdown {
                            parts.push("lockdown".into());
                        }
                        if let Some(u) = p.up_limit {
                            parts.push(format!("upload ≤ {}", fmt_limit(u)));
                        }
                        if let Some(d) = p.down_limit {
                            parts.push(format!("download ≤ {}", fmt_limit(d)));
                        }
                        if let Some(c) = p.daily_cap {
                            parts.push(format!("daily cap {}", fmt_bytes(c)));
                        }
                        ui.label(RichText::new(parts.join(" · ")).color(C_DIM).small());
                    });
                });
            });
        }
    }

    fn schedules_section(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Schedules").strong().size(16.0));
            if ui.button("New schedule…").clicked() {
                self.sched_editor = Some(ScheduleEditor::new(None));
            }
        });
        ui.label(RichText::new(crate::util::text::SCHEDULES_NOTE).color(C_DIM).small());
        ui.add_space(4.0);
        if s.rules.schedules.is_empty() {
            ui.label(RichText::new("No schedules yet. Example: block games Mon–Fri 09:00–17:00, or lockdown every night 23:00–06:00.").color(C_DIM));
        }
        for sc in &s.rules.schedules {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_width(ui.available_width());
                    let mut on = sc.enabled;
                    if ui.checkbox(&mut on, "").on_hover_text("Enabled").changed() {
                        let mut copy = sc.clone();
                        copy.enabled = on;
                        actions.push(Action::UpsertSchedule(copy));
                    }
                    if ui.button("Edit…").clicked() {
                        self.sched_editor = Some(ScheduleEditor::new(Some(sc)));
                    }
                    if ui.button("Delete").clicked() {
                        actions.push(Action::RemoveSchedule(sc.name.clone()));
                    }
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&sc.name).strong());
                            if s.schedules_active.contains(&sc.name) {
                                ui.label(RichText::new("active now").color(C_WARN).small());
                            }
                        });
                        let mut parts = vec![crate::sched::describe(sc), Self::programs_summary(&sc.block)];
                        if sc.lockdown {
                            parts.push("lockdown".into());
                        }
                        ui.label(RichText::new(parts.join(" · ")).color(C_DIM).small());
                    });
                });
            });
        }
    }

    fn lists_section(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Block lists").strong().size(16.0));
            if ui.button("Update all now").clicked() {
                actions.push(Action::FetchLists);
            }
        });
        ui.label(RichText::new(crate::util::text::LISTS_NOTE).color(C_DIM).small());
        if !s.fw_ok {
            ui.colored_label(C_WARN, format!("Lists are only applied when Reeper runs as {} (the hosts file needs it).", crate::util::text::ADMIN_LC));
        }
        ui.add_space(4.0);
        for b in &s.rules.blocklists {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_width(ui.available_width());
                    let mut on = b.enabled;
                    if ui.checkbox(&mut on, "").on_hover_text("Enabled").changed() {
                        let mut copy = b.clone();
                        copy.enabled = on;
                        actions.push(Action::UpsertBlocklist(copy));
                    }
                    let mut hosts = b.hosts;
                    if ui.checkbox(&mut hosts, "hosts file").on_hover_text("Write this list's domains to the hosts file (otherwise only count what matches)").changed() {
                        let mut copy = b.clone();
                        copy.hosts = hosts;
                        actions.push(Action::UpsertBlocklist(copy));
                    }
                    if ui.button("Remove").clicked() {
                        actions.push(Action::RemoveBlocklist(b.name.clone()));
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&b.name).strong());
                        ui.label(RichText::new(&b.url).color(C_DIM).small());
                        let status = if !b.error.is_empty() {
                            RichText::new(format!("download failed: {}", b.error)).color(C_BAD).small()
                        } else if b.fetched == 0 {
                            RichText::new("not downloaded yet").color(C_WARN).small()
                        } else {
                            RichText::new(format!("{} domains · updated {}", b.count, fmt_epoch_ago(b.fetched))).color(C_DIM).small()
                        };
                        ui.label(status);
                    });
                });
            });
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Add a list").strong());
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("list_preset")
                .selected_text("Presets…")
                .width(220.0)
                .show_ui(ui, |ui| {
                    for (name, url) in crate::lists::PRESETS {
                        if ui.selectable_label(false, name).clicked() {
                            self.list_input.name = name.to_string();
                            self.list_input.url = url.to_string();
                        }
                    }
                });
            ui.label("Name:");
            ui.add(egui::TextEdit::singleline(&mut self.list_input.name).desired_width(200.0));
            ui.label("URL:");
            ui.add(egui::TextEdit::singleline(&mut self.list_input.url).desired_width(360.0).hint_text("https://…  (hosts, plain or adblock format)"));
            if ui.button("Add").clicked() {
                let b = Blocklist {
                    name: self.list_input.name.trim().to_string(),
                    url: self.list_input.url.trim().to_string(),
                    enabled: true,
                    hosts: true,
                    fetched: 0,
                    count: 0,
                    error: String::new(),
                };
                actions.push(Action::UpsertBlocklist(b));
                self.list_input = ListInput::default();
            }
        });
        ui.horizontal(|ui| {
            ui.label("Most domains written to the hosts file:");
            ui.add(egui::DragValue::new(&mut self.hosts_cap_input).range(1000..=500_000).speed(1000));
            if self.hosts_cap_input != s.rules.hosts_cap && ui.button("Apply").clicked() {
                actions.push(Action::SetHostsCap(self.hosts_cap_input));
            }
            ui.label(RichText::new("Very large hosts files slow name lookups down on Windows; 60 000 is a safe default.").color(C_DIM).small());
        });
        let total: usize = s.lists.exact.len();
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "{total} domains loaded from enabled lists · {} lookups matched since Reeper started",
                s.list_hits_total
            ))
            .color(C_DIM),
        );
        if !s.list_hits.is_empty() {
            let mut hits: Vec<(&String, &u64)> = s.list_hits.iter().collect();
            hits.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            egui::CollapsingHeader::new("Most matched names")
                .id_salt("list_hits")
                .show(ui, |ui| {
                    for (name, n) in hits.iter().take(25) {
                        ui.label(RichText::new(format!("{n:>6}  {name}")).monospace().small());
                    }
                });
        }
    }

    fn programs_editor(
        ui: &mut Ui,
        id: &str,
        block: &mut Vec<(String, String)>,
        ticked: &[(String, String)],
    ) {
        ui.label(RichText::new("Programs blocked while active").strong());
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!ticked.is_empty(), egui::Button::new(format!("Add ticked apps ({})", ticked.len())))
                .on_hover_text("Programs ticked on the Apps tab")
                .on_disabled_hover_text("Tick programs on the Apps tab first")
                .clicked()
            {
                for (p, n) in ticked {
                    if !block.iter().any(|(bp, _)| bp.eq_ignore_ascii_case(p)) {
                        block.push((p.clone(), n.clone()));
                    }
                }
            }
            if ui.button("Pick a program…").clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Choose a program to block")
                    .add_filter("Programs", &["exe"])
                    .pick_file()
                {
                    let path = p.to_string_lossy().into_owned();
                    let name = crate::util::file_name_of(&path);
                    if !block.iter().any(|(bp, _)| bp.eq_ignore_ascii_case(&path)) {
                        block.push((path, name));
                    }
                }
            }
        });
        let mut remove: Option<usize> = None;
        egui::ScrollArea::vertical()
            .id_salt(id)
            .max_height(140.0)
            .show(ui, |ui| {
                for (i, (p, n)) in block.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.small_button("×").clicked() {
                            remove = Some(i);
                        }
                        ui.label(RichText::new(n).strong());
                        ui.label(RichText::new(p).color(C_DIM).small());
                    });
                }
                if block.is_empty() {
                    ui.label(RichText::new("none").color(C_DIM).small());
                }
            });
        if let Some(i) = remove {
            block.remove(i);
        }
    }

    fn profile_editor_window(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        let ticked = self.checked_targets(s);
        let Some(ed) = self.profile_editor.as_mut() else {
            return;
        };
        let mut close = false;
        let title = match &ed.original {
            Some(n) => format!("Profile: {n}"),
            None => "New profile".to_string(),
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ui.ctx(), |ui| {
                ui.set_min_width(560.0);
                egui::Grid::new("profile_grid").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                    ui.label("Name:");
                    ui.add(egui::TextEdit::singleline(&mut ed.p.name).desired_width(300.0));
                    ui.end_row();
                    ui.label("Networks:");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut ed.networks)
                                .desired_width(300.0)
                                .hint_text("Wi-Fi or adapter names, comma separated; * = any"),
                        );
                        if !s.network.is_empty() && ui.small_button("+ current").on_hover_text(&s.network).clicked() {
                            if !ed.networks.trim().is_empty() {
                                ed.networks.push_str(", ");
                            }
                            ed.networks.push_str(&s.network);
                        }
                    });
                    ui.end_row();
                    ui.label("Lockdown:");
                    ui.checkbox(&mut ed.p.lockdown, "block all new outbound connections while active");
                    ui.end_row();
                    ui.label("Upload limit:");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut ed.up_on, "");
                        ui.add_enabled_ui(ed.up_on, |ui| ed.up.show(ui, "prof_up"));
                        ui.label(RichText::new("PC-wide, replaces the normal limit").color(C_DIM).small());
                    });
                    ui.end_row();
                    ui.label("Download limit:");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut ed.down_on, "");
                        ui.add_enabled_ui(ed.down_on, |ui| ed.down.show(ui, "prof_down"));
                    });
                    ui.end_row();
                    ui.label("Daily data cap:");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut ed.cap_on, "");
                        ui.add_enabled(
                            ed.cap_on,
                            egui::DragValue::new(&mut ed.cap_gb).range(0.1..=10_000.0).speed(0.1).suffix(" GB").max_decimals(2),
                        );
                        ui.label(RichText::new("for metered connections (see Settings for what happens when reached)").color(C_DIM).small());
                    });
                    ui.end_row();
                });
                ui.add_space(6.0);
                Self::programs_editor(ui, "profile_programs", &mut ed.p.block, &ticked);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new("Save").fill(C_OK.gamma_multiply(0.4))).clicked() {
                        let p = ed.result();
                        if let Some(orig) = &ed.original {
                            if *orig != p.name {
                                actions.push(Action::RemoveProfile(orig.clone()));
                            }
                        }
                        actions.push(Action::UpsertProfile(p));
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.profile_editor = None;
        }
    }

    fn sched_editor_window(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        let ticked = self.checked_targets(s);
        let Some(ed) = self.sched_editor.as_mut() else {
            return;
        };
        let mut close = false;
        let title = match &ed.original {
            Some(n) => format!("Schedule: {n}"),
            None => "New schedule".to_string(),
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ui.ctx(), |ui| {
                ui.set_min_width(560.0);
                egui::Grid::new("sched_grid").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                    ui.label("Name:");
                    ui.add(egui::TextEdit::singleline(&mut ed.s.name).desired_width(300.0));
                    ui.end_row();
                    ui.label("Days:");
                    ui.horizontal(|ui| {
                        for (i, d) in ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].iter().enumerate() {
                            ui.checkbox(&mut ed.s.days[i], *d);
                        }
                    });
                    ui.end_row();
                    ui.label("From:");
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut ed.start_h).range(0..=23));
                        ui.label(":");
                        ui.add(egui::DragValue::new(&mut ed.start_m).range(0..=59));
                        ui.label("   to:");
                        ui.add(egui::DragValue::new(&mut ed.end_h).range(0..=23));
                        ui.label(":");
                        ui.add(egui::DragValue::new(&mut ed.end_m).range(0..=59));
                        let tmp = ed.result();
                        ui.label(RichText::new(crate::sched::describe(&tmp)).color(C_DIM).small());
                    });
                    ui.end_row();
                    ui.label("Lockdown:");
                    ui.checkbox(&mut ed.s.lockdown, "block all new outbound connections during the window");
                    ui.end_row();
                    ui.label("Enabled:");
                    ui.checkbox(&mut ed.s.enabled, "");
                    ui.end_row();
                });
                ui.add_space(6.0);
                Self::programs_editor(ui, "sched_programs", &mut ed.s.block, &ticked);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new("Save").fill(C_OK.gamma_multiply(0.4))).clicked() {
                        let sc = ed.result();
                        if let Some(orig) = &ed.original {
                            if *orig != sc.name {
                                actions.push(Action::RemoveSchedule(orig.clone()));
                            }
                        }
                        actions.push(Action::UpsertSchedule(sc));
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.sched_editor = None;
        }
    }

    // ------------------------------------------------------------- Alerts

    pub(super) fn alerts_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label("Show:");
            ui.selectable_value(&mut self.alerts_filter, None, "All");
            for k in [
                AlertKind::Pending,
                AlertKind::NewApp,
                AlertKind::Blocked,
                AlertKind::Inbound,
                AlertKind::Cap,
                AlertKind::Info,
            ] {
                ui.selectable_value(&mut self.alerts_filter, Some(k), k.label());
            }
            ui.separator();
            if ui.button("Clear log").clicked() {
                actions.push(Action::ClearAlerts);
            }
            ui.label(RichText::new("What to alert about is on the Settings tab.").color(C_DIM).small());
        });
        ui.add_space(4.0);
        let list: Vec<&Alert> = s
            .alerts
            .iter()
            .rev()
            .filter(|a| self.alerts_filter.map_or(true, |k| a.kind == k))
            .collect();
        if list.is_empty() {
            ui.label(RichText::new("No alerts.").color(C_DIM));
            return;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for a in list {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&a.time).monospace().small().color(C_DIM));
                        ui.label(RichText::new(a.kind.label()).small().color(kind_color(a.kind)));
                        ui.label(RichText::new(&a.title).strong());
                        if a.seq > self.alerts_seen {
                            ui.label(RichText::new("new").small().color(C_WARN));
                        }
                    });
                    if !a.body.is_empty() {
                        ui.label(RichText::new(&a.body).small());
                    }
                    if !a.path.is_empty() {
                        let pending = s.pending.iter().any(|p| p.path.eq_ignore_ascii_case(&a.path));
                        let blocked = s.blocked.contains(&crate::util::app_key(&a.path));
                        let name = crate::util::file_name_of(&a.path);
                        ui.horizontal(|ui| {
                            if pending {
                                Self::decision_buttons(ui, &a.path, actions);
                            } else if blocked {
                                if ui.small_button("Allow").clicked() {
                                    actions.push(Action::Unblock(a.path.clone()));
                                }
                                ui.label(RichText::new("blocked").small().color(C_BAD));
                            } else if a.kind != AlertKind::Inbound {
                                if ui.small_button("Block").clicked() {
                                    actions.push(Action::Block(a.path.clone(), name.clone()));
                                }
                                ui.label(RichText::new("allowed").small().color(C_OK));
                            }
                        });
                    }
                });
            }
        });
    }

    // ----------------------------------------------------------- Settings

    pub(super) fn settings_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        if !self.caps_seeded {
            self.cap_daily_on = s.rules.daily_cap.is_some();
            self.cap_monthly_on = s.rules.monthly_cap.is_some();
            if let Some(c) = s.rules.daily_cap {
                self.cap_daily = c as f64 / GB;
            }
            if let Some(c) = s.rules.monthly_cap {
                self.cap_monthly = c as f64 / GB;
            }
            self.cap_lockdown = s.rules.cap_lockdown;
            self.caps_seeded = true;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            // ---- service
            ui.label(RichText::new("Background service").strong().size(16.0));
            let status = self.service_status_cached();
            let installed = !matches!(status, crate::service::Status::NotInstalled);
            ui.horizontal(|ui| {
                let (txt, col) = match &status {
                    crate::service::Status::Running(_) => (format!("Service {}", status.label()), C_OK),
                    crate::service::Status::NotInstalled => ("Service not installed".to_string(), C_WARN),
                    other => (format!("Service {}", other.label()), C_WARN),
                };
                ui.label(RichText::new(txt).color(col));
                ui.separator();
                if installed {
                    if ui
                        .button("Remove service")
                        .on_hover_text(format!("Stop and unregister the background service (asks for {} rights)", crate::util::text::ADMIN_LC))
                        .clicked()
                    {
                        actions.push(Action::UninstallService);
                    }
                } else if ui
                    .button("Install service")
                    .on_hover_text(format!("Register Reeper as a system service that starts at boot (asks for {} rights once)", crate::util::text::ADMIN_LC))
                    .clicked()
                {
                    actions.push(Action::InstallService);
                }
            });
            ui.label(RichText::new(crate::util::text::SERVICE_NOTE).color(C_DIM).small());
            ui.add_space(10.0);
            ui.separator();

            // ---- startup & window
            ui.label(RichText::new("Startup and window").strong().size(16.0));
            {
                let mut a = s.rules.autostart;
                let label = if self.is_remote() {
                    "Open the Reeper window when I sign in"
                } else {
                    "Start Reeper when I sign in, with full rights and no prompt"
                };
                if ui.checkbox(&mut a, label).changed() {
                    actions.push(Action::SetAutostart(a));
                }
                let mut k = s.rules.keep_running;
                if ui.checkbox(&mut k, "Keep running when the window is closed").changed() {
                    actions.push(Action::SetKeepRunning(k));
                }
                #[cfg(windows)]
                {
                    let mut t = s.rules.tray;
                    if ui.checkbox(&mut t, "Show a tray icon (closing hides the window there)").changed() {
                        actions.push(Action::SetTray(t));
                    }
                    ui.label(RichText::new(crate::util::text::TRAY_NOTE).color(C_DIM).small());
                }
                ui.label(RichText::new(crate::util::text::AUTOSTART_NOTE).color(C_DIM).small());
                if ui.button("Quit Reeper").on_hover_text("Stop the window (the service, if installed, keeps running)").clicked() {
                    actions.push(Action::Quit);
                }
            }
            ui.add_space(10.0);
            ui.separator();

            // ---- ask mode
            ui.label(RichText::new("Ask mode").strong().size(16.0));
            {
                let mut on = s.rules.ask_mode;
                if ui.checkbox(&mut on, "Ask me before a program I have never used connects").changed() {
                    actions.push(Action::SetAskMode(on));
                }
                let mut sys = s.rules.ask_system;
                if ui.add_enabled(s.rules.ask_mode, egui::Checkbox::new(&mut sys, "Also ask about programs that are part of the operating system")).changed() {
                    actions.push(Action::SetAskSystem(sys));
                }
                ui.label(RichText::new(crate::util::text::ASK_NOTE).color(C_DIM).small());
                ui.label(RichText::new(format!("{} program(s) allowed so far (listed at the bottom of the Rules tab).", s.rules.known.len())).color(C_DIM).small());
            }
            ui.add_space(10.0);
            ui.separator();

            // ---- alerts
            ui.label(RichText::new("Alerts").strong().size(16.0));
            {
                let mut p: AlertPrefs = s.rules.alerts;
                let mut changed = false;
                changed |= ui.checkbox(&mut p.new_app, "A program connects for the first time").changed();
                changed |= ui.checkbox(&mut p.blocked, "A blocked program keeps trying to connect").changed();
                changed |= ui.checkbox(&mut p.inbound, "Someone tries to connect in from outside and is refused").changed();
                changed |= ui.checkbox(&mut p.cap, "A data cap is reached").changed();
                if changed {
                    actions.push(Action::SetAlerts(p));
                }
                ui.label(RichText::new(crate::util::text::ALERTS_NOTE).color(C_DIM).small());
            }
            ui.add_space(10.0);
            ui.separator();

            // ---- data caps
            ui.label(RichText::new("Data caps").strong().size(16.0));
            ui.label(RichText::new(crate::util::text::CAPS_NOTE).color(C_DIM).small());
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.cap_daily_on, "Daily:");
                ui.add_enabled(self.cap_daily_on, egui::DragValue::new(&mut self.cap_daily).range(0.1..=100_000.0).speed(0.1).suffix(" GB").max_decimals(2));
                ui.separator();
                ui.checkbox(&mut self.cap_monthly_on, "Monthly:");
                ui.add_enabled(self.cap_monthly_on, egui::DragValue::new(&mut self.cap_monthly).range(0.1..=100_000.0).speed(1.0).suffix(" GB").max_decimals(2));
                ui.separator();
                ui.checkbox(&mut self.cap_lockdown, "turn lockdown on when reached");
                if ui.button("Apply").clicked() {
                    let d = if self.cap_daily_on { Some((self.cap_daily * GB) as u64) } else { None };
                    let m = if self.cap_monthly_on { Some((self.cap_monthly * GB) as u64) } else { None };
                    actions.push(Action::SetCaps(d, m, self.cap_lockdown));
                }
            });
            let c = &s.caps;
            ui.horizontal(|ui| {
                match c.daily_cap {
                    Some(cap) => {
                        let frac = (c.daily_used as f32 / cap.max(1) as f32).min(1.0);
                        ui.label("Today:");
                        ui.add(egui::ProgressBar::new(frac).desired_width(220.0).text(format!("{} of {}", fmt_bytes(c.daily_used), fmt_bytes(cap))));
                    }
                    None => {
                        ui.label(RichText::new(format!("Today: {} (no daily cap)", fmt_bytes(c.daily_used))).color(C_DIM));
                    }
                }
                ui.separator();
                match c.monthly_cap {
                    Some(cap) => {
                        let frac = (c.monthly_used as f32 / cap.max(1) as f32).min(1.0);
                        ui.label("This month:");
                        ui.add(egui::ProgressBar::new(frac).desired_width(220.0).text(format!("{} of {}", fmt_bytes(c.monthly_used), fmt_bytes(cap))));
                    }
                    None => {
                        ui.label(RichText::new(format!("This month: {} (no monthly cap)", fmt_bytes(c.monthly_used))).color(C_DIM));
                    }
                }
                if let Some(h) = &c.hit {
                    ui.label(RichText::new(format!("{h} cap reached")).color(C_BAD).strong());
                }
            });
            ui.label(RichText::new("A profile can set its own daily cap for a metered network; it replaces the daily cap above while that profile is active.").color(C_DIM).small());
            ui.add_space(10.0);
            ui.separator();

            // ---- access
            ui.label(RichText::new("Who may change rules").strong().size(16.0));
            {
                let mut a = s.rules.admin_only;
                let label = format!("Only {}s may change rules through the window", crate::util::text::ADMIN_LC);
                if ui.checkbox(&mut a, label).changed() {
                    actions.push(Action::SetAdminOnly(a));
                }
                ui.label(RichText::new(crate::util::text::HARDEN_NOTE).color(C_DIM).small());
            }
            ui.add_space(10.0);
            ui.separator();

            // ---- data
            ui.label(RichText::new("Data").strong().size(16.0));
            ui.label(RichText::new(format!("Rules: {}", crate::store::rules_path().display())).color(C_DIM).small());
            ui.label(RichText::new(format!("Usage history: {}", crate::store::usage_path().display())).color(C_DIM).small());
            ui.label(RichText::new(format!("Alerts: {}", crate::store::alerts_path().display())).color(C_DIM).small());
            if self.is_remote() {
                ui.label(RichText::new("With the service installed these are the service's copies; the window shows what the service reports.").color(C_DIM).small());
            }
        });
    }
}
