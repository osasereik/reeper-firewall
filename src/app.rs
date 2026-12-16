//! egui user interface. The newer tabs (Inbound, Automation, Alerts,
//! Settings) and the pop-ups live in `panels.rs`.

mod panels;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, Ui};
use egui_extras::{Column, DatePickerButton, TableBuilder};
use jiff::civil::Date;
use parking_lot::Mutex;

use crate::dates::{self, Period};
use crate::engine::{Action, Engine, Notice};
use crate::state::{AlertKind, AppInfo, EtwStatus, Shared, State};
use crate::store::Rules;
use crate::util::{fmt_ago, fmt_bytes, fmt_limit, fmt_limits, fmt_rate};

pub use panels::{ListInput, ProfileEditor, ScheduleEditor, UsageView};

const C_DOWN: Color32 = Color32::from_rgb(86, 170, 255);
const C_UP: Color32 = Color32::from_rgb(255, 160, 70);
const C_OK: Color32 = Color32::from_rgb(90, 200, 120);
const C_BAD: Color32 = Color32::from_rgb(235, 90, 90);
const C_WARN: Color32 = Color32::from_rgb(240, 190, 60);
const C_DIM: Color32 = Color32::from_gray(150);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Apps,
    Connections,
    Inbound,
    Destinations,
    Rules,
    Automation,
    Alerts,
    Usage,
    Settings,
}

impl Tab {
    const ALL: [(Tab, &'static str); 10] = [
        (Tab::Overview, "Overview"),
        (Tab::Apps, "Apps"),
        (Tab::Connections, "Connections"),
        (Tab::Inbound, "Inbound"),
        (Tab::Destinations, "Destinations"),
        (Tab::Rules, "Rules"),
        (Tab::Automation, "Automation"),
        (Tab::Alerts, "Alerts"),
        (Tab::Usage, "Usage"),
        (Tab::Settings, "Settings"),
    ];

    fn from_name(name: &str) -> Tab {
        match name {
            "apps" => Tab::Apps,
            "connections" => Tab::Connections,
            "inbound" => Tab::Inbound,
            "destinations" => Tab::Destinations,
            "rules" => Tab::Rules,
            "automation" => Tab::Automation,
            "alerts" => Tab::Alerts,
            "usage" => Tab::Usage,
            "settings" => Tab::Settings,
            _ => Tab::Overview,
        }
    }
}

/// Which column a table is sorted by, and in which direction. Clicking a
/// header sorts by it; clicking again flips the direction.
#[derive(Clone, Copy, PartialEq, Eq)]
struct SortState {
    col: usize,
    desc: bool,
}

impl SortState {
    const fn new(col: usize, desc: bool) -> Self {
        Self { col, desc }
    }

    /// Numeric columns start descending (biggest first), text ascending.
    fn click(&mut self, col: usize, numeric: bool) {
        if self.col == col {
            self.desc = !self.desc;
        } else {
            self.col = col;
            self.desc = numeric;
        }
    }

    fn apply(&self, ord: std::cmp::Ordering) -> std::cmp::Ordering {
        if self.desc {
            ord.reverse()
        } else {
            ord
        }
    }
}

fn fcmp(a: f64, b: f64) -> std::cmp::Ordering {
    a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    KBs,
    MBs,
    Mbit,
}

impl Unit {
    fn label(self) -> &'static str {
        match self {
            Unit::KBs => "KB/s",
            Unit::MBs => "MB/s",
            Unit::Mbit => "Mbit/s",
        }
    }
    fn bytes(self) -> f64 {
        match self {
            Unit::KBs => 1024.0,
            Unit::MBs => 1024.0 * 1024.0,
            Unit::Mbit => 1_000_000.0 / 8.0,
        }
    }
}

/// A number + unit pair the user edits to express a speed.
#[derive(Clone)]
struct LimitInput {
    value: f64,
    unit: Unit,
}

impl LimitInput {
    fn from_bytes(b: Option<u64>) -> Self {
        match b {
            Some(b) if b >= 1024 * 1024 => Self {
                value: b as f64 / Unit::MBs.bytes(),
                unit: Unit::MBs,
            },
            Some(b) => Self {
                value: b as f64 / Unit::KBs.bytes(),
                unit: Unit::KBs,
            },
            None => Self {
                value: 500.0,
                unit: Unit::KBs,
            },
        }
    }
    fn to_bytes(&self) -> u64 {
        (self.value.max(0.0) * self.unit.bytes()).round() as u64
    }
    fn show(&mut self, ui: &mut Ui, id: &str) {
        ui.add(
            egui::DragValue::new(&mut self.value)
                .range(0.0..=1_000_000.0)
                .speed(1.0)
                .max_decimals(1),
        );
        egui::ComboBox::from_id_salt(id)
            .selected_text(self.unit.label())
            .width(80.0)
            .show_ui(ui, |ui| {
                for u in [Unit::KBs, Unit::MBs, Unit::Mbit] {
                    ui.selectable_value(&mut self.unit, u, u.label());
                }
            });
    }
}

/// The "set speed limit" pop-up.
struct LimitDialog {
    targets: Vec<(String, String)>,
    up_on: bool,
    up: LimitInput,
    down_on: bool,
    down: LimitInput,
}

impl LimitDialog {
    fn new(targets: Vec<(String, String)>, current: Option<(u64, u64)>) -> Self {
        let (up, down) = current.unwrap_or((0, 0));
        Self {
            targets,
            up_on: up > 0,
            up: LimitInput::from_bytes(if up > 0 { Some(up) } else { None }),
            down_on: down > 0,
            down: LimitInput::from_bytes(if down > 0 { Some(down) } else { None }),
        }
    }
}

/// Who does the enforcement work.
pub enum Backend {
    /// The engine runs inside this (elevated) process, ticked by its own
    /// thread; the flag stops that thread.
    Local(Arc<Mutex<Engine>>, Arc<AtomicBool>),
    /// The background service runs it; this window only talks to it.
    Remote,
}

pub struct App {
    shared: Shared,
    backend: Backend,
    /// Mirror of the engine's keep-running flag, read after the state lock is released.
    keep_running: bool,
    /// Highest service notice already shown.
    last_notice_seq: u64,
    /// Tells the service poller to fetch the (large) usage table.
    want_usage: Arc<AtomicBool>,
    /// Text inputs are filled from the rules once they are known.
    inputs_seeded: bool,
    /// Relaunch the window after a service install/remove, so it picks the right mode.
    restart: bool,
    service_status: Option<(crate::service::Status, Instant)>,
    tab: Tab,
    search: String,
    selected_app: Option<String>,
    /// App keys ticked in the Apps table for bulk actions.
    checked: HashSet<String>,
    limit_dialog: Option<LimitDialog>,
    global_limit_input: LimitInput,
    global_down_input: LimitInput,
    /// Text box on the Rules tab for an address or domain to block.
    block_input: String,
    status: Option<(String, Instant, bool)>,
    show_inactive: bool,
    apps_sort: SortState,
    conns_sort: SortState,
    dests_sort: SortState,
    usage_sort: SortState,
    /// Period shown on the Usage tab, and the custom from/to pair.
    usage_period: Period,
    usage_from: Date,
    usage_to: Date,
    confirm_lockdown: bool,
    confirm_remove_all: bool,
    /// Set by "Quit": the next close request really closes.
    quitting: bool,
    /// Minimize on the first frame (autostart launches).
    start_minimized: bool,
    last_raise_check: Instant,

    /// Highest alert sequence the user has looked at (Alerts tab open).
    alerts_seen: u64,
    /// Highest alert sequence announced with a balloon.
    alerts_announced: u64,
    /// The window is hidden in the tray.
    hidden: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    last_tray_update: Instant,
    usage_view: UsageView,
    inbound_sort: SortState,
    inbound_show_udp: bool,
    alerts_filter: Option<AlertKind>,
    profile_editor: Option<ProfileEditor>,
    sched_editor: Option<ScheduleEditor>,
    list_input: ListInput,
    /// Data-cap inputs (GB) and whether they were filled from the rules.
    cap_daily: f64,
    cap_monthly: f64,
    cap_daily_on: bool,
    cap_monthly_on: bool,
    cap_lockdown: bool,
    caps_seeded: bool,
    hosts_cap_input: usize,
    /// The pending-programs pop-up was dismissed for these paths.
    ask_dismissed: HashSet<String>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        shared: Shared,
        backend: Backend,
        want_usage: Arc<AtomicBool>,
        start_tab: Option<String>,
        start_minimized: bool,
    ) -> Self {
        cc.egui_ctx.set_theme(egui::Theme::Dark);
        cc.egui_ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 6.0);
            style.spacing.button_padding = egui::vec2(10.0, 4.0);
        });

        let mut app = Self {
            usage_period: Period::Today,
            usage_from: dates::today(),
            usage_to: dates::today(),
            shared,
            backend,
            keep_running: false,
            last_notice_seq: 0,
            want_usage,
            inputs_seeded: false,
            restart: false,
            service_status: None,
            checked: HashSet::new(),
            limit_dialog: None,
            global_limit_input: LimitInput::from_bytes(None),
            global_down_input: LimitInput::from_bytes(None),
            block_input: String::new(),
            tab: Tab::from_name(start_tab.as_deref().unwrap_or("")),
            search: String::new(),
            selected_app: None,
            status: None,
            show_inactive: false,
            apps_sort: SortState::new(4, true),
            conns_sort: SortState::new(0, false),
            dests_sort: SortState::new(3, true),
            usage_sort: SortState::new(3, true),
            confirm_lockdown: false,
            confirm_remove_all: false,
            quitting: false,
            start_minimized,
            last_raise_check: Instant::now(),
            alerts_seen: 0,
            alerts_announced: 0,
            hidden: false,
            last_tray_update: Instant::now(),
            usage_view: UsageView::Apps,
            inbound_sort: SortState::new(3, true),
            inbound_show_udp: false,
            alerts_filter: None,
            profile_editor: None,
            sched_editor: None,
            list_input: ListInput::default(),
            cap_daily: 5.0,
            cap_monthly: 100.0,
            cap_daily_on: false,
            cap_monthly_on: false,
            cap_lockdown: false,
            caps_seeded: false,
            hosts_cap_input: 60_000,
            ask_dismissed: HashSet::new(),
        };

        app.seed_inputs();
        app
    }

    /// Fill the limit text boxes from the rules once they are known
    /// (immediately in local mode, after the first snapshot with the service).
    fn seed_inputs(&mut self) {
        if self.inputs_seeded {
            return;
        }
        let (known, up, down, autostart) = {
            let s = self.shared.lock();
            let known = matches!(self.backend, Backend::Local(..)) || s.service_pid.is_some();
            (known, s.rules.global_up_limit, s.rules.global_down_limit, s.rules.autostart)
        };
        if !known {
            return;
        }
        self.global_limit_input = LimitInput::from_bytes(up);
        self.global_down_input = LimitInput::from_bytes(down);
        {
            let s = self.shared.lock();
            self.alerts_seen = s.alert_seq;
            self.alerts_announced = s.alert_seq;
            self.hosts_cap_input = s.rules.hosts_cap;
        }
        self.inputs_seeded = true;
        // Keep the startup registration pointing at this executable.
        if autostart {
            let remote = self.is_remote();
            std::thread::spawn(move || {
                let r = if remote {
                    crate::autostart::enable_user()
                } else if crate::util::is_admin() {
                    crate::autostart::enable()
                } else {
                    Ok(())
                };
                if let Err(e) = r {
                    log::warn!("autostart refresh failed: {e}");
                }
            });
        }
    }

    fn is_remote(&self) -> bool {
        matches!(self.backend, Backend::Remote)
    }

    fn open_limit_dialog(&mut self, rules: &Rules, targets: Vec<(String, String)>) {
        let current = targets.first().and_then(|(p, _)| rules.limit_for(p));
        self.limit_dialog = Some(LimitDialog::new(targets, current));
    }

    fn notify(&mut self, msg: impl Into<String>, is_err: bool) {
        self.status = Some((msg.into(), Instant::now(), is_err));
    }

    fn show(&mut self, notices: Vec<Notice>) {
        for n in notices {
            self.notify(n.msg, n.is_err);
        }
    }

    /// Carry out an action: window-only ones here, the rest in the engine
    /// (in this process or in the service).
    fn apply(&mut self, action: Action) {
        match action {
            Action::Quit => {
                self.quitting = true;
                return;
            }
            Action::ExportUsage => {
                self.export_usage();
                return;
            }
            Action::PickAndBlock => {
                let picked = rfd::FileDialog::new()
                    .set_title("Choose a program to block")
                    .add_filter("Programs", &["exe"])
                    .pick_file();
                if let Some(p) = picked {
                    let path = p.to_string_lossy().into_owned();
                    let name = crate::util::file_name_of(&path);
                    self.apply(Action::Block(path, name));
                }
                return;
            }
            Action::InstallService => {
                self.service_change(true);
                return;
            }
            Action::UninstallService => {
                self.service_change(false);
                return;
            }
            Action::SetAutostart(on) => {
                // Register with the OS first; the engine then records the setting.
                let r = if self.is_remote() {
                    if on {
                        crate::autostart::enable_user()
                    } else {
                        crate::autostart::disable_user()
                    }
                } else if on {
                    crate::autostart::enable()
                } else {
                    crate::autostart::disable()
                };
                match r {
                    Ok(()) => self.notify(
                        if on {
                            "Reeper will open at sign-in."
                        } else {
                            "Reeper will no longer open at sign-in."
                        },
                        false,
                    ),
                    Err(e) => {
                        self.notify(format!("Startup setting failed: {e}"), true);
                        return;
                    }
                }
            }
            _ => {}
        }
        let notices = match &mut self.backend {
            Backend::Local(engine, _) => engine.lock().apply(action),
            Backend::Remote => match crate::ipc::apply(action) {
                Ok(n) => n,
                Err(e) => vec![Notice {
                    msg: e,
                    is_err: true,
                }],
            },
        };
        self.show(notices);
    }

    fn service_status_cached(&mut self) -> crate::service::Status {
        let stale = self
            .service_status
            .as_ref()
            .map_or(true, |(_, at)| at.elapsed() > Duration::from_secs(5));
        if stale {
            self.service_status = Some((crate::service::status(), Instant::now()));
        }
        self.service_status.as_ref().unwrap().0.clone()
    }

    /// Install or remove the background service through an elevated helper
    /// process, then relaunch this window so it runs in the matching mode.
    fn service_change(&mut self, install: bool) {
        if install {
            if let Backend::Local(engine, stop) = &self.backend {
                // Free the traffic-capture session and the firewall so the
                // service can take them over.
                stop.store(true, Ordering::SeqCst);
                engine.lock().shutdown();
                crate::monitor::stop();
            }
        }
        let arg = if install {
            "--install-service"
        } else {
            "--uninstall-service"
        };
        let _ = std::fs::remove_file(crate::store::data_file("service-error.txt"));
        match crate::util::run_elevated_wait(&[arg]) {
            Ok(0) => {
                self.service_status = None;
                self.restart = true;
            }
            Ok(code) => {
                let detail = std::fs::read_to_string(crate::store::data_file("service-error.txt"))
                    .unwrap_or_default();
                self.notify(
                    format!(
                        "Service change failed (code {code}). {}",
                        detail.trim()
                    ),
                    true,
                );
            }
            Err(e) => self.notify(format!("Service change cancelled: {e}"), true),
        }
    }

    /// Start a fresh window and close this one (after a service change).
    fn relaunch(&mut self) {
        crate::single::release();
        if let Ok(exe) = std::env::current_exe() {
            let _ = crate::util::hidden_command(&exe.to_string_lossy())
                .args(["--tab", "rules"])
                .spawn();
        }
        self.quitting = true;
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        ui.ctx().request_repaint_after(Duration::from_millis(1000));
        let mut actions: Vec<Action> = Vec::new();
        self.want_usage
            .store(self.tab == Tab::Usage, Ordering::Relaxed);
        self.seed_inputs();
        // Messages the engine produced on its own (limit results and the like).
        let fresh: Vec<Notice> = {
            let s = self.shared.lock();
            self.keep_running = s.rules.keep_running;
            let v: Vec<Notice> = s
                .notices
                .iter()
                .filter(|n| n.seq > self.last_notice_seq)
                .map(|n| Notice {
                    msg: n.msg.clone(),
                    is_err: n.is_err,
                })
                .collect();
            self.last_notice_seq = self.last_notice_seq.max(s.notice_seq);
            v
        };
        self.show(fresh);
        self.tray_frame(ui.ctx(), &mut actions);

        let shared = self.shared.clone();
        {
            let s = shared.lock();

            egui::Panel::top("top").show(ui, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Reeper").size(20.0).strong())
                        .on_hover_text("Reeper Firewall and Traffic Management");
                    ui.separator();
                    let unread = s.alerts.iter().filter(|a| a.seq > self.alerts_seen).count();
                    let pending = s.pending.len();
                    for (tab, label) in Tab::ALL {
                        let text = match tab {
                            Tab::Alerts if unread > 0 => format!("Alerts ({unread})"),
                            Tab::Rules if pending > 0 => format!("Rules ({pending} waiting)"),
                            _ => label.to_string(),
                        };
                        let text = if (tab == Tab::Alerts && unread > 0)
                            || (tab == Tab::Rules && pending > 0)
                        {
                            RichText::new(text).color(C_WARN)
                        } else {
                            RichText::new(text)
                        };
                        if ui.selectable_label(self.tab == tab, text).clicked() {
                            self.tab = tab;
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("↑ {}", fmt_rate(s.total_up_rate)))
                                .color(C_UP)
                                .monospace(),
                        );
                        ui.label(
                            RichText::new(format!("↓ {}", fmt_rate(s.total_down_rate)))
                                .color(C_DOWN)
                                .monospace(),
                        );
                        if s.lockdown {
                            ui.label(RichText::new("LOCKDOWN").color(C_BAD).strong())
                                .on_hover_text(format!("Lockdown is on ({})", s.lockdown_source));
                        }
                        if let Some(h) = &s.caps.hit {
                            ui.label(RichText::new(format!("{h} cap reached")).color(C_WARN).strong());
                        }
                        if !s.profile.is_empty() {
                            ui.label(RichText::new(format!("profile: {}", s.profile)).color(C_DIM))
                                .on_hover_text(format!("Network: {}", s.network));
                        }
                    });
                });
                ui.add_space(4.0);
            });

            egui::Panel::bottom("bottom").show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (txt, col, hover) = self.mode_label(&s);
                    ui.label(RichText::new(txt).color(col)).on_hover_text(hover);
                    ui.separator();
                    match s.etw_status {
                        EtwStatus::Starting => {
                            ui.label(RichText::new("Traffic capture: starting…").color(C_WARN));
                        }
                        EtwStatus::Running => {
                            ui.label(
                                RichText::new(format!(
                                    "Traffic capture: on ({} events)",
                                    s.events_seen
                                ))
                                .color(C_OK),
                            );
                        }
                        EtwStatus::Failed => {
                            ui.label(RichText::new("Traffic capture: failed").color(C_BAD))
                                .on_hover_text(&s.etw_error);
                        }
                    }
                    ui.separator();
                    if s.fw_ok {
                        ui.label(
                            RichText::new(format!("Firewall: ready, {} blocked", s.blocked.len()))
                                .color(C_OK),
                        );
                    } else {
                        ui.label(RichText::new("Firewall: unavailable").color(C_BAD))
                            .on_hover_text(&s.fw_error);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some((msg, at, is_err)) = &self.status {
                            if at.elapsed() < Duration::from_secs(8) {
                                ui.label(RichText::new(msg).color(if *is_err {
                                    C_BAD
                                } else {
                                    C_OK
                                }));
                            }
                        }
                        if s.shaper_pending > 0 {
                            ui.spinner();
                            ui.label(RichText::new("applying speed limit…").color(C_WARN));
                        }
                        if let Some(e) = &s.throttle_error {
                            ui.label(RichText::new("download limiter error").color(C_BAD))
                                .on_hover_text(e);
                        }
                    });
                });
            });

            egui::CentralPanel::default().show(ui, |ui| {
                match self.tab {
                    Tab::Overview => self.overview(ui, &s, &mut actions),
                    Tab::Apps => self.apps_tab(ui, &s, &mut actions),
                    Tab::Connections => self.connections_tab(ui, &s),
                    Tab::Inbound => self.inbound_tab(ui, &s, &mut actions),
                    Tab::Destinations => self.destinations_tab(ui, &s, &mut actions),
                    Tab::Rules => self.rules_tab(ui, &s, &mut actions),
                    Tab::Automation => self.automation_tab(ui, &s, &mut actions),
                    Tab::Alerts => self.alerts_tab(ui, &s, &mut actions),
                    Tab::Usage => self.usage_tab(ui, &s, &mut actions),
                    Tab::Settings => self.settings_tab(ui, &s, &mut actions),
                }
                self.pending_window(ui, &s, &mut actions);
            });
            if self.tab == Tab::Alerts {
                self.alerts_seen = self.alerts_seen.max(s.alert_seq);
            }
        }

        for a in actions {
            self.apply(a);
        }
        if std::mem::take(&mut self.restart) {
            self.relaunch();
        }

        // Window management: raise on a second launch, hide to the tray or
        // minimize instead of closing while "keep running" is on, close for
        // real after Quit.
        let ctx = ui.ctx();
        if std::mem::take(&mut self.start_minimized) {
            self.hide_window(ctx);
        }
        if crate::single::take_raise_request(&mut self.last_raise_check) {
            self.show_window(ctx);
        }
        if self.quitting {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if self.keep_running && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_window(ctx);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        #[cfg(windows)]
        crate::tray::stop();
        if let Backend::Local(engine, stop) = &mut self.backend {
            stop.store(true, Ordering::SeqCst);
            engine.lock().shutdown();
            crate::monitor::stop();
        }
    }
}

impl App {
    /// Status-bar text for how this window is doing its work.
    fn mode_label(&self, s: &State) -> (String, Color32, String) {
        match &self.backend {
            Backend::Local(..) if s.is_admin => (
                crate::util::text::ADMIN.to_string(),
                C_OK,
                "Rules and limits are enforced by this window; install the background service to keep them enforced when it is closed.".to_string(),
            ),
            Backend::Local(..) => (
                crate::util::text::NOT_ELEVATED.to_string(),
                C_BAD,
                String::new(),
            ),
            Backend::Remote => match (&s.service_error, s.service_pid) {
                (Some(e), _) => ("Service: not reachable".to_string(), C_BAD, e.clone()),
                (None, Some(pid)) => (
                    format!("Service: running (pid {pid})"),
                    C_OK,
                    "The Reeper background service enforces rules from boot, whether or not this window is open.".to_string(),
                ),
                (None, None) => ("Service: connecting…".to_string(), C_WARN, String::new()),
            },
        }
    }
}

fn stat_tile(ui: &mut Ui, title: &str, value: String, color: Color32, sub: Option<String>) {
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(170.0);
            ui.label(RichText::new(title).color(C_DIM).small());
            ui.label(RichText::new(value).size(22.0).color(color).strong());
            if let Some(sub) = sub {
                ui.label(RichText::new(sub).color(C_DIM).small().monospace());
            }
        });
}

fn block_button(ui: &mut Ui, app: &AppInfo, blocked: bool, actions: &mut Vec<Action>) {
    block_button_src(ui, app, blocked, None, actions)
}

/// Allowed / Blocked / Held toggle. `source` is the rule's origin when blocked.
fn block_button_src(
    ui: &mut Ui,
    app: &AppInfo,
    blocked: bool,
    source: Option<&str>,
    actions: &mut Vec<Action>,
) {
    if app.path.is_empty() || app.key == "system" {
        ui.add_enabled(false, egui::Button::new("n/a"))
            .on_disabled_hover_text("Kernel / unknown process cannot be blocked by path");
        return;
    }
    if blocked && source == Some("ask") {
        ui.add(
            egui::Button::new(RichText::new("Held").color(Color32::BLACK))
                .fill(C_WARN.gamma_multiply(0.8)),
        )
        .on_hover_text("Ask mode is holding this program until you decide (see the pop-up or the Rules tab)");
        return;
    }
    if blocked {
        let hover = match source {
            Some(s) if s.starts_with("profile:") => {
                format!("Blocked by profile '{}'. Click to allow (the profile will block it again).", &s[8..])
            }
            Some(s) if s.starts_with("schedule:") => {
                format!("Blocked by schedule '{}'. Click to allow (the schedule will block it again).", &s[9..])
            }
            Some("session") => "Blocked until Reeper restarts. Click to allow again".to_string(),
            _ => "Click to allow again".to_string(),
        };
        if ui
            .add(
                egui::Button::new(RichText::new("Blocked").color(Color32::WHITE))
                    .fill(C_BAD.gamma_multiply(0.7)),
            )
            .on_hover_text(hover)
            .clicked()
        {
            actions.push(Action::Unblock(app.path.clone()));
        }
    } else if ui
        .add(egui::Button::new("Allowed"))
        .on_hover_text("Click to block this program")
        .clicked()
    {
        actions.push(Action::Block(app.path.clone(), app.name.clone()));
    }
}

fn sparkline(ui: &mut Ui, s: &State) {
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), 110.0),
        egui::Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 4.0, Color32::from_gray(28));
    let n = s.history.len();
    if n < 2 {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "collecting…",
            egui::FontId::proportional(14.0),
            C_DIM,
        );
        return;
    }
    let peak = s
        .history
        .iter()
        .map(|(d, u)| d.max(*u))
        .fold(0.0f32, f32::max);
    let max = peak.max(1.0);
    let w = rect.width();
    let h = rect.height() - 8.0;
    let step = w / 119.0;
    let x0 = rect.right() - step * (n as f32 - 1.0);
    for (which, color) in [(0usize, C_DOWN), (1usize, C_UP)] {
        let pts: Vec<egui::Pos2> = s
            .history
            .iter()
            .enumerate()
            .map(|(i, (d, u))| {
                let v = if which == 0 { *d } else { *u };
                egui::pos2(x0 + i as f32 * step, rect.bottom() - 4.0 - (v / max) * h)
            })
            .collect();
        painter.add(egui::Shape::line(pts, egui::Stroke::new(1.5, color)));
    }
    painter.text(
        rect.left_top() + egui::vec2(6.0, 4.0),
        egui::Align2::LEFT_TOP,
        format!("peak {}  ·  last 2 min", fmt_rate(peak as f64)),
        egui::FontId::proportional(11.0),
        C_DIM,
    );
}

fn host_label(s: &State, ip: &IpAddr) -> String {
    match s.host_for(ip) {
        Some(h) => h.to_string(),
        None => ip.to_string(),
    }
}

/// Clickable column headers. `titles` are (label, numeric) pairs; `offset` is
/// the index of the first of them in the table (for leading unsortable columns).
fn sort_header(
    h: &mut egui_extras::TableRow<'_, '_>,
    titles: &[(&str, bool)],
    offset: usize,
    sort: &mut SortState,
) {
    for (i, (t, numeric)) in titles.iter().enumerate() {
        let col = offset + i;
        h.col(|ui| {
            let active = sort.col == col;
            let mut clicked = false;
            let r = ui
                .add(
                    egui::Label::new(RichText::new(*t).strong())
                        .sense(egui::Sense::click())
                        .selectable(false),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text("Click to sort by this column");
            clicked |= r.clicked();
            if active {
                // The arrow glyphs exist in the monospace face only.
                let arrow = if sort.desc { "↓" } else { "↑" };
                let r = ui
                    .add(
                        egui::Label::new(RichText::new(arrow).monospace().strong())
                            .sense(egui::Sense::click())
                            .selectable(false),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                clicked |= r.clicked();
            }
            if clicked {
                sort.click(col, *numeric);
            }
        });
    }
}

impl App {
    fn sorted_apps<'a>(&self, s: &'a State) -> Vec<&'a AppInfo> {
        let q = self.search.to_lowercase();
        let mut v: Vec<&AppInfo> = s
            .apps
            .values()
            .filter(|a| self.show_inactive || a.active() || a.today_down + a.today_up > 0)
            .filter(|a| q.is_empty() || a.name.to_lowercase().contains(&q) || a.key.contains(&q))
            .collect();
        let sort = self.apps_sort;
        let rules = &s.rules;
        let limit_of = |a: &AppInfo| rules.limit_for(&a.path).map(|(u, d)| u + d).unwrap_or(0);
        // Columns: 0 tick, 1 App, 2 Status, 3 Speed limit, 4 Down/s, 5 Up/s,
        // 6 Recv today, 7 Sent today, 8 Session, 9 Conns, 10 Path.
        v.sort_by(|a, b| {
            let ord = match sort.col {
                1 => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                2 => s.blocked.contains(&a.key).cmp(&s.blocked.contains(&b.key)),
                3 => limit_of(a).cmp(&limit_of(b)),
                4 => fcmp(a.down_rate, b.down_rate),
                5 => fcmp(a.up_rate, b.up_rate),
                6 => a.today_down.cmp(&b.today_down),
                7 => a.today_up.cmp(&b.today_up),
                8 => (a.session_down + a.session_up).cmp(&(b.session_down + b.session_up)),
                9 => a.conns.cmp(&b.conns),
                _ => a.path.to_lowercase().cmp(&b.path.to_lowercase()),
            };
            sort.apply(ord)
                .then_with(|| fcmp(b.down_rate + b.up_rate, a.down_rate + a.up_rate))
                .then_with(|| (b.today_down + b.today_up).cmp(&(a.today_down + a.today_up)))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        v
    }

    fn overview(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.horizontal_wrapped(|ui| {
            stat_tile(
                ui,
                "Download now",
                fmt_rate(s.total_down_rate),
                C_DOWN,
                None,
            );
            stat_tile(ui, "Upload now", fmt_rate(s.total_up_rate), C_UP, None);
            stat_tile(
                ui,
                "Today",
                fmt_bytes(s.today_down + s.today_up),
                Color32::WHITE,
                Some(format!(
                    "↓ {}   ↑ {}",
                    fmt_bytes(s.today_down),
                    fmt_bytes(s.today_up)
                )),
            );
            let active = s.apps.values().filter(|a| a.active()).count();
            stat_tile(
                ui,
                "This session",
                fmt_bytes(s.session_down + s.session_up),
                Color32::WHITE,
                Some(format!(
                    "↓ {}   ↑ {}   ·   {active} active apps",
                    fmt_bytes(s.session_down),
                    fmt_bytes(s.session_up)
                )),
            );
        });
        ui.add_space(6.0);
        sparkline(ui, s);
        ui.add_space(8.0);

        if s.etw_status == EtwStatus::Failed {
            ui.colored_label(
                C_BAD,
                format!("Per-app traffic capture is off: {}", s.etw_error),
            );
            ui.label(format!(
                "Connections are still listed. Run Reeper as {} for data usage and blocking.",
                crate::util::text::ADMIN_LC
            ));
            ui.add_space(6.0);
        }

        ui.columns(2, |cols| {
            cols[0].label(RichText::new("Top apps right now").strong());
            let mut apps: Vec<&AppInfo> = s
                .apps
                .values()
                .filter(|a| a.down_rate + a.up_rate > 0.0)
                .collect();
            apps.sort_by(|a, b| {
                (b.down_rate + b.up_rate)
                    .partial_cmp(&(a.down_rate + a.up_rate))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            if apps.is_empty() {
                cols[0].label(RichText::new("No traffic in the last second.").color(C_DIM));
            }
            for a in apps.iter().take(10) {
                let blocked = s.blocked.contains(&a.key);
                cols[0].horizontal(|ui| {
                    block_button(ui, a, blocked, actions);
                    ui.label(RichText::new(&a.name).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("↑ {}", fmt_rate(a.up_rate)))
                                .color(C_UP)
                                .monospace(),
                        );
                        ui.label(
                            RichText::new(format!("↓ {}", fmt_rate(a.down_rate)))
                                .color(C_DOWN)
                                .monospace(),
                        );
                    });
                });
            }

            cols[1].label(RichText::new("Top destinations (session)").strong());
            let mut rem: Vec<_> = s.remotes.values().collect();
            rem.sort_by_key(|r| std::cmp::Reverse(r.down + r.up));
            if rem.is_empty() {
                cols[1].label(RichText::new("No destinations recorded yet.").color(C_DIM));
            }
            for r in rem.iter().take(10) {
                cols[1].horizontal(|ui| {
                    let apps_list = r.apps.iter().cloned().collect::<Vec<_>>().join(", ");
                    ui.label(host_label(s, &r.ip))
                        .on_hover_text(format!("{}\nused by: {apps_list}", r.ip));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("↑ {}", fmt_bytes(r.up)))
                                .color(C_UP)
                                .monospace(),
                        );
                        ui.label(
                            RichText::new(format!("↓ {}", fmt_bytes(r.down)))
                                .color(C_DOWN)
                                .monospace(),
                        );
                    });
                });
            }
        });
    }

    /// Programs currently ticked in the Apps table that can be acted on.
    fn checked_targets(&self, s: &State) -> Vec<(String, String)> {
        self.checked
            .iter()
            .filter_map(|k| s.apps.get(k))
            .filter(|a| !a.path.is_empty() && a.key != "system")
            .map(|a| (a.path.clone(), a.name.clone()))
            .collect()
    }

    fn apps_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(220.0)
                    .hint_text("name or path"),
            );
            ui.checkbox(&mut self.show_inactive, "show idle apps");
            ui.separator();
            ui.label(
                RichText::new("Click a column header to sort.")
                    .color(C_DIM)
                    .small(),
            );
        });

        // Bulk actions for ticked rows.
        self.checked.retain(|k| s.apps.contains_key(k));
        let targets = self.checked_targets(s);
        let n = targets.len();
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{n} selected")).color(if n > 0 { Color32::WHITE } else { C_DIM }));
            if ui
                .add_enabled(n > 0, egui::Button::new("Block selected").fill(C_BAD.gamma_multiply(0.5)))
                .on_hover_text("Cut internet access for every ticked program")
                .clicked()
            {
                actions.push(Action::BlockMany(targets.clone()));
            }
            if ui
                .add_enabled(n > 0, egui::Button::new("Allow selected"))
                .on_hover_text("Remove the block from every ticked program")
                .clicked()
            {
                actions.push(Action::UnblockMany(targets.iter().map(|(p, _)| p.clone()).collect()));
            }
            if ui
                .add_enabled(n > 0, egui::Button::new("Limit speed…"))
                .on_hover_text("Cap how fast the ticked programs may send or receive data")
                .clicked()
            {
                self.open_limit_dialog(&s.rules, targets.clone());
            }
            if ui.add_enabled(n > 0, egui::Button::new("Clear selection")).clicked() {
                self.checked.clear();
            }
            ui.separator();
            ui.label(RichText::new("Tick programs in the first column, or use the Status / Limit buttons on each row.").color(C_DIM).small());
        });
        ui.add_space(4.0);

        let apps = self.sorted_apps(s);
        let selected = self.selected_app.clone();

        let detail_h = if selected.is_some() { 190.0 } else { 0.0 };
        let table_h = (ui.available_height() - detail_h).max(100.0);

        let mut clicked: Option<String> = None;
        let mut toggled: Vec<String> = Vec::new();
        let mut open_limit: Option<(String, String)> = None;
        let checked = &self.checked;
        let rules = &s.rules;
        let sort = &mut self.apps_sort;
        ui.push_id("apps_table", |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .max_scroll_height(table_h)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::exact(24.0))
                .column(Column::initial(200.0).at_least(120.0))
                .column(Column::initial(80.0))
                .column(Column::initial(110.0))
                .column(Column::initial(95.0))
                .column(Column::initial(95.0))
                .column(Column::initial(90.0))
                .column(Column::initial(90.0))
                .column(Column::initial(90.0))
                .column(Column::initial(55.0))
                .column(Column::remainder())
                .header(22.0, |mut h| {
                    h.col(|ui| {
                        // Tick / untick everything currently listed.
                        let all = !apps.is_empty()
                            && apps
                                .iter()
                                .filter(|a| !a.path.is_empty())
                                .all(|a| checked.contains(&a.key));
                        let mut v = all;
                        if ui
                            .checkbox(&mut v, "")
                            .on_hover_text("Select all listed")
                            .changed()
                        {
                            for a in &apps {
                                if !a.path.is_empty()
                                    && a.key != "system"
                                    && checked.contains(&a.key) != v
                                {
                                    toggled.push(a.key.clone());
                                }
                            }
                        }
                    });
                    sort_header(
                        &mut h,
                        &[
                            ("App", false),
                            ("Status", false),
                            ("Speed limit", true),
                            ("Down/s", true),
                            ("Up/s", true),
                            ("Recv today", true),
                            ("Sent today", true),
                            ("Session", true),
                            ("Conns", true),
                            ("Path", false),
                        ],
                        1,
                        sort,
                    );
                })
                .body(|body| {
                    body.rows(24.0, apps.len(), |mut row| {
                        let a = apps[row.index()];
                        let is_sel = selected.as_deref() == Some(a.key.as_str());
                        row.set_selected(is_sel);
                        let blocked = s.blocked.contains(&a.key);
                        let can_act = !a.path.is_empty() && a.key != "system";
                        row.col(|ui| {
                            let mut v = checked.contains(&a.key);
                            if ui
                                .add_enabled(can_act, egui::Checkbox::without_text(&mut v))
                                .changed()
                            {
                                toggled.push(a.key.clone());
                            }
                        });
                        row.col(|ui| {
                            let txt = if a.active() {
                                RichText::new(&a.name).strong()
                            } else {
                                RichText::new(&a.name).color(C_DIM)
                            };
                            ui.label(txt);
                        });
                        row.col(|ui| {
                            block_button_src(ui, a, blocked, rules.source_of(&a.path), actions)
                        });
                        row.col(|ui| {
                            if !can_act {
                                ui.label(RichText::new("n/a").color(C_DIM));
                            } else if let Some((up, down)) = rules.limit_for(&a.path) {
                                let held = s.throttled.contains(&a.key);
                                let color = if held { C_BAD } else { C_WARN };
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(fmt_limits(up, down)).color(color).monospace(),
                                        )
                                        .small(),
                                    )
                                    .on_hover_text(if held {
                                        "Over its download budget: inbound packets are being held back right now. Click to change or remove."
                                    } else {
                                        "Click to change or remove this limit"
                                    })
                                    .clicked()
                                {
                                    open_limit = Some((a.path.clone(), a.name.clone()));
                                }
                            } else if ui
                                .add(egui::Button::new("set…").small())
                                .on_hover_text("Cap upload / download speed for this program")
                                .clicked()
                            {
                                open_limit = Some((a.path.clone(), a.name.clone()));
                            }
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(fmt_rate(a.down_rate))
                                    .color(C_DOWN)
                                    .monospace(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(fmt_rate(a.up_rate)).color(C_UP).monospace());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(fmt_bytes(a.today_down)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(fmt_bytes(a.today_up)).monospace());
                        });
                        row.col(|ui| {
                            ui.label(
                                RichText::new(fmt_bytes(a.session_down + a.session_up)).monospace(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(a.conns.to_string()).monospace());
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&a.path).color(C_DIM).small())
                                .on_hover_text(&a.path);
                        });
                        if row.response().clicked() {
                            clicked = Some(a.key.clone());
                        }
                    });
                });
        });
        for k in toggled {
            if !self.checked.remove(&k) {
                self.checked.insert(k);
            }
        }
        if let Some((path, name)) = open_limit {
            self.open_limit_dialog(&s.rules, vec![(path, name)]);
        }
        if let Some(k) = clicked {
            self.selected_app = if selected.as_deref() == Some(k.as_str()) {
                None
            } else {
                Some(k)
            };
        }
        self.limit_dialog_window(ui, s, actions);

        if let Some(key) = self.selected_app.clone() {
            if let Some(a) = s.apps.get(&key) {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&a.name).strong().size(16.0));
                    ui.label(RichText::new(&a.path).color(C_DIM));
                    if ui.small_button("close").clicked() {
                        self.selected_app = None;
                    }
                });
                let pids = if a.pids.is_empty() {
                    "not running".to_string()
                } else {
                    a.pids
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                ui.label(format!(
                    "PIDs: {pids}   ·   last seen {}",
                    fmt_ago(a.last_seen.elapsed().as_secs())
                ));
                egui::ScrollArea::vertical()
                    .max_height(120.0)
                    .show(ui, |ui| {
                        let mut any = false;
                        for c in s.conns.iter().filter(|c| c.app_key == key) {
                            any = true;
                            let remote = match c.remote {
                                Some(r) => format!("{}:{}", host_label(s, &r.ip()), r.port()),
                                None => "listening".to_string(),
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{:<4} {:<22} → {:<45} {}",
                                    c.proto.label(),
                                    c.local,
                                    remote,
                                    c.state
                                ))
                                .monospace()
                                .small(),
                            );
                        }
                        if !any {
                            ui.label(RichText::new("No open sockets.").color(C_DIM));
                        }
                    });
            }
        }
    }

    /// Pop-up for setting or removing speed limits on one or more programs.
    fn limit_dialog_window(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        let Some(dlg) = self.limit_dialog.as_mut() else {
            return;
        };
        let mut close = false;
        let title = if dlg.targets.len() == 1 {
            format!("Speed limit: {}", dlg.targets[0].1)
        } else {
            format!("Speed limit for {} programs", dlg.targets.len())
        };
        let existing: Vec<String> = dlg
            .targets
            .iter()
            .filter(|(p, _)| s.rules.limit_for(p).is_some())
            .map(|(p, _)| p.clone())
            .collect();
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ui.ctx(), |ui| {
                egui::Grid::new("limit_grid")
                    .num_columns(4)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.checkbox(&mut dlg.up_on, RichText::new("Upload").color(C_UP).strong());
                        ui.add_enabled_ui(dlg.up_on, |ui| {
                            ui.horizontal(|ui| dlg.up.show(ui, "limit_up_unit"));
                        });
                        ui.label(
                            RichText::new(format!("= {}", fmt_limit(dlg.up.to_bytes())))
                                .color(C_DIM)
                                .monospace(),
                        );
                        ui.horizontal(|ui| {
                            for (label, v, u) in [
                                ("100 KB/s", 100.0, Unit::KBs),
                                ("1 MB/s", 1.0, Unit::MBs),
                                ("5 MB/s", 5.0, Unit::MBs),
                            ] {
                                if ui.small_button(label).clicked() {
                                    dlg.up = LimitInput { value: v, unit: u };
                                    dlg.up_on = true;
                                }
                            }
                        });
                        ui.end_row();

                        ui.checkbox(
                            &mut dlg.down_on,
                            RichText::new("Download").color(C_DOWN).strong(),
                        );
                        ui.add_enabled_ui(dlg.down_on, |ui| {
                            ui.horizontal(|ui| dlg.down.show(ui, "limit_down_unit"));
                        });
                        ui.label(
                            RichText::new(format!("= {}", fmt_limit(dlg.down.to_bytes())))
                                .color(C_DIM)
                                .monospace(),
                        );
                        ui.horizontal(|ui| {
                            for (label, v, u) in [
                                ("500 KB/s", 500.0, Unit::KBs),
                                ("2 MB/s", 2.0, Unit::MBs),
                                ("10 MB/s", 10.0, Unit::MBs),
                            ] {
                                if ui.small_button(label).clicked() {
                                    dlg.down = LimitInput { value: v, unit: u };
                                    dlg.down_on = true;
                                }
                            }
                        });
                        ui.end_row();
                    });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(crate::util::text::UP_DIALOG_NOTE)
                        .color(C_DIM)
                        .small(),
                );
                ui.label(
                    RichText::new(crate::util::text::DOWN_DIALOG_NOTE)
                        .color(C_DIM)
                        .small(),
                );
                if dlg.targets.len() > 1 {
                    ui.label(
                        RichText::new("Each program gets its own caps of this size.")
                            .color(C_DIM)
                            .small(),
                    );
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let up = if dlg.up_on { dlg.up.to_bytes() } else { 0 };
                    let down = if dlg.down_on { dlg.down.to_bytes() } else { 0 };
                    let any = up > 0 || down > 0;
                    if ui
                        .add_enabled(
                            any,
                            egui::Button::new("Apply").fill(C_WARN.gamma_multiply(0.4)),
                        )
                        .on_disabled_hover_text(
                            "Tick Upload or Download and enter a value above zero",
                        )
                        .clicked()
                    {
                        actions.push(Action::SetLimit(dlg.targets.clone(), up, down));
                        close = true;
                    }
                    if !existing.is_empty() && ui.button("Remove limits").clicked() {
                        for p in &existing {
                            actions.push(Action::ClearLimit(p.clone()));
                        }
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.limit_dialog = None;
        }
    }

    fn connections_tab(&mut self, ui: &mut Ui, s: &State) {
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(220.0)
                    .hint_text("app, host or address"),
            );
            ui.label(RichText::new(format!("{} sockets", s.conns.len())).color(C_DIM));
        });
        ui.add_space(4.0);
        let q = self.search.to_lowercase();
        let name_of: HashMap<&str, &str> = s
            .apps
            .values()
            .map(|a| (a.key.as_str(), a.name.as_str()))
            .collect();
        let mut rows: Vec<_> = s
            .conns
            .iter()
            .map(|c| {
                let app = name_of.get(c.app_key.as_str()).copied().unwrap_or("?");
                let (remote, host) = match c.remote {
                    Some(r) => {
                        let h = host_label(s, &r.ip());
                        let h = if h == r.ip().to_string() {
                            String::new()
                        } else {
                            h
                        };
                        (r.to_string(), h)
                    }
                    None => ("—".to_string(), String::new()),
                };
                (app, c, remote, host)
            })
            .filter(|(app, c, remote, host)| {
                q.is_empty()
                    || app.to_lowercase().contains(&q)
                    || remote.contains(&q)
                    || host.to_lowercase().contains(&q)
                    || c.local.to_string().contains(&q)
            })
            .collect();
        let sort = self.conns_sort;
        // Columns: 0 App, 1 PID, 2 Proto, 3 Local, 4 Remote, 5 Host, 6 State.
        rows.sort_by(|a, b| {
            let ord = match sort.col {
                0 => a.0.to_lowercase().cmp(&b.0.to_lowercase()),
                1 => a.1.pid.cmp(&b.1.pid),
                2 => a.1.proto.label().cmp(b.1.proto.label()),
                3 => a.1.local.cmp(&b.1.local),
                4 => a.1.remote.cmp(&b.1.remote),
                5 => a.3.to_lowercase().cmp(&b.3.to_lowercase()),
                _ => a.1.state.cmp(&b.1.state),
            };
            sort.apply(ord)
                .then_with(|| b.1.remote.is_some().cmp(&a.1.remote.is_some()))
                .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
                .then_with(|| a.1.pid.cmp(&b.1.pid))
        });
        let sort = &mut self.conns_sort;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(180.0))
            .column(Column::initial(60.0))
            .column(Column::initial(50.0))
            .column(Column::initial(190.0))
            .column(Column::initial(210.0))
            .column(Column::initial(260.0))
            .column(Column::remainder())
            .header(22.0, |mut h| {
                sort_header(
                    &mut h,
                    &[
                        ("App", false),
                        ("PID", true),
                        ("Proto", false),
                        ("Local", false),
                        ("Remote", false),
                        ("Host", false),
                        ("State", false),
                    ],
                    0,
                    sort,
                );
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let (app, c, remote, host) = &rows[row.index()];
                    row.col(|ui| {
                        ui.label(*app);
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(c.pid.to_string()).monospace());
                    });
                    row.col(|ui| {
                        ui.label(c.proto.label());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(c.local.to_string()).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(remote).monospace());
                    });
                    row.col(|ui| {
                        ui.label(host);
                    });
                    row.col(|ui| {
                        let color = match c.state.as_str() {
                            "ESTABLISHED" => C_OK,
                            "LISTEN" | "UDP" => C_DIM,
                            _ => C_WARN,
                        };
                        ui.label(RichText::new(&c.state).color(color).small());
                    });
                });
            });
    }

    fn destinations_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .desired_width(220.0)
                    .hint_text("host, address or app"),
            );
            ui.label(
                RichText::new(format!("{} destinations this session", s.remotes.len()))
                    .color(C_DIM),
            );
        });
        if s.etw_status != EtwStatus::Running {
            ui.colored_label(
                C_WARN,
                format!(
                    "Destination byte counts need traffic capture ({}).",
                    crate::util::text::ADMIN_LC
                ),
            );
        }
        ui.add_space(4.0);
        let q = self.search.to_lowercase();
        let mut rows: Vec<_> = s
            .remotes
            .values()
            .map(|r| (r, host_label(s, &r.ip)))
            .filter(|(r, host)| {
                q.is_empty()
                    || host.to_lowercase().contains(&q)
                    || r.ip.to_string().contains(&q)
                    || r.apps.iter().any(|a| a.to_lowercase().contains(&q))
            })
            .collect();
        let sort = self.dests_sort;
        // Columns: 0 Block, 1 Host, 2 Address, 3 Received, 4 Sent, 5 Last seen, 6 Apps.
        rows.sort_by(|(a, ha), (b, hb)| {
            let ord = match sort.col {
                0 => s
                    .blocked_ips
                    .contains(&a.ip)
                    .cmp(&s.blocked_ips.contains(&b.ip)),
                1 => ha.to_lowercase().cmp(&hb.to_lowercase()),
                2 => a.ip.cmp(&b.ip),
                3 => a.down.cmp(&b.down),
                4 => a.up.cmp(&b.up),
                5 => a.last_seen.cmp(&b.last_seen),
                _ => a.apps.cmp(&b.apps),
            };
            sort.apply(ord)
                .then_with(|| (b.down + b.up).cmp(&(a.down + a.up)))
                .then_with(|| a.ip.cmp(&b.ip))
        });
        let sort = &mut self.dests_sort;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(170.0))
            .column(Column::initial(280.0))
            .column(Column::initial(150.0))
            .column(Column::initial(90.0))
            .column(Column::initial(90.0))
            .column(Column::initial(80.0))
            .column(Column::remainder())
            .header(22.0, |mut h| {
                sort_header(
                    &mut h,
                    &[
                        ("Block", false),
                        ("Host", false),
                        ("Address", false),
                        ("Received", true),
                        ("Sent", true),
                        ("Last seen", true),
                        ("Apps", false),
                    ],
                    0,
                    sort,
                );
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row| {
                    let (r, host) = &rows[row.index()];
                    let named = *host != r.ip.to_string();
                    row.col(|ui| {
                        if s.blocked_ips.contains(&r.ip) {
                            ui.label(RichText::new("blocked").color(C_BAD).small());
                        } else {
                            if ui
                                .add(egui::Button::new("IP").small())
                                .on_hover_text(format!("Block all traffic to and from {}", r.ip))
                                .clicked()
                            {
                                actions.push(Action::BlockIp(r.ip.to_string(), host.clone()));
                            }
                            if named {
                                if let Some(d) = crate::domains::normalise(host) {
                                    let already = s
                                        .blocked_domains
                                        .iter()
                                        .any(|b| crate::domains::matches(&d, b));
                                    if already {
                                        ui.label(
                                            RichText::new("domain blocked").color(C_BAD).small(),
                                        );
                                    } else if ui
                                        .add(egui::Button::new("domain").small())
                                        .on_hover_text(format!(
                                            "Block {d} and every address it resolves to"
                                        ))
                                        .clicked()
                                    {
                                        actions.push(Action::BlockDomain(d));
                                    }
                                }
                            }
                        }
                    });
                    row.col(|ui| {
                        if !named {
                            ui.label(RichText::new("(no name)").color(C_DIM));
                        } else {
                            ui.label(host);
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(r.ip.to_string()).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(fmt_bytes(r.down)).color(C_DOWN).monospace());
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(fmt_bytes(r.up)).color(C_UP).monospace());
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(fmt_ago(r.last_seen.elapsed().as_secs())).color(C_DIM),
                        );
                    });
                    row.col(|ui| {
                        ui.label(r.apps.iter().cloned().collect::<Vec<_>>().join(", "));
                    });
                });
            });
    }

    fn rules_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        if !s.fw_ok {
            ui.colored_label(
                C_BAD,
                format!("Firewall engine unavailable: {}", s.fw_error),
            );
            ui.label(format!("Rules below are what was saved last time; they cannot be changed until Reeper runs as {}.", crate::util::text::ADMIN_LC));
            ui.add_space(6.0);
        }

        ui.horizontal(|ui| {
            if ui.button("Block a program…").clicked() {
                actions.push(Action::PickAndBlock);
            }
            ui.separator();
            let label = if s.lockdown {
                "Disable lockdown"
            } else {
                "Lockdown (block all outbound)"
            };
            if s.lockdown && s.lockdown_source != "by hand" {
                ui.label(RichText::new(format!("on: {}", s.lockdown_source)).color(C_BAD).small());
            }
            let fill = if s.lockdown {
                C_BAD.gamma_multiply(0.6)
            } else {
                ui.visuals().widgets.inactive.bg_fill
            };
            if ui.add(egui::Button::new(label).fill(fill)).clicked() {
                if s.lockdown {
                    actions.push(Action::Lockdown(false));
                } else {
                    self.confirm_lockdown = true;
                }
            }
            ui.separator();
            if ui.button("Remove all Reeper rules").clicked() {
                self.confirm_remove_all = true;
            }
        });

        if self.confirm_lockdown {
            egui::Window::new("Enable lockdown?")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.label("Every NEW outbound connection from this PC will be blocked, including browsers, updates and DNS.");
                    ui.label("Existing connections may keep running until they close. The rule persists until you disable it here.");
                    ui.horizontal(|ui| {
                        if ui.button("Enable lockdown").clicked() {
                            actions.push(Action::Lockdown(true));
                            self.confirm_lockdown = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_lockdown = false;
                        }
                    });
                });
        }
        if self.confirm_remove_all {
            egui::Window::new("Remove all rules?")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.label("This deletes every program, address and domain block, the lockdown rule, every speed limit and Reeper's hosts-file entries for single domains.");
                    ui.label(RichText::new("Profiles, schedules, block lists and allowed programs stay; an active profile or schedule re-applies its own blocks.").color(C_DIM).small());
                    ui.horizontal(|ui| {
                        if ui.button("Remove everything").clicked() {
                            actions.push(Action::RemoveAll);
                            self.confirm_remove_all = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_remove_all = false;
                        }
                    });
                });
        }

        ui.add_space(8.0);
        let blocked = s.rules.blocked.clone();
        let limits = s.rules.limits.clone();
        let global = s.rules.global_up_limit;
        let global_down = s.rules.global_down_limit;
        let blocked_ips = s.rules.blocked_ips.clone();
        let blocked_domains = s.rules.blocked_domains.clone();
        egui::ScrollArea::vertical().show(ui, |ui| {
            self.held_section(ui, s, actions);
            ui.label(
                RichText::new(format!(
                    "Blocked addresses and domains ({})",
                    blocked_ips.len() + blocked_domains.len()
                ))
                .strong(),
            );
            ui.label(
                RichText::new(crate::util::text::ADDRESS_NOTE)
                    .color(C_DIM)
                    .small(),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.block_input)
                        .desired_width(320.0)
                        .hint_text("IP address, range (CIDR) or domain name"),
                );
                let submit = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.add(egui::Button::new("Block").fill(C_BAD.gamma_multiply(0.5))).clicked() || submit {
                    let text = std::mem::take(&mut self.block_input);
                    actions.push(Action::BlockTyped(text));
                }
                ui.label(RichText::new("The Destinations tab also has Block buttons on every host.").color(C_DIM).small());
            });
            for r in &blocked_ips {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_width(ui.available_width());
                        if ui.button("Unblock").clicked() {
                            actions.push(Action::UnblockIp(r.target.clone()));
                        }
                        ui.label(RichText::new(&r.target).strong().monospace());
                        if !r.note.is_empty() && r.note != r.target {
                            ui.label(RichText::new(&r.note).color(C_DIM));
                        }
                    });
                });
            }
            for d in &blocked_domains {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_width(ui.available_width());
                        if ui.button("Unblock").clicked() {
                            actions.push(Action::UnblockDomain(d.domain.clone()));
                        }
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&d.domain).strong());
                            let hosts = if d.hosts { "hosts entry" } else { "no hosts entry" };
                            ui.label(
                                RichText::new(format!("{} address(es) blocked · {hosts}", d.ips.len()))
                                    .color(C_DIM)
                                    .small(),
                            )
                            .on_hover_text(d.ips.join("\n"));
                        });
                    });
                });
            }

            ui.add_space(12.0);
            ui.separator();
            ui.label(RichText::new(format!("Blocked programs ({})", blocked.len())).strong());
            ui.label(
                RichText::new(crate::util::text::PROGRAM_NOTE)
                    .color(C_DIM)
                    .small(),
            );
            ui.add_space(4.0);
            if blocked.is_empty() {
                ui.label(
                    RichText::new("Nothing is blocked. Tick programs on the Apps tab and press “Block selected”, or use “Block a program…”.")
                        .color(C_DIM),
                );
            }
            for r in blocked.iter().filter(|r| r.source != "ask") {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_width(ui.available_width());
                        if ui.add(egui::Button::new("Unblock")).clicked() {
                            actions.push(Action::Unblock(r.path.clone()));
                        }
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&r.name).strong());
                                let tag = match r.source.as_str() {
                                    "" => None,
                                    "session" => Some("until restart".to_string()),
                                    s if s.starts_with("profile:") => Some(format!("profile {}", &s[8..])),
                                    s if s.starts_with("schedule:") => Some(format!("schedule {}", &s[9..])),
                                    s => Some(s.to_string()),
                                };
                                if let Some(t) = tag {
                                    ui.label(RichText::new(t).color(C_WARN).small());
                                }
                            });
                            ui.label(RichText::new(&r.path).color(C_DIM).small());
                        });
                        if !std::path::Path::new(&r.path).exists() {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(RichText::new("file missing").color(C_WARN).small());
                            });
                        }
                    });
                });
            }

            ui.add_space(12.0);
            ui.separator();
            ui.label(RichText::new(format!("Speed limits ({})", limits.len())).strong());
            ui.label(
                RichText::new(crate::util::text::LIMITS_NOTE)
                    .color(C_DIM)
                    .small(),
            );
            ui.add_space(4.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new("Whole PC upload:").strong());
                    match global {
                        Some(b) => {
                            ui.label(RichText::new(fmt_limit(b)).color(C_WARN).monospace());
                            if ui.button("Remove").clicked() {
                                actions.push(Action::SetGlobalLimit(None));
                            }
                            ui.label(RichText::new("change to").color(C_DIM));
                        }
                        None => {
                            ui.label(RichText::new("no limit").color(C_DIM));
                        }
                    }
                    self.global_limit_input.show(ui, "global_unit");
                    if ui.button("Apply").clicked() {
                        actions.push(Action::SetGlobalLimit(Some(self.global_limit_input.to_bytes())));
                    }
                    ui.label(
                        RichText::new("Applies to traffic without its own per-program limit.")
                            .color(C_DIM)
                            .small(),
                    );
                });
                ui.horizontal(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new("Whole PC download:").strong());
                    match global_down {
                        Some(b) => {
                            ui.label(RichText::new(fmt_limit(b)).color(C_WARN).monospace());
                            if ui.button("Remove").clicked() {
                                actions.push(Action::SetGlobalDownLimit(None));
                            }
                            ui.label(RichText::new("change to").color(C_DIM));
                        }
                        None => {
                            ui.label(RichText::new("no limit").color(C_DIM));
                        }
                    }
                    self.global_down_input.show(ui, "global_down_unit");
                    if ui.button("Apply").clicked() {
                        actions.push(Action::SetGlobalDownLimit(Some(self.global_down_input.to_bytes())));
                    }
                    ui.label(
                        RichText::new("Counts every program's incoming data together.")
                            .color(C_DIM)
                            .small(),
                    );
                });
            });
            if limits.is_empty() {
                ui.label(
                    RichText::new("No per-program limits. Tick programs on the Apps tab and press “Limit speed…”, or use the “set…” button in the Speed limit column.")
                        .color(C_DIM),
                );
            }
            for l in &limits {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_width(ui.available_width());
                        if ui.button("Remove").clicked() {
                            actions.push(Action::ClearLimit(l.path.clone()));
                        }
                        if ui.button("Change…").clicked() {
                            self.limit_dialog = Some(LimitDialog::new(
                                vec![(l.path.clone(), l.name.clone())],
                                Some((l.up_bytes_per_sec, l.down_bytes_per_sec)),
                            ));
                        }
                        ui.label(
                            RichText::new(fmt_limits(l.up_bytes_per_sec, l.down_bytes_per_sec))
                                .color(C_WARN)
                                .monospace(),
                        );
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&l.name).strong());
                            ui.label(RichText::new(&l.path).color(C_DIM).small());
                        });
                    });
                });
            }

            ui.add_space(12.0);
            ui.separator();
            self.known_section(ui, s, actions);
        });
        self.limit_dialog_window(ui, s, actions);
    }

    fn usage_tab(&mut self, ui: &mut Ui, s: &State, actions: &mut Vec<Action>) {
        let today = dates::today();
        let first = s.usage.first_day().and_then(dates::parse);
        let custom = (self.usage_from, self.usage_to);
        let before = dates::resolve(self.usage_period, today, custom, first);

        let prev = self.usage_period;
        ui.horizontal_wrapped(|ui| {
            ui.label("Period:");
            for p in Period::ALL {
                let r = ui.selectable_value(&mut self.usage_period, p, p.label());
                if !p.hint().is_empty() {
                    r.on_hover_text(p.hint());
                }
            }
            ui.separator();
            ui.label("Show:");
            ui.selectable_value(&mut self.usage_view, UsageView::Apps, "Apps");
            ui.selectable_value(&mut self.usage_view, UsageView::Hosts, "Destinations")
                .on_hover_text("Where the data went, by host name (recorded from now on)");
            ui.separator();
            if ui
                .button("Export CSV…")
                .on_hover_text("Save the table below (for the period shown) as a CSV file")
                .clicked()
            {
                actions.push(Action::ExportUsage);
            }
        });
        if self.usage_period == Period::Custom {
            if prev != Period::Custom {
                // Just switched to Custom: start from what was on screen.
                self.usage_from = before.0;
                self.usage_to = before.1;
            }
            ui.horizontal(|ui| {
                ui.label("From:");
                ui.add(
                    DatePickerButton::new(&mut self.usage_from)
                        .id_salt("usage_from")
                        .show_icon(false)
                        .highlight_weekends(false),
                );
                ui.label("To:");
                ui.add(
                    DatePickerButton::new(&mut self.usage_to)
                        .id_salt("usage_to")
                        .show_icon(false)
                        .highlight_weekends(false),
                );
                if ui.small_button("Today").clicked() {
                    self.usage_from = today;
                    self.usage_to = today;
                }
            });
        }

        let (from, to) = dates::resolve(
            self.usage_period,
            today,
            (self.usage_from, self.usage_to),
            first,
        );
        let from_s = from.to_string();
        let to_s = to.to_string();
        let span = dates::day_count(from, to);
        let (d, u) = s.usage.range_totals(&from_s, &to_s);
        let day_rows = s.usage.range_days(&from_s, &to_s);

        ui.horizontal(|ui| {
            let when = if from == to {
                from_s.clone()
            } else {
                format!("{from_s} to {to_s}")
            };
            ui.label(RichText::new(when).strong().monospace());
            ui.label(
                RichText::new(format!(
                    "{span} day{}, {} with data",
                    if span == 1 { "" } else { "s" },
                    day_rows.len()
                ))
                .color(C_DIM),
            );
            ui.separator();
            ui.label(
                RichText::new(format!("↓ {}", fmt_bytes(d)))
                    .color(C_DOWN)
                    .monospace(),
            );
            ui.label(
                RichText::new(format!("↑ {}", fmt_bytes(u)))
                    .color(C_UP)
                    .monospace(),
            );
            ui.label(RichText::new(format!("total {}", fmt_bytes(d + u))).strong());
            ui.separator();
            let (ad, au) = s
                .usage
                .days
                .values()
                .flat_map(|m| m.values())
                .fold((0u64, 0u64), |a, x| (a.0 + x.down, a.1 + x.up));
            ui.label(
                RichText::new(format!(
                    "all time: ↓ {}  ↑ {}  over {} days",
                    fmt_bytes(ad),
                    fmt_bytes(au),
                    s.usage.days.len()
                ))
                .color(C_DIM)
                .monospace(),
            );
        });
        ui.add_space(4.0);

        // Per-day totals, newest first. "View" narrows the period to that day.
        let mut pick_day: Option<Date> = None;
        if span > 1 {
            egui::CollapsingHeader::new(format!("By day ({} with data)", day_rows.len()))
                .id_salt("usage_by_day")
                .default_open(false)
                .show(ui, |ui| {
                    if day_rows.is_empty() {
                        ui.label(RichText::new("No traffic recorded in this period.").color(C_DIM));
                        return;
                    }
                    let max = day_rows.iter().map(|r| r.down + r.up).max().unwrap_or(1).max(1) as f32;
                    ui.push_id("usage_days_table", |ui| {
                        TableBuilder::new(ui)
                            .striped(true)
                            .resizable(true)
                            .max_scroll_height(220.0)
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .column(Column::initial(110.0))
                            .column(Column::initial(100.0))
                            .column(Column::initial(100.0))
                            .column(Column::initial(100.0))
                            .column(Column::initial(160.0))
                            .column(Column::initial(60.0))
                            .column(Column::remainder())
                            .header(22.0, |mut h| {
                                for t in ["Day", "Received", "Sent", "Total", "Relative", "Apps", ""] {
                                    h.col(|ui| {
                                        ui.label(RichText::new(t).strong());
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, day_rows.len(), |mut row| {
                                    let r = &day_rows[day_rows.len() - 1 - row.index()];
                                    row.col(|ui| {
                                        ui.label(RichText::new(&r.day).monospace());
                                    });
                                    row.col(|ui| {
                                        ui.label(RichText::new(fmt_bytes(r.down)).color(C_DOWN).monospace());
                                    });
                                    row.col(|ui| {
                                        ui.label(RichText::new(fmt_bytes(r.up)).color(C_UP).monospace());
                                    });
                                    row.col(|ui| {
                                        ui.label(RichText::new(fmt_bytes(r.down + r.up)).monospace());
                                    });
                                    row.col(|ui| {
                                        let frac = (r.down + r.up) as f32 / max;
                                        ui.add(egui::ProgressBar::new(frac).desired_width(140.0));
                                    });
                                    row.col(|ui| {
                                        ui.label(r.apps.to_string());
                                    });
                                    row.col(|ui| {
                                        if ui.small_button("View").on_hover_text("Show only this day").clicked() {
                                            pick_day = dates::parse(&r.day);
                                        }
                                    });
                                });
                            });
                    });
                });
            ui.add_space(4.0);
        }
        if let Some(day) = pick_day {
            self.usage_period = Period::Custom;
            self.usage_from = day;
            self.usage_to = day;
        }

        if self.usage_view == UsageView::Hosts {
            self.usage_hosts_table(ui, s, &from_s, &to_s);
            return;
        }

        // Per-app usage summed over the period.
        let mut rows = s.usage.range_apps(&from_s, &to_s);
        let sort = self.usage_sort;
        // Columns: 0 App, 1 Received, 2 Sent, 3 Total, 4 Share, 5 Days, 6 Path.
        rows.sort_by(|a, b| {
            let ord = match sort.col {
                0 => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                1 => a.down.cmp(&b.down),
                2 => a.up.cmp(&b.up),
                3 | 4 => (a.down + a.up).cmp(&(b.down + b.up)),
                5 => a.days.cmp(&b.days),
                _ => a.path.to_lowercase().cmp(&b.path.to_lowercase()),
            };
            sort.apply(ord)
                .then_with(|| (b.down + b.up).cmp(&(a.down + a.up)))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        let total = rows.iter().map(|u| u.down + u.up).sum::<u64>().max(1) as f32;
        let sort = &mut self.usage_sort;

        ui.label(
            RichText::new(format!("{} apps with traffic", rows.len()))
                .color(C_DIM)
                .small(),
        );
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(220.0))
            .column(Column::initial(100.0))
            .column(Column::initial(100.0))
            .column(Column::initial(100.0))
            .column(Column::initial(160.0))
            .column(Column::initial(60.0))
            .column(Column::remainder())
            .header(22.0, |mut h| {
                sort_header(
                    &mut h,
                    &[
                        ("App", false),
                        ("Received", true),
                        ("Sent", true),
                        ("Total", true),
                        ("Share", true),
                        ("Days", true),
                        ("Path", false),
                    ],
                    0,
                    sort,
                );
            })
            .body(|body| {
                body.rows(22.0, rows.len(), |mut row| {
                    let u = &rows[row.index()];
                    row.col(|ui| {
                        ui.label(RichText::new(&u.name).strong());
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
                        let r = ui.label(u.days.to_string());
                        if span > 1 {
                            r.on_hover_ui(|ui| {
                                ui.label(RichText::new(&u.name).strong());
                                for (day, dd, uu) in s.usage.app_days(&from_s, &to_s, &u.key) {
                                    ui.label(
                                        RichText::new(format!(
                                            "{day}  ↓ {:>9}  ↑ {:>9}",
                                            fmt_bytes(dd),
                                            fmt_bytes(uu)
                                        ))
                                        .monospace(),
                                    );
                                }
                            });
                        }
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&u.path).color(C_DIM).small());
                    });
                });
            });
    }
}
