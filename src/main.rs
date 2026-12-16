#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]

//! Reeper Firewall and Traffic Management: a lightweight firewall and network usage monitor for Windows and Linux.

mod app;
mod autostart;
mod dates;
mod domains;
mod engine;
mod firewall;
mod ipc;
#[cfg(target_os = "linux")]
mod linux;
mod lists;
mod monitor;
mod network;
mod sched;
mod service;
mod shaper;
mod single;
mod state;
mod store;
mod throttle;
#[cfg(windows)]
mod tray;
mod util;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // The service has no console: log to a file next to its data instead.
    #[cfg(windows)]
    let log_file = if args.iter().any(|a| a == "--service") {
        std::fs::File::create(store::service_data_dir().join("service.log")).ok()
    } else {
        None
    };
    #[cfg(not(windows))]
    let log_file: Option<std::fs::File> = None;
    let mut logger =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"));
    if let Some(f) = log_file {
        logger
            .filter_level(log::LevelFilter::Info)
            .target(env_logger::Target::Pipe(Box::new(f)));
    }
    logger.init();

    // Environment handed over by the launcher (pkexec strips it).
    for i in 0..args.len() {
        if args[i] == "--env" {
            if let Some((k, v)) = args.get(i + 1).and_then(|kv| kv.split_once('=')) {
                std::env::set_var(k, v);
            }
        }
    }

    // Linux autostart launcher: keep a root instance alive across crashes.
    #[cfg(target_os = "linux")]
    if args.iter().any(|a| a == "--autostart") {
        if !single::acquire_launcher() {
            return;
        }
        loop {
            match util::relaunch_elevated_status(&["--minimized"]) {
                // Clean exit, prompt dismissed, not authorised, or pkexec missing: stop.
                Some(0) | Some(126) | Some(127) | None => return,
                _ => std::thread::sleep(std::time::Duration::from_secs(5)),
            }
        }
    }

    if args.iter().any(|a| a == "--service") {
        if let Err(e) = service::run() {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--service-console") {
        service::run_console();
        return;
    }
    if args.iter().any(|a| a == "--install-service") {
        finish(service::install());
    }
    if args.iter().any(|a| a == "--uninstall-service") {
        finish(service::uninstall());
    }

    if args.iter().any(|a| a == "--snapshot") {
        snapshot();
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Reeper Firewall and Traffic Management\n  (no args)            launch the GUI (asks for {0} rights unless the service runs)\n  --no-elevate         launch without asking for {0} rights (view only)\n  --minimized          start minimized / in the tray (used by autostart)\n  --tab <name>         start on a tab: overview, apps, connections, inbound, destinations, rules, automation, alerts, usage, settings\n  --snapshot           print the current connection table and exit\n  --install-service    register and start the background service ({0})\n  --uninstall-service  stop and remove the background service ({0})\n  --service            run as the background service (used by the system)\n  --service-console    run the engine in this console instead (for testing)",
            util::text::ADMIN_LC
        );
        return;
    }

    // Blocking and per-app traffic accounting both need administrator / root
    // rights, so offer the elevation prompt once. If it is declined, keep going
    // in a view-only mode rather than refusing to start.
    // Already running? Ask that instance to show itself instead of starting twice.
    if !single::acquire() {
        single::request_raise();
        return;
    }
    let no_elevate = args.iter().any(|a| a == "--no-elevate");
    // With the background service running, the window needs no rights of its
    // own, unless the service only admits administrators.
    let mut remote = ipc::hello().is_some();
    if !remote && !util::is_admin() && !no_elevate {
        let service_up = matches!(service::status(), service::Status::Running(_));
        // The elevated child needs the lock; hand it over by releasing ours.
        single::release();
        if util::relaunch_elevated(&[]) {
            return;
        }
        if !single::acquire() {
            single::request_raise();
            return;
        }
        if service_up {
            remote = ipc::hello().is_some();
        }
    }
    let minimized = args
        .iter()
        .any(|a| a == "--minimized" || a == "--autostart");

    let start_tab = args
        .iter()
        .position(|a| a == "--tab")
        .and_then(|i| args.get(i + 1))
        .map(|t| t.to_lowercase());

    let want_usage = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (shared, backend) = if remote {
        let shared = state::State::new(store::UsageDb::default());
        let (s2, w2) = (shared.clone(), want_usage.clone());
        std::thread::Builder::new()
            .name("reeper-service-poll".into())
            .spawn(move || ipc::poll_loop(s2, w2))
            .expect("spawn poll thread");
        (shared, app::Backend::Remote)
    } else {
        let usage = store::UsageDb::load();
        let shared = state::State::new(usage);
        monitor::start(shared.clone());
        let engine = std::sync::Arc::new(parking_lot::Mutex::new(engine::Engine::start(
            shared.clone(),
        )));
        let stop = engine::spawn_ticker(shared.clone(), engine.clone());
        (shared, app::Backend::Local(engine, stop))
    };

    let icon = std::sync::Arc::new(egui::IconData {
        rgba: util::icon_rgba(64),
        width: 64,
        height: 64,
    });
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Reeper Firewall and Traffic Management")
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([760.0, 440.0])
            .with_icon(icon),
        ..Default::default()
    };
    let result = eframe::run_native(
        "Reeper Firewall and Traffic Management",
        options,
        Box::new(move |cc| {
            Ok(Box::new(app::App::new(
                cc, shared, backend, want_usage, start_tab, minimized,
            )))
        }),
    );
    if !remote {
        monitor::stop();
    }
    if let Err(e) = result {
        eprintln!("Reeper failed to start the window: {e}");
        std::process::exit(1);
    }
}

/// Exit after a service install/remove, leaving the error (if any) where the
/// window that launched this elevated helper can read it.
fn finish(r: Result<(), String>) -> ! {
    match r {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("{e}");
            let _ = std::fs::write(store::data_file("service-error.txt"), &e);
            std::process::exit(1)
        }
    }
}

/// Text dump of the live connection table, for quick checks without the GUI.
fn snapshot() {
    use std::time::Duration;
    let mut cache = monitor::procs::ProcCache::new(Duration::from_secs(60));
    let conns = monitor::conns::snapshot();
    println!("admin: {}", util::is_admin());
    println!(
        "{:<6} {:<28} {:<5} {:<24} {:<24} {}",
        "PID", "APP", "PROTO", "LOCAL", "REMOTE", "STATE"
    );
    for c in &conns {
        let ident = cache.get(c.pid);
        let remote = c
            .remote
            .map(|r| r.to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "{:<6} {:<28} {:<5} {:<24} {:<24} {}",
            c.pid,
            ident.name.chars().take(28).collect::<String>(),
            if c.tcp { "TCP" } else { "UDP" },
            c.local,
            remote,
            c.state
        );
    }
    println!("{} sockets", conns.len());
}
