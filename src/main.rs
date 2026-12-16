#![cfg_attr(all(not(debug_assertions), windows), windows_subsystem = "windows")]

//! Reeper Firewall and Traffic Management: a lightweight firewall and network usage monitor for Windows and Linux.

mod app;
mod autostart;
mod dates;
mod domains;
mod firewall;
#[cfg(target_os = "linux")]
mod linux;
mod monitor;
mod shaper;
mod single;
mod state;
mod store;
mod throttle;
mod util;

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    let args: Vec<String> = std::env::args().skip(1).collect();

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

    if args.iter().any(|a| a == "--snapshot") {
        snapshot();
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Reeper Firewall and Traffic Management\n  (no args)      launch the GUI (asks for {0} rights)\n  --no-elevate   launch without asking for {0} rights (view only)\n  --minimized    start with the window minimized (used by autostart)\n  --tab <name>   start on a tab: overview, apps, connections, destinations, rules, usage\n  --snapshot     print the current connection table and exit",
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
    if !util::is_admin() && !args.iter().any(|a| a == "--no-elevate") {
        // The elevated child needs the lock; hand it over by releasing ours.
        single::release();
        if util::relaunch_elevated(&[]) {
            return;
        }
        if !single::acquire() {
            single::request_raise();
            return;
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

    let usage = store::UsageDb::load();
    let shared = state::State::new(usage);
    let throttle = throttle::Throttle::start();
    monitor::start(shared.clone());

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Reeper Firewall and Traffic Management")
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([760.0, 440.0]),
        ..Default::default()
    };
    let result = eframe::run_native(
        "Reeper Firewall and Traffic Management",
        options,
        Box::new(move |cc| {
            Ok(Box::new(app::App::new(
                cc, shared, throttle, start_tab, minimized,
            )))
        }),
    );
    monitor::stop();
    if let Err(e) = result {
        eprintln!("Reeper failed to start the window: {e}");
        std::process::exit(1);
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
