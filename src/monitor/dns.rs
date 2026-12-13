//! Background reverse-DNS resolver (a few worker threads, since each lookup
//! can block for seconds when there is no PTR record).

use std::net::IpAddr;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

use parking_lot::Mutex;

const WORKERS: usize = 4;

pub struct Resolver {
    pub tx: Sender<IpAddr>,
    pub rx: Receiver<(IpAddr, Option<String>)>,
}

pub fn start() -> Resolver {
    let (req_tx, req_rx) = channel::<IpAddr>();
    let (res_tx, res_rx) = channel::<(IpAddr, Option<String>)>();
    let req_rx = Arc::new(Mutex::new(req_rx));
    for i in 0..WORKERS {
        let req_rx = req_rx.clone();
        let res_tx = res_tx.clone();
        std::thread::Builder::new()
            .name(format!("hynetflex-rdns-{i}"))
            .spawn(move || loop {
                let next = req_rx.lock().recv();
                let Ok(ip) = next else { break };
                let name = dns_lookup::lookup_addr(&ip).ok().filter(|n| {
                    // getnameinfo returns the IP string when there is no PTR record
                    n.parse::<IpAddr>().is_err()
                });
                if res_tx.send((ip, name)).is_err() {
                    break;
                }
            })
            .expect("spawn resolver thread");
    }
    Resolver {
        tx: req_tx,
        rx: res_rx,
    }
}
