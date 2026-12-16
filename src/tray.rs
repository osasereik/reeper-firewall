//! Windows tray icon: live speeds in the tooltip, a right-click menu for
//! lockdown, Ask mode and quitting, and balloon notifications for alerts.
//! Runs its own message loop on a thread; the window picks up what the
//! user clicked through `take_events`.

use std::sync::atomic::{AtomicIsize, Ordering};

use parking_lot::Mutex;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::util::to_wide;

const WM_TRAY: u32 = WM_APP + 1;
const WM_UPDATE: u32 = WM_APP + 2;
const WM_BALLOON: u32 = WM_APP + 3;
const WM_QUIT_TRAY: u32 = WM_APP + 4;
const WM_MENU: u32 = WM_APP + 5;
const NIN_KEYSELECT: u32 = NIN_SELECT | NINF_KEY;

const ID_SHOW: usize = 1;
const ID_LOCKDOWN: usize = 2;
const ID_ASK: usize = 3;
const ID_ALERTS: usize = 4;
const ID_QUIT: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayEvent {
    Show,
    ToggleLockdown,
    ToggleAsk,
    OpenAlerts,
    Quit,
}

static HWND_TRAY: AtomicIsize = AtomicIsize::new(0);
static EVENTS: Mutex<Vec<TrayEvent>> = Mutex::new(Vec::new());
static TOOLTIP: Mutex<String> = Mutex::new(String::new());
static BALLOONS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
/// (lockdown on, ask mode on) for the menu's check marks.
static MENU: Mutex<(bool, bool)> = Mutex::new((false, false));
static CTX: Mutex<Option<eframe::egui::Context>> = Mutex::new(None);

fn hwnd() -> HWND {
    HWND_TRAY.load(Ordering::SeqCst) as HWND
}

pub fn active() -> bool {
    !hwnd().is_null()
}

/// Put the icon in the tray (once). `ctx` is woken whenever the user clicks.
pub fn start(ctx: eframe::egui::Context) {
    if active() {
        return;
    }
    *CTX.lock() = Some(ctx);
    std::thread::Builder::new()
        .name("reeper-tray".into())
        .spawn(run)
        .ok();
}

pub fn stop() {
    let h = hwnd();
    if !h.is_null() {
        unsafe { PostMessageW(h, WM_QUIT_TRAY, 0, 0) };
    }
}

pub fn set_tooltip(text: &str) {
    let h = hwnd();
    if h.is_null() {
        return;
    }
    let mut t = TOOLTIP.lock();
    if *t == text {
        return;
    }
    *t = text.to_string();
    drop(t);
    unsafe { PostMessageW(h, WM_UPDATE, 0, 0) };
}

pub fn set_menu(lockdown: bool, ask: bool) {
    *MENU.lock() = (lockdown, ask);
}

pub fn balloon(title: &str, body: &str) {
    let h = hwnd();
    if h.is_null() {
        return;
    }
    BALLOONS.lock().push((title.to_string(), body.to_string()));
    unsafe { PostMessageW(h, WM_BALLOON, 0, 0) };
}

pub fn take_events() -> Vec<TrayEvent> {
    std::mem::take(&mut *EVENTS.lock())
}

fn push_event(e: TrayEvent) {
    EVENTS.lock().push(e);
    if let Some(ctx) = CTX.lock().as_ref() {
        ctx.request_repaint();
    }
}

fn copy_wide(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

fn make_icon() -> HICON {
    const N: u32 = 32;
    let rgba = crate::util::icon_rgba(N);
    // GDI wants bottom-up rows in BGRA.
    let mut xor = Vec::with_capacity(rgba.len());
    for y in (0..N as usize).rev() {
        for x in 0..N as usize {
            let i = (y * N as usize + x) * 4;
            xor.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    let and = vec![0u8; (N * N / 8) as usize];
    unsafe {
        CreateIcon(
            GetModuleHandleW(std::ptr::null()),
            N as i32,
            N as i32,
            1,
            32,
            and.as_ptr(),
            xor.as_ptr(),
        )
    }
}

fn base_nid(h: HWND) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = h;
    nid.uID = 1;
    nid
}

fn run() {
    let class = to_wide("ReeperTrayWindow");
    let title = to_wide("Reeper tray");
    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: std::ptr::null_mut(),
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class.as_ptr(),
    };
    unsafe { RegisterClassW(&wc) };
    let h = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        )
    };
    if h.is_null() {
        log::warn!("tray: cannot create message window");
        return;
    }
    HWND_TRAY.store(h as isize, Ordering::SeqCst);

    let icon = make_icon();
    let mut nid = base_nid(h);
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = icon;
    copy_wide(&mut nid.szTip, "Reeper Firewall");
    unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
    nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
    unsafe { Shell_NotifyIconW(NIM_SETVERSION, &nid) };

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    let nid = base_nid(h);
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &nid);
        if !icon.is_null() {
            DestroyIcon(icon);
        }
    }
    HWND_TRAY.store(0, Ordering::SeqCst);
}

fn show_menu(h: HWND) {
    let (lockdown, ask) = *MENU.lock();
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    let add = |flags: u32, id: usize, text: &str| {
        let w = to_wide(text);
        unsafe { AppendMenuW(menu, flags, id, w.as_ptr()) };
    };
    add(MF_STRING, ID_SHOW, "Show Reeper");
    add(MF_STRING, ID_ALERTS, "Alerts");
    add(MF_SEPARATOR, 0, "");
    add(
        MF_STRING | if lockdown { MF_CHECKED } else { 0 },
        ID_LOCKDOWN,
        "Lockdown (block all outbound)",
    );
    add(
        MF_STRING | if ask { MF_CHECKED } else { 0 },
        ID_ASK,
        "Ask mode (hold new programs)",
    );
    add(MF_SEPARATOR, 0, "");
    add(MF_STRING, ID_QUIT, "Quit Reeper");
    let mut pt = POINT { x: 0, y: 0 };
    unsafe {
        GetCursorPos(&mut pt);
        // Needed so the menu closes when the user clicks elsewhere.
        SetForegroundWindow(h);
    }
    let cmd = unsafe {
        TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            h,
            std::ptr::null(),
        )
    };
    unsafe {
        PostMessageW(h, WM_NULL, 0, 0);
        DestroyMenu(menu);
    }
    match cmd as usize {
        ID_SHOW => push_event(TrayEvent::Show),
        ID_LOCKDOWN => push_event(TrayEvent::ToggleLockdown),
        ID_ASK => push_event(TrayEvent::ToggleAsk),
        ID_ALERTS => push_event(TrayEvent::OpenAlerts),
        ID_QUIT => push_event(TrayEvent::Quit),
        _ => {}
    }
}

unsafe extern "system" fn wndproc(h: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lparam & 0xFFFF) as u32;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_SELECT | NIN_KEYSELECT => {
                    push_event(TrayEvent::Show)
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    // Build the menu outside the callback.
                    PostMessageW(h, WM_MENU, 0, 0);
                }
                NIN_BALLOONUSERCLICK => push_event(TrayEvent::OpenAlerts),
                _ => {}
            }
            0
        }
        WM_MENU => {
            show_menu(h);
            0
        }
        WM_UPDATE => {
            let mut nid = base_nid(h);
            nid.uFlags = NIF_TIP | NIF_SHOWTIP;
            let text = TOOLTIP.lock().clone();
            copy_wide(&mut nid.szTip, &text);
            Shell_NotifyIconW(NIM_MODIFY, &nid);
            0
        }
        WM_BALLOON => {
            let next = {
                let mut b = BALLOONS.lock();
                if b.is_empty() {
                    None
                } else {
                    Some(b.remove(0))
                }
            };
            if let Some((title, body)) = next {
                let mut nid = base_nid(h);
                nid.uFlags = NIF_INFO;
                nid.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
                copy_wide(&mut nid.szInfoTitle, &title);
                copy_wide(&mut nid.szInfo, &body);
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
            0
        }
        WM_QUIT_TRAY => {
            DestroyWindow(h);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(h, msg, wparam, lparam),
    }
}
