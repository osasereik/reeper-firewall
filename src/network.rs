//! Which network are we on? The Wi-Fi name when connected, otherwise the
//! name of the first wired adapter that is up. Profiles match on this.

#[cfg(windows)]
pub fn current() -> String {
    if let Some(ssid) = platform::wifi_ssid() {
        return ssid;
    }
    platform::wired_name().unwrap_or_default()
}

#[cfg(not(windows))]
pub fn current() -> String {
    // NetworkManager knows the connection name (the SSID for Wi-Fi).
    if let Ok(out) = crate::util::run_quiet(
        "nmcli",
        &["-t", "-f", "NAME,TYPE,DEVICE", "connection", "show", "--active"],
    ) {
        let mut best: Option<String> = None;
        for line in out.lines() {
            let mut it = line.split(':');
            let name = it.next().unwrap_or("").trim();
            let ty = it.next().unwrap_or("");
            let dev = it.next().unwrap_or("");
            if name.is_empty() || dev == "lo" || ty.contains("loopback") || ty.contains("bridge") {
                continue;
            }
            if ty.contains("wireless") {
                return name.to_string();
            }
            best.get_or_insert(name.to_string());
        }
        if let Some(b) = best {
            return b;
        }
    }
    if let Ok(out) = crate::util::run_quiet("iwgetid", &["-r"]) {
        let s = out.trim();
        if !s.is_empty() {
            return s.to_string();
        }
    }
    String::new()
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::NetworkManagement::WiFi::*;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    pub fn wifi_ssid() -> Option<String> {
        let mut version = 0u32;
        let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        if unsafe { WlanOpenHandle(2, std::ptr::null(), &mut version, &mut h) } != 0 {
            return None;
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        let mut found = None;
        if unsafe { WlanEnumInterfaces(h, std::ptr::null(), &mut list) } == 0 && !list.is_null() {
            let n = unsafe { (*list).dwNumberOfItems } as usize;
            let first = unsafe { (*list).InterfaceInfo.as_ptr() };
            for i in 0..n {
                let info = unsafe { &*first.add(i) };
                if info.isState != wlan_interface_state_connected {
                    continue;
                }
                let mut size = 0u32;
                let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
                let r = unsafe {
                    WlanQueryInterface(
                        h,
                        &info.InterfaceGuid,
                        wlan_intf_opcode_current_connection,
                        std::ptr::null(),
                        &mut size,
                        &mut data,
                        std::ptr::null_mut(),
                    )
                };
                if r == 0 && !data.is_null() {
                    let attrs = unsafe { &*(data as *const WLAN_CONNECTION_ATTRIBUTES) };
                    let ssid = &attrs.wlanAssociationAttributes.dot11Ssid;
                    let len = (ssid.uSSIDLength as usize).min(32);
                    let name = String::from_utf8_lossy(&ssid.ucSSID[..len]).trim().to_string();
                    unsafe { WlanFreeMemory(data) };
                    if !name.is_empty() {
                        found = Some(name);
                        break;
                    }
                }
            }
            unsafe { WlanFreeMemory(list as *const _) };
        }
        unsafe { WlanCloseHandle(h, std::ptr::null()) };
        found
    }

    pub fn wired_name() -> Option<String> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buf: Vec<u8> = vec![0; size as usize];
        for _ in 0..3 {
            let r = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    flags,
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                    &mut size,
                )
            };
            if r == 0 {
                break;
            }
            if r == 111 {
                // ERROR_BUFFER_OVERFLOW
                buf.resize(size as usize, 0);
                continue;
            }
            return None;
        }
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let a = unsafe { &*p };
            let up = a.OperStatus == IfOperStatusUp;
            let real = a.IfType != IF_TYPE_SOFTWARE_LOOPBACK && a.IfType != IF_TYPE_TUNNEL;
            if up && real && !a.FirstUnicastAddress.is_null() {
                let name = wide_to_string(a.FriendlyName);
                let desc = wide_to_string(a.Description).to_lowercase();
                let virtual_ = desc.contains("virtual")
                    || desc.contains("vmware")
                    || desc.contains("hyper-v")
                    || desc.contains("tap-")
                    || desc.contains("wintun")
                    || desc.contains("bluetooth");
                if !name.is_empty() && !virtual_ {
                    return Some(name);
                }
            }
            p = a.Next;
        }
        None
    }

    fn wide_to_string(p: *mut u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut len = 0;
        unsafe {
            while *p.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }
}
