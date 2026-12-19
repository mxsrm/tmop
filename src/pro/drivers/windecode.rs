//! The decoding half of the Windows driver and service list (#244): the buffers
//! `EnumServicesStatusExW` (`SC_ENUM_PROCESS_INFO`) and `QueryServiceConfigW` fill, read with no
//! system call and no `unsafe`, so they run on a captured list (`tests/fixtures/windows`), on
//! replies cut short and on any bytes a property test makes up. Both hold absolute pointers to
//! strings in the same buffer, turned into offsets with the address the system filled it at
//! (`base`), as the PDH arrays in `metrics::windecode`.
//!
//! Layouts of 64-bit Windows:
//! * `ENUM_SERVICE_STATUS_PROCESSW` (56 bytes): `lpServiceName` (0) and `lpDisplayName` (8),
//!   then `SERVICE_STATUS_PROCESS`: `dwServiceType` (16), `dwCurrentState` (20),
//!   `dwControlsAccepted` (24), the exit codes, check point and wait hint, `dwProcessId` (44),
//!   `dwServiceFlags` (48).
//! * `QUERY_SERVICE_CONFIGW` (64 bytes): `dwServiceType` (0), `dwStartType` (4),
//!   `dwErrorControl` (8), `lpBinaryPathName` (16), then the load order group, tag,
//!   dependencies, start name and display name, which the reader does not take.

#![cfg_attr(not(windows), allow(dead_code))]
#![deny(unsafe_code)]

use crate::metrics::windecode::{u32_at, u64_at, utf16, wide_z};

pub(crate) const ENUM_SERVICE_STATUS_PROCESS: usize = 56;
pub(crate) const QUERY_SERVICE_CONFIG: usize = 64;

/// One entry of the list as the Service Control Manager gave it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServiceEntry {
    pub name: String,
    /// "" when the entry has none that can be read.
    pub display: String,
    pub service_type: u32,
    pub state: u32,
    pub controls_accepted: u32,
    pub pid: u32,
}

/// The text a string pointer of `buf` (filled at `base`) names: `Some("")` for a null pointer,
/// `None` when it points outside the buffer, has no NUL before the end or is not UTF-16.
fn text(buf: &[u8], base: usize, ptr: u64) -> Option<String> {
    if ptr == 0 {
        return Some(String::new());
    }
    wide_z(buf, base, usize::try_from(ptr).ok()?).and_then(utf16)
}

/// The `count` entries of an `EnumServicesStatusExW` reply, as many as the buffer holds. An entry
/// whose name cannot be read is left out (it cannot be asked for its configuration or acted on;
/// rule 53), as is one with an empty name.
pub fn decode_services(buf: &[u8], base: usize, count: usize) -> Vec<ServiceEntry> {
    let n = count.min(buf.len() / ENUM_SERVICE_STATUS_PROCESS);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let at = i * ENUM_SERVICE_STATUS_PROCESS;
        let field = |o: usize| u32_at(buf, at + o).unwrap_or(0);
        let Some(name) = u64_at(buf, at).and_then(|p| text(buf, base, p)).filter(|n| !n.is_empty()) else { continue };
        let display = u64_at(buf, at + 8).and_then(|p| text(buf, base, p)).unwrap_or_default();
        out.push(ServiceEntry { name, display, service_type: field(16), state: field(20), controls_accepted: field(24), pid: field(44) });
    }
    out
}

/// The start type and image path of a `QueryServiceConfigW` reply filled at `base` (the path ""
/// when the service names none). `None` when the reply is cut short or the path's pointer does
/// not lead to a string inside it: no reading, not a path made up.
pub fn decode_service_config(buf: &[u8], base: usize) -> Option<(u32, String)> {
    if buf.len() < QUERY_SERVICE_CONFIG {
        return None;
    }
    Some((u32_at(buf, 4)?, text(buf, base, u64_at(buf, 16)?)?))
}

#[cfg(test)]
pub(crate) mod fixture {
    //! Scrubbing a captured driver list: only drivers that are part of Windows keep their names.

    use super::*;

    /// Kernel drivers that ship with Windows: a captured list keeps these (those present), and a
    /// few others renamed `driverNN`.
    pub const WINDOWS_DRIVERS: &[&str] = &[
        "ACPI", "afd", "Beep", "CLFS", "disk", "fvevol", "HTTP", "kbdclass", "mouclass", "msisadrv", "Ntfs", "Null", "partmgr", "pci", "storahci", "stornvme", "Tcpip", "volmgr", "volsnap", "WdFilter",
    ];
    /// How many drivers that are not in [`WINDOWS_DRIVERS`] a capture keeps, renamed.
    pub const OTHERS: usize = 3;

    /// One entry as a scrubbed capture holds it: its fields as captured (from 16 on), its name.
    fn pack(entries: &[(Vec<u8>, String)], base: usize) -> Vec<u8> {
        let mut out = vec![0u8; entries.len() * ENUM_SERVICE_STATUS_PROCESS];
        for (i, (raw, name)) in entries.iter().enumerate() {
            let at = i * ENUM_SERVICE_STATUS_PROCESS;
            out[at + 16..at + ENUM_SERVICE_STATUS_PROCESS].copy_from_slice(&raw[16..]);
            // The display name is the name: a captured one could be localized or name a vendor.
            for o in [0, 8] {
                let ptr = (base + out.len()) as u64;
                out[at + o..at + o + 8].copy_from_slice(&ptr.to_le_bytes());
                out.extend(name.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()));
            }
        }
        out
    }

    /// A captured `EnumServicesStatusExW` reply (`count` entries, filled at `base`) scrubbed: the
    /// drivers of [`WINDOWS_DRIVERS`] in their order and [`OTHERS`] more renamed `driver01`... after them,
    /// each display name set to its name, the strings packed after the entries and the pointers
    /// rewritten for `new_base`. Returns the buffer and its count.
    pub fn scrub_services(buf: &[u8], base: usize, count: usize, new_base: usize) -> (Vec<u8>, usize) {
        let (mut kept, mut renamed) = (Vec::new(), Vec::new());
        let mut others = 0;
        for i in 0..count.min(buf.len() / ENUM_SERVICE_STATUS_PROCESS) {
            let raw = buf[i * ENUM_SERVICE_STATUS_PROCESS..(i + 1) * ENUM_SERVICE_STATUS_PROCESS].to_vec();
            let Some(name) = u64_at(&raw, 0).and_then(|p| text(buf, base, p)) else { continue };
            if WINDOWS_DRIVERS.contains(&name.as_str()) {
                kept.push((raw, name));
            } else if others < OTHERS {
                others += 1;
                renamed.push((raw, format!("driver{others:02}")));
            }
        }
        // The renamed ones last: their place in the (sorted) list would hint at their names.
        kept.extend(renamed);
        (pack(&kept, new_base), kept.len())
    }

    /// A captured `QueryServiceConfigW` reply of a driver in [`WINDOWS_DRIVERS`]: its fixed part
    /// and image path as captured, the other strings (load order group, dependencies, start name,
    /// display name) left out (their pointers null), the path packed after the structure for
    /// `new_base`.
    pub fn scrub_service_config(buf: &[u8], base: usize, new_base: usize) -> Vec<u8> {
        let path = text(buf, base, u64_at(buf, 16).unwrap()).unwrap();
        let mut out = buf[..QUERY_SERVICE_CONFIG].to_vec();
        for o in [24, 40, 48, 56] {
            out[o..o + 8].fill(0);
        }
        out[16..24].copy_from_slice(&((new_base + QUERY_SERVICE_CONFIG) as u64).to_le_bytes());
        out.extend(path.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::windecode::fixture::{load, read, NEUTRAL_BASE};

    /// The kernel drivers of the capturing machine (Windows 11): those that ship with Windows,
    /// and three others renamed, as the capture scrubbed them.
    #[test]
    fn drivers_captured() {
        let file = load("services_drivers.bin");
        let (base, count, b) = read(&file);
        assert_eq!(base, NEUTRAL_BASE);
        let list = decode_services(b, base, count);
        assert_eq!(list.len(), count);
        let names: Vec<&str> = list.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"disk") && names.contains(&"Ntfs") && names.contains(&"driver01"), "{names:?}");
        assert!(list.iter().all(|s| s.display == s.name && s.pid == 0 && s.service_type & 0x3 != 0), "kernel or file system drivers, no process");
        let disk = list.iter().find(|s| s.name == "disk").unwrap();
        assert_eq!(super::super::state_name(disk.state), "Running");
        assert_eq!(super::super::kind_name(disk.service_type), "Kernel");
        let ntfs = list.iter().find(|s| s.name == "Ntfs").unwrap();
        assert_eq!(super::super::kind_name(ntfs.service_type), "File system");
    }

    #[test]
    fn driver_config_captured() {
        let file = load("service_config_disk.bin");
        let (base, _, b) = read(&file);
        let (start, path) = decode_service_config(b, base).unwrap();
        assert_eq!(super::super::start_name(start), "Boot");
        assert_eq!(path, r"\SystemRoot\System32\drivers\disk.sys");
        // Read at another address the path's pointer is outside the buffer: no reading.
        assert_eq!(decode_service_config(b, base + 0x1000), None);
    }

    /// Replies hand-written in the documented layout: a service without a display name, one whose
    /// name pointer leads outside the buffer (left out), one with an empty name (left out), a
    /// count larger than the buffer holds; a configuration without an image path.
    #[test]
    fn services_hand_written() {
        let base = 0x2000;
        let mut b = vec![0u8; 4 * ENUM_SERVICE_STATUS_PROCESS];
        let string = |b: &mut Vec<u8>, s: &str| {
            let p = (base + b.len()) as u64;
            b.extend(s.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()));
            p
        };
        let (a, d, empty) = (string(&mut b, "Spooler"), string(&mut b, "Print Spooler"), string(&mut b, ""));
        let set = |b: &mut Vec<u8>, i: usize, o: usize, v: u64| b[i * ENUM_SERVICE_STATUS_PROCESS + o..][..8].copy_from_slice(&v.to_le_bytes());
        set(&mut b, 0, 0, a);
        set(&mut b, 0, 8, d);
        b[16..20].copy_from_slice(&0x10u32.to_le_bytes());
        b[20..24].copy_from_slice(&4u32.to_le_bytes());
        b[44..48].copy_from_slice(&1234u32.to_le_bytes());
        set(&mut b, 1, 0, a);
        set(&mut b, 2, 0, 0x10);
        set(&mut b, 3, 0, empty);
        let list = decode_services(&b, base, 9);
        assert_eq!(list, [ServiceEntry { name: "Spooler".into(), display: "Print Spooler".into(), service_type: 0x10, state: 4, controls_accepted: 0, pid: 1234 }, ServiceEntry { name: "Spooler".into(), ..Default::default() }]);
        let mut cfg = vec![0u8; QUERY_SERVICE_CONFIG];
        cfg[4..8].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(decode_service_config(&cfg, base), Some((3, String::new())));
        assert_eq!(decode_service_config(&cfg[..QUERY_SERVICE_CONFIG - 1], base), None);
    }

    /// The captures cut at every length: no panic, the list a prefix of the whole one (an entry
    /// whose name was cut off is left out), the configuration whole or none.
    #[test]
    fn captures_cut_short() {
        let file = load("services_drivers.bin");
        let (base, count, b) = read(&file);
        let whole = decode_services(b, base, count);
        for cut in 0..b.len() {
            let part = decode_services(&b[..cut], base, count);
            assert!(part.iter().all(|p| whole.iter().any(|w| w.name == p.name && w.state == p.state)), "cut at {cut}");
        }
        let file = load("service_config_disk.bin");
        let (base, _, b) = read(&file);
        for cut in 0..b.len() {
            assert_eq!(decode_service_config(&b[..cut], base), None, "cut at {cut}");
        }
    }

    /// The offsets above are the SDK's.
    #[cfg(windows)]
    #[test]
    fn the_offsets_are_the_sdks() {
        use std::mem::{offset_of, size_of};
        use windows::Win32::System::Services::{ENUM_SERVICE_STATUS_PROCESSW as E, QUERY_SERVICE_CONFIGW as Q, SERVICE_STATUS_PROCESS as S};
        let s = offset_of!(E, ServiceStatusProcess);
        assert_eq!((size_of::<E>(), offset_of!(E, lpServiceName), offset_of!(E, lpDisplayName), s), (ENUM_SERVICE_STATUS_PROCESS, 0, 8, 16));
        assert_eq!((s + offset_of!(S, dwServiceType), s + offset_of!(S, dwCurrentState), s + offset_of!(S, dwControlsAccepted), s + offset_of!(S, dwProcessId)), (16, 20, 24, 44));
        assert_eq!((size_of::<Q>(), offset_of!(Q, dwStartType), offset_of!(Q, lpBinaryPathName)), (QUERY_SERVICE_CONFIG, 4, 16));
        assert_eq!((offset_of!(Q, lpLoadOrderGroup), offset_of!(Q, lpDependencies), offset_of!(Q, lpServiceStartName), offset_of!(Q, lpDisplayName)), (24, 40, 48, 56));
    }
}

#[cfg(test)]
mod props {
    //! Rule 53 for the service list: any bytes, any count, any base address decode without a
    //! panic, never more entries than the count or the buffer holds and never an entry without a
    //! name. Run by `scripts/property-tests.sh` with the other `props` modules.

    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(crate::metrics::props::config(256))]

        #[test]
        fn service_lists_of_any_bytes(buf in proptest::collection::vec(any::<u8>(), 0..600), count in 0usize..20, base in any::<usize>()) {
            for base in [base, buf.as_ptr() as usize] {
                let list = decode_services(&buf, base, count);
                prop_assert!(list.len() <= count.min(buf.len() / ENUM_SERVICE_STATUS_PROCESS));
                prop_assert!(list.iter().all(|s| !s.name.is_empty()));
                let _ = decode_service_config(&buf, base);
            }
            prop_assert_eq!(decode_service_config(&buf, base).is_some() && buf.len() < QUERY_SERVICE_CONFIG, false);
        }
    }
}
