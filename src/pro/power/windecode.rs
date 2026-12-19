//! The decoding half of the Windows battery queries (#244): what `GetSystemPowerStatus`,
//! `CallNtPowerInformation(SystemBatteryState)` and the battery driver's
//! `IOCTL_BATTERY_QUERY_INFORMATION` (`BatteryInformation`) filled in, turned into the parsers'
//! inputs ([`WinStatus`], [`WinState`], [`Cell`]) with no system call and no `unsafe`, so it runs
//! on every OS, on replies captured on a machine without a battery (`tests/fixtures/windows`), on
//! replies written by hand from Microsoft's documentation for a laptop, and on any bytes a
//! property test makes up. A reply shorter than its structure is no reading (rule 53).
//!
//! Layouts as documented (all fields little-endian, no padding):
//! * `SYSTEM_POWER_STATUS` (12 bytes): `ACLineStatus`, `BatteryFlag`, `BatteryLifePercent`,
//!   `SystemStatusFlag` (u8 each), `BatteryLifeTime` and `BatteryFullLifeTime` (u32).
//! * `SYSTEM_BATTERY_STATE` (32 bytes): `AcOnLine`, `BatteryPresent`, `Charging`, `Discharging`
//!   (u8 each), 3 spare bytes and `Tag` (u8), then `MaxCapacity`, `RemainingCapacity`, `Rate`,
//!   `EstimatedTime`, `DefaultAlert1`, `DefaultAlert2` (u32 each).
//! * `BATTERY_INFORMATION` (36 bytes): `Capabilities` (u32), `Technology` (u8), 3 reserved bytes,
//!   `Chemistry` (4 bytes), then `DesignedCapacity`, `FullChargedCapacity`, `DefaultAlert1`,
//!   `DefaultAlert2`, `CriticalBias`, `CycleCount` (u32 each).

#![cfg_attr(not(windows), allow(dead_code))]
#![deny(unsafe_code)]

use super::parse::{Cell, WinState, WinStatus};

pub(crate) const SYSTEM_POWER_STATUS: usize = 12;
pub(crate) const SYSTEM_BATTERY_STATE: usize = 32;
pub(crate) const BATTERY_INFORMATION: usize = 36;
/// `BATTERY_CAPACITY_RELATIVE` in `Capabilities`.
pub(crate) const BATTERY_CAPACITY_RELATIVE: u32 = 0x4000_0000;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The AC line (`None`: unknown, 255 or another value) and the battery fields of a
/// `SYSTEM_POWER_STATUS`; `None` when the reply is cut short.
pub fn decode_power_status(b: &[u8]) -> Option<(Option<bool>, WinStatus)> {
    if b.len() < SYSTEM_POWER_STATUS {
        return None;
    }
    let ac = match b[0] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    Some((ac, WinStatus { battery_flag: b[1], life_percent: b[2], life_time: u32_at(b, 4)? }))
}

/// The fields of a `SYSTEM_BATTERY_STATE` the battery reading takes; `None` when the reply is cut
/// short.
pub fn decode_battery_state(b: &[u8]) -> Option<WinState> {
    if b.len() < SYSTEM_BATTERY_STATE {
        return None;
    }
    Some(WinState { charging: b[2] != 0, max_capacity: u32_at(b, 8)?, remaining_capacity: u32_at(b, 12)?, rate: u32_at(b, 16)? })
}

/// The fields of a `BATTERY_INFORMATION` battery health takes; `None` when the reply is cut short
/// (the driver returned fewer bytes than the structure).
pub fn decode_battery_information(b: &[u8]) -> Option<Cell> {
    if b.len() < BATTERY_INFORMATION {
        return None;
    }
    Some(Cell { relative: u32_at(b, 0)? & BATTERY_CAPACITY_RELATIVE != 0, designed: u32_at(b, 12)?, full_charged: u32_at(b, 16)?, cycles: u32_at(b, 32)? })
}

#[cfg(test)]
mod tests {
    use super::super::parse::{cell_health, windows_battery, BATTERY_UNKNOWN, BATTERY_UNKNOWN_RATE};
    use super::*;
    use crate::metrics::windecode::fixture::{load, read};

    /// This machine has no battery (captured): the AC line is on and the flag says "no system
    /// battery" (128), so there is no battery reading at all, and `SystemBatteryState` says none
    /// is present.
    #[test]
    fn a_machine_without_a_battery_captured() {
        let file = load("system_power_status.bin");
        let (ac, status) = decode_power_status(read(&file).2).unwrap();
        assert_eq!((ac, status.battery_flag), (Some(true), 128));
        assert_eq!(windows_battery(status, None), None);
        let file = load("system_battery_state.bin");
        let b = read(&file).2;
        assert_eq!(b[1], 0, "BatteryPresent");
        let state = decode_battery_state(b).unwrap();
        assert!(!state.charging);
        assert_eq!(windows_battery(status, Some(state)), None);
    }

    fn power_status(ac: u8, flag: u8, percent: u8, life: u32) -> Vec<u8> {
        [&[ac, flag, percent, 0][..], &life.to_le_bytes(), &u32::MAX.to_le_bytes()].concat()
    }

    fn battery_state(charging: bool, max: u32, remaining: u32, rate: u32) -> Vec<u8> {
        let mut b = vec![0u8; SYSTEM_BATTERY_STATE];
        b[0] = u8::from(charging);
        b[1] = 1;
        b[2] = u8::from(charging);
        b[3] = u8::from(!charging);
        for (at, v) in [(8, max), (12, remaining), (16, rate), (20, u32::MAX)] {
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn battery_information(capabilities: u32, chemistry: &[u8; 4], designed: u32, full: u32, cycles: u32) -> Vec<u8> {
        let mut b = vec![0u8; BATTERY_INFORMATION];
        b[0..4].copy_from_slice(&capabilities.to_le_bytes());
        b[4] = 1; // Technology: rechargeable
        b[8..12].copy_from_slice(chemistry);
        for (at, v) in [(12, designed), (16, full), (20, designed / 10), (24, designed / 20), (32, cycles)] {
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// A laptop discharging, hand-written from Microsoft's documentation (this machine has no
    /// battery): 64 %, 1 h 30 min left, 9.2 W drawn from 32 of 50 Wh, a lithium-ion battery
    /// designed for 57 Wh with 312 cycles.
    #[test]
    fn a_laptop_on_battery_hand_written() {
        let (ac, status) = decode_power_status(&power_status(0, 1, 64, 5400)).unwrap();
        assert_eq!(ac, Some(false));
        let state = decode_battery_state(&battery_state(false, 50_000, 32_000, (-9200i32) as u32)).unwrap();
        let b = windows_battery(status, Some(state)).unwrap();
        assert_eq!((b.percent, b.charging, b.rate_mw, b.remaining_mwh, b.full_mwh, b.seconds_left), (Some(64), false, Some(-9200), Some(32_000), Some(50_000), Some(5400)));
        let cell = decode_battery_information(&battery_information(0x8000_0000, b"LION", 57_000, 50_000, 312)).unwrap();
        assert_eq!(cell, Cell { relative: false, designed: 57_000, full_charged: 50_000, cycles: 312 });
        let h = cell_health(&[cell]);
        assert_eq!((h.capacities, h.cycles), (Some((57_000, 50_000)), Some(312)));
    }

    /// The driver's "unknown" values, hand-written: an unknown charge (255) and life time, an
    /// unknown rate and capacities, a battery in relative units that does not count cycles. Each
    /// is no reading, never 0 or 100 % (rule 49).
    #[test]
    fn unknown_values_hand_written() {
        let (ac, status) = decode_power_status(&power_status(255, 8, 255, u32::MAX)).unwrap();
        assert_eq!(ac, None);
        let state = decode_battery_state(&battery_state(true, BATTERY_UNKNOWN, BATTERY_UNKNOWN, BATTERY_UNKNOWN_RATE)).unwrap();
        let b = windows_battery(status, Some(state)).unwrap();
        assert_eq!((b.percent, b.charging, b.rate_mw, b.remaining_mwh, b.full_mwh, b.seconds_left), (None, true, None, None, None, None));
        let cell = decode_battery_information(&battery_information(BATTERY_CAPACITY_RELATIVE, b"PbAc", 100, 87, 0)).unwrap();
        assert!(cell.relative);
        let h = cell_health(&[cell]);
        assert_eq!((h.capacities, h.relative_health, h.cycles), (None, Some(87), None));
        let unknown = decode_battery_information(&battery_information(0, b"LION", BATTERY_UNKNOWN, BATTERY_UNKNOWN, BATTERY_UNKNOWN)).unwrap();
        assert_eq!(cell_health(&[unknown]), Default::default());
    }

    /// Every reply cut short is no reading: whole or nothing.
    #[test]
    fn replies_cut_short() {
        let (status, state, info) = (power_status(1, 1, 50, 60), battery_state(true, 1, 1, 1), battery_information(0, b"LION", 1, 1, 1));
        let (captured_status, captured_state) = (load("system_power_status.bin"), load("system_battery_state.bin"));
        for (full, is_some) in [
            (&status[..], &(|b: &[u8]| decode_power_status(b).is_some()) as &dyn Fn(&[u8]) -> bool),
            (&state[..], &|b: &[u8]| decode_battery_state(b).is_some()),
            (&info[..], &|b: &[u8]| decode_battery_information(b).is_some()),
            (read(&captured_status).2, &|b: &[u8]| decode_power_status(b).is_some()),
            (read(&captured_state).2, &|b: &[u8]| decode_battery_state(b).is_some()),
        ] {
            assert!(is_some(full));
            for cut in 0..full.len() {
                assert!(!is_some(&full[..cut]), "cut at {cut} of {}", full.len());
            }
        }
    }

    /// The offsets above are the SDK's, as the `windows` crate lays the structures out.
    #[cfg(windows)]
    #[test]
    fn the_offsets_are_the_sdks() {
        use std::mem::{offset_of, size_of};
        use windows::Win32::System::Power::{BATTERY_INFORMATION as BI, SYSTEM_BATTERY_STATE as SBS, SYSTEM_POWER_STATUS as SPS};
        assert_eq!((size_of::<SPS>(), offset_of!(SPS, BatteryFlag), offset_of!(SPS, BatteryLifePercent), offset_of!(SPS, BatteryLifeTime)), (SYSTEM_POWER_STATUS, 1, 2, 4));
        assert_eq!((size_of::<SBS>(), offset_of!(SBS, Charging), offset_of!(SBS, MaxCapacity), offset_of!(SBS, RemainingCapacity), offset_of!(SBS, Rate)), (SYSTEM_BATTERY_STATE, 2, 8, 12, 16));
        assert_eq!((size_of::<BI>(), offset_of!(BI, Capabilities), offset_of!(BI, DesignedCapacity), offset_of!(BI, FullChargedCapacity), offset_of!(BI, CycleCount)), (BATTERY_INFORMATION, 0, 12, 16, 32));
        assert_eq!(BATTERY_CAPACITY_RELATIVE, windows::Win32::System::Power::BATTERY_CAPACITY_RELATIVE);
    }
}

#[cfg(test)]
mod props {
    //! Rule 53 for the battery replies: any bytes decode without a panic, a reply shorter than
    //! its structure is no reading, and the battery reading made of any decoded reply has a
    //! charge in 0-100 % or none. Run by `scripts/property-tests.sh` with the other `props`
    //! modules.

    use super::super::parse::{cell_health, windows_battery};
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(crate::metrics::props::config(256))]

        #[test]
        fn battery_replies_of_any_bytes(status in proptest::collection::vec(any::<u8>(), 0..16), state in proptest::collection::vec(any::<u8>(), 0..40), info in proptest::collection::vec(any::<u8>(), 0..40)) {
            let st = decode_power_status(&status);
            prop_assert_eq!(st.is_some(), status.len() >= SYSTEM_POWER_STATUS);
            let state = decode_battery_state(&state);
            let cell = decode_battery_information(&info);
            prop_assert_eq!(cell.is_some(), info.len() >= BATTERY_INFORMATION);
            if let Some((_, st)) = st {
                if let Some(b) = windows_battery(st, state) {
                    prop_assert!(b.percent.is_none_or(|p| p <= 100), "{:?}", b.percent);
                }
            }
            let h = cell_health(&cell.into_iter().collect::<Vec<_>>());
            prop_assert!(h.capacities.is_none_or(|(d, f)| d > 0 && f > 0));
        }
    }
}
