//! NVIDIA GPUs through NVML, loaded at run time: `dlopen("libnvidia-ml.so.1")` on Linux (installed
//! with the driver, also under WSL) and `nvml.dll` from System32 on Windows, so the binary has no
//! link-time NVIDIA dependency and runs without it. Plain library loading keeps this to a handful
//! of symbols with no new crate.

use super::procfs::GpuDev;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr};

type Device = *mut c_void;
const SUCCESS: c_int = 0;
/// `NVML_TEMPERATURE_GPU`.
const TEMPERATURE_GPU: c_uint = 0;
/// `NVML_CLOCK_GRAPHICS`.
const CLOCK_GRAPHICS: c_uint = 0;
/// `NVML_DEVICE_NAME_V2_BUFFER_SIZE`.
const NAME_LEN: usize = 96;

/// `nvmlUtilization_t`; `memory` (memory-controller busy %) is not shown.
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)]
struct Utilization {
    gpu: c_uint,
    memory: c_uint,
}

/// `nvmlMemory_t` (bytes).
#[repr(C)]
#[derive(Default)]
#[allow(dead_code)]
struct Memory {
    total: u64,
    free: u64,
    used: u64,
}

type InitFn = unsafe extern "C" fn() -> c_int;
type CountFn = unsafe extern "C" fn(*mut c_uint) -> c_int;
type HandleFn = unsafe extern "C" fn(c_uint, *mut Device) -> c_int;
type UtilFn = unsafe extern "C" fn(Device, *mut Utilization) -> c_int;
type MemFn = unsafe extern "C" fn(Device, *mut Memory) -> c_int;
/// `nvmlDeviceGetEncoderUtilization` / `...Decoder...`: (device, %, sampling period in µs).
type CodecFn = unsafe extern "C" fn(Device, *mut c_uint, *mut c_uint) -> c_int;
type NameFn = unsafe extern "C" fn(Device, *mut c_char, c_uint) -> c_int;
/// `nvmlDeviceGetTemperature` (°C) / `nvmlDeviceGetClockInfo` (MHz): (device, which, value).
type SensorFn = unsafe extern "C" fn(Device, c_uint, *mut c_uint) -> c_int;
/// `nvmlDeviceGetPowerUsage` (mW).
type PowerFn = unsafe extern "C" fn(Device, *mut c_uint) -> c_int;

/// A loaded and initialised NVML with the devices it found. The library stays loaded for the
/// life of the process (never `dlclose`d: NVML may keep threads of its own).
pub struct Nvml {
    devices: Vec<(Device, String)>,
    util: UtilFn,
    mem: MemFn,
    encoder: Option<CodecFn>,
    decoder: Option<CodecFn>,
    temperature: Option<SensorFn>,
    clock: Option<SensorFn>,
    power: Option<PowerFn>,
    shutdown: InitFn,
}

#[cfg(unix)]
fn open_library() -> Option<*mut c_void> {
    // SAFETY: dlopen with a valid C string.
    let lib = unsafe { libc::dlopen(c"libnvidia-ml.so.1".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    (!lib.is_null()).then_some(lib)
}

#[cfg(windows)]
fn open_library() -> Option<*mut c_void> {
    use windows::core::w;
    use windows::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    // System32 only: a nvml.dll beside TMOP or in the current directory must not be loaded.
    // SAFETY: a valid wide string and no reserved handle.
    unsafe { LoadLibraryExW(w!("nvml.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok().map(|m| m.0)
}

/// The symbol `name` of `lib`, null when it is missing.
#[cfg(unix)]
unsafe fn symbol(lib: *mut c_void, name: &CStr) -> *mut c_void {
    libc::dlsym(lib, name.as_ptr())
}

#[cfg(windows)]
unsafe fn symbol(lib: *mut c_void, name: &CStr) -> *mut c_void {
    use windows::core::PCSTR;
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::System::LibraryLoader::GetProcAddress;
    GetProcAddress(HMODULE(lib), PCSTR(name.as_ptr().cast())).map_or(std::ptr::null_mut(), |f| f as *mut c_void)
}

/// The symbol `name` (NUL-terminated) of `lib` as a function pointer of type `F`.
///
/// # Safety
/// `F` must be the symbol's C signature.
unsafe fn sym<F: Copy>(lib: *mut c_void, name: &CStr) -> Option<F> {
    let p = symbol(lib, name);
    // SAFETY: a non-null symbol of a function type is a function pointer of the same size.
    (!p.is_null()).then(|| std::mem::transmute_copy::<*mut c_void, F>(&p))
}

impl Nvml {
    /// None when the library is missing (no NVIDIA driver), fails to initialise or finds no GPU.
    pub fn load() -> Option<Nvml> {
        let lib = open_library()?;
        // SAFETY: the signatures below are NVML's (nvml.h, API v2+).
        unsafe {
            let init: InitFn = sym(lib, c"nvmlInit_v2")?;
            let shutdown: InitFn = sym(lib, c"nvmlShutdown")?;
            let count: CountFn = sym(lib, c"nvmlDeviceGetCount_v2")?;
            let handle: HandleFn = sym(lib, c"nvmlDeviceGetHandleByIndex_v2")?;
            let util: UtilFn = sym(lib, c"nvmlDeviceGetUtilizationRates")?;
            let mem: MemFn = sym(lib, c"nvmlDeviceGetMemoryInfo")?;
            let name: Option<NameFn> = sym(lib, c"nvmlDeviceGetName");
            if init() != SUCCESS {
                return None;
            }
            let mut n: c_uint = 0;
            let devices: Vec<(Device, String)> = if count(&mut n) == SUCCESS {
                (0..n.min(64))
                    .filter_map(|i| {
                        let mut d: Device = std::ptr::null_mut();
                        (handle(i, &mut d) == SUCCESS && !d.is_null()).then(|| (d, device_name(name, d)))
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if devices.is_empty() {
                shutdown();
                return None;
            }
            Some(Nvml {
                devices,
                util,
                mem,
                encoder: sym(lib, c"nvmlDeviceGetEncoderUtilization"),
                decoder: sym(lib, c"nvmlDeviceGetDecoderUtilization"),
                temperature: sym(lib, c"nvmlDeviceGetTemperature"),
                clock: sym(lib, c"nvmlDeviceGetClockInfo"),
                power: sym(lib, c"nvmlDeviceGetPowerUsage"),
                shutdown,
            })
        }
    }

    /// One reading per GPU: "Graphics" (time a kernel ran), "Encode" and "Decode" where the GPU
    /// reports them, memory and the sensors it has. A GPU whose utilisation query fails (e.g.
    /// lost) has no engines but may still report memory.
    pub fn read(&self) -> Vec<GpuDev> {
        self.devices
            .iter()
            .enumerate()
            .map(|(i, (d, name))| {
                let d = *d;
                let mut a = Answers::default();
                // SAFETY: `d` is a handle NVML returned; out-pointers are valid locals.
                unsafe {
                    let mut u = Utilization::default();
                    if (self.util)(d, &mut u) == SUCCESS {
                        a.util = Some(u.gpu);
                        let codec = |f: Option<CodecFn>| {
                            let (mut pct, mut period) = (0, 0);
                            f.is_some_and(|f| f(d, &mut pct, &mut period) == SUCCESS).then_some(pct)
                        };
                        (a.encoder, a.decoder) = (codec(self.encoder), codec(self.decoder));
                    }
                    let mut m = Memory::default();
                    if (self.mem)(d, &mut m) == SUCCESS {
                        a.memory = Some((m.total, m.used));
                    }
                    let sensor = |f: Option<SensorFn>, which: c_uint| {
                        let mut v = 0;
                        f.is_some_and(|f| f(d, which, &mut v) == SUCCESS).then_some(v)
                    };
                    a.temperature = sensor(self.temperature, TEMPERATURE_GPU);
                    a.clock = sensor(self.clock, CLOCK_GRAPHICS);
                    let mut mw = 0;
                    if self.power.is_some_and(|f| f(d, &mut mw) == SUCCESS) {
                        a.power_mw = Some(mw);
                    }
                }
                decode_device(format!("nvidia{i}"), name.clone(), &a)
            })
            .collect()
    }
}

/// The device's marketing name; "NVIDIA GPU" when NVML gives none.
///
/// # Safety
/// `d` must be a handle NVML returned.
unsafe fn device_name(f: Option<NameFn>, d: Device) -> String {
    let mut buf = [0 as c_char; NAME_LEN];
    let ok = f.is_some_and(|f| f(d, buf.as_mut_ptr(), NAME_LEN as c_uint) == SUCCESS);
    decode_name(ok.then(|| buf.map(|c| c as u8)).as_ref().map_or(&[][..], |b| &b[..]))
}

// The decoding half (#244): what the calls answered turned into a reading, with no call into the
// library, so it is tested on answers written by hand from NVML's documentation.

/// What NVML answered for one GPU, each `None` where its call failed or the library lacks it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Answers {
    /// `nvmlUtilization_t.gpu`, %.
    pub util: Option<u32>,
    /// Encoder and decoder utilisation, %; asked only when `util` answered.
    pub encoder: Option<u32>,
    pub decoder: Option<u32>,
    /// `nvmlMemory_t` (total, used), bytes.
    pub memory: Option<(u64, u64)>,
    /// °C.
    pub temperature: Option<u32>,
    /// MHz.
    pub clock: Option<u32>,
    /// mW.
    pub power_mw: Option<u32>,
}

/// A name NVML wrote into its buffer: the bytes up to the first NUL (all of them without one),
/// lossy UTF-8, trimmed; "NVIDIA GPU" when that is empty.
pub(crate) fn decode_name(buf: &[u8]) -> String {
    let s = String::from_utf8_lossy(&buf[..buf.iter().position(|c| *c == 0).unwrap_or(buf.len())]).trim().to_string();
    if s.is_empty() { "NVIDIA GPU".into() } else { s }
}

/// One GPU's reading from NVML's answers. A share above 100 % is no reading of that engine, memory
/// in use above the total is no memory reading, and a temperature of 0 or above 200 °C is none:
/// not what a working GPU reports (rule 53). A GPU whose utilisation query failed has no engines.
pub(crate) fn decode_device(id: String, name: String, a: &Answers) -> GpuDev {
    let share = |v: Option<u32>| v.filter(|p| *p <= 100).map(|p| p as f32);
    let engines = [("Graphics", share(a.util)), ("Encode", a.util.and(share(a.encoder))), ("Decode", a.util.and(share(a.decoder)))];
    let memory = a.memory.filter(|(total, used)| used <= total);
    GpuDev {
        id,
        name,
        engines: engines.into_iter().filter_map(|(n, v)| Some((n.to_string(), v?))).collect(),
        vram_used: memory.map(|m| m.1),
        vram_total: memory.map(|m| m.0),
        temperature_c: a.temperature.filter(|t| (1..=200).contains(t)).map(|t| t as f32),
        clock_mhz: a.clock,
        power_w: a.power_mw.map(|mw| mw as f32 / 1000.0),
        ..Default::default()
    }
}

impl Drop for Nvml {
    fn drop(&mut self) {
        // SAFETY: balances the successful nvmlInit_v2 in `load`.
        unsafe {
            (self.shutdown)();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers written by hand from NVML's documentation (the decode never calls the library): a
    /// busy GPU with every figure; one whose utilisation query failed; one answering values no
    /// working GPU gives; a name buffer without a NUL, one empty.
    #[test]
    fn answers_hand_written() {
        let busy = Answers { util: Some(87), encoder: Some(12), decoder: Some(0), memory: Some((12 << 30, 3 << 30)), temperature: Some(64), clock: Some(2610), power_mw: Some(215_500) };
        let d = decode_device("nvidia0".into(), "Example GPU".into(), &busy);
        assert_eq!(d.engines, [("Graphics".to_string(), 87.0), ("Encode".to_string(), 12.0), ("Decode".to_string(), 0.0)]);
        assert_eq!((d.vram_used, d.vram_total, d.temperature_c, d.clock_mhz, d.power_w), (Some(3 << 30), Some(12 << 30), Some(64.0), Some(2610), Some(215.5)));
        let lost = Answers { util: None, encoder: Some(5), memory: Some((8 << 30, 1 << 30)), ..Default::default() };
        let d = decode_device("nvidia1".into(), "Example GPU".into(), &lost);
        assert!(d.engines.is_empty(), "no utilisation: no engines, also not the encoder");
        assert_eq!(d.vram_used, Some(1 << 30));
        let broken = Answers { util: Some(101), encoder: Some(u32::MAX), decoder: Some(100), memory: Some((1, 2)), temperature: Some(0), clock: None, power_mw: None };
        let d = decode_device("nvidia2".into(), "Example GPU".into(), &broken);
        assert_eq!(d.engines, [("Decode".to_string(), 100.0)]);
        assert_eq!((d.vram_used, d.vram_total, d.temperature_c, d.power_w), (None, None, None, None));
        assert_eq!(decode_device("n".into(), "n".into(), &Answers { temperature: Some(201), ..Default::default() }).temperature_c, None);
        assert_eq!(decode_name(b"Example GPU  "), "Example GPU");
        assert_eq!(decode_name(b"Example\0junk"), "Example");
        assert_eq!(decode_name(b"\0"), "NVIDIA GPU");
        assert_eq!(decode_name(b""), "NVIDIA GPU");
    }
}

#[cfg(test)]
mod props {
    //! Rule 53 for NVML's answers: whatever the calls answer, every engine share is in 0-100,
    //! memory in use is never above the total, and a temperature is one a working GPU has. Run by
    //! `scripts/property-tests.sh` with the other `props` modules.

    use super::*;
    use proptest::prelude::*;

    fn some_u32() -> impl Strategy<Value = Option<u32>> {
        proptest::option::of(prop_oneof![3 => 0u32..120, 1 => any::<u32>(), 1 => Just(u32::MAX)])
    }

    proptest! {
        #![proptest_config(crate::metrics::props::config(256))]

        #[test]
        fn devices_of_any_answers(util in some_u32(), encoder in some_u32(), decoder in some_u32(), memory in proptest::option::of((any::<u64>(), any::<u64>())), temperature in some_u32(), name in proptest::collection::vec(any::<u8>(), 0..100)) {
            let d = decode_device("nvidia0".into(), decode_name(&name), &Answers { util, encoder, decoder, memory, temperature, clock: None, power_mw: None });
            prop_assert!(d.engines.iter().all(|(_, v)| (0.0..=100.0).contains(v)), "{:?}", d.engines);
            prop_assert!(d.vram_used.zip(d.vram_total).is_none_or(|(u, t)| u <= t));
            prop_assert!(d.temperature_c.is_none_or(|t| t > 0.0 && t <= 200.0));
            prop_assert!(!d.name.is_empty());
        }
    }
}
