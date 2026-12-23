//! Adapters of the `tap-windows6` driver of `OpenVPN`, made and removed by
//! the crate through the system's `SetupAPI`, as `OpenVPN`'s `tapctl` makes
//! them; and the install of the driver's package from its `.inf`.
//!
//! An adapter the crate makes carries a mark of its own in the device's
//! registry key, `nethertun`, and with a tag `nethertun tag <n>`, so
//! that the next run with the tag finds and removes what a killed run left.
//! The mark is a value no one else writes: Windows' network setup rewrites
//! a network adapter's friendly name.
//!
//! The calls safe Rust cannot make are here, written by hand: `SetupAPI`'s
//! functions, `DiInstallDriverW`, and each structure they take, laid out
//! at its documented size.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

type Handle = *mut c_void;

#[link(name = "setupapi")]
unsafe extern "system" {
    fn SetupDiCreateDeviceInfoList(class: *const Guid, parent: Handle) -> Handle;
    fn SetupDiGetClassDevsW(
        class: *const Guid,
        enumerator: *const u16,
        parent: Handle,
        flags: u32,
    ) -> Handle;
    fn SetupDiDestroyDeviceInfoList(set: Handle) -> i32;
    fn SetupDiCreateDeviceInfoW(
        set: Handle,
        name: *const u16,
        class: *const Guid,
        description: *const u16,
        parent: Handle,
        flags: u32,
        data: *mut DevInfo,
    ) -> i32;
    fn SetupDiEnumDeviceInfo(set: Handle, index: u32, data: *mut DevInfo) -> i32;
    fn SetupDiSetSelectedDevice(set: Handle, data: *mut DevInfo) -> i32;
    fn SetupDiSetDeviceRegistryPropertyW(
        set: Handle,
        data: *mut DevInfo,
        property: u32,
        buf: *const u8,
        len: u32,
    ) -> i32;
    fn SetupDiGetDeviceRegistryPropertyW(
        set: Handle,
        data: *mut DevInfo,
        property: u32,
        kind: *mut u32,
        buf: *mut u8,
        len: u32,
        needed: *mut u32,
    ) -> i32;
    fn SetupDiBuildDriverInfoList(set: Handle, data: *mut DevInfo, kind: u32) -> i32;
    fn SetupDiEnumDriverInfoW(
        set: Handle,
        data: *mut DevInfo,
        kind: u32,
        index: u32,
        driver: *mut DrvInfo,
    ) -> i32;
    fn SetupDiSetSelectedDriverW(set: Handle, data: *mut DevInfo, driver: *mut DrvInfo) -> i32;
    fn SetupDiCallClassInstaller(function: u32, set: Handle, data: *mut DevInfo) -> i32;
    fn SetupDiSetClassInstallParamsW(
        set: Handle,
        data: *mut DevInfo,
        params: *const u8,
        len: u32,
    ) -> i32;
    fn SetupDiOpenDevRegKey(
        set: Handle,
        data: *mut DevInfo,
        scope: u32,
        profile: u32,
        kind: u32,
        access: u32,
    ) -> Handle;
    fn SetupDiCreateDevRegKeyW(
        set: Handle,
        data: *mut DevInfo,
        scope: u32,
        profile: u32,
        kind: u32,
        inf: Handle,
        section: *const u16,
    ) -> Handle;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegQueryValueExW(
        key: Handle,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        len: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        key: Handle,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        len: u32,
    ) -> i32;
    fn RegCloseKey(key: Handle) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn FreeLibrary(module: Handle) -> i32;
}

/// `DiInstallDriverW` of `newdev.dll`, which the crate loads from the
/// system's folder when it is needed, since not every toolchain's import
/// library has it.
type DiInstallDriver = unsafe extern "system" fn(Handle, *const u16, u32, *mut i32) -> i32;
/// Load from the system's folder alone.
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

/// A GUID, as Windows lays it out.
#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `SP_DEVINFO_DATA`: 32 bytes.
#[repr(C)]
struct DevInfo {
    size: u32,
    class: Guid,
    instance: u32,
    reserved: usize,
}

/// `SP_DRVINFO_DATA_V2_W`: 1,568 bytes, of which the crate reads the
/// version.
#[repr(C)]
struct DrvInfo {
    size: u32,
    kind: u32,
    reserved: usize,
    description: [u16; 256],
    manufacturer: [u16; 256],
    provider: [u16; 256],
    date: [u32; 2],
    version: u64,
}

/// `GUID_DEVCLASS_NET`, the class of network adapters.
static NET: Guid = Guid {
    data1: 0x4D36_E972,
    data2: 0xE325,
    data3: 0x11CE,
    data4: [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18],
};
const HARDWARE_ID: &str = r"root\tap0901";
const DICD_GENERATE_ID: u32 = 0x1;
const DIGCF_PRESENT: u32 = 0x2;
const SPDRP_HARDWAREID: u32 = 0x1;
const SPDIT_COMPATDRIVER: u32 = 0x2;
const DIF_INSTALLDEVICE: u32 = 0x2;
const DIF_REMOVE: u32 = 0x5;
const DIF_REGISTERDEVICE: u32 = 0x19;
const DIF_INSTALLINTERFACES: u32 = 0x20;
const DIF_REGISTER_COINSTALLERS: u32 = 0x22;
const DIF_PROPERTYCHANGE: u32 = 0x12;
/// `DICS_PROPCHANGE`: the device's settings changed, and it restarts.
const DICS_PROPCHANGE: u32 = 0x3;
const KEY_SET_VALUE: u32 = 0x2;
/// The value of the driver's key that `tap-windows6` takes its MAC from,
/// NDIS's own for an adapter's address: twelve hex digits.
const MAC_VALUE: &str = "NetworkAddress";
const HEX: &[u8; 16] = b"0123456789ABCDEF";
const DI_REMOVEDEVICE_GLOBAL: u32 = 0x1;
const DICS_FLAG_GLOBAL: u32 = 0x1;
const DIREG_DEV: u32 = 0x1;
const DIREG_DRV: u32 = 0x2;
/// The value of the device's key that holds the crate's mark.
const MARK: &str = "NethertunMark";
const KEY_READ: u32 = 0x2_0019;
const REG_SZ: u32 = 1;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_NO_MORE_ITEMS_CODE: i32 = 259;
/// How long the system may take to give a new adapter its GUID.
const SETTLE: Duration = Duration::from_secs(5);
/// The most devices or drivers looked through.
const MAX_ITEMS: u32 = 4096;
/// The mark of the adapters the crate makes.
const NAME: &str = "nethertun";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> io::Error {
    // SAFETY: reads the calling thread's last error.
    let code = unsafe { GetLastError() };
    // A code with its highest bit set, as SetupAPI's, keeps its bits.
    io::Error::from_raw_os_error(i32::from_ne_bytes(code.to_ne_bytes()))
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

/// Returns the mark of an adapter made with `tag`.
pub(crate) fn name_of(tag: Option<u8>) -> String {
    tag.map_or_else(|| NAME.to_string(), |t| format!("{NAME} tag {t}"))
}

/// A set of devices, destroyed when it drops.
struct Set(Handle);

impl Set {
    fn new() -> io::Result<Set> {
        // SAFETY: makes an empty set of the network class; reads the class's
        // GUID, which is a constant.
        let h = unsafe { SetupDiCreateDeviceInfoList(&raw const NET, std::ptr::null_mut()) };
        if h as isize == -1 {
            Err(last_error())
        } else {
            Ok(Set(h))
        }
    }

    fn present() -> io::Result<Set> {
        // SAFETY: returns the present devices of the network class.
        let h = unsafe {
            SetupDiGetClassDevsW(
                &raw const NET,
                std::ptr::null(),
                std::ptr::null_mut(),
                DIGCF_PRESENT,
            )
        };
        if h as isize == -1 {
            Err(last_error())
        } else {
            Ok(Set(h))
        }
    }
}

impl Drop for Set {
    fn drop(&mut self) {
        // SAFETY: the set was made by `new` or `present`, destroyed once.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn devinfo() -> DevInfo {
    DevInfo {
        size: u32::try_from(size_of::<DevInfo>()).unwrap_or(32),
        class: NET,
        instance: 0,
        reserved: 0,
    }
}

/// Returns a text property of a device, bounded to 1 KiB.
fn property(set: &Set, data: &mut DevInfo, which: u32) -> Option<String> {
    let mut buf = [0u16; 512];
    let mut kind = 0u32;
    // SAFETY: writes at most 1,024 bytes of the property into `buf`, which
    // has that many.
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            set.0,
            data,
            which,
            &raw mut kind,
            buf.as_mut_ptr().cast(),
            1024,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// Reads the text value `value` of a device's key of `kind`, bounded to
/// 128 bytes.
fn key_text(set: &Set, data: &mut DevInfo, kind: u32, value: &str) -> Option<String> {
    // SAFETY: opens the device's key for reading, or returns
    // `INVALID_HANDLE_VALUE`.
    let key = unsafe { SetupDiOpenDevRegKey(set.0, data, DICS_FLAG_GLOBAL, 0, kind, KEY_READ) };
    if key as isize == -1 {
        return None;
    }
    let name = wide(value);
    let mut buf = [0u16; 64];
    let mut len = 128u32;
    let mut found = 0u32;
    // SAFETY: writes at most `len` bytes of the value into `buf`, which has
    // that many.
    let r = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &raw mut found,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    // SAFETY: the key was opened above, and is closed once.
    unsafe { RegCloseKey(key) };
    if r != 0 || found != REG_SZ {
        return None;
    }
    let units = (usize::try_from(len).unwrap_or(0) / 2).min(buf.len());
    Some(
        String::from_utf16_lossy(&buf[..units])
            .trim_end_matches('\0')
            .to_string(),
    )
}

/// Returns the GUID a device's driver key names it by, once the system has
/// given it one.
fn instance_id(set: &Set, data: &mut DevInfo) -> Option<String> {
    key_text(set, data, DIREG_DRV, "NetCfgInstanceId")
}

/// Returns the crate's mark on a device, where it has one.
fn mark_of(set: &Set, data: &mut DevInfo) -> Option<String> {
    key_text(set, data, DIREG_DEV, MARK)
}

/// Marks a device the crate made with `mark`, and reads the mark back.
fn set_mark(set: &Set, data: &mut DevInfo, mark: &str) -> io::Result<()> {
    // SAFETY: opens the device's own key, made where it is not there yet,
    // or returns `INVALID_HANDLE_VALUE`; no INF section is run.
    let key = unsafe {
        SetupDiCreateDevRegKeyW(
            set.0,
            data,
            DICS_FLAG_GLOBAL,
            0,
            DIREG_DEV,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if key as isize == -1 {
        return Err(last_error());
    }
    let name = wide(MARK);
    let text: Vec<u8> = wide(mark).iter().flat_map(|c| c.to_le_bytes()).collect();
    // SAFETY: writes the value from `text`, its bytes ended with zero, of
    // the length given.
    let r = unsafe {
        RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_SZ,
            text.as_ptr(),
            u32::try_from(text.len()).unwrap_or(0),
        )
    };
    // SAFETY: the key was opened above, and is closed once.
    unsafe { RegCloseKey(key) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    if mark_of(set, data).as_deref() != Some(mark) {
        return Err(io::Error::other(
            "the new TAP adapter did not keep its mark",
        ));
    }
    Ok(())
}

/// Selects the newest driver of `tap0901` in the system's driver store
/// for the device `data` of `set`.
fn select_driver(set: &Set, data: &mut DevInfo) -> io::Result<()> {
    // SAFETY: builds the list of the drivers whose hardware IDs match the
    // device's.
    check(unsafe { SetupDiBuildDriverInfoList(set.0, data, SPDIT_COMPATDRIVER) })?;
    let mut best: Option<(u64, u32)> = None;
    for i in 0..MAX_ITEMS {
        // SAFETY: an all-zero `SP_DRVINFO_DATA_V2_W` is a valid value of it;
        // its size is set before it is read.
        let mut d: DrvInfo = unsafe { std::mem::zeroed() };
        d.size = u32::try_from(size_of::<DrvInfo>()).unwrap_or(0);
        // SAFETY: writes the driver at `i` into `d`, of its documented size.
        if unsafe { SetupDiEnumDriverInfoW(set.0, data, SPDIT_COMPATDRIVER, i, &raw mut d) } == 0 {
            break;
        }
        if best.is_none_or(|(v, _)| d.version > v) {
            best = Some((d.version, i));
        }
    }
    let Some((_, index)) = best else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a native TAP interface is not supported on windows without tap-windows6",
        ));
    };
    // SAFETY: as above.
    let mut d: DrvInfo = unsafe { std::mem::zeroed() };
    d.size = u32::try_from(size_of::<DrvInfo>()).unwrap_or(0);
    // SAFETY: as above, for the driver chosen.
    check(unsafe { SetupDiEnumDriverInfoW(set.0, data, SPDIT_COMPATDRIVER, index, &raw mut d) })?;
    // SAFETY: selects the driver just read for the device.
    check(unsafe { SetupDiSetSelectedDriverW(set.0, data, &raw mut d) })
}

/// Windows lets an emulated process see the driver store but refuses to
/// let it install a driver or register an adapter (`ERROR_IN_WOW64`).
pub(super) fn native_process() -> bool {
    type IsWow64Process2 = unsafe extern "system" fn(Handle, *mut u16, *mut u16) -> i32;
    let name = wide("kernel32.dll");
    // SAFETY: the name ends in zero. The process imports kernel32 for its
    // whole life, so the borrowed module stays loaded.
    let kernel = unsafe { GetModuleHandleW(name.as_ptr()) };
    if kernel.is_null() {
        return false;
    }
    // SAFETY: the name ends in zero and the module is loaded.
    let found = unsafe { GetProcAddress(kernel, c"IsWow64Process2".as_ptr().cast()) };
    if found.is_null() {
        // Windows versions before this function could run x64 only natively.
        const ERROR_PROC_NOT_FOUND: i32 = 127;
        return cfg!(target_arch = "x86_64")
            && last_error().raw_os_error() == Some(ERROR_PROC_NOT_FOUND);
    }
    // SAFETY: the export has this signature in wow64apiset.h.
    let query = unsafe { std::mem::transmute::<*const c_void, IsWow64Process2>(found) };
    // SAFETY: takes no arguments and returns a pseudo-handle for this process.
    let handle = unsafe { GetCurrentProcess() };
    let (mut process, mut native) = (u16::MAX, 0);
    // SAFETY: the handle is current and each output has its own live word.
    let ok = unsafe { query(handle, &raw mut process, &raw mut native) };
    ok != 0 && native_machine(process, native)
}

/// A native process has machine type UNKNOWN. Check the system's machine
/// type too, since x64 emulation can report UNKNOWN on Windows on Arm.
fn native_machine(process: u16, native: u16) -> bool {
    const AMD64: u16 = 0x8664;
    const ARM64: u16 = 0xaa64;
    process == 0
        && matches!(
            (std::env::consts::ARCH, native),
            ("x86_64", AMD64) | ("aarch64", ARM64)
        )
}

/// Returns whether this process can make an adapter of `tap0901` from the
/// driver store, without making one.
pub(crate) fn driver_available() -> bool {
    if !native_process() {
        return false;
    }
    let Ok(set) = Set::new() else { return false };
    let mut data = devinfo();
    let class = wide("Net");
    // SAFETY: adds a device to the set, not yet registered with the system;
    // the set's destruction discards it.
    if unsafe {
        SetupDiCreateDeviceInfoW(
            set.0,
            class.as_ptr(),
            &raw const NET,
            std::ptr::null(),
            std::ptr::null_mut(),
            DICD_GENERATE_ID,
            &raw mut data,
        )
    } == 0
    {
        return false;
    }
    let ids = wide(HARDWARE_ID);
    let ids: Vec<u8> = ids
        .iter()
        .chain(std::iter::once(&0))
        .flat_map(|c| c.to_le_bytes())
        .collect();
    // SAFETY: sets the device's hardware IDs, a list ended by two zeros.
    if unsafe {
        SetupDiSetDeviceRegistryPropertyW(
            set.0,
            &raw mut data,
            SPDRP_HARDWAREID,
            ids.as_ptr(),
            u32::try_from(ids.len()).unwrap_or(0),
        )
    } == 0
    {
        return false;
    }
    select_driver(&set, &mut data).is_ok()
}

/// Writes the MAC `mac` where the driver of a device of `tap0901` reads it
/// when it starts.
fn write_mac(set: &Set, data: &mut DevInfo, mac: [u8; 6]) -> io::Result<()> {
    // SAFETY: opens the device's driver key for writing, or returns
    // `INVALID_HANDLE_VALUE`.
    let key =
        unsafe { SetupDiOpenDevRegKey(set.0, data, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_SET_VALUE) };
    if key as isize == -1 {
        return Err(last_error());
    }
    let shown: String = mac
        .iter()
        .flat_map(|b| [HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0f)]])
        .map(char::from)
        .collect();
    let name = wide(MAC_VALUE);
    let text: Vec<u8> = wide(&shown).iter().flat_map(|c| c.to_le_bytes()).collect();
    // SAFETY: writes the value from `text`, its bytes ended with zero, of
    // the length given.
    let r = unsafe {
        RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_SZ,
            text.as_ptr(),
            u32::try_from(text.len()).unwrap_or(0),
        )
    };
    // SAFETY: the key was opened above, and is closed once.
    unsafe { RegCloseKey(key) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    Ok(())
}

/// Restarts a device, so that its driver reads its settings anew.
fn restart_device(set: &Set, data: &mut DevInfo) -> io::Result<()> {
    // `SP_PROPCHANGE_PARAMS`: its header's size and function, then the
    // change, the scope and the hardware profile.
    let mut params = [0u8; 20];
    params[0..4].copy_from_slice(&8u32.to_le_bytes());
    params[4..8].copy_from_slice(&DIF_PROPERTYCHANGE.to_le_bytes());
    params[8..12].copy_from_slice(&DICS_PROPCHANGE.to_le_bytes());
    params[12..16].copy_from_slice(&DICS_FLAG_GLOBAL.to_le_bytes());
    // SAFETY: reads the 20 bytes of the parameters.
    check(unsafe { SetupDiSetClassInstallParamsW(set.0, data, params.as_ptr(), 20) })?;
    // SAFETY: restarts the device with its new settings.
    check(unsafe { SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set.0, data) })
}

/// Makes an adapter of `tap0901` marked with `name` and returns its GUID.
pub(crate) fn create(name: &str) -> io::Result<String> {
    let set = Set::new()?;
    let mut data = devinfo();
    let class = wide("Net");
    // SAFETY: adds a device to the set, to be registered below.
    check(unsafe {
        SetupDiCreateDeviceInfoW(
            set.0,
            class.as_ptr(),
            &raw const NET,
            std::ptr::null(),
            std::ptr::null_mut(),
            DICD_GENERATE_ID,
            &raw mut data,
        )
    })?;
    // SAFETY: selects that device in the set.
    check(unsafe { SetupDiSetSelectedDevice(set.0, &raw mut data) })?;
    let ids = wide(HARDWARE_ID);
    let ids: Vec<u8> = ids
        .iter()
        .chain(std::iter::once(&0))
        .flat_map(|c| c.to_le_bytes())
        .collect();
    // SAFETY: sets the device's hardware IDs, a list ended by two zeros.
    check(unsafe {
        SetupDiSetDeviceRegistryPropertyW(
            set.0,
            &raw mut data,
            SPDRP_HARDWAREID,
            ids.as_ptr(),
            u32::try_from(ids.len()).unwrap_or(0),
        )
    })?;
    select_driver(&set, &mut data)?;
    // SAFETY: registers the device with the system.
    check(unsafe { SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set.0, &raw mut data) })?;
    let installed = (|| {
        // Marked as soon as the system knows the device, before its
        // install: a run with the tag finds what this one leaves by the
        // mark alone, also where it is killed part way.
        set_mark(&set, &mut data, name)?;
        // SAFETY: the co-installers and interfaces are optional steps; only
        // the device's own install must succeed.
        unsafe { SetupDiCallClassInstaller(DIF_REGISTER_COINSTALLERS, set.0, &raw mut data) };
        // SAFETY: as above.
        unsafe { SetupDiCallClassInstaller(DIF_INSTALLINTERFACES, set.0, &raw mut data) };
        // SAFETY: installs the device with the driver selected.
        check(unsafe { SetupDiCallClassInstaller(DIF_INSTALLDEVICE, set.0, &raw mut data) })?;
        // The install must leave the mark where it is.
        if mark_of(&set, &mut data).as_deref() != Some(name) {
            set_mark(&set, &mut data, name)?;
        }
        let end = Instant::now() + SETTLE;
        loop {
            // The adapter is opened and removed by this id: one that is not
            // a GUID names no adapter.
            if let Some(id) = instance_id(&set, &mut data).filter(|id| super::tap::is_guid(id)) {
                return Ok(id);
            }
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the new TAP adapter got no GUID",
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    })();
    if installed.is_err() {
        let _ = remove_device(&set, &mut data);
    }
    installed
}

/// Removes a device of a set.
fn remove_device(set: &Set, data: &mut DevInfo) -> io::Result<()> {
    // `SP_REMOVEDEVICE_PARAMS`: its header's size and function, then the
    // scope and the hardware profile.
    let mut params = [0u8; 16];
    params[0..4].copy_from_slice(&8u32.to_le_bytes());
    params[4..8].copy_from_slice(&DIF_REMOVE.to_le_bytes());
    params[8..12].copy_from_slice(&DI_REMOVEDEVICE_GLOBAL.to_le_bytes());
    // SAFETY: reads the 16 bytes of the parameters.
    check(unsafe { SetupDiSetClassInstallParamsW(set.0, data, params.as_ptr(), 16) })?;
    // SAFETY: removes the device.
    check(unsafe { SetupDiCallClassInstaller(DIF_REMOVE, set.0, data) })
}

/// Removes the adapters of `tap0901` that `pick` takes, by their GUIDs and
/// the crate's marks.
fn remove_where(pick: impl Fn(&str, &str) -> bool) -> io::Result<()> {
    let set = Set::present()?;
    let mut failed = None;
    let mut removed = Vec::new();
    for i in 0..MAX_ITEMS {
        let mut data = devinfo();
        // SAFETY: writes the device at `i` into `data`, or fails past the
        // last.
        if unsafe { SetupDiEnumDeviceInfo(set.0, i, &raw mut data) } == 0 {
            // SAFETY: reads this thread's last error.
            if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS {
                break;
            }
            continue;
        }
        let hardware = property(&set, &mut data, SPDRP_HARDWAREID).unwrap_or_default();
        if !hardware.eq_ignore_ascii_case(HARDWARE_ID) {
            continue;
        }
        let id = instance_id(&set, &mut data).unwrap_or_default();
        let mark = mark_of(&set, &mut data).unwrap_or_default();
        if pick(&id, &mark) {
            match remove_device(&set, &mut data) {
                Ok(()) => removed.push(id),
                Err(e) => {
                    failed.get_or_insert(e);
                }
            }
        }
    }
    // The system drops a removed adapter's interface, and its name, a little
    // after the removal returns; the name is free once it has.
    let end = Instant::now() + SETTLE;
    while removed.iter().any(|id| super::tap::exists(id)) {
        if Instant::now() >= end {
            failed.get_or_insert(io::Error::new(
                io::ErrorKind::TimedOut,
                "a removed TAP adapter stays",
            ));
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    failed.map_or(Ok(()), Err)
}

/// Gives the adapter whose GUID is `id` the MAC `mac`, and restarts it.
/// Its device must be closed, or the system defers the restart to the
/// machine's. Sets `asked` just before the system is asked to restart the
/// adapter: until then a failure leaves the adapter running as it was.
pub(crate) fn restart_with_mac(id: &str, mac: [u8; 6], asked: &AtomicBool) -> io::Result<()> {
    let set = Set::present()?;
    for i in 0..MAX_ITEMS {
        let mut data = devinfo();
        // SAFETY: writes the device at `i` into `data`, or fails past the
        // last.
        if unsafe { SetupDiEnumDeviceInfo(set.0, i, &raw mut data) } == 0 {
            // SAFETY: reads this thread's last error.
            if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS {
                break;
            }
            continue;
        }
        let hardware = property(&set, &mut data, SPDRP_HARDWAREID).unwrap_or_default();
        if hardware.eq_ignore_ascii_case(HARDWARE_ID)
            && instance_id(&set, &mut data).is_some_and(|i| i.eq_ignore_ascii_case(id))
        {
            write_mac(&set, &mut data, mac)?;
            asked.store(true, Ordering::Release);
            return restart_device(&set, &mut data);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("there is no TAP adapter {id}"),
    ))
}

/// Removes the adapter whose GUID is `id`.
///
/// # Errors
///
/// Fails where `id` is not a GUID: an adapter whose GUID cannot be read
/// reads as an empty one, and an empty `id` would name them all.
pub(crate) fn remove(id: &str) -> io::Result<()> {
    if !super::tap::is_guid(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a TAP adapter is removed by its GUID",
        ));
    }
    remove_where(|i, _| i.eq_ignore_ascii_case(id))
}

/// Removes the adapters a run with `tag` made and left.
pub(crate) fn remove_tagged(tag: u8) -> io::Result<()> {
    let name = name_of(Some(tag));
    // One in use, which this process made with the tag and gave another since,
    // stays.
    remove_where(|id, mark| !mark.is_empty() && mark == name && !super::tap::holds(id))
}

/// Installs the driver package whose `.inf` is at `inf`.
pub(crate) fn install(inf: &Path) -> io::Result<()> {
    if !native_process() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "installing the TAP driver needs a native Windows process",
        ));
    }
    let path = wide(&inf.to_string_lossy());
    let name = wide("newdev.dll");
    // SAFETY: loads the system's `newdev.dll` from its folder, by a name
    // ended with zero.
    let library = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if library.is_null() {
        return Err(last_error());
    }
    // SAFETY: finds the function by a name ended with zero in the library
    // just loaded.
    let found = unsafe { GetProcAddress(library, c"DiInstallDriverW".as_ptr().cast()) };
    let mut reboot = 0i32;
    let result = if found.is_null() {
        Err(last_error())
    } else {
        // SAFETY: the pointer is `DiInstallDriverW`, of this signature in
        // `newdev.h`.
        let install = unsafe { std::mem::transmute::<*const c_void, DiInstallDriver>(found) };
        // SAFETY: reads a path ended with zero and installs its package;
        // writes whether a restart is needed into `reboot`.
        check(unsafe { install(std::ptr::null_mut(), path.as_ptr(), 0, &raw mut reboot) })
    };
    // SAFETY: the library was loaded above, and nothing of it is used after.
    unsafe { FreeLibrary(library) };
    match result {
        // The package is in the driver store, and no device was there to
        // install it on, which is no failure where the store holds it.
        Err(e) if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS_CODE) && driver_available() => {}
        r => r?,
    }
    if reboot != 0 {
        return Err(io::Error::other(
            "the driver is installed and takes effect after a restart",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_native_process_can_set_up_tap() {
        assert_eq!(native_machine(0, 0x8664), cfg!(target_arch = "x86_64"));
        assert_eq!(native_machine(0, 0xaa64), cfg!(target_arch = "aarch64"));
        assert!(!native_machine(0x8664, 0xaa64));
        assert!(!native_machine(0x014c, 0x8664));
        assert!(!native_machine(0, 0));
        assert!(!native_machine(0, u16::MAX));
        if !native_process() {
            assert!(!driver_available());
            assert_eq!(
                install(Path::new("")).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn the_systems_layouts_hold() {
        assert_eq!(size_of::<DevInfo>(), 32);
        assert_eq!(size_of::<DrvInfo>(), 1568);
        assert_eq!(name_of(Some(201)), "nethertun tag 201");
        assert_eq!(name_of(None), "nethertun");
    }
}
