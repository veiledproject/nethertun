//! A native TAP interface on Windows, through the `tap-windows6` driver of
//! `OpenVPN` where its package is in the system's driver store: the crate
//! makes an adapter of its own of the driver, sets it connected, and reads
//! and writes whole frames on it with overlapped I/O, every wait bounded.
//!
//! The calls safe Rust cannot make are here, written by hand: the
//! registry's, `CreateFileW`, `DeviceIoControl`, `ReadFile`, `WriteFile`
//! and their completion, and the conversions from the adapter's GUID to
//! its LUID and alias.

use std::ffi::c_void;
use std::io;
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::ovfile::{
    ERROR_OPERATION_ABORTED, OvFile, Overlapped, cancel, close, ended, event, last_error,
    overlapped, wait, wait_done,
};

type Handle = *mut c_void;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        key: Handle,
        sub: *const u16,
        options: u32,
        access: u32,
        out: *mut Handle,
    ) -> i32;
    fn RegEnumKeyExW(
        key: Handle,
        index: u32,
        name: *mut u16,
        name_len: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        class_len: *mut u32,
        time: *mut c_void,
    ) -> i32;
    fn RegQueryValueExW(
        key: Handle,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegCloseKey(key: Handle) -> i32;
    fn RegDeleteKeyW(key: Handle, sub: *const u16) -> i32;
    fn RegCreateKeyExW(
        key: Handle,
        sub: *const u16,
        reserved: u32,
        class: *mut u16,
        options: u32,
        access: u32,
        security: *mut c_void,
        out: *mut Handle,
        disposition: *mut u32,
    ) -> i32;
    fn RegQueryInfoKeyW(
        key: Handle,
        class: *mut u16,
        class_len: *mut u32,
        reserved: *mut u32,
        subkeys: *mut u32,
        subkey_len: *mut u32,
        class_max: *mut u32,
        values: *mut u32,
        value_name_len: *mut u32,
        value_len: *mut u32,
        security_len: *mut u32,
        written: *mut u64,
    ) -> i32;
}

/// `REG_OPTION_VOLATILE`: a key the system keeps in memory alone, which is
/// gone once the machine starts again.
const REG_OPTION_VOLATILE: u32 = 1;
/// `REG_OPTION_NON_VOLATILE`: a key the system keeps on disk.
const REG_OPTION_NON_VOLATILE: u32 = 0;
/// `KEY_CREATE_SUB_KEY`.
const KEY_CREATE_SUB_KEY: u32 = 0x4;
/// `ERROR_CHILD_MUST_BE_VOLATILE`: a key kept on disk cannot be made under
/// one the system keeps in memory alone.
const ERROR_CHILD_MUST_BE_VOLATILE: i32 = 1021;
/// `REG_CREATED_NEW_KEY`: the disposition of a key that a call made, rather
/// than opened.
const REG_CREATED_NEW_KEY: u32 = 1;

/// Reads the answer `r` and `disposition` of the probe of [`Key::volatile`]:
/// whether its parent is kept in memory alone, and whether the probe made
/// a subkey, which then goes again. A subkey that was there already is
/// someone else's, and stays: only one this call made is removed.
fn probed(r: i32, disposition: u32) -> (bool, bool) {
    match r {
        ERROR_CHILD_MUST_BE_VOLATILE => (true, false),
        ERROR_SUCCESS => (false, disposition == REG_CREATED_NEW_KEY),
        _ => (false, false),
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn DeviceIoControl(
        device: Handle,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetLastError() -> u32;
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn ConvertInterfaceGuidToLuid(guid: *const Guid, luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToAlias(luid: *const u64, alias: *mut u16, len: usize) -> u32;
}

/// `HKEY_LOCAL_MACHINE`, sign-extended as Windows defines it.
pub(crate) const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32.cast_signed() as isize;
const KEY_READ: u32 = 0x2_0019;
/// How soon a task that waits on an adapter a restart holds looks again.
const RESTARTING: Duration = Duration::from_millis(10);
pub(crate) const REG_SZ: u32 = 1;
const ERROR_SUCCESS: i32 = 0;
const ERROR_NO_MORE_ITEMS: i32 = 259;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_INVALID_DATA: i32 = 13;
const GENERIC_READ_WRITE: u32 = 0xC000_0000;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
/// `TAP_WIN_IOCTL_GET_MAC`, `CTL_CODE(FILE_DEVICE_UNKNOWN, 1, METHOD_BUFFERED,
/// FILE_ANY_ACCESS)` in the driver's `tap-windows.h`.
const IOCTL_GET_MAC: u32 = 0x0022_0004;
/// `TAP_WIN_IOCTL_SET_MEDIA_STATUS`, function 6.
const IOCTL_SET_MEDIA_STATUS: u32 = 0x0022_0018;
/// The shortest Ethernet frame written: two MACs and the type.
const MIN_FRAME: usize = 14;
/// `ERROR_IO_PENDING`.
const ERROR_IO_PENDING: u32 = 997;
/// `CREATE_NO_WINDOW`: `netsh` opens no console in a program without one.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// The longest wait for a new adapter's device.
const SETTLE: Duration = Duration::from_secs(5);
/// How often a lost device is looked for.
const LOOK: Duration = Duration::from_millis(50);
/// The longest wait for the system to restart an adapter.
const RESTART: Duration = Duration::from_secs(30);
/// The longest a blocking read or write waits for a restart to give the
/// device back: the restart's own waits, and a margin.
const RESTART_WAIT: Duration = Duration::from_secs(45);
/// How long an operation runs on a device before the device counts as one
/// that had come back.
const WORKED: Duration = Duration::from_secs(1);

/// Returns when the loss of a device began, for an operation that was cut
/// short at `now` on a device taken at `taken`, after a loss that began at
/// `lost`: `now`, where the device had come back meanwhile. Returns `None`
/// where the loss has lasted longer than a restart may.
fn lost_since(lost: Option<Instant>, taken: Instant, now: Instant) -> Option<Instant> {
    match lost {
        Some(since) if now.saturating_duration_since(taken) < WORKED => {
            (now.saturating_duration_since(since) < RESTART_WAIT).then_some(since)
        }
        _ => Some(now),
    }
}

/// How many times in a row an adapter Windows restarted may fail to take its
/// settings again before its device is given up: one restart may follow
/// another, as when the adapter joins a bridge.
const MAX_FAILED: u32 = 4;

/// A GUID, as Windows lays it out.
#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Returns whether `text` is a GUID in its text form.
pub(crate) fn is_guid(text: &str) -> bool {
    guid(text).is_some()
}

/// Reads a GUID in its text form, `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
fn guid(text: &str) -> Option<Guid> {
    let inner = text.strip_prefix('{')?.strip_suffix('}')?;
    let parts: Vec<&str> = inner.split('-').collect();
    let [first, second, third, fourth, last] = parts.as_slice() else {
        return None;
    };
    if first.len() != 8
        || second.len() != 4
        || third.len() != 4
        || fourth.len() != 4
        || last.len() != 12
        || !inner.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut data4 = [0u8; 8];
    let tail = format!("{fourth}{last}");
    for (i, byte) in data4.iter_mut().enumerate() {
        *byte = u8::from_str_radix(tail.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(Guid {
        data1: u32::from_str_radix(first, 16).ok()?,
        data2: u16::from_str_radix(second, 16).ok()?,
        data3: u16::from_str_radix(third, 16).ok()?,
        data4,
    })
}

/// The most times the subkeys of a key are read again until they hold still.
const MAX_READINGS: u32 = 16;

/// What a key holds at an index of its subkeys.
enum Subkey {
    Named(String),
    /// A subkey whose name cannot be read, as one longer than the buffer.
    Unreadable,
    /// The index is past the last subkey.
    End,
}

/// A registry key, closed when it drops.
pub(crate) struct Key(pub(crate) Handle);

impl Key {
    /// Opens the key at `path`, or `None` where the system says there is
    /// none.
    ///
    /// # Errors
    ///
    /// Fails, with the system's code, where it cannot be opened otherwise.
    pub(crate) fn open_or_none(parent: Handle, path: &str) -> Result<Option<Key>, i32> {
        let path = wide(path);
        let mut key: Handle = std::ptr::null_mut();
        // SAFETY: the function reads a path ended with zero and writes the
        // opened key into `key`, live for the call.
        match unsafe { RegOpenKeyExW(parent, path.as_ptr(), 0, KEY_READ, &raw mut key) } {
            ERROR_SUCCESS => Ok(Some(Key(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(code),
        }
    }

    /// Returns the names of all the key's subkeys, or `None` where they are
    /// not all read: one whose name cannot be read, a failure to list them,
    /// or more than `max`.
    ///
    /// The system gives them by their place, so one that another program
    /// removes meanwhile moves the next into a place already read, and that
    /// one is missed. They are read until two readings agree, a bounded
    /// number of times.
    ///
    /// Readings that agree make a miss unlikely, but do not rule it out: both
    /// miss the same subkey where another program removes one, adds it and
    /// removes it again in step with them.
    pub(crate) fn every_subkey(&self, max: u32) -> Option<Vec<String>> {
        let mut last = self.read_subkeys(max)?;
        for _ in 0..MAX_READINGS {
            let next = self.read_subkeys(max)?;
            if next == last {
                return Some(next);
            }
            last = next;
        }
        None
    }

    fn read_subkeys(&self, max: u32) -> Option<Vec<String>> {
        let mut out = Vec::new();
        for i in 0..=max {
            match self.subkey(i) {
                Subkey::Named(name) if i < max => out.push(name),
                Subkey::End => return Some(out),
                _ => return None,
            }
        }
        None
    }

    /// Opens the key at `path`, making it where it is missing as a key the
    /// system keeps in memory alone, until the machine starts again. A key
    /// that is there already and kept on disk, as one made by hand would
    /// be, is refused: it outlives a start of the machine.
    pub(crate) fn volatile(parent: Handle, path: &str) -> Option<Key> {
        let key = Key::create(parent, path, REG_OPTION_VOLATILE)?;
        // The system refuses a key kept on disk under a key in memory, and
        // says so; where it makes one, the key is on disk, and the one made
        // goes again.
        let probe = wide("nethertun-probe");
        let mut sub: Handle = std::ptr::null_mut();
        let mut disposition = 0u32;
        // SAFETY: as in `create`, under the key opened above.
        let r = unsafe {
            RegCreateKeyExW(
                key.0,
                probe.as_ptr(),
                0,
                std::ptr::null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ,
                std::ptr::null_mut(),
                &raw mut sub,
                &raw mut disposition,
            )
        };
        let (volatile, made) = probed(r, disposition);
        if r == ERROR_SUCCESS {
            drop(Key(sub));
        }
        if made {
            // SAFETY: deletes the empty subkey this call made just above,
            // by its name ended with zero, under the key opened above.
            unsafe { RegDeleteKeyW(key.0, probe.as_ptr()) };
        }
        volatile.then_some(key)
    }

    /// Opens the key at `path`, making it with `options` where it is
    /// missing, to read and to make subkeys under.
    fn create(parent: Handle, path: &str, options: u32) -> Option<Key> {
        let path = wide(path);
        let mut key: Handle = std::ptr::null_mut();
        let mut disposition = 0u32;
        // SAFETY: the function reads a path ended with zero, and writes the
        // key it made or opened into `key` and what it did into
        // `disposition`, both live for the call; it takes no class and
        // gives the key default security.
        let r = unsafe {
            RegCreateKeyExW(
                parent,
                path.as_ptr(),
                0,
                std::ptr::null_mut(),
                options,
                KEY_READ | KEY_CREATE_SUB_KEY,
                std::ptr::null_mut(),
                &raw mut key,
                &raw mut disposition,
            )
        };
        (r == ERROR_SUCCESS).then_some(Key(key))
    }

    /// Returns when the key was last written, as a `FILETIME`: for a key
    /// no one writes, when it was made.
    pub(crate) fn written(&self) -> Option<u64> {
        let mut written = 0u64;
        // SAFETY: the function writes one `FILETIME`, eight bytes, into
        // `written`, live for the call, and nothing else, every other
        // pointer being null.
        let r = unsafe {
            RegQueryInfoKeyW(
                self.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut written,
            )
        };
        (r == ERROR_SUCCESS && written != 0).then_some(written)
    }

    fn subkey(&self, index: u32) -> Subkey {
        let mut name = [0u16; 256];
        let mut len = 256u32;
        // SAFETY: the function writes at most `len` UTF-16 units of the
        // subkey's name into `name`, and its length into `len`.
        let r = unsafe {
            RegEnumKeyExW(
                self.0,
                index,
                name.as_mut_ptr(),
                &raw mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        match r {
            ERROR_SUCCESS => {
                let read = usize::try_from(len).ok().and_then(|len| name.get(..len));
                read.map_or(Subkey::Unreadable, |n| {
                    Subkey::Named(String::from_utf16_lossy(n))
                })
            }
            ERROR_NO_MORE_ITEMS => Subkey::End,
            _ => Subkey::Unreadable,
        }
    }

    /// Returns a value of text, bounded to 512 bytes, or `None` where the
    /// key has no value of that name.
    ///
    /// # Errors
    ///
    /// Fails where the value is there but cannot be read as text within
    /// the bound, or cannot be read at all.
    pub(crate) fn text_or_none(&self, name: &str) -> Result<Option<String>, i32> {
        let Some((kind, data)) = self.value(name, 512)? else {
            return Ok(None);
        };
        if kind != REG_SZ {
            return Err(ERROR_INVALID_DATA);
        }
        let units: Vec<u16> = data
            .as_chunks()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16_lossy(&units);
        Ok(Some(text.trim_end_matches('\0').to_string()))
    }

    /// Returns the type and the bytes of the value `name`, of at most `max`
    /// bytes, or `None` where the key has no value of that name.
    ///
    /// # Errors
    ///
    /// Fails, with the system's code, where the value is longer or cannot
    /// be read.
    pub(crate) fn value(&self, name: &str, max: usize) -> Result<Option<(u32, Vec<u8>)>, i32> {
        let name = wide(name);
        let mut data = vec![0u8; max];
        let mut len = u32::try_from(max).map_err(|_| ERROR_INVALID_DATA)?;
        let mut kind = 0u32;
        // SAFETY: the function writes at most `len` bytes of the value into
        // `data`, which has that many, its type into `kind` and its length
        // into `len`.
        match unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                std::ptr::null_mut(),
                &raw mut kind,
                data.as_mut_ptr(),
                &raw mut len,
            )
        } {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => return Ok(None),
            code => return Err(code),
        }
        let len = usize::try_from(len).map_err(|_| ERROR_INVALID_DATA)?;
        if len > data.len() {
            return Err(ERROR_INVALID_DATA);
        }
        data.truncate(len);
        Ok(Some((kind, data)))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by `open`, and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Where an adapter's device is.
enum Slot {
    Open(Arc<OvFile>),
    /// A restart, or a call that opens the lost device, has the device
    /// closed, and gives it back.
    Restarting,
    /// Windows restarted the adapter by itself, as when it joins a bridge,
    /// and its device was lost then: the next call that finds it back opens
    /// it again.
    Lost(Instant),
    /// The device could not be opened again after a restart, or the
    /// interface is dropping.
    Gone,
}

/// An adapter's device, and what goes with it, under one lock.
struct State {
    slot: Slot,
    /// Counts the restarts, so that an operation a restart cut short is
    /// tried again on the device opened anew. It is raised under the lock
    /// that takes the device, so no reader sees one without the other.
    restarts: u64,
    /// Whether Windows restarted the adapter and the interface is still to
    /// be given its settings again.
    owed: bool,
    /// How many times in a row the interface could not be given its settings
    /// again after Windows restarted the adapter.
    failed: u32,
    /// Whether reads return at once; a device opened anew takes it.
    nonblocking: bool,
    /// A frame the device closed by a restart had read and no caller had
    /// taken, which the next read returns.
    carried: Option<Vec<u8>>,
    /// Whether the interface is going: no call takes the device any more.
    ended: bool,
}

/// An open adapter of the `tap-windows6` driver.
pub(crate) struct Tap {
    state: Mutex<State>,
    /// Woken when a restart gives the device back.
    back: Condvar,
    /// Whether the adapter was removed.
    removed: AtomicBool,
    pub(crate) luid: u64,
    mac: Mutex<[u8; 6]>,
    pub(crate) alias: String,
    /// The adapter's GUID.
    id: String,
    /// The adapter's number among the waits of [`crate::notify`], while
    /// a restart holds its device.
    waits: u64,
}

impl std::fmt::Debug for Tap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tap")
            .field("alias", &self.alias)
            .finish_non_exhaustive()
    }
}

/// Opens the device of the adapter whose GUID is `id`, and returns it with
/// the adapter's LUID, name and MAC. The adapter is not connected yet.
fn open_device(id: &str) -> io::Result<(OvFile, u64, String, [u8; 6])> {
    let g = guid(id).ok_or_else(|| io::Error::other("an adapter's GUID could not be read"))?;
    let path = wide(&format!(r"\\.\Global\{id}.tap"));
    // SAFETY: the function reads a path ended with zero and opens the
    // driver's device, or returns `INVALID_HANDLE_VALUE`.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ_WRITE,
            0,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(last_error());
    }
    let opened = (|| {
        let mut luid = 0u64;
        // SAFETY: reads one GUID and writes one LUID, both live.
        let r = unsafe { ConvertInterfaceGuidToLuid(&raw const g, &raw mut luid) };
        if r != 0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(r).unwrap_or(i32::MAX),
            ));
        }
        let alias = alias_of(luid).unwrap_or_else(|| id.to_string());
        let mut mac = [0u8; 6];
        control(handle, IOCTL_GET_MAC, &[], &mut mac)?;
        Ok((luid, alias, mac))
    })();
    let (luid, alias, mac) = match opened {
        Ok(o) => o,
        Err(e) => {
            // The handle was opened above and is closed once.
            close(handle);
            return Err(e);
        }
    };
    // The file closes the handle where it fails.
    OvFile::new(handle, true).map(|io| (io, luid, alias, mac))
}

/// Sets the adapter of `io` connected.
fn connect(io: &OvFile) -> io::Result<()> {
    control(
        io.handle(),
        IOCTL_SET_MEDIA_STATUS,
        &1u32.to_le_bytes(),
        &mut [],
    )
}

/// Opens the device of adapter `id` once the driver answers on it, waiting
/// at most `SETTLE`: a new or restarted adapter's device is not found, or
/// its control calls fail, until the driver has made it.
fn open_device_settled(id: &str) -> io::Result<(OvFile, u64, String, [u8; 6])> {
    let end = Instant::now() + SETTLE;
    loop {
        match open_device(id) {
            Ok(o) => return Ok(o),
            Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e),
        }
    }
}

/// The GUIDs of the adapters this process holds.
static HELD: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn held() -> MutexGuard<'static, Vec<String>> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns whether this process holds the adapter whose GUID is `id`.
pub(crate) fn holds(id: &str) -> bool {
    held().iter().any(|h| h.eq_ignore_ascii_case(id))
}

impl Tap {
    /// Makes an adapter of its own, marked for `tag`, names it `name`
    /// and sets it connected. The crate changes only what it made.
    ///
    /// # Errors
    ///
    /// Fails with `Unsupported` under emulation or without the driver package.
    pub(crate) fn open(name: &str, tag: Option<u8>) -> io::Result<Tap> {
        if !super::setup::driver_available() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a native TAP interface needs a native Windows process and the tap-windows6 driver package",
            ));
        }
        let id = super::setup::create(&super::setup::name_of(tag))?;
        Tap::open_made(&id, name).inspect_err(|_| {
            let _ = super::setup::remove(&id);
        })
    }

    /// Opens the adapter the crate just made, once the driver has made its
    /// device, and gives it `name`.
    fn open_made(id: &str, name: &str) -> io::Result<Tap> {
        let (io, luid, alias, mac) = open_device_settled(id)?;
        // Before the adapter connects: Windows then names the network after
        // it, for good.
        rename(&alias, name)?;
        connect(&io)?;
        let mut tap = Tap::of(id.to_string(), (io, luid, alias, mac));
        let now = alias_of(tap.luid);
        if now.as_deref() != Some(name) {
            return Err(io::Error::other(format!(
                "the TAP adapter is named {}, not {name}",
                now.unwrap_or_default()
            )));
        }
        name.clone_into(&mut tap.alias);
        Ok(tap)
    }

    fn of(id: String, (io, luid, alias, mac): (OvFile, u64, String, [u8; 6])) -> Tap {
        held().push(id.clone());
        Tap {
            state: Mutex::new(State {
                slot: Slot::Open(Arc::new(io)),
                restarts: 0,
                owed: false,
                failed: 0,
                nonblocking: false,
                carried: None,
                ended: false,
            }),
            removed: AtomicBool::new(false),
            back: Condvar::new(),
            luid,
            mac: Mutex::new(mac),
            alias,
            id,
            waits: crate::notify::id(),
        }
    }

    /// Returns the adapter's MAC.
    pub(crate) fn mac(&self) -> [u8; 6] {
        *self.mac.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the device's state. Each holder of the lock leaves the
    /// state whole, so one that panicked poisons nothing.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the adapter's device with the count of restarts it was
    /// opened at, opening it again where it was lost. While a restart has
    /// the device closed, or it is not back yet, this waits for it until
    /// `end`; where `limited`, it then returns `None`, and otherwise
    /// it fails with `TimedOut`, or with `WouldBlock` at once on a
    /// non-blocking device.
    fn device(&self, end: Instant, limited: bool) -> io::Result<Option<(Arc<OvFile>, u64)>> {
        let mut state = self.state();
        loop {
            if state.ended {
                return Err(gone());
            }
            match &state.slot {
                Slot::Open(io) => return Ok(Some((Arc::clone(io), state.restarts))),
                Slot::Gone => return Err(gone()),
                Slot::Restarting => {}
                Slot::Lost(since) => {
                    // Opened with the lock let go, since the driver may take
                    // its time: the other calls wait as for a restart.
                    let since = *since;
                    state.slot = Slot::Restarting;
                    drop(state);
                    let opened = open_device(&self.id).and_then(|opened| {
                        connect(&opened.0)?;
                        Ok(opened)
                    });
                    state = self.state();
                    let back = opened.is_ok();
                    state.slot = match opened {
                        Ok((io, _, _, now)) => {
                            io.set_nonblocking(state.nonblocking);
                            *self.mac.lock().unwrap_or_else(PoisonError::into_inner) = now;
                            Slot::Open(Arc::new(io))
                        }
                        Err(_) if since.elapsed() < RESTART_WAIT => Slot::Lost(since),
                        Err(_) => Slot::Gone,
                    };
                    self.back.notify_all();
                    if back {
                        state.owed = true;
                        // The restart cleared the interface's settings.
                        if super::restarted(self.luid).is_err() {
                            state.slot = Slot::Gone;
                        }
                        continue;
                    }
                    if matches!(state.slot, Slot::Gone) {
                        continue;
                    }
                }
            }
            let lost = matches!(state.slot, Slot::Lost(_));
            if !limited && state.nonblocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return if limited {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the TAP adapter's restart did not end",
                    ))
                };
            }
            // Nothing tells when a lost device is back: it is looked for.
            let turn = if lost { left.min(LOOK) } else { left };
            state = self
                .back
                .wait_timeout(state, turn)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Runs `op` on the device, again on the device opened anew where a
    /// restart cut it short, every wait for the device ending by one
    /// deadline: `limit`, after which it returns `None`, or with no limit as
    /// long as a restart may take. Returns `None` where a restart still has
    /// the device closed at `limit`.
    fn on_device<T>(
        &self,
        limit: Option<Instant>,
        mut op: impl FnMut(&OvFile) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        // The longest wait begins at the loss, not at a call that then waits
        // for a frame for an hour, and anew at each loss of a device that
        // had come back.
        let mut lost: Option<Instant> = None;
        loop {
            let began = Instant::now();
            let longest = lost.unwrap_or(began) + RESTART_WAIT;
            let (end, limited) = match limit {
                Some(at) => (at.min(longest), true),
                None => (longest, false),
            };
            let Some((io, before)) = self.device(end, limited)? else {
                return Ok(None);
            };
            let taken = Instant::now();
            match op(&io) {
                Err(e) if e.raw_os_error() == Some(ERROR_OPERATION_ABORTED) => {
                    // The device is let go before the next wait for one, or
                    // the restart would wait for this call.
                    drop(io);
                    self.lose(before);
                    let now = Instant::now();
                    if limited && now >= end {
                        return Ok(None);
                    }
                    let Some(since) = lost_since(lost, taken, now) else {
                        return Err(e);
                    };
                    // A driver that opens and ends every operation at once
                    // is not asked again without a pause.
                    if since != now {
                        std::thread::sleep(LOOK.min(end.saturating_duration_since(now)));
                    }
                    lost = Some(since);
                }
                r => return r.map(Some),
            }
        }
    }

    /// Lets go of the device opened at the restart `before`, whose driver
    /// ended an operation nobody cancelled: Windows restarted the adapter.
    /// Where a restart of the crate's own did, there is nothing to do.
    fn lose(&self, before: u64) {
        let state = self.state();
        if state.restarts != before || !matches!(state.slot, Slot::Open(_)) {
            return;
        }
        self.let_go(state);
    }

    /// Takes the open device of `state` as lost, and closes it with the lock
    /// let go: that wakes the task that waits on it, whose waker may call
    /// back into the crate.
    fn let_go(&self, mut state: MutexGuard<'_, State>) {
        state.restarts = state.restarts.wrapping_add(1);
        let old = std::mem::replace(&mut state.slot, Slot::Lost(Instant::now()));
        drop(state);
        // A frame it had read stays for the next read, unless another call
        // still holds the device.
        let Slot::Open(io) = old else { return };
        match Arc::try_unwrap(io) {
            Ok(mut io) => {
                if let Some(frame) = io.last_frame() {
                    self.state().carried.get_or_insert(frame);
                }
            }
            // The device may work, and a read wait on it for ever.
            Err(held) => held.cancel_all(),
        }
    }

    /// Returns whether the interface is to be given its settings again.
    pub(crate) fn owes(&self) -> bool {
        self.state().owed
    }

    /// Takes the interface as being given its settings again.
    pub(crate) fn settled(&self) {
        self.state().owed = false;
    }

    /// Hears whether the interface was given its settings again after Windows
    /// restarted the adapter. Where it was not, the adapter may have been
    /// restarted once more: the device is taken as lost, and the next call
    /// opens it and has the settings given again, a few times.
    pub(crate) fn given_again(&self, given: bool) {
        let mut state = self.state();
        if given {
            state.failed = 0;
            return;
        }
        state.failed += 1;
        let over = state.failed >= MAX_FAILED;
        if matches!(state.slot, Slot::Open(_)) {
            self.let_go(state);
            state = self.state();
        }
        if over && matches!(state.slot, Slot::Lost(_)) {
            state.slot = Slot::Gone;
        }
        drop(state);
        self.back.notify_all();
    }

    pub(crate) fn readable(&self, timeout: Duration) -> io::Result<bool> {
        // One deadline for every attempt: a restart may hold the device for
        // part of it, and hand over a frame the closed device had read,
        // which is looked for again on each device taken.
        let end = crate::deadline(timeout);
        if self.state().carried.is_some() {
            return Ok(true);
        }
        Ok(self
            .on_device(Some(end), |io| {
                if self.state().carried.is_some() {
                    return Ok(true);
                }
                io.readable(end.saturating_duration_since(Instant::now()))
            })?
            .unwrap_or(false))
    }

    /// Ends the wait of an async task on the device, and wakes it.
    pub(crate) fn forget_waits(&self) {
        crate::notify::forget(self.waits);
        let io = match &self.state().slot {
            Slot::Open(io) => Some(Arc::clone(io)),
            _ => None,
        };
        if let Some(io) = io {
            io.forget_waits();
        }
    }

    /// Has `waker` woken once a read will not wait. While a restart holds
    /// the device, it is woken shortly to look again.
    pub(crate) fn register(&self, waker: &std::task::Waker) -> io::Result<()> {
        if self.state().carried.is_some() {
            waker.wake_by_ref();
            return Ok(());
        }
        if self
            .on_device(Some(Instant::now()), |io| io.register(waker))?
            .is_none()
        {
            let at = Instant::now() + RESTARTING;
            crate::notify::register(self.waits, crate::notify::Source::At(at), waker, None)?;
        }
        Ok(())
    }

    pub(crate) fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        // A frame carried over a restart comes first, also to a read that
        // waited for the restart to end.
        let carried = |buf: &mut [u8]| {
            self.state().carried.take().map(|frame| {
                let n = frame.len().min(buf.len());
                buf[..n].copy_from_slice(&frame[..n]);
                n
            })
        };
        if let Some(n) = carried(buf) {
            return Ok(n);
        }
        self.on_device(None, |io| match carried(buf) {
            Some(n) => Ok(n),
            None => io.read(buf),
        })?
        .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    }

    /// Reads one frame where one is there, and fails with `WouldBlock` at
    /// once where none is, or while a restart holds the device, whatever
    /// the device's mode.
    pub(crate) fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let carried = |buf: &mut [u8]| {
            self.state().carried.take().map(|frame| {
                let n = frame.len().min(buf.len());
                buf[..n].copy_from_slice(&frame[..n]);
                n
            })
        };
        if let Some(n) = carried(buf) {
            return Ok(n);
        }
        self.on_device(Some(Instant::now()), |io| match carried(buf) {
            Some(n) => Ok(n),
            None => io.try_read(buf),
        })?
        .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    }

    pub(crate) fn write(&self, frame: &[u8]) -> io::Result<()> {
        if frame.len() < MIN_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an Ethernet frame",
            ));
        }
        self.on_device(None, |io| io.write(frame))
            .map_err(|e| {
                if e.kind() != io::ErrorKind::TimedOut || e.raw_os_error().is_some() {
                    return e;
                }
                // The operation has let go of the device. Report what
                // the system sees now, without sending the frame again.
                let link = super::iphlp::link(self.luid, true);
                let restarts = self.state().restarts;
                io::Error::new(e.kind(), format!(
                    "{e} on TAP {:x} (present {}, MTU and connection {link:?}, restarts {restarts})",
                    self.luid, exists(&self.id)
                ))
            })?
            .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    }

    /// Writes one frame where the device takes it at once, and fails with
    /// `WouldBlock` where it does not, or while a restart holds the device,
    /// whatever the device's mode.
    pub(crate) fn try_write(&self, frame: &[u8]) -> io::Result<()> {
        if frame.len() < MIN_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an Ethernet frame",
            ));
        }
        self.on_device(Some(Instant::now()), |io| io.write_as(frame, true))?
            .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) {
        // The flag is kept under the device's lock, so a restart that opens
        // the device anew meanwhile gives it the flag.
        let mut state = self.state();
        state.nonblocking = nonblocking;
        if let Slot::Open(io) = &state.slot {
            io.set_nonblocking(nonblocking);
        }
    }

    /// Puts `slot` in place and wakes the calls that wait for the device.
    fn give(&self, slot: Slot) {
        self.state().slot = slot;
        self.back.notify_all();
    }

    /// Restarts the adapter with the MAC `mac`, which `tap-windows6` takes
    /// only when it starts: closes its device, once every read and write on
    /// it has ended, restarts it, and opens it again. A read or write that
    /// waits meanwhile goes on with the device opened anew, and a frame the
    /// closed device had read is kept for the next read.
    ///
    /// Returns `Ok` where the system was asked to start the adapter anew
    /// and its device is open again, whichever MAC it holds then: the
    /// system may have cleared the adapter's addresses and routes.
    ///
    /// # Errors
    ///
    /// Fails where the adapter was left as it was, with its addresses and
    /// routes, or, with `NotFound`, where its device could not be opened again.
    pub(crate) fn restart(&self, mac: [u8; 6]) -> io::Result<()> {
        // One Windows restarted is opened first, where it is back.
        if matches!(self.state().slot, Slot::Lost(_)) {
            self.device(Instant::now() + SETTLE, true)?;
        }
        let mut old = {
            let mut state = self.state();
            match std::mem::replace(&mut state.slot, Slot::Restarting) {
                Slot::Open(io) => {
                    state.restarts = state.restarts.wrapping_add(1);
                    io
                }
                Slot::Restarting => {
                    return Err(io::Error::other("the TAP adapter is restarting"));
                }
                Slot::Lost(since) => {
                    state.slot = Slot::Lost(since);
                    return Err(io::Error::other("windows is restarting the TAP adapter"));
                }
                Slot::Gone => {
                    state.slot = Slot::Gone;
                    return Err(gone());
                }
            }
        };
        let end = Instant::now() + SETTLE;
        // No call takes the device while the slot is empty, so the calls
        // that hold it only end.
        let mut closed = loop {
            match Arc::try_unwrap(old) {
                Ok(io) => break io,
                Err(held) => {
                    held.cancel_all();
                    if Instant::now() >= end {
                        held.resume();
                        self.give(Slot::Open(held));
                        return Err(io::Error::other(
                            "a read or write of the TAP adapter would not end",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                    old = held;
                }
            }
        };
        let carried = closed.last_frame();
        drop(closed);
        let asked = Arc::new(AtomicBool::new(false));
        let restarted = restart_within(&self.id, mac, &asked);
        // The device is opened again whatever the restart did, so that the
        // program keeps one.
        let opened = open_device_settled(&self.id).and_then(|opened| {
            connect(&opened.0)?;
            Ok(opened)
        });
        let mut state = self.state();
        let result = match opened {
            Ok((io, _, _, now)) => {
                io.set_nonblocking(state.nonblocking);
                state.slot = Slot::Open(Arc::new(io));
                // One frame is carried: an earlier one still waiting stays.
                state.carried = state.carried.take().or(carried);
                *self.mac.lock().unwrap_or_else(PoisonError::into_inner) = now;
                match restarted {
                    // The system was never asked: the adapter is as it was.
                    Err(e) if !asked.load(Ordering::Acquire) => Err(e),
                    _ => Ok(()),
                }
            }
            Err(e) => {
                state.slot = Slot::Gone;
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("the TAP adapter's device could not be opened again: {e}"),
                ))
            }
        };
        drop(state);
        self.back.notify_all();
        result
    }
}

/// The error of an adapter whose device could not be opened again: of the
/// kind the crate reads as an interface that is gone.
fn gone() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "the TAP adapter's device is closed",
    )
}

/// Gives the adapter `id` the MAC `mac` and restarts it, waiting at most
/// `RESTART`, and sets `asked` once the system is asked to restart it. The
/// system's installer has no bound of its own, so it runs on a thread that
/// is left behind where it passes the bound; the adapter may then start
/// anew later, beneath the device opened meanwhile, whose reads and writes
/// then fail.
fn restart_within(id: &str, mac: [u8; 6], asked: &Arc<AtomicBool>) -> io::Result<()> {
    let (done, result) = std::sync::mpsc::channel();
    let (id, flag) = (id.to_string(), Arc::clone(asked));
    std::thread::Builder::new()
        .name("nethertun-restart".to_string())
        .spawn(move || {
            let _ = done.send(super::setup::restart_with_mac(&id, mac, &flag));
        })?;
    result.recv_timeout(RESTART).unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "windows did not restart the TAP adapter in time",
        ))
    })
}

/// Returns whether the system has an interface whose GUID is `id`.
pub(crate) fn exists(id: &str) -> bool {
    let Some(g) = guid(id) else { return false };
    let mut luid = 0u64;
    // SAFETY: reads one GUID and writes one LUID, both live.
    let r = unsafe { ConvertInterfaceGuidToLuid(&raw const g, &raw mut luid) };
    r == 0 && alias_of(luid).is_some()
}

/// Returns the name of the interface whose LUID is `luid`.
fn alias_of(luid: u64) -> Option<String> {
    let mut alias = [0u16; 257];
    // SAFETY: reads one LUID and writes at most `alias.len()` units of the
    // name.
    let r =
        unsafe { ConvertInterfaceLuidToAlias(&raw const luid, alias.as_mut_ptr(), alias.len()) };
    if r != 0 {
        return None;
    }
    let end = alias.iter().position(|c| *c == 0).unwrap_or(alias.len());
    Some(String::from_utf16_lossy(&alias[..end]))
}

/// Returns the system's folder, `System32`.
pub(crate) fn system_folder() -> io::Result<std::path::PathBuf> {
    let mut folder = [0u16; 261];
    // SAFETY: writes at most `folder.len()` units of the system folder's
    // path, and returns how many, or the size needed where that is more.
    let n = unsafe { GetSystemDirectoryW(folder.as_mut_ptr(), 261) };
    let n = usize::try_from(n).unwrap_or(usize::MAX);
    if n == 0 || n >= folder.len() {
        return Err(io::Error::other("the system's folder could not be read"));
    }
    Ok(std::path::PathBuf::from(String::from_utf16_lossy(
        &folder[..n],
    )))
}

/// Renames the interface named `from` to `to`, with the system's `netsh`.
/// Windows offers no documented call for it; `netsh` is the documented
/// program.
pub(crate) fn rename(from: &str, to: &str) -> io::Result<()> {
    let netsh = system_folder()?.join("netsh.exe");
    let out = crate::sys::command::output(
        std::process::Command::new(&netsh)
            .creation_flags(CREATE_NO_WINDOW)
            // Each value goes with its tag, so that a name that starts
            // with a dash or holds `=` is read as the name alone.
            .args(["interface", "set", "interface"])
            .arg(format!("name={from}"))
            .arg(format!("newname={to}")),
    )?;
    if out.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "netsh could not rename the interface {from} to {to}: {}",
        String::from_utf8_lossy(&out.stdout).trim()
    )))
}

/// The longest a control call to the driver may take.
const CONTROL_WAIT: Duration = Duration::from_secs(5);

/// Sends a control code to the driver, with `input`, and fills `output`,
/// which the driver must say it filled whole. A call the driver keeps longer than
/// [`CONTROL_WAIT`] is cancelled, and fails.
fn control(handle: Handle, code: u32, input: &[u8], output: &mut [u8]) -> io::Result<()> {
    // The event closes as this returns, once the call that used it has
    // finished. The buffers are the call's own, on the heap, so that a call
    // whose end cannot be confirmed leaves them leaked rather than the
    // caller's freed.
    let e = event()?;
    let mut ov = overlapped(e.get());
    let mut n = 0u32;
    let input: Box<[u8]> = input.into();
    let mut out: Box<[u8]> = vec![0u8; output.len()].into_boxed_slice();
    let in_len = u32::try_from(input.len()).unwrap_or(0);
    let out_len = u32::try_from(out.len()).unwrap_or(0);
    let in_ptr: *const c_void = if input.is_empty() {
        std::ptr::null()
    } else {
        input.as_ptr().cast()
    };
    let out_ptr: *mut c_void = if out.is_empty() {
        std::ptr::null_mut()
    } else {
        out.as_mut_ptr().cast()
    };
    // SAFETY: the driver reads `in_len` bytes of `input` and writes at most
    // `out_len` into `out`, both alive until the call finishes below, or
    // leaked where its end cannot be confirmed.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            in_ptr,
            in_len,
            out_ptr,
            out_len,
            &raw mut n,
            &raw mut *ov,
        )
    };
    let got = if ok != 0 {
        n
    } else {
        // SAFETY: reads this thread's last error.
        let code = unsafe { GetLastError() };
        if code != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(code).unwrap_or(i32::MAX),
            ));
        }
        let ms = u32::try_from(CONTROL_WAIT.as_millis()).unwrap_or(u32::MAX - 1);
        // A wait that fails leaves the call pending as one that times out
        // does: either is cancelled and waited for, and where its end
        // cannot be confirmed its buffers, `OVERLAPPED` and event are
        // leaked, since the driver may still use them.
        // A call that ended with an error leaves nothing of its own to the
        // driver.
        let done = match wait(e.get(), ms) {
            Ok(true) => wait_done(handle, &mut ov),
            Ok(false) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the TAP driver did not answer a control call",
            )),
            Err(failed) => Err(failed),
        };
        match done {
            Ok(n) => n,
            Err(failed) => {
                if !ended(&ov) && !cancel(handle, &mut ov) {
                    std::mem::forget(ov);
                    std::mem::forget(input);
                    std::mem::forget(out);
                    let _ = e.take();
                }
                return Err(failed);
            }
        }
    };
    // A call that fills nothing may still report a length, as the
    // driver's setting of the media status reports one byte.
    if usize::try_from(got).is_ok_and(|n| n >= output.len()) {
        output.copy_from_slice(&out);
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the TAP driver gave {got} bytes where {} were asked for",
            output.len()
        )))
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        let _ = self.end();
        held().retain(|id| *id != self.id);
    }
}

impl Tap {
    /// Closes the device, once every call that holds it has let go, and
    /// removes the adapter. Those that wait on it are cancelled.
    pub(crate) fn end(&self) -> io::Result<()> {
        if self.removed.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut state = self.state();
        state.ended = true;
        self.back.notify_all();
        let end = Instant::now() + SETTLE;
        // A call that opens a lost device puts it back first.
        while matches!(state.slot, Slot::Restarting) {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the TAP adapter's restart did not end",
                ));
            }
            state = self
                .back
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let old = std::mem::replace(&mut state.slot, Slot::Gone);
        drop(state);
        if let Slot::Open(mut io) = old {
            let io = loop {
                match Arc::try_unwrap(io) {
                    Ok(io) => break io,
                    Err(held) => {
                        held.cancel_all();
                        if Instant::now() >= end {
                            self.give(Slot::Open(held));
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "a read or write of the TAP adapter would not end",
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(2));
                        io = held;
                    }
                }
            };
            let _ = control(
                io.handle(),
                IOCTL_SET_MEDIA_STATUS,
                &0u32.to_le_bytes(),
                &mut [],
            );
            // Closed here, before the adapter is removed.
            drop(io);
        }
        super::setup::remove(&self.id)?;
        held().retain(|id| *id != self.id);
        self.removed.store(true, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_lasts_from_the_device_that_worked_last() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        // A read that waited for an hour outlives the restart that ends it,
        // and another restart an hour later.
        assert_eq!(lost_since(None, at(0), at(3600)), Some(at(3600)));
        assert_eq!(
            lost_since(Some(at(3600)), at(3602), at(7200)),
            Some(at(7200))
        );
        // A device that ends every operation at once is given up in time.
        assert_eq!(lost_since(Some(at(0)), at(44), at(44)), Some(at(0)));
        assert_eq!(lost_since(Some(at(0)), at(45), at(45)), None);
    }

    #[test]
    fn adapter_guids_are_read() {
        let g = guid("{4D36E972-E325-11CE-BFC1-08002BE10318}").unwrap();
        assert_eq!((g.data1, g.data2, g.data3), (0x4D36_E972, 0xE325, 0x11CE));
        assert_eq!(g.data4, [0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18]);
        assert!(guid("4D36E972-E325-11CE-BFC1-08002BE10318").is_none());
        assert!(guid("{4D36E972-E325-11CE-BFC1}").is_none());
        assert!(guid("{zzzzzzzz-E325-11CE-BFC1-08002BE10318}").is_none());
        // A sign is no hex digit, though the number parser takes one.
        assert!(guid("{+D36E972-E325-11CE-BFC1-08002BE10318}").is_none());
        assert!(guid("{4D36E972-+325-11CE-BFC1-08002BE10318}").is_none());
        assert!(!is_guid(""));
        assert_eq!(size_of::<Overlapped>(), 32);
    }

    #[test]
    #[ignore = "changes the machine: run it in a virtual machine"]
    fn a_read_that_waits_goes_on_across_a_restart() {
        let _serial = crate::state::serial();
        if std::env::var_os("NETHERTUN_ROOT").is_none() || !super::super::setup::driver_available()
        {
            eprintln!("skipped: changes the machine and needs native TAP in this process");
            return;
        }
        let config = crate::Config::new("nt-pending")
            .with_tap_mode(crate::TapMode::Native)
            .with_mac([0x02, 0x56, 0x54, 0x00, 0x03, 0x01]);
        let interface = crate::Tap::create(&config).unwrap();
        let tap = super::super::TAPS
            .lock()
            .unwrap()
            .iter()
            .find(|(i, _)| *i == interface.index())
            .and_then(|(_, t)| t.upgrade())
            .unwrap();
        // The calls that hold the device besides its slot, such as a read
        // that waits on it.
        let holders = || match &tap.state().slot {
            Slot::Open(io) => Arc::strong_count(io) - 1,
            _ => 0,
        };
        // The system sends a few frames of its own to a new adapter; the
        // read below is to find none until the restart. A read that finds
        // nothing returns at once, whatever a restart does meanwhile.
        let mut buf = vec![0; 2000];
        let end = Instant::now() + Duration::from_secs(20);
        while tap.readable(Duration::from_secs(1)).unwrap() {
            assert!(Instant::now() < end, "the adapter never went quiet");
            let _ = tap.try_read(&mut buf);
        }
        std::thread::scope(|s| {
            // Waits until a wait that the restart cut into ends, and returns
            // the count of restarts before that wait, with what it gave. A
            // frame of the system's own before the restart is read, and the
            // reader waits again.
            let reader = s.spawn(|| {
                let mut buf = vec![0; 2000];
                let end = Instant::now() + RESTART_WAIT;
                loop {
                    let before = tap.state().restarts;
                    let r = tap.readable(end.saturating_duration_since(Instant::now()));
                    if tap.state().restarts != before || r.is_err() || Instant::now() >= end {
                        return (before, r);
                    }
                    let _ = tap.try_read(&mut buf);
                }
            });
            // The restart begins while the read waits on the device.
            let end = Instant::now() + SETTLE;
            while holders() == 0 {
                assert!(Instant::now() < end, "the read never waited on the device");
                std::thread::sleep(Duration::from_millis(10));
            }
            let before = tap.state().restarts;
            tap.restart([0x02, 0x56, 0x54, 0x00, 0x03, 0x02]).unwrap();
            assert_eq!(tap.state().restarts, before + 1);
            // The read goes on with the device opened anew: it waits on
            // that device, or has ended with what it found there.
            let end = Instant::now() + SETTLE;
            while holders() == 0 && !reader.is_finished() {
                assert!(
                    Instant::now() < end,
                    "the read did not go on with the device opened anew"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            let (waited, r) = reader.join().unwrap();
            assert_eq!(waited, before, "no read waited through the restart");
            assert!(r.is_ok(), "{r:?}");
        });
        assert_eq!(tap.mac(), [0x02, 0x56, 0x54, 0x00, 0x03, 0x02]);
    }

    #[test]
    fn the_boot_probe_removes_only_a_key_it_made() {
        // REG_OPENED_EXISTING_KEY: a subkey that was there stays.
        assert_eq!(probed(ERROR_SUCCESS, 2), (false, false));
        assert_eq!(probed(ERROR_SUCCESS, REG_CREATED_NEW_KEY), (false, true));
        assert_eq!(probed(ERROR_CHILD_MUST_BE_VOLATILE, 0), (true, false));
        assert_eq!(probed(5, REG_CREATED_NEW_KEY), (false, false));
    }
}
