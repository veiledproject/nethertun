//! A `wintun.dll` the program carries in its own binary and hands the
//! crate through `Setup::with_wintun`, so that it needs no file beside it.
//!
//! The crate writes the library to a folder of Program Files named after
//! its SHA-256, `nethertun\wintun\<hash>\wintun.dll`. Program Files is
//! found through the system's known folders rather than the environment,
//! and only administrators and the system may open the crate's folder
//! there, so no one else can put another library in its place, or hold
//! the file to keep it from being read. The crate checks the file's hash
//! before loading the library by that full path alone.
//!
//! The calls safe Rust cannot make are here, written by hand: the known
//! folder's path and its release, and SHA-256 through the system's CNG.

use std::ffi::c_void;
use std::io::{self, Read as _, Write};
use std::path::PathBuf;
use std::sync::Mutex;

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        id: *const Guid,
        flags: u32,
        token: *mut c_void,
        path: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(memory: *mut c_void);
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorOwner(
        descriptor: *mut c_void,
        owner: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        descriptor: *mut c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        name: *const u16,
        kind: u32,
        info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn CreateDirectoryW(name: *const u16, attributes: *const SecurityAttributes) -> i32;
}

/// `SECURITY_ATTRIBUTES`.
#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptHash(
        algorithm: *mut c_void,
        secret: *const u8,
        secret_len: u32,
        input: *const u8,
        input_len: u32,
        output: *mut u8,
        output_len: u32,
    ) -> i32;
}

/// A GUID, as Windows lays it out.
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `FOLDERID_ProgramFiles`.
static PROGRAM_FILES: Guid = Guid {
    data1: 0x905e_63b6,
    data2: 0xc1bf,
    data3: 0x494e,
    data4: [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a],
};
/// `BCRYPT_SHA256_ALG_HANDLE`, the pseudo-handle of SHA-256.
const SHA256: usize = 0x41;
/// The largest library taken.
const MAX_DLL: usize = 16 << 20;

/// The number of the next file a library is written to before it is put
/// in place, in this process.
static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Two copies of Wintun in one process can contend for the same driver
/// resources even after the last adapter closed. Choose one at first
/// load, under the same lock as setup.
struct Library {
    handed: Option<(PathBuf, [u8; 32])>,
    loaded: Option<super::Wintun>,
}

static LIBRARY: Mutex<Library> = Mutex::new(Library {
    handed: None,
    loaded: None,
});

fn library() -> io::Result<std::sync::MutexGuard<'static, Library>> {
    LIBRARY
        .lock()
        .map_err(|_| io::Error::other("the Wintun library was poisoned"))
}

/// Returns the SHA-256 of `data`.
fn sha256(data: &[u8]) -> io::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    let len = u32::try_from(data.len()).map_err(|_| io::Error::other("a library too large"))?;
    // SAFETY: hashes `len` bytes of `data` with the system's SHA-256 and
    // writes the 32 bytes of the hash into `out`; no secret is given.
    let r = unsafe {
        BCryptHash(
            SHA256 as *mut c_void,
            std::ptr::null(),
            0,
            data.as_ptr(),
            len,
            out.as_mut_ptr(),
            32,
        )
    };
    if r != 0 {
        return Err(io::Error::other(format!(
            "hashing the library failed: {r:#x}"
        )));
    }
    Ok(out)
}

/// The access of the crate's folder: the administrators own it, and they
/// and the system alone may open it or anything in it, which inherits
/// that and nothing of Program Files'. Reading is enough to lock a file on
/// Windows, so no other account may read either.
const OWN_FOLDER: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// `SE_FILE_OBJECT`.
const SE_FILE_OBJECT: u32 = 1;
/// `OWNER_SECURITY_INFORMATION`, `DACL_SECURITY_INFORMATION` and
/// `PROTECTED_DACL_SECURITY_INFORMATION`.
const OWNER_AND_DACL: u32 = 0x1 | 0x4 | 0x8000_0000;
/// `SDDL_REVISION_1`.
const SDDL_REVISION_1: u32 = 1;

/// Whether this process has given the crate's folder its access.
static SECURED: Mutex<bool> = Mutex::new(false);

/// Returns the crate's folder, `nethertun` in Program Files, where its
/// ledgers, locks, the routes each process holds and a handed library are
/// kept: made where it is missing, and given [`OWN_FOLDER`]'s owner and
/// access once in each process, and again where it had to be made anew.
/// The system hands that access down to what is in it and inherits it; a
/// file or folder inside with an owner or access list of its own keeps
/// them, and only an administrator can have made one, since only they and
/// the system may write in Program Files.
///
/// # Errors
///
/// Fails where the folder is no folder, as a link put there would be, or
/// where its owner and access cannot be set, as in a process that is not
/// an administrator's: nothing is then kept there.
pub(crate) fn own_folder() -> io::Result<PathBuf> {
    let folder = program_files()?.join("nethertun");
    let mut secured = SECURED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match std::fs::symlink_metadata(&folder) {
        Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {
            if !*secured {
                check_owner(&folder)?;
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a folder", folder.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Made with its owner and access, so that a run killed before
            // `secure` leaves no folder of another owner, which every later
            // run would refuse.
            match make(&folder) {
                Ok(()) => {}
                // Another process made it in the moment between: it is
                // looked at as one that was there.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => check_owner(&folder)?,
                Err(e) => return Err(e),
            }
            *secured = false;
        }
        Err(e) => return Err(e),
    }
    if !*secured {
        secure(&folder)?;
        *secured = true;
    }
    Ok(folder)
}

/// The owners a folder of the crate's that is there already may have: the
/// administrators, the system and `TrustedInstaller`, the accounts that
/// alone may make a folder in Program Files.
const FOLDER_OWNERS: [&str; 3] = [
    "S-1-5-32-544",
    "S-1-5-18",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
/// `READ_CONTROL`, `FILE_FLAG_BACKUP_SEMANTICS`, which opens a folder, and
/// `FILE_FLAG_OPEN_REPARSE_POINT`, which opens a link itself.
const READ_CONTROL: u32 = 0x0002_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Fails unless the owner of `folder`, which is there already, is one of
/// [`FOLDER_OWNERS`]: a folder another account made, and could have
/// filled with what it chose, is not the crate's to trust.
fn check_owner(folder: &std::path::Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    let dir = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(folder)?;
    let owner = super::pipe::owner_of(dir.as_raw_handle(), SE_FILE_OBJECT)?;
    if FOLDER_OWNERS.contains(&owner.as_str()) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is owned by {owner}, not by the administrators or the system",
                folder.display()
            ),
        ))
    }
}

/// The security descriptor of [`OWN_FOLDER`], which the system allocated
/// and which is freed when this drops.
struct Descriptor(*mut c_void);

impl Descriptor {
    fn new() -> io::Result<Descriptor> {
        let text = wide_z(OWN_FOLDER);
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        // SAFETY: reads a text ended with zero, and writes a descriptor the
        // system allocates into `descriptor`, freed on drop; no size is
        // asked.
        let made = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if made == 0 || descriptor.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Descriptor(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by the system, and is freed
        // once, after its last use.
        unsafe { LocalFree(self.0) };
    }
}

/// Makes `folder` with the owner and access of [`OWN_FOLDER`].
///
/// # Errors
///
/// Fails with `AlreadyExists` where something is there by that name.
fn make(folder: &std::path::Path) -> io::Result<()> {
    let descriptor = Descriptor::new()?;
    let attributes = SecurityAttributes {
        length: u32::try_from(size_of::<SecurityAttributes>()).unwrap_or(0),
        descriptor: descriptor.0,
        inherit: 0,
    };
    let name = wide_z(&folder.to_string_lossy());
    // SAFETY: reads the path ended with zero and the attributes, whose
    // descriptor lives until `descriptor` drops after the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Gives `folder` the owner and access of [`OWN_FOLDER`], which the system
/// hands down to what the folder holds where it inherits its access.
fn secure(folder: &std::path::Path) -> io::Result<()> {
    let descriptor = Descriptor::new()?;
    let (mut owner, mut dacl) = (std::ptr::null_mut(), std::ptr::null_mut());
    let (mut defaulted, mut present) = (0i32, 0i32);
    // SAFETY: reads the owner of the descriptor made above, a pointer into
    // it, into `owner`.
    if unsafe { GetSecurityDescriptorOwner(descriptor.0, &raw mut owner, &raw mut defaulted) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: reads the access list of the descriptor made above, a pointer
    // into it, into `dacl`.
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &raw mut present,
            &raw mut dacl,
            &raw mut defaulted,
        )
    } == 0
        || present == 0
        || dacl.is_null()
    {
        return Err(io::Error::other("the folder's access list was not made"));
    }
    let name = wide_z(&folder.to_string_lossy());
    // SAFETY: reads the path ended with zero and the owner and access list,
    // which live in the descriptor until it drops at the end.
    let r = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_AND_DACL,
            owner,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(
            i32::try_from(r).unwrap_or(i32::MAX),
        ))
    }
}

fn wide_z(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Returns the path of Program Files.
pub(crate) fn program_files() -> io::Result<PathBuf> {
    let mut path: *mut u16 = std::ptr::null_mut();
    // SAFETY: writes a path the system allocates into `path`, freed below.
    let r = unsafe {
        SHGetKnownFolderPath(
            &raw const PROGRAM_FILES,
            0,
            std::ptr::null_mut(),
            &raw mut path,
        )
    };
    let found = if r == 0 && !path.is_null() {
        let mut len = 0;
        while len < 32_768 {
            // SAFETY: the path ends with zero, and `len` is not past it.
            let at = unsafe { path.add(len) };
            // SAFETY: `at` is a unit of the path.
            if unsafe { *at } == 0 {
                break;
            }
            len += 1;
        }
        // SAFETY: the first `len` units of the path are written and alive.
        let units = unsafe { std::slice::from_raw_parts(path, len) };
        Ok(PathBuf::from(String::from_utf16_lossy(units)))
    } else {
        Err(io::Error::other(format!(
            "Program Files was not found: {r:#x}"
        )))
    };
    if !path.is_null() {
        // SAFETY: the path was allocated by the system for this call, and is
        // freed once.
        unsafe { CoTaskMemFree(path.cast()) };
    }
    found
}

fn hex(hash: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    hash.iter()
        .flat_map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 0xf)]])
        .map(char::from)
        .collect()
}

/// Reads the library at `path`, at most [`MAX_DLL`] bytes of it: a longer
/// file is no library the crate wrote, and is refused before it is read
/// whole.
fn read_library(path: &std::path::Path) -> io::Result<Vec<u8>> {
    read_bounded(std::fs::File::open(path)?, MAX_DLL)
}

/// Reads all of `from` where it holds at most `most` bytes, and fails
/// where it holds more, having read one byte past them.
fn read_bounded(from: impl io::Read, most: usize) -> io::Result<Vec<u8>> {
    let mut held = Vec::new();
    let limit = u64::try_from(most).unwrap_or(u64::MAX).saturating_add(1);
    from.take(limit).read_to_end(&mut held)?;
    if held.len() > most {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is larger than a wintun.dll",
        ));
    }
    Ok(held)
}

/// Takes the program's copy of `wintun.dll` and writes it where only
/// administrators may. Once loaded, only the same copy is accepted.
pub(crate) fn use_wintun(dll: &[u8]) -> io::Result<()> {
    if dll.len() > MAX_DLL || !dll.starts_with(b"MZ") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a Windows library",
        ));
    }
    let hash = sha256(dll)?;
    let mut choice = library()?;
    if choice.loaded.is_some() {
        if choice.handed.as_ref().is_some_and(|(_, h)| *h == hash) {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the process has already loaded a different Wintun library",
        ));
    }
    let folder = own_folder()?.join("wintun").join(hex(&hash));
    let path = folder.join("wintun.dll");
    let holds = |path: &std::path::Path| -> io::Result<bool> {
        Ok(read_library(path).ok().as_deref().map(sha256).transpose()? == Some(hash))
    };
    if !holds(&path)? {
        std::fs::create_dir_all(&folder)?;
        // Written beside, under a name of this writer's own, then put in
        // place, so that a load never finds half a library and two
        // processes that write it at once never write one file.
        let part = folder.join(format!(
            "wintun.dll.{}.{}.part",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let written = (|| {
            let mut f = crate::sys::peers::create_new(&part)?;
            f.write_all(dll)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&part, &path)
        })();
        if let Err(e) = written {
            let _ = std::fs::remove_file(&part);
            // Another process that put the same library in place first,
            // or holds it loaded, leaves what this one needs.
            if !holds(&path)? {
                return Err(e);
            }
        }
    }
    choice.handed = Some((path, hash));
    Ok(())
}

/// Load once. A failed load leaves the program free to try again.
pub(super) fn wintun() -> io::Result<super::Wintun> {
    let mut choice = library()?;
    if let Some(loaded) = choice.loaded {
        return Ok(loaded);
    }
    let loaded = super::Wintun::load(handed(choice.handed.clone())?)?;
    choice.loaded = Some(loaded);
    Ok(loaded)
}

/// Returns the path of the library the program handed over, after its hash
/// is checked again, with the file it was read through, or `None` where
/// none was. The file lets no one write, rename or remove the library
/// while it is open: the caller keeps it open until the library is
/// loaded, so the library loaded is the one checked.
fn handed(source: Option<(PathBuf, [u8; 32])>) -> io::Result<Option<(PathBuf, std::fs::File)>> {
    use std::os::windows::fs::OpenOptionsExt as _;
    let Some((path, hash)) = source else {
        return Ok(None);
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let held = read_bounded(&file, MAX_DLL)?;
    if sha256(&held)? != hash {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the installed wintun.dll is not the one the program handed over",
        ));
    }
    Ok(Some((path, file)))
}

/// `FILE_SHARE_READ`: others may read a file, and not write, rename or
/// remove it, while it is open.
const FILE_SHARE_READ: u32 = 0x1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_is_written_as_hex() {
        let mut h = [0u8; 32];
        h[0] = 0xab;
        h[31] = 0x01;
        let t = hex(&h);
        assert_eq!(t.len(), 64);
        assert!(t.starts_with("ab00") && t.ends_with("01"));
    }

    #[test]
    fn a_file_is_read_only_up_to_its_bound() {
        assert_eq!(read_bounded(&b"MZ.."[..], 4).unwrap(), b"MZ..");
        assert_eq!(read_bounded(&b""[..], 4).unwrap(), b"");
        let e = read_bounded(&b"MZ..."[..], 4).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // An endless file is read one byte past the bound, no further.
        let e = read_bounded(io::repeat(0), 16).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }
}
