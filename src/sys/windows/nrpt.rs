//! Resolvers on Windows: rules of the Name Resolution Policy Table, which
//! send the names under a namespace, or with `.` every name, to the
//! servers they name. The table's local rules are keys of the registry,
//! and a rule here holds the values the system's own
//! `Add-DnsClientNrptRule` writes, so `Get-DnsClientNrptRule` shows it.
//! Each has a comment that marks it as the crate's:
//! `nethertun tag <n> <LUID>`, or `nethertun process <pid> <LUID>`
//! where no tag was given. A rule outlives its interface, so the
//! interface removes its rules when it drops, and a run with the tag
//! removes those a killed run left. The system keeps a rule in the
//! registry, so one that no tag names stays after a killed run even when
//! the machine starts again, as no route or address does.
//!
//! The system's DNS client reads the table anew some time after it
//! changes, a quarter of a second at times. Each change here tells it that
//! its parameters changed, so that it asks by the new rules at once; an
//! answer it had kept from the servers before may still come for up to
//! half a second.
//!
//! While one key of the table lacks a value a rule needs, the client
//! leaves out every local rule, other programs' too. So a change is one
//! transaction of the registry: the system shows all of it or, where it
//! fails or the process ends part way, none.
//!
//! What the registry holds is read as untrusted input: bounded, and held
//! to what was asked.

use std::ffi::c_void;
use std::io;

use super::tap::{HKEY_LOCAL_MACHINE, Key, REG_SZ};
use crate::Resolvers;
use crate::resolver::SystemResolvers;

type Handle = *mut c_void;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyTransactedW(
        key: Handle,
        sub: *const u16,
        reserved: u32,
        class: *mut u16,
        options: u32,
        access: u32,
        security: *mut c_void,
        out: *mut Handle,
        disposition: *mut u32,
        transaction: Handle,
        extended: *mut c_void,
    ) -> i32;
    fn RegDeleteKeyTransactedW(
        key: Handle,
        sub: *const u16,
        access: u32,
        reserved: u32,
        transaction: Handle,
        extended: *mut c_void,
    ) -> i32;
    fn RegSetValueExW(
        key: Handle,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        len: u32,
    ) -> i32;
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
    fn OpenServiceW(manager: Handle, name: *const u16, access: u32) -> Handle;
    fn ControlService(service: Handle, control: u32, status: *mut [u32; 7]) -> i32;
    fn CloseServiceHandle(service: Handle) -> i32;
}

#[link(name = "ktmw32")]
unsafe extern "system" {
    fn CreateTransaction(
        security: *mut c_void,
        id: *mut c_void,
        options: u32,
        isolation: u32,
        isolation_flags: u32,
        timeout: u32,
        description: *mut u16,
    ) -> Handle;
    fn CommitTransaction(transaction: Handle) -> i32;
}

const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;
const KEY_SET_VALUE: u32 = 0x2;
/// `REG_CREATED_NEW_KEY`: the disposition of a key that a call made,
/// rather than opened.
const REG_CREATED_NEW_KEY: u32 = 1;
const ERROR_FILE_NOT_FOUND: i32 = 2;
/// `ERROR_INVALID_DATA` and `ERROR_MORE_DATA`, a value of another type or
/// past its bound, and `ERROR_KEY_DELETED`, a rule that another program
/// removed after it was opened.
const NOT_OURS: [i32; 3] = [13, 234, ERROR_KEY_DELETED];
const ERROR_KEY_DELETED: i32 = 1018;
/// The version of a rule, and the bit of its options that says it names
/// servers, as `Add-DnsClientNrptRule` writes them.
const VERSION: u32 = 2;
const GENERIC_SERVERS: u32 = 8;

/// Where the system keeps the table's local rules, one subkey each.
const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// Where Group Policy puts the table's rules. Where the key exists, even
/// with no rule in it, the system takes no local rule: from its next look at
/// the policy, if not at once.
const POLICY_RULES: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// Returns whether Group Policy has the table, in whose place no local rule
/// counts. A key that cannot be opened may be there, so it counts.
fn policy_rules() -> bool {
    !matches!(
        Key::open_or_none(HKEY_LOCAL_MACHINE as Handle, POLICY_RULES),
        Ok(None)
    )
}
/// The most rules looked through.
const MAX_RULES: u32 = 4096;
/// The most times the rules of a tag are removed until none is left.
const MAX_REMOVALS: u32 = 16;
/// The most bytes of a rule's value read: more than the namespaces of as
/// many domains as a set holds.
const MAX_VALUE: usize = 128 << 10;

/// Returns the comment of the rules the interface of `luid` makes with
/// `tag`.
pub(crate) fn comment(tag: u8, luid: u64) -> String {
    if tag == crate::iface::UNTAGGED {
        // Untagged calls in two processes have no claim in common.
        return format!("nethertun process {} {luid:x}", std::process::id());
    }
    format!("{} {luid:x}", prefix(tag))
}

fn prefix(tag: u8) -> String {
    format!("nethertun tag {tag}")
}

/// Returns the namespaces of `resolvers`: each domain and the names under
/// it, or `.` for every name. The one with a dot does not take a domain of
/// one label itself.
fn namespaces(resolvers: &Resolvers) -> Vec<String> {
    if resolvers.domains().is_empty() {
        return vec![".".to_string()];
    }
    resolvers
        .domains()
        .iter()
        .flat_map(|d| [d.clone(), format!(".{d}")])
        .collect()
}

/// Returns the names a key of a rule with `comment` can have, in the order
/// they are tried.
fn key_names(comment: &str) -> impl Iterator<Item = String> {
    (0..16).map(move |n| guid_text(&super::guid_of(&format!("{comment} {n}"))))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Returns `text` as the bytes of a value of text, ended with zero.
fn value_text(text: &str) -> Vec<u8> {
    wide(text).iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// Returns the error of a call that returned `code`.
fn check(code: i32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code))
    }
}

/// A transaction of the registry, whose changes the system makes at once
/// when it commits. One that drops before, as where a step failed or the
/// process ended, leaves nothing.
struct Transaction(super::ovfile::Owned);

impl Transaction {
    fn new() -> io::Result<Transaction> {
        // SAFETY: makes a transaction with default security, no identifier,
        // no timeout and no description, every pointer being null.
        let t = unsafe {
            CreateTransaction(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
            )
        };
        if t as isize == -1 {
            return Err(super::last_error());
        }
        // SAFETY: the handle is this transaction's own, open and closed by
        // nothing else.
        Ok(Transaction(unsafe { super::ovfile::Owned::new(t) }))
    }

    /// Makes the rule of `resolvers` with `comment`, under a key no rule
    /// has.
    fn add(&self, comment: &str, resolvers: &Resolvers) -> io::Result<()> {
        let key = self.new_key(comment)?;
        let names: Vec<u8> = namespaces(resolvers)
            .iter()
            .flat_map(|n| value_text(n))
            .chain([0, 0])
            .collect();
        let servers: Vec<String> = resolvers
            .servers()
            .iter()
            .map(ToString::to_string)
            .collect();
        for (name, kind, data) in [
            ("Comment", REG_SZ, value_text(comment)),
            ("DisplayName", REG_SZ, value_text("")),
            ("IPSECCARestriction", REG_SZ, value_text("")),
            ("Name", REG_MULTI_SZ, names),
            ("GenericDNSServers", REG_SZ, value_text(&servers.join(";"))),
            (
                "ConfigOptions",
                REG_DWORD,
                GENERIC_SERVERS.to_le_bytes().to_vec(),
            ),
            ("Version", REG_DWORD, VERSION.to_le_bytes().to_vec()),
        ] {
            let name = wide(name);
            let len = u32::try_from(data.len()).map_err(io::Error::other)?;
            // SAFETY: the function reads a name ended with zero and `len`
            // bytes of `data`, both live for the call.
            check(unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, kind, data.as_ptr(), len) })?;
        }
        Ok(())
    }

    /// Makes a key for a rule, named by a GUID as each rule's is: one made
    /// from `comment`, or the next where a rule has it.
    fn new_key(&self, comment: &str) -> io::Result<Key> {
        for name in key_names(comment) {
            let path = wide(&format!(r"{RULES}\{name}"));
            let mut key: Handle = std::ptr::null_mut();
            let mut disposition = 0u32;
            // SAFETY: the function reads a path ended with zero, and writes
            // the key it made or opened into `key` and what it did into
            // `disposition`, all live for the call, as the transaction is;
            // it takes no class and gives the key default security.
            check(unsafe {
                RegCreateKeyTransactedW(
                    HKEY_LOCAL_MACHINE as Handle,
                    path.as_ptr(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    KEY_SET_VALUE,
                    std::ptr::null_mut(),
                    &raw mut key,
                    &raw mut disposition,
                    self.0.get(),
                    std::ptr::null_mut(),
                )
            })?;
            let key = Key(key);
            if disposition == REG_CREATED_NEW_KEY {
                return Ok(key);
            }
        }
        Err(io::Error::other("no free key for a resolver rule"))
    }

    /// Removes the rule under the key `name`; one that has gone already is
    /// no failure.
    fn remove(&self, name: &str) -> io::Result<()> {
        let path = wide(&format!(r"{RULES}\{name}"));
        // SAFETY: the function reads a path ended with zero, live for the
        // call, as the transaction is.
        match unsafe {
            RegDeleteKeyTransactedW(
                HKEY_LOCAL_MACHINE as Handle,
                path.as_ptr(),
                0,
                0,
                self.0.get(),
                std::ptr::null_mut(),
            )
        } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    fn commit(self) -> io::Result<()> {
        // SAFETY: commits this transaction, whose keys are closed.
        if unsafe { CommitTransaction(self.0.get()) } == 0 {
            return Err(super::last_error());
        }
        Ok(())
    }
}

/// A handle of the service manager or of a service, closed when it drops.
struct Service(Handle);

impl Service {
    fn opened(handle: Handle) -> Option<Service> {
        (!handle.is_null()).then_some(Service(handle))
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: the handle was opened for this value alone, and is closed
        // once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Tells the system's DNS client that its parameters changed, so that it
/// reads the rules anew before it asks for the next name rather than a
/// moment later. Where it cannot be told it still does so then, so a
/// failure changes nothing. `None` is that failure.
fn tell_client() -> Option<()> {
    const SC_MANAGER_CONNECT: u32 = 0x1;
    /// The right to send a service the control below.
    const SERVICE_PAUSE_CONTINUE: u32 = 0x40;
    const SERVICE_CONTROL_PARAMCHANGE: u32 = 6;
    // SAFETY: opens this machine's service manager, as null pointers ask.
    let manager = Service::opened(unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    })?;
    let name = wide("Dnscache");
    // SAFETY: reads the name, ended with zero and live for the call, under
    // the manager opened above.
    let client =
        Service::opened(unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_PAUSE_CONTINUE) })?;
    // `SERVICE_STATUS`, seven 32-bit fields.
    let mut status = [0u32; 7];
    // SAFETY: the function writes one `SERVICE_STATUS` into `status`, live
    // for the call; the service was opened above.
    let r = unsafe { ControlService(client.0, SERVICE_CONTROL_PARAMCHANGE, &raw mut status) };
    (r != 0).then_some(())
}

/// Returns `g` in its text form, `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
fn guid_text(g: &super::Guid) -> String {
    let last = u64::from_be_bytes(g.data4);
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:04X}-{:012X}}}",
        g.data1,
        g.data2,
        g.data3,
        last >> 48,
        last & 0xffff_ffff_ffff
    )
}

/// What a rule of the table says: its namespaces, and the servers it sends
/// them to, as the registry writes each.
#[derive(Clone, Debug)]
struct Rule {
    names: Vec<String>,
    servers: Vec<String>,
}

/// Returns the texts in `data`, the bytes of a value of one text or of
/// several, each ended with zero.
fn texts(data: &[u8]) -> Vec<String> {
    let units: Vec<u16> = data
        .as_chunks()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    units
        .split(|u| *u == 0)
        .filter(|t| !t.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

impl Rule {
    /// Reads the rule under `key`, or `None` where it is no rule that names
    /// servers, or went meanwhile.
    ///
    /// # Errors
    ///
    /// Fails where a value of it is there and cannot be read.
    fn read(key: &Key) -> io::Result<Option<Rule>> {
        let value = |name, kind| -> io::Result<Option<Vec<u8>>> {
            match key.value(name, MAX_VALUE) {
                Ok(Some((k, data))) if k == kind => Ok(Some(data)),
                Ok(Some(_)) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the {name} of a resolver rule is of another type"),
                )),
                Ok(None) | Err(ERROR_KEY_DELETED) => Ok(None),
                Err(code) => Err(io::Error::from_raw_os_error(code)),
            }
        };
        let Some(options) = value("ConfigOptions", REG_DWORD)? else {
            return Ok(None);
        };
        let Some(names) = value("Name", REG_MULTI_SZ)? else {
            return Ok(None);
        };
        let Some(servers) = value("GenericDNSServers", REG_SZ)? else {
            return Ok(None);
        };
        Ok(Rule::of(&options, &names, &servers))
    }

    /// Reads a rule from the bytes of its options, names and servers.
    fn of(options: &[u8], names: &[u8], servers: &[u8]) -> Option<Rule> {
        let options = u32::from_le_bytes(options.try_into().ok()?);
        if options & GENERIC_SERVERS == 0 {
            return None;
        }
        Some(Rule {
            names: texts(names)
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect(),
            servers: texts(servers)
                .first()?
                .split(';')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        })
    }
}

/// Fails where the rules `held` are not those of `resolvers`.
fn read_back(held: &[Option<Rule>], resolvers: Option<&Resolvers>) -> io::Result<()> {
    let fits = match (resolvers, held) {
        (None, []) => true,
        (Some(r), [Some(rule)]) => {
            let mut want = namespaces(r);
            want.sort();
            let mut names = rule.names.clone();
            names.sort();
            // The servers in their order, each once, as asked.
            let got: Option<Vec<std::net::IpAddr>> =
                rule.servers.iter().map(|g| g.parse().ok()).collect();
            names == want && got.as_deref() == Some(r.servers())
        }
        _ => false,
    };
    if fits {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the system holds other resolver rules than those set",
        ))
    }
}

/// Fails with `ResourceBusy` where Group Policy has the table, in whose
/// place a local rule would have no effect. It is asked before a change of
/// the program's sets, not by [`set`]: a rule put back, or that of a set
/// next in turn, is made all the same, so that the table holds what the
/// crate says it does, and has its effect once the policy is gone.
pub(crate) fn check_policy() -> io::Result<()> {
    if policy_rules() {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "Group Policy has the Name Resolution Policy Table, and the system takes no local rule beside it",
        ));
    }
    Ok(())
}

/// Makes the rule of `resolvers` with `comment` in place of those it had,
/// or with `None` removes them, all at once, and reads them back. Where it
/// fails before that, the system holds what it held.
pub(crate) fn set(comment: &str, resolvers: Option<&Resolvers>) -> io::Result<()> {
    change(&own(comment)?, resolvers.map(|r| (comment, r)))?;
    let held = own(comment)?
        .iter()
        .map(|(_, k)| Rule::read(k))
        .collect::<io::Result<Vec<_>>>()?;
    read_back(&held, resolvers)
}

/// Returns whether the table holds no rule with `comment`, and would take
/// one.
pub(crate) fn gone(comment: &str) -> io::Result<bool> {
    Ok(own(comment)?.is_empty() && check_policy().is_ok())
}

/// Returns the rules with `comment`, each with the name of its key: those
/// under the names [`Transaction::new_key`] gives them, whatever other
/// programs do to the table. A key of such a name with another comment is
/// not the crate's.
fn own(comment: &str) -> io::Result<Vec<(String, Key)>> {
    let mut out = Vec::new();
    for name in key_names(comment) {
        let path = format!(r"{RULES}\{name}");
        if let Some(rule) = Key::open_or_none(HKEY_LOCAL_MACHINE as Handle, &path)
            .map_err(io::Error::from_raw_os_error)?
            && is_marked(&rule, |c| c == comment)?
        {
            out.push((name, rule));
        }
    }
    Ok(out)
}

/// Returns whether `marked` takes the comment of `rule`. A comment that is
/// no short text is none of the crate's, nor is a rule that has gone.
fn is_marked(rule: &Key, marked: impl Fn(&str) -> bool) -> io::Result<bool> {
    match rule.text_or_none("Comment") {
        Ok(c) => Ok(marked(c.as_deref().unwrap_or_default())),
        Err(code) if NOT_OURS.contains(&code) => Ok(false),
        Err(code) => Err(io::Error::from_raw_os_error(code)),
    }
}

/// Removes the rules `old` and adds the one of `new`, with its comment, at
/// once. Nothing to do needs no right to change the registry.
fn change(old: &[(String, Key)], new: Option<(&str, &Resolvers)>) -> io::Result<()> {
    if old.is_empty() && new.is_none() {
        return Ok(());
    }
    let t = Transaction::new()?;
    if let Some((comment, r)) = new {
        t.add(comment, r)?;
    }
    for (name, _) in old {
        t.remove(name)?;
    }
    t.commit()?;
    let _ = tell_client();
    Ok(())
}

/// Returns the local rules whose comment `marked` takes, each with the name
/// of its key.
///
/// # Errors
///
/// Fails where the registry does not say, as where a rule cannot be opened
/// or there are more than are looked through.
fn rules(marked: impl Fn(&str) -> bool) -> io::Result<Vec<(String, Key)>> {
    let Some(table) = Key::open_or_none(HKEY_LOCAL_MACHINE as Handle, RULES)
        .map_err(io::Error::from_raw_os_error)?
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for name in names(&table)? {
        // A rule that went while the rules were listed is none.
        let Some(rule) = Key::open_or_none(table.0, &name).map_err(io::Error::from_raw_os_error)?
        else {
            continue;
        };
        if is_marked(&rule, &marked)? {
            out.push((name, rule));
        }
    }
    Ok(out)
}

/// Returns the names of the keys of all the rules in `table`.
fn names(table: &Key) -> io::Result<Vec<String>> {
    table.every_subkey(MAX_RULES).ok_or_else(|| {
        io::Error::other(format!(
            "the system's resolver rules could not all be listed, or are more than {MAX_RULES}"
        ))
    })
}

/// Returns the name servers the system asks: each adapter's, and those of
/// the table's rules, which belong to no interface: Group Policy's where it
/// has the table, and otherwise the local ones.
///
/// # Errors
///
/// Fails where a rule cannot be read.
pub(crate) fn system() -> io::Result<Vec<SystemResolvers>> {
    let mut out = super::iphlp::name_servers()?;
    let open = |path| {
        Key::open_or_none(HKEY_LOCAL_MACHINE as Handle, path).map_err(io::Error::from_raw_os_error)
    };
    let table = match open(POLICY_RULES)? {
        None => open(RULES)?,
        policy => policy,
    };
    if let Some(table) = table {
        for name in names(&table)? {
            // A rule that went meanwhile, or that names no server, is none.
            let rule = Key::open_or_none(table.0, &name).map_err(io::Error::from_raw_os_error)?;
            let Some(key) = rule else { continue };
            if let Some(rule) = Rule::read(&key)? {
                let own = is_marked(&key, super::made_rule)?;
                out.extend(listed(&rule)?.map(|r| SystemResolvers { own, ..r }));
            }
        }
    }
    Ok(out)
}

/// The most servers and names of a rule of any program's read.
const MAX_LISTED: usize = 1024;

/// Returns what `rule` says to a program, or `None` where it names no
/// server or no name.
///
/// # Errors
///
/// Fails where a server or a name cannot be read, or the rule holds more
/// than the crate reads.
fn listed(rule: &Rule) -> io::Result<Option<SystemResolvers>> {
    use crate::resolver::{domain_text, unread};
    if rule.servers.len() > MAX_LISTED || rule.names.len() > MAX_LISTED {
        return Err(io::Error::other(
            "a resolver rule holds more than the crate reads",
        ));
    }
    let servers = rule
        .servers
        .iter()
        .map(|s| {
            s.split('%')
                .next()
                .and_then(|a| a.parse().ok())
                .ok_or_else(|| unread("the server of a resolver rule", s))
        })
        .collect::<io::Result<Vec<std::net::IpAddr>>>()?;
    if servers.is_empty() || rule.names.is_empty() {
        return Ok(None);
    }
    // Each domain comes as itself and as the names under it. A rule for `.`
    // sends every name.
    let mut domains: Vec<String> = Vec::new();
    if !rule.names.iter().any(|n| n.trim() == ".") {
        for n in &rule.names {
            let d = domain_text(n).ok_or_else(|| unread("the name of a resolver rule", n))?;
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
    }
    Ok(Some(SystemResolvers {
        interface: String::new(),
        index: 0,
        servers,
        domains,
        own: false,
    }))
}

/// Removes the rules a run with `tag` left. A listing can miss one where
/// other programs change the table meanwhile, so the rules are listed again
/// after each removal until none is found.
pub(crate) fn remove_tagged(tag: u8) -> io::Result<()> {
    let mark = format!("{} ", prefix(tag));
    for _ in 0..MAX_REMOVALS {
        let left = rules(|c| c.starts_with(&mark))?;
        if left.is_empty() {
            return Ok(());
        }
        change(&left, None)?;
    }
    Err(io::Error::other(format!(
        "resolver rules of tag {tag} are still there after {MAX_REMOVALS} removals"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of a value of several texts.
    fn several(names: &[&str]) -> Vec<u8> {
        names
            .iter()
            .flat_map(|n| value_text(n))
            .chain([0, 0])
            .collect()
    }

    fn rule(names: &[&str], servers: &str) -> Option<Rule> {
        Rule::of(&8u32.to_le_bytes(), &several(names), &value_text(servers))
    }

    #[test]
    fn a_rule_is_read_and_held_to_what_was_asked() {
        let every = Resolvers::new(["10.7.0.53".parse().unwrap(), "fd00::53".parse().unwrap()]);
        let some = every.clone().with_domain("corp.example");
        let fits = |r: Option<Rule>, of: &Resolvers| read_back(&[r], Some(of)).is_ok();
        assert!(fits(rule(&["."], "10.7.0.53;fd00::53"), &every));
        assert!(fits(
            rule(&[".corp.example", "corp.example"], "10.7.0.53; fd00::53"),
            &some
        ));
        // Servers in another order, fewer, or one in place of another, are
        // not what was set, nor are other names.
        for (names, servers) in [
            (&["."][..], "fd00::53;10.7.0.53"),
            (&["."], "10.7.0.53"),
            (&["."], "10.7.0.53;10.7.0.53"),
            (&["."], "10.7.0.53;fd00::53;fd00::53"),
            (&["."], "10.7.0.53;fd00::53;x"),
            (&[], "10.7.0.53;fd00::53"),
            (&["corp.example"], "10.7.0.53;fd00::53"),
        ] {
            assert!(!fits(rule(names, servers), &every), "{names:?} {servers}");
        }
        assert!(!fits(rule(&["."], "10.7.0.53;fd00::53"), &some));
        assert!(!fits(None, &every));
        assert!(read_back(&[], Some(&every)).is_err());
        assert!(read_back(&[], None).is_ok());
        let held = rule(&["."], "10.7.0.53;fd00::53");
        assert!(read_back(std::slice::from_ref(&held), None).is_err());
        assert!(read_back(&[held.clone(), held], Some(&every)).is_err());
        // One whose options name no servers, as one for DNSSEC alone.
        assert!(
            Rule::of(
                &2u32.to_le_bytes(),
                &several(&["."]),
                &value_text("10.0.0.1")
            )
            .is_none()
        );
    }

    #[test]
    fn a_rule_is_listed_by_its_domains() {
        let of =
            |names: &[&str], servers| listed(&rule(names, servers).unwrap()).map(Option::unwrap);
        let r = of(&[".Corp.example", "corp.example"], "10.0.0.53;fd00::1%6").unwrap();
        assert_eq!(r.domains, ["corp.example"]);
        assert_eq!(r.servers.len(), 2);
        assert_eq!(
            of(&["."], "10.0.0.54").unwrap().domains,
            Vec::<String>::new()
        );
        assert_eq!(
            of(&["_x.example"], "10.0.0.55").unwrap().domains,
            ["_x.example"]
        );
        // A server left out in silence would pass for none.
        assert!(of(&["."], "10.0.0.53;x").is_err());
        assert!(of(&["a b"], "10.0.0.53").is_err());
        let many = "10.0.0.53;".repeat(MAX_LISTED + 1);
        assert!(of(&["."], &many).is_err());
        assert_eq!(listed(&rule(&[], "10.0.0.53").unwrap()).unwrap(), None);
        // A rule of as many domains as a set holds is read whole.
        let names: Vec<String> = (0..crate::config::MAX_DOMAINS)
            .flat_map(|i| [format!("d{i}.example"), format!(".d{i}.example")])
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(
            of(&names, "10.0.0.53").unwrap().domains.len(),
            crate::config::MAX_DOMAINS
        );
    }

    #[test]
    fn a_rule_is_marked_and_named_as_the_crates() {
        assert_eq!(comment(7, 0x1a2b), "nethertun tag 7 1a2b");
        assert_eq!(
            comment(crate::iface::UNTAGGED, 0x1a2b),
            format!("nethertun process {} 1a2b", std::process::id())
        );
        let name = guid_text(&super::super::guid_of("nethertun tag 7 1a2b 0"));
        assert!(super::super::tap::is_guid(&name), "{name}");
        assert_ne!(
            name,
            guid_text(&super::super::guid_of("nethertun tag 7 1a2b 1"))
        );
    }

    #[test]
    fn the_longest_set_is_within_the_bound_of_a_value() {
        // Each domain comes twice, once with a dot before it.
        let longest = 2 * crate::config::MAX_DOMAINS * 2 * (1 + 253 + 1) + 2;
        assert!(longest <= MAX_VALUE, "{longest}");
    }

    #[test]
    fn cut_and_corrupted_values_never_panic() {
        let every = Resolvers::new(["10.7.0.53".parse().unwrap()]);
        let options = 8u32.to_le_bytes();
        let names = several(&[".corp.example", "corp.example"]);
        let servers = value_text("10.7.0.53;fd00::53");
        let read = |o: &[u8], n: &[u8], s: &[u8]| {
            let r = Rule::of(o, n, s);
            let _ = r.as_ref().map(listed);
            let _ = read_back(&[r], Some(&every));
        };
        for n in 0..=names.len() {
            read(&options[..n.min(4)], &names, &servers);
            read(&options, &names[..n], &servers);
            read(&options, &names, &servers[..n.min(servers.len())]);
        }
        let mut rng = crate::fuzz::Rng::new(0x6e72);
        for _ in 0..crate::fuzz::rounds() {
            read(
                &options,
                &crate::fuzz::mutate(&mut rng, &names),
                &crate::fuzz::mutate(&mut rng, &servers),
            );
        }
    }
}
