//! `cargo xtask table`: writes the README's table of features by platform,
//! from the rows and notes below, each note numbered by its first use. The
//! suite's `the_readme_table_tells_what_is_supported` then holds every row
//! to `nethertun::supported`, and `cargo xtask ci` fails where the README's
//! table is not the one written here.
//!
//! A note that starts "Where " makes its cell conditional: the feature
//! works where the condition holds and fails with `Unsupported` elsewhere.
//! Such a note goes on a check, and the suite knows each condition from its
//! own fixture.

use std::error::Error;
use std::path::Path;

/// A cell: whether the feature works, and the key of its note.
type Cell = (bool, Option<&'static str>);

const Y: Cell = (true, None);

const fn y(note: &'static str) -> Cell {
    (true, Some(note))
}

const fn x(note: &'static str) -> Cell {
    (false, Some(note))
}

/// The notes, by key.
const NOTES: &[(&str, &str)] = &[
    (
        "tunnel",
        "Through the tunnel the system makes for a VPN app: `VpnService` on Android, a packet tunnel provider on iOS.",
    ),
    (
        "feth",
        "Where the program is not set up with a Network Extension's packet tunnel, which carries IP alone: a pair of `feth` interfaces, read and written through BPF.",
    ),
    (
        "tapwin",
        "Where the package of OpenVPN's `tap-windows6` driver is in the driver store and the program runs natively. Windows lets only a native process install the package with `install_tap_driver` or make an adapter from it. Under x64 emulation on Arm, `TapMode::Auto` uses Wintun.",
    ),
    (
        "emutap",
        "Over a TUN interface, so it cannot join a bridge of the system's. `Tap::create` takes a native TAP interface instead where `CreateNativeTap` is supported, unless told otherwise. Through an emulated one, a route in a table of its own, or scoped, fails with `Unsupported`, since the emulator finds next hops by destination alone.",
    ),
    (
        "notap",
        "The system has no TAP interface; an app gets an IP tunnel alone.",
    ),
    (
        "winmac",
        "A running TAP adapter takes a new MAC by restarting beneath the program's device.",
    ),
    (
        "names",
        "The system names the interface itself. Asking for a name is no error: the interface tells the one it got.",
    ),
    (
        "linrelay",
        "The device's descriptor passes to the engine. Where Nethertun does work in the device, for an emulated TAP interface, or advertisements the interface ignores or takes routes alone from, the helper relays the packets through a pair of sockets instead.",
    ),
    (
        "relay",
        "Wintun lets no session be handed on, so the helper relays the packets through a named pipe open to the engine's account alone.",
    ),
    (
        "oneapp",
        "Between the processes of one app, which share its user; the helper relays the packets through a pair of sockets, since the crate holds a tunnel's packets to its route MTUs.",
    ),
    (
        "macrelay",
        "The helper relays the packets through a pair of sockets, behind the same calls. A Network Extension and its app meet in the folder of their app group that `Setup::with_handover_folder` names.",
    ),
    (
        "iosgo",
        "Between an app and its extension, in the folder of their app group that `Setup::with_handover_folder` names. The extension relays the packets.",
    ),
    (
        "app",
        "An app may change nothing of the system's, nor of another interface. What it sets for its own tunnel, and what it reads, are in the parts above.",
    ),
    (
        "macapp",
        "Where the program is not itself an app's Network Extension, which may change nothing of the system's, nor of another interface. What it sets for its own tunnel, and what it reads, are in the parts above.",
    ),
    (
        "displace",
        "Nethertun puts the route in place of the system's route to the same destination while it lives, and puts the system's back.",
    ),
    (
        "winorder",
        "Windows adds an interface's own metric to its routes'. Where a route of the program's through an interface would not come first, Nethertun raises the metrics of the routes after it just enough, and puts the system's back when it goes.",
    ),
    (
        "macwatch",
        "Nethertun follows the routing socket, and puts the route in place when the system's route goes.",
    ),
    (
        "tunreserve",
        "A tunnel takes every route of its own over the system's, so Nethertun holds the route out of it while the system has a route to its destination through another interface, and puts it in when the system has none.",
    ),
    (
        "linscope",
        "Through a routing table and rule of Nethertun's own for the interface, whose index is at most 65535.",
    ),
    (
        "winscope",
        "Nethertun gives the route the highest metric, which a socket bound to the interface still takes, and where no other route to the destination is there, adds a copy of the route other sockets take there otherwise. Where that route leaves by the same interface, or none covers the destination, other sockets take the scoped route too.",
    ),
    (
        "droidscope",
        "Where the kernel is Linux 5.7 or later, and of IPv4: one of IPv6 fails with `Unsupported`. Bound sockets enter the tunnel with or without this one. Nethertun keeps it from every other socket, and `route::list` leaves it out.",
    ),
    (
        "iosscope",
        "Bound sockets enter the tunnel by a route of iOS's own, with or without this one. Nethertun keeps this one from every other socket, and `route::list` shows iOS's in its place.",
    ),
    (
        "macscope",
        "Through the primary interface, the one of the system's first default route, sockets bound to no interface take the route too, since macOS looks their routes up on that interface. In a Network Extension's packet tunnel, bound sockets enter the tunnel by a route of the system's own, as on iOS.",
    ),
    ("policy", "No other system has policy routing."),
    (
        "clamp",
        "Nethertun sends a packet that may be fragmented in fragments no longer than the MTU, and tells the sender of one that may not, as Linux does itself.",
    ),
    (
        "mactcp",
        "macOS keeps the MTU with the route, but holds only TCP to it, and UDP on a host route alone.",
    ),
    ("winmtu", "Windows keeps no MTU with a route."),
    (
        "dropadvert",
        "Nethertun keeps the advertisements and redirects the program writes from the system, which an app cannot tell to ignore them.",
    ),
    (
        "advert",
        "Nethertun reads the advertisements the program writes, takes the routes they name through the router, and lets nothing else of them reach the system.",
    ),
    (
        "resolved",
        "Where `/etc/resolv.conf` is not a link or systemd-resolved runs: through systemd-resolved where it runs, and otherwise through the file. A link there is a resolver manager's, which Nethertun leaves alone. In the machine's own network namespace alone.",
    ),
    (
        "whereresolved",
        "Where systemd-resolved runs, in the machine's own network namespace alone.",
    ),
    (
        "winlocal",
        "Windows can turn LLMNR off for one interface, but not Multicast DNS.",
    ),
    ("maclocal", "macOS has no such setting for one interface."),
    (
        "applocal",
        "An app may not change how the system looks names up on its tunnel.",
    ),
    (
        "alldns",
        "The system gives every name to a network's DNS servers, whatever its domain.",
    ),
    (
        "nedns",
        "Not beside a default route through the tunnel, where the system asks the tunnel's DNS servers for every name.",
    ),
    (
        "macnedns",
        "In a program set up with a Network Extension's packet tunnel, not beside a default route through the tunnel, where the system asks the tunnel's DNS servers for every name.",
    ),
    (
        "providerorder",
        "In a program set up with a Network Extension's packet tunnel, through the description alone: another set for the same names is refused.",
    ),
    (
        "network",
        "To the system's network on that interface. A socket bound to the program's own tunnel enters it for any IPv4 destination, whatever routes it has, from Linux 5.7; before that, one no route of the tunnel leads to leaves by the network beneath.",
    ),
    (
        "linbind",
        "The socket enters the interface for any IPv4 destination, whatever routes it has. It takes Linux 5.1, and before 5.7 another right: see [Rights on Linux](REFERENCE.md#rights-on-linux).",
    ),
    (
        "iosbind",
        "A socket bound to a tunnel enters it for any destination, whatever routes the tunnel has.",
    ),
    (
        "macbind",
        "In a Network Extension's packet tunnel, a socket bound to the tunnel enters it for any destination, whatever routes the tunnel has.",
    ),
    (
        "protect",
        "By binding it to the interface of the system's first default route that leaves by another interface.",
    ),
    (
        "macprotect",
        "By binding it to the interface of the system's first default route that leaves by another interface. In a program set up with a Network Extension's packet tunnel, the provider's own sockets leave outside the tunnel already.",
    ),
    (
        "linfwd",
        "IPv6 for one interface from Linux 6.17, which forces it; before that, IPv6 follows the system's setting.",
    ),
    (
        "macfwd",
        "macOS forwards for all interfaces at once; `system::set_forwarding` sets it.",
    ),
    (
        "appsetfwd",
        "An app may not change how the system forwards.",
    ),
    ("appreadfwd", "The system does not tell an app."),
    (
        "iosdns",
        "iOS tells an app only the DNS servers it asks for every name. `resolver::list` leaves the others out.",
    ),
];

/// The rows: what a program can do, its flag in `Capability`, and its cells for Linux, macOS, Windows, Android and iOS; a
/// heading has no cells.
const ROWS: &[(&str, &str, Option<[Cell; 5]>)] = &[
    ("**The core, on every system**", "", None),
    (
        "Create a TUN interface, which carries IP packets",
        "CreateTun",
        Some([Y, Y, Y, y("tunnel"), y("tunnel")]),
    ),
    (
        "Create an emulated TAP interface, which carries Ethernet frames of IPv4 and IPv6",
        "CreateEmulatedTap",
        Some([
            y("emutap"),
            y("emutap"),
            y("emutap"),
            y("emutap"),
            y("emutap"),
        ]),
    ),
    (
        "Give it IPv4 and IPv6 addresses",
        "SetAddresses",
        Some([Y, Y, Y, Y, Y]),
    ),
    ("Set its MTU", "SetMtu", Some([Y, Y, Y, Y, Y])),
    (
        "Route chosen networks through it, for a split tunnel",
        "SetRoutes",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Route all traffic through it, for a full tunnel",
        "RouteAllTraffic",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Set its DNS servers",
        "SetResolvers",
        Some([y("resolved"), Y, Y, Y, Y]),
    ),
    (
        "Update its addresses, routes and DNS servers while it runs",
        "UpdateWhileRunning",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Close an interface while other threads use it",
        "CloseInterface",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Keep a connection outside the tunnel",
        "ProtectSocket",
        Some([y("protect"), y("macprotect"), y("protect"), Y, Y]),
    ),
    (
        "Bind a socket to an interface",
        "BindSocket",
        Some([y("linbind"), y("macbind"), Y, y("network"), y("iosbind")]),
    ),
    (
        "Watch interfaces, addresses and routes for changes",
        "WatchChanges",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Clean up after a crash",
        "CleanUpAfterCrash",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Undo everything a program set up, in one call",
        "UndoRun",
        Some([Y, Y, Y, Y, Y]),
    ),
    ("**More, on every system**", "", None),
    (
        "Put a route before the system's own",
        "PreferRoutes",
        Some([Y, y("displace"), y("winorder"), Y, Y]),
    ),
    (
        "Keep a route in reserve, after the system's own",
        "ReserveRoutes",
        Some([Y, y("macwatch"), Y, y("tunreserve"), y("tunreserve")]),
    ),
    (
        "Choose whether the interface's network comes before the machine's",
        "PreferNetworks",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Give a route to the sockets bound to the interface alone",
        "ScopeRoutes",
        Some([
            y("linscope"),
            y("macscope"),
            y("winscope"),
            y("droidscope"),
            y("iosscope"),
        ]),
    ),
    (
        "Put its DNS servers before those of other interfaces",
        "PreferResolvers",
        Some([y("resolved"), y("providerorder"), Y, Y, Y]),
    ),
    (
        "Give a route an MTU of its own",
        "SetRouteMtus",
        Some([Y, y("clamp"), y("clamp"), y("clamp"), y("clamp")]),
    ),
    (
        "Set the MAC address of a TAP interface",
        "SetMac",
        Some([Y, Y, y("winmac"), Y, Y]),
    ),
    (
        "Hand the interface over to another process",
        "HandOverDevice",
        Some([
            y("linrelay"),
            y("macrelay"),
            y("relay"),
            y("oneapp"),
            y("iosgo"),
        ]),
    ),
    (
        "Ignore IPv6 router advertisements",
        "IgnoreAdvertisements",
        Some([Y, Y, Y, y("dropadvert"), Y]),
    ),
    (
        "Take only the routes from IPv6 router advertisements",
        "UseAdvertisedRoutes",
        Some([
            y("advert"),
            y("advert"),
            y("advert"),
            y("advert"),
            y("advert"),
        ]),
    ),
    (
        "Read the system's interfaces",
        "ReadInterfaces",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Read the addresses of every interface",
        "ReadAddresses",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Read the system's routes",
        "ReadRoutes",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "Read the DNS servers in use",
        "ReadResolvers",
        Some([Y, Y, Y, Y, Y]),
    ),
    (
        "**For special cases, where the system allows it**",
        "",
        None,
    ),
    (
        "Create a native TAP interface, which carries frames of every EtherType and can be bridged",
        "CreateNativeTap",
        Some([Y, y("feth"), y("tapwin"), x("notap"), x("notap")]),
    ),
    (
        "Choose the interface's name",
        "ChooseName",
        Some([Y, x("names"), Y, x("names"), x("names")]),
    ),
    (
        "Set DNS servers for some domains alone, for split DNS",
        "SetDomainResolvers",
        Some([
            y("whereresolved"),
            y("macnedns"),
            Y,
            x("alldns"),
            y("nedns"),
        ]),
    ),
    (
        "Set forwarding for the interface alone",
        "SetInterfaceForwarding",
        Some([y("linfwd"), x("macfwd"), Y, x("appsetfwd"), x("appsetfwd")]),
    ),
    (
        "Keep the system's local name lookups (LLMNR, Multicast DNS) off the interface",
        "DisableLocalNames",
        Some([
            y("whereresolved"),
            x("maclocal"),
            x("winlocal"),
            x("applocal"),
            x("applocal"),
        ]),
    ),
    (
        "Read whether the system forwards packets",
        "ReadForwarding",
        Some([Y, Y, Y, Y, x("appreadfwd")]),
    ),
    (
        "Read the DNS servers of some domains alone",
        "ReadDomainResolvers",
        Some([y("whereresolved"), Y, Y, x("alldns"), x("iosdns")]),
    ),
    (
        "Change the routes of other interfaces",
        "ChangeRoutes",
        Some([Y, y("macapp"), Y, x("app"), x("app")]),
    ),
    (
        "Change the addresses of other interfaces",
        "ChangeAddresses",
        Some([Y, y("macapp"), Y, x("app"), x("app")]),
    ),
    (
        "Change the DNS servers of other interfaces",
        "ChangeResolvers",
        Some([y("resolved"), y("macapp"), Y, x("app"), x("app")]),
    ),
    (
        "Change the DNS servers of some domains alone on other interfaces",
        "ChangeDomainResolvers",
        Some([y("whereresolved"), y("macapp"), Y, x("app"), x("app")]),
    ),
    (
        "Change whether the system forwards packets",
        "ChangeForwarding",
        Some([Y, y("macapp"), Y, x("app"), x("app")]),
    ),
    (
        "Change the MTU of a route through other interfaces",
        "ChangeRouteMtus",
        Some([Y, x("mactcp"), x("winmtu"), x("app"), x("app")]),
    ),
    (
        "Use Linux's routing rules and tables",
        "UseRoutingRules",
        Some([Y, x("policy"), x("policy"), x("policy"), x("policy")]),
    ),
];

/// Returns `n` in superscript digits.
fn superscript(n: usize) -> String {
    const DIGITS: [char; 10] = ['⁰', '¹', '²', '³', '⁴', '⁵', '⁶', '⁷', '⁸', '⁹'];
    n.to_string()
        .bytes()
        .map(|b| DIGITS[usize::from(b - b'0')])
        .collect()
}

/// Returns `text` wrapped at 72 columns after `lead`, the lines after the
/// first indented by its width.
fn wrapped(lead: &str, text: &str) -> String {
    let indent = " ".repeat(lead.len());
    let mut lines = Vec::new();
    let mut line = lead.to_string();
    let mut empty = true;
    for word in text.split(' ') {
        if !empty && line.len() + 1 + word.len() > 72 {
            lines.push(std::mem::replace(&mut line, indent.clone()));
            empty = true;
        }
        if !empty {
            line.push(' ');
        }
        line.push_str(word);
        empty = false;
    }
    lines.push(line);
    lines.join("\n") + "\n"
}

/// Returns the table and its notes.
fn table() -> Result<String, Box<dyn Error>> {
    let mut order: Vec<&str> = Vec::new();
    let mut out = String::from(
        "| Feature | Flag in `Capability` | Linux | macOS | Windows | Android | iOS |\n\
         |---------|------|:-----:|:-----:|:-------:|:-------:|:---:|\n",
    );
    for (feature, flag, cells) in ROWS {
        let Some(cells) = cells else {
            out.push_str(&format!("| {feature} | | | | | | |\n"));
            continue;
        };
        out.push_str(&format!("| {feature} | `{flag}`"));
        for (works, note) in cells {
            out.push_str(" | ");
            out.push(if *works { '✅' } else { '❌' });
            if let Some(key) = note {
                let Some((_, text)) = NOTES.iter().find(|(k, _)| k == key) else {
                    return Err(format!("no note {key}").into());
                };
                if text.starts_with("Where ") && !*works {
                    return Err(
                        format!("the condition of note {key} is on a cross: {feature}").into(),
                    );
                }
                let n = match order.iter().position(|k| k == key) {
                    Some(at) => at + 1,
                    None => {
                        order.push(key);
                        order.len()
                    }
                };
                out.push_str(&superscript(n));
            }
        }
        out.push_str(" |\n");
    }
    // Folded, so that the page stays readable.
    out.push_str(&format!(
        "\n<details>\n<summary>Notes 1 to {}</summary>\n\n",
        order.len()
    ));
    for (i, key) in order.iter().enumerate() {
        let text = NOTES
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, t)| *t)
            .unwrap_or_default();
        out.push_str(&wrapped(&format!("{}. ", i + 1), text));
    }
    out.push_str("\n</details>\n");
    Ok(out)
}

/// Returns `readme`'s text with the table in place of the one there, from
/// the line that starts `| Feature |` to the next section's
/// heading.
fn replaced(text: &str) -> Result<String, Box<dyn Error>> {
    let start = text
        .find("| Feature |")
        .ok_or("the README has no table of features")?;
    let end = text[start..]
        .find("\n## ")
        .map(|e| start + e)
        .ok_or("the README has no section after its table")?;
    Ok(format!("{}{}{}", &text[..start], table()?, &text[end..]))
}

/// Writes the table into `readme`.
pub(crate) fn write(readme: &Path) -> Result<bool, Box<dyn Error>> {
    let text = std::fs::read_to_string(readme)?;
    let new = replaced(&text)?;
    if new != text {
        std::fs::write(readme, new)?;
        println!("the README's table was written");
    }
    Ok(true)
}

/// Returns whether `readme` holds the table as `write` writes it, and says
/// so where it does not.
pub(crate) fn check(readme: &Path) -> Result<bool, Box<dyn Error>> {
    println!("checking the README's table against xtask/src/table.rs");
    let text = std::fs::read_to_string(readme)?;
    let same = replaced(&text)? == text;
    if !same {
        eprintln!("the README's table differs from xtask/src/table.rs: run `cargo xtask table`");
    }
    Ok(same)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_conditional_note_is_on_a_check_of_a_capability() {
        table().unwrap();
    }

    #[test]
    fn a_table_that_differs_is_found() {
        let readme = format!("# A\n\n{}\n## B\n", table().unwrap());
        assert_eq!(replaced(&readme).unwrap(), readme);
        let changed = readme.replacen('✅', "❌", 1);
        assert_ne!(replaced(&changed).unwrap(), changed);
    }
}
