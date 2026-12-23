//! Linux's routing rules, which pick the table a packet's route comes from.
//!
//! They are those of `ip-rule(8)`. Other systems have none, and fail with
//! [`crate::ErrorKind::Unsupported`].

use crate::error::{Error, ErrorKind, Result};
use crate::sys;

/// Fails with [`ErrorKind::Unsupported`] where the system has no rules, or
/// lets a program change none, as on Android, before it is asked.
fn supported() -> Result<()> {
    if crate::supported(crate::Capability::UseRoutingRules) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "routing rules are not supported on {}",
                std::env::consts::OS
            ),
        ))
    }
}

/// A routing rule: at its priority, look the route up in its table.
///
/// - **Whose packets.** It serves those of some user IDs where it names them, of
///   every other user where it is inverted, and otherwise all.
/// - **What it passes over.** Where it suppresses a prefix length, it takes no
///   route of a prefix that short or shorter from the table.
///
/// The crate's own rules, which order the routes of an interface, have
/// priorities from 29000 to 30292. A rule of a lower priority whose table holds
/// a default route takes every packet before those routes are seen.
///
/// # Examples
///
/// The rules that send every packet but those of user 0 to table 100, while
/// the main table's more specific routes still win:
///
/// ```
/// use nethertun::rule::Rule;
///
/// let main_first = Rule::new(100, 254).with_suppressed_prefix(0);
/// let tunnel = Rule::new(200, 100).with_users(0..=0).inverted();
/// assert_eq!(main_first.suppressed_prefix(), Some(0));
/// assert!(tunnel.is_inverted());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rule {
    pub(crate) ipv6: bool,
    pub(crate) priority: u32,
    pub(crate) table: u32,
    pub(crate) users: Option<(u32, u32)>,
    pub(crate) invert: bool,
    pub(crate) suppress_prefix: Option<u32>,
}

impl Rule {
    /// Returns the IPv4 rule that, at `priority`, looks every packet's route
    /// up in `table`; a rule of a lower priority is consulted first.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::rule::Rule;
    ///
    /// // At priority 1000, look every IPv4 packet's route up in table 100.
    /// let rule = Rule::new(1000, 100);
    /// assert_eq!((rule.priority(), rule.table()), (1000, 100));
    /// ```
    pub fn new(priority: u32, table: u32) -> Rule {
        Rule {
            ipv6: false,
            priority,
            table,
            users: None,
            invert: false,
            suppress_prefix: None,
        }
    }

    /// Makes the rule one of IPv6.
    ///
    /// # Examples
    ///
    /// ```
    /// use nethertun::rule::Rule;
    ///
    /// assert!(Rule::new(1000, 100).with_ipv6().is_ipv6());
    /// ```
    #[must_use]
    pub fn with_ipv6(mut self) -> Rule {
        self.ipv6 = true;
        self
    }

    /// Has the rule select the packets of the user IDs in `users`.
    ///
    /// # Examples
    ///
    /// The packets of user IDs 1000 to 1999:
    ///
    /// ```
    /// use nethertun::rule::Rule;
    ///
    /// let rule = Rule::new(1000, 100).with_users(1000..=1999);
    /// assert_eq!(rule.users(), Some(1000..=1999));
    /// ```
    #[must_use]
    pub fn with_users(mut self, users: std::ops::RangeInclusive<u32>) -> Rule {
        self.users = Some((*users.start(), *users.end()));
        self
    }

    /// Has the rule apply to every packet its selector does not select.
    ///
    /// # Examples
    ///
    /// Every packet but those of user 0:
    ///
    /// ```
    /// use nethertun::rule::Rule;
    ///
    /// assert!(Rule::new(1000, 100).with_users(0..=0).inverted().is_inverted());
    /// ```
    #[must_use]
    pub fn inverted(mut self) -> Rule {
        self.invert = true;
        self
    }

    /// Has the rule take no route of a prefix of `len` bits or shorter from
    /// its table.
    ///
    /// # Examples
    ///
    /// The main table's routes, except its default routes, which have a
    /// prefix of 0 bits:
    ///
    /// ```
    /// use nethertun::rule::Rule;
    ///
    /// let rule = Rule::new(100, 254).with_suppressed_prefix(0);
    /// assert_eq!(rule.suppressed_prefix(), Some(0));
    /// ```
    #[must_use]
    pub fn with_suppressed_prefix(mut self, len: u8) -> Rule {
        self.suppress_prefix = Some(u32::from(len));
        self
    }

    /// Returns whether the rule is of IPv6, rather than IPv4.
    pub fn is_ipv6(&self) -> bool {
        self.ipv6
    }

    /// Fails where the rule looks in one of the crate's own tables, which
    /// its own rules bring into use, or in table 0, which names no table:
    /// Linux gives such a rule a table of its own choosing.
    fn check(&self) -> Result<()> {
        if self.table == 0 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "a rule looks its routes up in a table, and 0 names none",
            ));
        }
        if crate::config::CRATES_TABLES.contains(&self.table) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "the table {:#x} is one of the crate's own, {:#x} to {:#x}, for the routes it orders by its rules",
                    self.table,
                    crate::config::CRATES_TABLES.start(),
                    crate::config::CRATES_TABLES.end()
                ),
            ));
        }
        Ok(())
    }

    /// Returns the rule's priority: a lower one is consulted first.
    pub fn priority(&self) -> u32 {
        self.priority
    }

    /// Returns the table the rule looks the route up in.
    pub fn table(&self) -> u32 {
        self.table
    }

    /// Returns the user IDs whose packets the rule selects, where it names
    /// some.
    pub fn users(&self) -> Option<std::ops::RangeInclusive<u32>> {
        self.users.map(|(first, last)| first..=last)
    }

    /// Returns whether the rule applies to every packet its selector does
    /// not select.
    pub fn is_inverted(&self) -> bool {
        self.invert
    }

    /// Returns the longest prefix the rule refuses from its table, such as
    /// 0 for the default routes, where it suppresses one.
    pub fn suppressed_prefix(&self) -> Option<u8> {
        self.suppress_prefix
            .map(|len| u8::try_from(len).unwrap_or(u8::MAX))
    }
}

/// Adds `rule`, tagged `tag`, so that a later run with the tag removes it where
/// this one was killed.
///
/// A rule the system holds already is no failure.
///
/// # Errors
///
/// Fails where the system refuses the rule, and with:
///
/// - [`crate::ErrorKind::InvalidInput`], on every system and before anything
///   else, for a rule that looks in table 0 or in one of the crate's own,
///   `0x5654_0000` to `0x5657_ffff`;
/// - [`crate::ErrorKind::Refused`] where the system holds a rule it takes for
///   this one that differs from it, such as its inverted form;
/// - [`crate::ErrorKind::Unsupported`] on a system other than Linux.
///
/// # Examples
///
/// ```no_run
/// use nethertun::Tag;
/// use nethertun::rule::{self, Rule};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tag = Tag::new(201)?;
/// rule::add(&Rule::new(1000, 100).with_users(1000..=1999), Some(tag))?;
/// # Ok(())
/// # }
/// ```
pub fn add(rule: &Rule, tag: Option<crate::Tag>) -> Result<()> {
    // The arguments are checked first, the same on every system.
    rule.check()?;
    supported()?;
    let _pass = crate::iface::clean(tag)?;
    let tag = tag.map_or(crate::iface::UNTAGGED, crate::Tag::get);
    sys::rule(true, rule, tag).map_err(|e| Error::system("adding a routing rule", e))
}

/// Removes `rule`, added with `tag`. A rule already gone is no failure.
///
/// # Errors
///
/// Fails with [`crate::ErrorKind::InvalidInput`] for a rule that looks in
/// table 0 or in one of the tables `0x5654_0000` to `0x5657_ffff`, the crate's own, on every
/// system and before anything else; where the system refuses it; and with
/// [`crate::ErrorKind::Unsupported`] on a system other than Linux.
///
/// # Examples
///
/// ```no_run
/// use nethertun::Tag;
/// use nethertun::rule::{self, Rule};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let tag = Some(Tag::new(201)?);
/// let rule = Rule::new(1000, 100);
/// rule::add(&rule, tag)?;
/// rule::remove(&rule, tag)?;
/// # Ok(())
/// # }
/// ```
pub fn remove(rule: &Rule, tag: Option<crate::Tag>) -> Result<()> {
    // The arguments are checked first, the same on every system.
    rule.check()?;
    supported()?;
    // A second process with the tag would remove the rule of the one that
    // holds it.
    let _pass = crate::iface::clean(tag)?;
    let tag = tag.map_or(crate::iface::UNTAGGED, crate::Tag::get);
    sys::rule(false, rule, tag).map_err(|e| Error::system("removing a routing rule", e))
}

/// Returns the system's routing rules that look a route up in a table.
///
/// # Errors
///
/// Fails where the system does not say, and with
/// [`crate::ErrorKind::Unsupported`] on a system other than Linux.
///
/// # Examples
///
/// ```no_run
/// use nethertun::rule;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// for r in rule::list()? {
///     println!("{}: table {}", r.priority(), r.table());
/// }
/// # Ok(())
/// # }
/// ```
pub fn list() -> Result<Vec<Rule>> {
    supported()?;
    sys::rules().map_err(|e| Error::system("reading the routing rules", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tag_is_a_protocol_number_of_the_kernels() {
        // `RTPROT_*` of the kernel's `include/uapi/linux/rtnetlink.h`.
        for n in [
            0, 1, 2, 3, 4, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 42, 84, 99, 186, 187, 188,
            189, 192,
        ] {
            assert!(crate::Tag::new(n).is_err(), "{n}");
        }
    }

    #[test]
    fn a_rule_for_table_zero_is_refused_before_anything_else() {
        for rule in [Rule::new(1000, 0), Rule::new(1000, 0).with_ipv6()] {
            assert_eq!(
                add(&rule, None).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(
                remove(&rule, None).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
    }
}
