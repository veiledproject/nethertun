//! The order in which the system asks the program's resolvers, the same
//! on every system: for the same names, the program's preferred set, then
//! its set without a preference, then the system's own. The crate gives the
//! system the first of the program's sets for those names alone, and the
//! next when that one goes, as systems differ in what they make of several:
//! systemd-resolved asks them all at once, Windows' policy table one of its
//! own choosing, and `/etc/resolv.conf` the last written.

use crate::config::Resolvers;
use crate::state::lock;

/// The most sets kept.
const MAX: usize = crate::MAX_ENTRIES;

/// A set of the program's: its interface, its tag, and the resolvers.
#[derive(Clone, Debug)]
pub(crate) struct Set {
    pub(crate) index: u32,
    pub(crate) tag: u8,
    resolvers: Resolvers,
}

/// The place of a set in the order: the lower first.
fn rank(r: &Resolvers) -> u8 {
    u8::from(!r.is_preferred())
}

/// Returns the first of `sets` for `names`.
fn first<'a>(sets: &'a [Set], names: &[String]) -> Option<&'a Set> {
    sets.iter()
        .filter(|s| s.resolvers.names() == names)
        .min_by_key(|s| rank(&s.resolvers))
}

/// Returns the set of interface `index`, with its tag, where it has one.
pub(crate) fn of(index: u32) -> Option<(Resolvers, u8)> {
    lock()
        .resolvers
        .iter()
        .find(|s| s.index == index)
        .map(|s| (s.resolvers.clone(), s.tag))
}

/// Returns whether the set of interface `index` is `resolvers`, tagged
/// `tag`, and the one the system was given for its names.
pub(crate) fn is_given(index: u32, resolvers: &Resolvers, tag: u8) -> bool {
    let state = lock();
    first(&state.resolvers, &resolvers.names())
        .is_some_and(|s| s.index == index && s.tag == tag && s.resolvers == *resolvers)
}

/// Returns whether the program gave the system `servers` for `domains`, as
/// the system lists them, through interface `index` where it says which: a
/// system may list the domains of one set apart.
#[cfg_attr(
    not(any(
        test,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "visionos"
    )),
    expect(
        dead_code,
        reason = "each rule of Windows names what set it, and other systems list none"
    )
)]
pub(crate) fn gave(index: Option<u32>, servers: &[std::net::IpAddr], domains: &[String]) -> bool {
    let state = lock();
    state.resolvers.iter().any(|s| {
        let names = s.resolvers.names();
        index.is_none_or(|i| i == s.index)
            && s.resolvers.servers() == servers
            && names.is_empty() == domains.is_empty()
            && domains.iter().all(|d| names.contains(d))
            && first(&state.resolvers, &names).is_some_and(|f| f.index == s.index)
    })
}

/// Returns why `resolvers` could not be the set of interface `index`
/// beside the program's other sets, where they could not.
pub(crate) fn rival(index: u32, resolvers: &Resolvers) -> Option<Refusal> {
    rival_in(&lock(), index, resolvers)
}

/// Returns why `resolvers` could not be the set of interface `index` beside
/// the other sets of `state`: another set for the same names of its
/// preference, or one for other names that shares a domain with them. The
/// order is kept by whole sets of names, so a domain in two sets of other
/// names would have a first set in each, and the system would ask both.
fn rival_in(state: &crate::state::State, index: u32, resolvers: &Resolvers) -> Option<Refusal> {
    let names = resolvers.names();
    for s in state.resolvers.iter().filter(|s| s.index != index) {
        let theirs = s.resolvers.names();
        if theirs == names {
            // Moving either set into first place later would have to
            // change the provider's settings through the desktop API.
            #[cfg(target_os = "macos")]
            if state.packet_tunnel(index) || state.packet_tunnel(s.index) {
                return Some(Refusal::Provider);
            }
            if s.resolvers.is_preferred() == resolvers.is_preferred() {
                return Some(Refusal::Rival(s.index));
            }
        } else if theirs.iter().any(|d| names.contains(d)) {
            return Some(Refusal::Overlap(s.index));
        }
    }
    None
}

/// What the system is to be given after a change: what interface `index`
/// gives itself, and each other interface's that changes, with its tag.
pub(crate) struct Given {
    pub(crate) own: Option<Resolvers>,
    pub(crate) others: Vec<(u32, u8, Option<Resolvers>)>,
}

/// Takes `resolvers`, or with `None` none, as the set of interface `index`
/// with `tag`, and returns what the system is to be given: this set where it
/// is the first for its names, and the set it took the place of, or the
/// next once this one goes.
pub(crate) fn set(index: u32, resolvers: Option<&Resolvers>, tag: u8) -> Given {
    set_in(&mut lock().resolvers, index, resolvers, tag)
}

/// Why [`claim`] took no set.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A packet tunnel's provider alone can change its settings.
    #[cfg(target_os = "macos")]
    Provider,
    /// Another interface, this one, has a set of the program's for the
    /// same names and of the same preference.
    Rival(u32),
    /// Another interface, this one, has a set of the program's for other
    /// names that share a domain with these.
    Overlap(u32),
    /// The program keeps as many sets as it may already.
    Full,
}

/// Takes `resolvers` as [`set`] does, unless [`rival`] refuses them, or the
/// program keeps [`MAX`] sets already, changing nothing then: the check
/// and the change are one step, so that of two programs' threads that set
/// rival sets at once, one fails.
pub(crate) fn claim(index: u32, resolvers: Option<&Resolvers>, tag: u8) -> Result<Given, Refusal> {
    let mut state = lock();
    if let Some(r) = resolvers {
        if let Some(refusal) = rival_in(&state, index, r) {
            return Err(refusal);
        }
        let sets = &state.resolvers;
        if sets.len() >= MAX && !sets.iter().any(|s| s.index == index) {
            return Err(Refusal::Full);
        }
    }
    Ok(set_in(&mut state.resolvers, index, resolvers, tag))
}

/// Takes `resolvers` into `sets`, as [`set`] does.
fn set_in(sets: &mut Vec<Set>, index: u32, resolvers: Option<&Resolvers>, tag: u8) -> Given {
    let before: Vec<Set> = sets.clone();
    sets.retain(|s| s.index != index);
    if let Some(r) = resolvers
        && sets.len() < MAX
    {
        sets.push(Set {
            index,
            tag,
            resolvers: r.clone(),
        });
    }
    // The names whose first set may have changed: the old set's and the
    // new one's.
    let mut names: Vec<Vec<String>> = Vec::new();
    for s in before.iter().filter(|s| s.index == index) {
        names.push(s.resolvers.names());
    }
    if let Some(r) = resolvers {
        names.push(r.names());
    }
    names.dedup();
    let mut others = Vec::new();
    for n in &names {
        let was = first(&before, n).map(|s| s.index);
        let now = first(sets, n);
        if was == now.map(|s| s.index) {
            continue;
        }
        // The set that was first goes from the system.
        if let Some(w) = was.filter(|w| *w != index)
            && let Some(old) = before.iter().find(|s| s.index == w)
        {
            others.push((w, old.tag, None));
        }
        // The set that is first now comes.
        if let Some(n) = now.filter(|n| n.index != index) {
            others.push((n.index, n.tag, Some(n.resolvers.clone())));
        }
    }
    let own = resolvers
        .filter(|r| first(sets, &r.names()).is_some_and(|s| s.index == index))
        .cloned();
    Given { own, others }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_set_alone_is_given() {
        let _serial = crate::state::serial();
        let r = |n: u8| Resolvers::new([std::net::IpAddr::from([10, 0, 0, n])]);
        let g = set(1, Some(&r(1)), 5);
        assert_eq!(g.own, Some(r(1)));
        assert_eq!(g.others.len(), 0);
        // A preferred set takes the place of the first.
        let g = set(2, Some(&r(2).preferred()), 6);
        assert_eq!(g.own, Some(r(2).preferred()));
        assert_eq!(g.others.len(), 1);
        assert_eq!(
            (g.others[0].0, g.others[0].1, g.others[0].2.is_none()),
            (1, 5, true)
        );
        assert_eq!(rival(3, &r(3)), Some(Refusal::Rival(1)));
        assert_eq!(rival(3, &r(3).with_domain("corp.example")), None);
        // A set without a preference waits behind it.
        let g = set(1, Some(&r(9)), 5);
        assert_eq!(g.own, None);
        // When the preferred goes, the next comes.
        let g = set(2, None, 6);
        assert_eq!(g.own, None);
        assert_eq!(g.others.len(), 1);
        assert_eq!((g.others[0].0, g.others[0].2.clone()), (1, Some(r(9))));
        let g = set(1, None, 5);
        assert_eq!(g.others.len(), 0);
        assert!(lock().resolvers.is_empty());
    }

    #[test]
    fn the_programs_own_sets_are_told_from_the_systems() {
        let _serial = crate::state::serial();
        let ip = |n: u8| std::net::IpAddr::from([10, 0, 0, n]);
        let named = Resolvers::new([ip(1), ip(2)])
            .with_domain("corp.example")
            .with_domain("lab.example");
        set(1, Some(&named), 5);
        set(2, Some(&Resolvers::new([ip(3)])), 5);
        set(3, Some(&Resolvers::new([ip(4)]).preferred()), 5);
        let corp = ["corp.example".to_string()];
        let both = [corp[0].clone(), "lab.example".to_string()];
        // Whole, or a domain at a time, with or without the interface.
        assert!(gave(Some(1), &[ip(1), ip(2)], &both));
        assert!(gave(None, &[ip(1), ip(2)], &corp));
        // Of another interface, other servers, other names or every name.
        assert!(!gave(Some(2), &[ip(1), ip(2)], &both));
        assert!(!gave(None, &[ip(1)], &both));
        assert!(!gave(None, &[ip(1), ip(2)], &["other.example".to_string()]));
        assert!(!gave(None, &[ip(1), ip(2)], &[]));
        // The set that waits behind the preferred one is not the system's.
        assert!(gave(None, &[ip(4)], &[]) && !gave(None, &[ip(3)], &[]));
        assert!(is_given(1, &named, 5) && !is_given(1, &named, 6));
        assert!(!is_given(2, &Resolvers::new([ip(3)]), 5));
        for i in 1..=3 {
            set(i, None, 0);
        }
    }

    #[test]
    fn sets_whose_names_share_a_domain_are_refused() {
        let _serial = crate::state::serial();
        let r = |n: u8| Resolvers::new([std::net::IpAddr::from([10, 0, 0, n])]);
        let both = r(1).with_domain("corp.example").with_domain("lab.example");
        claim(1, Some(&both), 5).unwrap();
        // One domain of the two, of either preference, is refused, and
        // changes nothing.
        let corp = r(2).with_domain("corp.example");
        assert_eq!(
            claim(2, Some(&corp.clone().preferred()), 6).map(|_| ()),
            Err(Refusal::Overlap(1))
        );
        assert_eq!(
            claim(2, Some(&corp), 6).map(|_| ()),
            Err(Refusal::Overlap(1))
        );
        assert_eq!(rival(2, &corp), Some(Refusal::Overlap(1)));
        assert!(of(2).is_none());
        // The same names of the other preference, other names, and every
        // name are no overlap; nor is the interface's own set.
        let lab_corp = r(3).with_domain("lab.example").with_domain("corp.example");
        claim(2, Some(&lab_corp.preferred()), 6).unwrap();
        claim(3, Some(&r(4).with_domain("other.example")), 7).unwrap();
        claim(4, Some(&r(5)), 8).unwrap();
        claim(
            1,
            Some(&r(6).with_domain("corp.example").with_domain("lab.example")),
            5,
        )
        .unwrap();
        for i in 1..=4 {
            set(i, None, 0);
        }
        assert!(lock().resolvers.is_empty());
    }

    #[test]
    fn of_two_rival_claims_at_once_one_wins() {
        let _serial = crate::state::serial();
        let r = |n: u8| Resolvers::new([std::net::IpAddr::from([10, 0, 0, n])]);
        // Both threads looked for a rival before either took its set: the
        // claim itself still lets one alone in, and the other changes
        // nothing.
        assert_eq!(rival(1, &r(1)), None);
        assert_eq!(rival(2, &r(2)), None);
        let won: Vec<bool> = std::thread::scope(|s| {
            let a = s.spawn(|| claim(1, Some(&r(1)), 5).is_ok());
            let b = s.spawn(|| claim(2, Some(&r(2)), 6).is_ok());
            vec![a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(won.iter().filter(|w| **w).count(), 1, "{won:?}");
        let winner = if won[0] { 1 } else { 2 };
        // The loser is not kept, so the winner's removal promotes nothing.
        let g = set(winner, None, 5);
        assert_eq!(g.others.len(), 0);
        assert!(lock().resolvers.is_empty());
        // Another preference, other names, and the interface's own set
        // again are no rivals; a removal never is.
        claim(1, Some(&r(1)), 5).unwrap();
        claim(2, Some(&r(2).preferred()), 6).unwrap();
        claim(3, Some(&r(3).with_domain("corp.example")), 7).unwrap();
        claim(1, Some(&r(4)), 5).unwrap();
        assert_eq!(claim(4, Some(&r(5)), 8).map(|_| ()), Err(Refusal::Rival(1)));
        claim(4, None, 8).unwrap();
        for i in 1..=3 {
            set(i, None, 0);
        }
        assert!(lock().resolvers.is_empty());
        // At the bound a new set is refused, and a kept one may change.
        for i in 0..MAX {
            let names = format!("d{i}.example");
            let index = 100 + u32::try_from(i).unwrap();
            claim(index, Some(&r(1).with_domain(&names)), 5).unwrap();
        }
        let e = claim(99, Some(&r(1).with_domain("more.example")), 5).map(|_| ());
        assert_eq!(e, Err(Refusal::Full));
        claim(100, Some(&r(2).with_domain("d0.example")), 5).unwrap();
        lock().resolvers.clear();
    }
}
