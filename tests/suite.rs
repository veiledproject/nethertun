//! The same scenarios on every system, written against the crate's public
//! interface alone: each one behaves the same everywhere, or fails with
//! `Unsupported` exactly where `supported` says it does. They change the
//! machine, so they run only where `NETHERTUN_CONTAINER` or
//! `NETHERTUN_ROOT` says the test may: in the container of
//! `cargo xtask linux`, and as root or an administrator on a machine kept
//! for them. They need no network: every peer is an address behind the
//! test's own interfaces, and the datagrams a test keeps out of one leave
//! by the machine's uplink where it has one, to a documentation address
//! with a hop limit of one, and otherwise by an uplink of the test's own.
//!
//! The few helpers that differ by system are test harness, not scenario:
//! where a handover listens, which account the engine is, and how a
//! lookup is asked of the system's resolver.

#[path = "suite/scenarios.rs"]
#[expect(dead_code, reason = "a host calls some of it, not the tests")]
mod scenarios;

/// Every scenario this file runs is one a phone's VPN app runs too, and
/// every one the app runs is one this file runs.
#[test]
fn every_scenario_runs_on_the_phones() {
    let here = include_str!("suite.rs");
    let tests: Vec<&str> = here
        .lines()
        .filter_map(|l| l.strip_prefix("fn ")?.strip_suffix("() {"))
        .filter(|n| {
            *n != "every_scenario_runs_on_the_phones" && *n != "every_capability_has_a_test"
        })
        .chain(CAPABILITY_TESTS.iter().copied())
        .collect();
    for name in &tests {
        assert!(
            scenarios::ALL.iter().any(|(n, _)| n == name),
            "{name} is not in scenarios::ALL"
        );
    }
    for (name, _) in scenarios::ALL {
        assert!(tests.contains(name), "{name} has no test in suite.rs");
    }
}

#[test]
fn a_description_is_checked_the_same_everywhere() {
    scenarios::a_description_is_checked_the_same_everywhere();
}

#[test]
fn the_readme_table_tells_what_is_supported() {
    scenarios::the_readme_table_tells_what_is_supported();
}

#[test]
#[ignore = "changes the machine"]
fn packets_cross_a_tun_interface() {
    scenarios::packets_cross_a_tun_interface();
}

#[test]
#[ignore = "changes the machine"]
fn a_tap_interface_carries_frames_in_every_mode() {
    scenarios::a_tap_interface_carries_frames_in_every_mode();
}

#[test]
#[ignore = "changes the machine"]
fn a_running_interface_takes_a_new_description() {
    scenarios::a_running_interface_takes_a_new_description();
}

#[test]
#[ignore = "changes the machine"]
fn a_taken_name_is_refused_where_names_are_chosen() {
    scenarios::a_taken_name_is_refused_where_names_are_chosen();
}

#[test]
#[ignore = "changes the machine"]
fn an_app_holds_one_tunnel_at_a_time() {
    scenarios::an_app_holds_one_tunnel_at_a_time();
}

#[test]
#[ignore = "changes the machine"]
fn routes_through_any_interface_are_the_programs() {
    scenarios::routes_through_any_interface_are_the_programs();
}

#[test]
#[ignore = "changes the machine"]
fn a_route_is_replaced_by_another_through_any_interface() {
    scenarios::a_route_is_replaced_by_another_through_any_interface();
}

#[test]
#[ignore = "changes the machine"]
fn two_programs_keep_one_order_to_a_destination() {
    scenarios::two_programs_keep_one_order_to_a_destination();
}

#[test]
#[ignore = "changes the machine"]
fn what_a_killed_run_left_goes_with_the_next_run() {
    scenarios::what_a_killed_run_left_goes_with_the_next_run();
}

#[test]
#[ignore = "changes the machine"]
fn resolvers_answer_where_the_system_holds_them() {
    scenarios::resolvers_answer_where_the_system_holds_them();
}

#[test]
#[ignore = "changes the machine"]
fn resolvers_and_addresses_of_any_interface_are_the_programs() {
    scenarios::resolvers_and_addresses_of_any_interface_are_the_programs();
}

#[test]
#[ignore = "changes the machine"]
fn a_device_is_handed_to_another_process() {
    scenarios::a_device_is_handed_to_another_process();
}

#[test]
#[ignore = "changes the machine"]
fn an_emulated_tap_is_handed_to_another_process() {
    scenarios::an_emulated_tap_is_handed_to_another_process();
}

#[test]
#[ignore = "changes the machine"]
fn the_systems_interfaces_are_read_the_same_everywhere() {
    scenarios::the_systems_interfaces_are_read_the_same_everywhere();
}

#[test]
#[ignore = "changes the machine"]
fn a_socket_keeps_to_the_interface_it_is_bound_to() {
    scenarios::a_socket_keeps_to_the_interface_it_is_bound_to();
}

#[test]
#[ignore = "changes the machine"]
fn routes_alone_are_taken_from_router_advertisements() {
    scenarios::routes_alone_are_taken_from_router_advertisements();
}

#[test]
#[ignore = "changes the machine"]
fn a_routes_mtu_holds_everywhere() {
    scenarios::a_routes_mtu_holds_everywhere();
}

#[test]
#[ignore = "changes the machine"]
fn the_watch_sees_every_change() {
    scenarios::the_watch_sees_every_change();
}

#[test]
#[ignore = "changes the machine"]
fn a_preferred_route_wins_and_a_reserve_waits_everywhere() {
    scenarios::a_preferred_route_wins_and_a_reserve_waits_everywhere();
}

#[test]
#[ignore = "changes the machine"]
fn an_interface_changed_from_outside_is_put_right_by_apply() {
    scenarios::an_interface_changed_from_outside_is_put_right_by_apply();
}

#[test]
#[ignore = "changes the machine"]
fn a_tag_is_cleaned_up_without_an_interface() {
    scenarios::a_tag_is_cleaned_up_without_an_interface();
}

#[test]
#[ignore = "changes the machine"]
fn advertised_routes_wait_behind_the_systems() {
    scenarios::advertised_routes_wait_behind_the_systems();
}

#[test]
#[ignore = "changes the machine"]
fn a_network_waits_behind_another_interfaces() {
    scenarios::a_network_waits_behind_another_interfaces();
}

#[test]
#[ignore = "changes the machine"]
fn each_network_is_reached_from_its_own_address() {
    scenarios::each_network_is_reached_from_its_own_address();
}

#[test]
#[ignore = "changes the machine"]
fn a_route_without_a_preference_is_taken_over_the_systems() {
    scenarios::a_route_without_a_preference_is_taken_over_the_systems();
}

#[test]
#[ignore = "changes the machine"]
fn routes_keep_their_order_through_an_interface_of_any_metric() {
    scenarios::routes_keep_their_order_through_an_interface_of_any_metric();
}

#[test]
#[ignore = "changes the machine"]
fn a_scoped_route_serves_its_bound_sockets_alone() {
    scenarios::a_scoped_route_serves_its_bound_sockets_alone();
}

#[test]
#[ignore = "changes the machine"]
fn resolvers_for_the_same_names_keep_one_order_everywhere() {
    scenarios::resolvers_for_the_same_names_keep_one_order_everywhere();
}

#[test]
#[ignore = "changes the machine"]
fn a_reserve_is_taken_when_the_systems_route_goes() {
    scenarios::a_reserve_is_taken_when_the_systems_route_goes();
}

#[test]
#[ignore = "changes the machine"]
fn an_async_task_waits_on_a_device_and_a_watch() {
    scenarios::an_async_task_waits_on_a_device_and_a_watch();
}

#[test]
#[ignore = "changes the machine"]
fn a_default_route_takes_every_packet_until_it_goes() {
    scenarios::a_default_route_takes_every_packet_until_it_goes();
}

#[test]
#[ignore = "changes the machine"]
fn a_tap_says_whether_it_answers_only_for_itself() {
    scenarios::a_tap_says_whether_it_answers_only_for_itself();
}

#[test]
#[ignore = "changes the machine"]
fn routes_beside_the_default_route_leave_it_in_place() {
    scenarios::routes_beside_the_default_route_leave_it_in_place();
}

#[test]
#[ignore = "changes the machine"]
fn a_tunnel_carries_a_load_both_ways() {
    scenarios::a_tunnel_carries_a_load_both_ways();
}

#[test]
#[ignore = "changes the machine"]
fn an_engine_in_another_process_carries_the_tunnel() {
    scenarios::an_engine_in_another_process_carries_the_tunnel();
}

/// Makes a test of each capability's scenario, and lists their names.
macro_rules! capability_tests {
    ($($name:ident)*) => {
        $(
            #[test]
            #[ignore = "changes the machine"]
            fn $name() {
                let name = stringify!($name);
                let (_, scenario) = scenarios::ALL.iter().find(|(n, _)| *n == name).unwrap();
                scenario();
            }
        )*

        const CAPABILITY_TESTS: &[&str] = &[$(stringify!($name)),*];
    };
}

capability_tests! {
    capability_create_tun
    capability_create_emulated_tap
    capability_set_addresses
    capability_set_mtu
    capability_set_routes
    capability_route_all_traffic
    capability_set_resolvers
    capability_update_while_running
    capability_close_interface
    capability_protect_socket
    capability_bind_socket
    capability_watch_changes
    capability_clean_up_after_crash
    capability_undo_run
    capability_prefer_routes
    capability_reserve_routes
    capability_prefer_networks
    capability_scope_routes
    capability_prefer_resolvers
    capability_set_route_mtus
    capability_set_mac
    capability_hand_over_device
    capability_ignore_advertisements
    capability_use_advertised_routes
    capability_read_interfaces
    capability_read_addresses
    capability_read_routes
    capability_read_resolvers
    capability_create_native_tap
    capability_choose_name
    capability_set_domain_resolvers
    capability_set_interface_forwarding
    capability_disable_local_names
    capability_read_forwarding
    capability_read_domain_resolvers
    capability_change_routes
    capability_change_addresses
    capability_change_resolvers
    capability_change_domain_resolvers
    capability_change_forwarding
    capability_change_route_mtus
    capability_use_routing_rules
}

/// Every capability has a test of its own, named after it, which runs on
/// every system.
#[test]
fn every_capability_has_a_test() {
    let expected: Vec<String> = nethertun::Capability::ALL
        .iter()
        .map(|c| {
            let mut name = String::from("capability");
            for letter in c.to_string().chars() {
                if letter.is_ascii_uppercase() {
                    name.push('_');
                }
                name.push(letter.to_ascii_lowercase());
            }
            name
        })
        .collect();
    assert_eq!(CAPABILITY_TESTS, expected);
}

#[test]
#[ignore = "changes the machine"]
fn undoing_a_tag_leaves_an_interface_given_another() {
    scenarios::undoing_a_tag_leaves_an_interface_given_another();
}
