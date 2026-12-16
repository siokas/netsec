//! Writes the real dynamic store: root only, run by hand.
//!
//! `sudo cargo test -p netsec-dns --test sysdns_root -- --ignored`

use netsec_dns::sysdns::{OVERRIDE_KEY, SysDns, read_server_addresses};
use std::time::Duration;
use tokio::sync::watch;

const GLOBAL_DNS: &str = "State:/Network/Global/DNS";
const LOOPBACK: &str = "127.0.0.1";

fn global_dns() -> Vec<String> {
    read_server_addresses(GLOBAL_DNS)
        .expect("store read")
        .unwrap_or_default()
}

/// configd recomputes Global DNS shortly after a service key changes.
fn wait_for(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..50 {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

#[test]
#[ignore = "root only: adds and removes the configd DNS override"]
fn override_on_then_stop_removes_it() {
    let (tx, _rx) = watch::channel(Vec::new());
    let sys = SysDns::start(Duration::from_secs(2), tx).expect("start sysdns");

    sys.set_override(true).expect("add override");
    sys.set_override(true).expect("adding twice is a no-op");
    assert_eq!(
        read_server_addresses(OVERRIDE_KEY).expect("store read"),
        Some(vec![LOOPBACK.to_owned()]),
        "override key present"
    );
    wait_for("Global DNS = [127.0.0.1]", || global_dns() == [LOOPBACK]);

    sys.stop();
    assert_eq!(
        read_server_addresses(OVERRIDE_KEY).expect("store read"),
        None,
        "override key removed"
    );
    wait_for("Global DNS without 127.0.0.1", || {
        !global_dns().iter().any(|s| s == LOOPBACK)
    });
}
