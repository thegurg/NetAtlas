//! Opt-in live-network tests.
//!
//! These are not part of the default suite because they read the machine's real
//! network interfaces. Run them explicitly:
//!
//! ```bash
//! cargo test --test live -- --ignored
//! ```

use assert_cmd::Command;
use serde_json::Value;
use tempfile::TempDir;

fn command_in(dir: &TempDir) -> Command {
    let mut command = Command::cargo_bin("netatlas").unwrap();
    command
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .arg("--db")
        .arg(dir.path().join("netatlas.db"));
    command
}

#[test]
#[ignore = "reads the live network interfaces; run with `cargo test --test live -- --ignored`"]
fn interfaces_json_reports_real_interfaces() {
    let dir = tempfile::tempdir().unwrap();
    let output = command_in(&dir)
        .args(["interfaces", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    let interfaces = value["context"]["interfaces"].as_array();
    assert!(
        interfaces.is_some_and(|interfaces| !interfaces.is_empty()),
        "expected at least one interface: {value}"
    );
}

#[test]
#[ignore = "performs a real loopback scan; run with `cargo test --test live -- --ignored`"]
fn loopback_discovery_completes_and_persists_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let output = command_in(&dir)
        .args([
            "discover",
            "--target",
            "127.0.0.1/32",
            "--timeout-ms",
            "300",
            "--no-mdns",
            "--no-ssdp",
            "--no-netbios",
            "--no-services",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        value.get("session_id").is_some(),
        "missing session_id in scan output: {value}"
    );

    // The session was persisted: a follow-up comparison sees it.
    let output = command_in(&dir)
        .args(["changes", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
