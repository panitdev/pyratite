//! What the demo prints while it starts. It needs no database: the address
//! refuses connections, so startup ends right after the first log line.
#![cfg(feature = "postgres")]

use std::process::Command;

#[test]
fn startup_output_leaves_out_the_database_password() {
    let output = Command::new(env!("CARGO_BIN_EXE_pyratite-demo-embedded"))
        .env("DATABASE_URL", "postgres://demo:demo-password@127.0.0.1:1/demo")
        .env("PYRATITE_PEPPER", "startup-log-test-pepper")
        .output()
        .unwrap();
    let printed = [output.stdout, output.stderr].concat();
    let printed = String::from_utf8_lossy(&printed);
    assert!(printed.contains("embedded demo starting"), "{printed}");
    assert!(!printed.contains("demo-password"), "{printed}");
}
