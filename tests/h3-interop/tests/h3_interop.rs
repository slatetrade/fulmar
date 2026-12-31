//! Integration checks for the `h3-interop` endpoint and hidden `__interop` feature boundary.
#![forbid(unsafe_code)]

use std::{path::Path, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_h3-interop");

#[test]
fn every_case_has_an_answer() {
  let unsupported = [
    "v2",
    "connectionmigration",
    "versionnegotiation",
    "totally-unknown-case",
    "",
  ];
  for role in ["client", "server"] {
    for case in unsupported {
      let status = Command::new(BIN)
        .env("ROLE", role)
        .env("TESTCASE", case)
        .status()
        .expect("spawn h3-interop binary");
      assert_eq!(
        status.code(),
        Some(127),
        "ROLE={role} TESTCASE={case:?} must exit with 127, got {status:?}"
      );

      let check_status = Command::new(BIN)
        .arg("--check-case")
        .env("ROLE", role)
        .env("TESTCASE", case)
        .status()
        .expect("spawn h3-interop --check-case");
      assert_eq!(
        check_status.code(),
        Some(127),
        "ROLE={role} TESTCASE={case:?} --check-case must exit with 127"
      );
    }

    for supported in [
      "handshake",
      "transfer",
      "retry",
      "resumption",
      "zerortt",
      "chacha20",
      "keyupdate",
      "http3",
      "multiconnect",
      "ecn",
    ] {
      let check_status = Command::new(BIN)
        .arg("--check-case")
        .env("ROLE", role)
        .env("TESTCASE", supported)
        .status()
        .expect("spawn h3-interop --check-case for supported case");
      assert!(
        check_status.success(),
        "ROLE={role} TESTCASE={supported:?} --check-case must exit 0"
      );
    }
  }
}

#[test]
fn hq_is_not_in_a_release() {
  let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .and_then(Path::parent)
    .expect("workspace root");
  let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

  let cases: &[&[&str]] = &[
    &["tree", "-e", "features", "-p", "fulmar", "--all-features"],
    &[
      "tree",
      "-e",
      "features",
      "-p",
      "fulmar-http",
      "--all-features",
    ],
    &["tree", "-e", "features", "-p", "fulmar-h3"],
    &[
      "tree",
      "-e",
      "features",
      "-p",
      "fulmar-h3",
      "--features",
      "tokio,tls-aws-lc-rs",
    ],
  ];

  for args in cases {
    let output = Command::new(&cargo)
      .args(*args)
      .current_dir(workspace_root)
      .output()
      .expect("run cargo tree");
    assert!(
      output.status.success(),
      "cargo {:?} failed: {}",
      args,
      String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
      !stdout.contains("fulmar-h3 feature \"__interop\""),
      "cargo {:?} unexpectedly enabled fulmar-h3/__interop:\n{stdout}",
      args
    );
    assert!(
      !stdout.contains("fulmar-h3 feature \"__test-harness\""),
      "cargo {:?} unexpectedly enabled fulmar-h3/__test-harness:\n{stdout}",
      args
    );
  }
}
