//! Property-based tests for `http-semantics::alt_svc`:
//! - Round-trip fidelity across random OWS, parameter-name casing, escapes in
//!   quoted authorities and parameter values, unknown parameters (including
//!   quoted commas and semicolons), empty list elements, and multi-line splits;
//! - Bounded termination (`<= len + 1` yielded items) and error latching on
//!   arbitrary octets.

use http_semantics::alt_svc::{AltSvc, alt_svc};
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum HostSpec {
  Empty,
  Name(String),
  Ipv6(String),
}

impl HostSpec {
  fn wire(&self) -> String {
    match self {
      Self::Empty => String::new(),
      Self::Name(s) => s.clone(),
      Self::Ipv6(s) => format!("[{s}]"),
    }
  }

  fn check_host(&self) -> &str {
    match self {
      Self::Empty => "origin.example",
      Self::Name(s) | Self::Ipv6(s) => s.as_str(),
    }
  }
}

#[derive(Debug, Clone)]
enum MemberSpec {
  Clear,
  Service {
    protocol: String,
    host: HostSpec,
    port: u16,
    max_age: Option<u64>,
    extra_ma: Option<u64>,
    persist: Option<u8>,
    unknown_params: Vec<(String, String, bool)>,
    escape_mask: u64,
    ma_upper: bool,
    ma_quoted: bool,
    persist_upper: bool,
    persist_quoted: bool,
  },
}

fn ows_strategy() -> impl Strategy<Value = String> {
  prop::collection::vec(prop_oneof![Just(' '), Just('\t')], 0..=3)
    .prop_map(|chars| chars.into_iter().collect())
}

fn protocol_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    Just("h3".to_string()),
    Just("h2".to_string()),
    Just("h3-29".to_string()),
    Just("http%2F1.1".to_string()),
    "[a-zA-Z0-9][a-zA-Z0-9._-]{0,7}",
  ]
  .prop_filter(
    "avoid literal clear protocol colliding with clear test expectations",
    |p| p != "clear",
  )
}

fn host_strategy() -> impl Strategy<Value = HostSpec> {
  prop_oneof![
    Just(HostSpec::Empty),
    "[a-zA-Z0-9]{1,6}(\\.[a-zA-Z0-9]{1,6}){0,2}".prop_map(HostSpec::Name),
    prop_oneof![
      Just("::1".to_string()),
      Just("2001:db8::1".to_string()),
      Just("2001:DB8:0:1::aB".to_string()),
      Just("fe80::1".to_string()),
    ]
    .prop_map(HostSpec::Ipv6),
  ]
}

fn unknown_param_strategy() -> impl Strategy<Value = (String, String, bool)> {
  let name = "[a-zA-Z][a-zA-Z0-9_-]{0,6}"
    .prop_filter("unknown param must not be ma or persist", |n| {
      !n.eq_ignore_ascii_case("ma") && !n.eq_ignore_ascii_case("persist")
    });
  let val = "[a-zA-Z0-9, ;._-]{0,12}";
  (name, val, any::<bool>())
}

fn member_strategy() -> impl Strategy<Value = MemberSpec> {
  let core_fields = (
    protocol_strategy(),
    host_strategy(),
    1u16..=65_535u16,
    prop::option::of(prop_oneof![0u64..=1_000_000u64, Just(u64::MAX)]),
    prop::option::of(0u64..=10_000u64),
    prop::option::of(0u8..=3u8),
  );
  let formatting_fields = (
    prop::collection::vec(unknown_param_strategy(), 0..=3),
    any::<u64>(),
    any::<bool>(),
    any::<bool>(),
    any::<bool>(),
    any::<bool>(),
  );
  prop_oneof![
    1 => Just(MemberSpec::Clear),
    4 => (core_fields, formatting_fields).prop_map(
      |(
        (protocol, host, port, max_age, extra_ma, persist),
        (unknown_params, escape_mask, ma_upper, ma_quoted, persist_upper, persist_quoted),
      )| MemberSpec::Service {
        protocol,
        host,
        port,
        max_age,
        extra_ma,
        persist,
        unknown_params,
        escape_mask,
        ma_upper,
        ma_quoted,
        persist_upper,
        persist_quoted,
      },
    ),
  ]
}

fn escape_quoted(input: &str, mask: u64) -> String {
  let mut out = String::with_capacity(input.len() * 2);
  for (i, ch) in input.chars().enumerate() {
    let must_escape = ch == '"' || ch == '\\';
    let random_escape = ((mask >> (i % 64)) & 1) == 1;
    if must_escape || random_escape {
      out.push('\\');
    }
    out.push(ch);
  }
  out
}

fn format_member(spec: &MemberSpec, sp_before: &str, sp_after: &str) -> Vec<u8> {
  let mut out = String::new();
  out.push_str(sp_before);
  match spec {
    MemberSpec::Clear => out.push_str("clear"),
    MemberSpec::Service {
      protocol,
      host,
      port,
      max_age,
      extra_ma,
      persist,
      unknown_params,
      escape_mask,
      ma_upper,
      ma_quoted,
      persist_upper,
      persist_quoted,
    } => {
      out.push_str(protocol);
      out.push_str("=\"");
      let raw_auth = format!("{}:{port}", host.wire());
      out.push_str(&escape_quoted(&raw_auth, *escape_mask));
      out.push('"');

      for (idx, (name, val, quoted)) in unknown_params.iter().enumerate() {
        out.push_str(sp_before);
        out.push(';');
        out.push_str(sp_after);
        out.push_str(name);
        out.push('=');
        let needs_quote = *quoted
          || val.is_empty()
          || val
            .bytes()
            .any(|b| matches!(b, b',' | b';' | b' ' | b'"' | b'\\'));
        if needs_quote {
          out.push('"');
          out.push_str(&escape_quoted(val, escape_mask.rotate_left(idx as u32 + 7)));
          out.push('"');
        } else {
          out.push_str(val);
        }
      }

      if let Some(secs) = max_age {
        out.push_str(sp_before);
        out.push(';');
        out.push_str(sp_after);
        out.push_str(if *ma_upper { "MA=" } else { "ma=" });
        let digits = secs.to_string();
        if *ma_quoted {
          out.push('"');
          out.push_str(&escape_quoted(&digits, escape_mask.rotate_left(19)));
          out.push('"');
        } else {
          out.push_str(&digits);
        }
        if let Some(second) = extra_ma {
          out.push_str(sp_before);
          out.push(';');
          out.push_str(sp_after);
          out.push_str("mA=");
          out.push_str(&second.to_string());
        }
      }

      if let Some(p) = persist {
        out.push_str(sp_before);
        out.push(';');
        out.push_str(sp_after);
        out.push_str(if *persist_upper {
          "PERSIST="
        } else {
          "persist="
        });
        let digits = p.to_string();
        if *persist_quoted {
          out.push('"');
          out.push_str(&escape_quoted(&digits, escape_mask.rotate_left(31)));
          out.push('"');
        } else {
          out.push_str(&digits);
        }
      }
    }
  }
  out.push_str(sp_after);
  out.into_bytes()
}

proptest! {
  #[test]
  fn alt_svc_props(
    members in prop::collection::vec((member_strategy(), ows_strategy(), ows_strategy(), 0usize..=2, any::<bool>()), 0..=6),
  ) {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();

    for (idx, (spec, sp_before, sp_after, extra_commas, split_line)) in members.iter().enumerate() {
      if idx > 0 {
        if *split_line {
          lines.push(core::mem::take(&mut current));
        } else {
          current.push(b',');
        }
      }
      for _ in 0..*extra_commas {
        current.push(b',');
        current.extend_from_slice(sp_before.as_bytes());
      }
      current.extend_from_slice(&format_member(spec, sp_before, sp_after));
    }
    if !current.is_empty() || !members.is_empty() {
      lines.push(current);
    }

    let line_slices: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
    let parsed: Vec<_> = alt_svc(line_slices).collect();
    prop_assert_eq!(parsed.len(), members.len());

    for (got, (spec, _, _, _, _)) in parsed.into_iter().zip(members.iter()) {
      let item = got.expect("well-formed member must parse");
      match (item, spec) {
        (AltSvc::Clear, MemberSpec::Clear) => {}
        (
          AltSvc::Service(alt),
          MemberSpec::Service {
            protocol,
            host,
            port,
            max_age,
            persist,
            ..
          },
        ) => {
          prop_assert_eq!(alt.protocol(), protocol.as_bytes());
          prop_assert_eq!(alt.port(), *port);
          prop_assert_eq!(alt.max_age(), max_age.unwrap_or(86_400));
          prop_assert_eq!(alt.persist(), *persist == Some(1));
          let expected_host = host.check_host();
          prop_assert!(alt.is_at(expected_host));
          prop_assert!(alt.is_at(&expected_host.to_ascii_uppercase()));
          prop_assert!(alt.is_at(&expected_host.to_ascii_lowercase()));
          if !matches!(host, HostSpec::Empty) {
            prop_assert!(!alt.is_at("unrelated-host.invalid"));
          }
          if let HostSpec::Ipv6(addr) = host {
            let bracketed = format!("[{addr}]");
            prop_assert!(!alt.is_at(&bracketed));
          }
        }
        (got, want) => prop_assert!(false, "mismatch: got {got:?}, want {want:?}"),
      }
    }
  }

  #[test]
  fn alt_svc_props_arbitrary_octets(
    lines in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=64), 0..=4),
  ) {
    let total_len: usize = lines.iter().map(Vec::len).sum();
    let slices: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
    let mut iter = alt_svc(slices);
    let mut count = 0usize;
    let mut saw_err = false;
    for item in iter.by_ref() {
      prop_assert!(!saw_err, "iterator yielded an item after an error");
      count += 1;
      prop_assert!(count <= total_len + 1);
      if item.is_err() {
        saw_err = true;
      }
    }
    prop_assert!(count <= total_len + 1);
    prop_assert!(iter.next().is_none());
  }
}
