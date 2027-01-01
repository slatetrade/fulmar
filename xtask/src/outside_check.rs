//! `cargo run -p xtask -- outside-check`: ensures production library code does
//! not ask the operating system for time or randomness behind a runtime's or
//! simulator's back.
//!
//! # The policy
//!
//! The following patterns may appear in no production library file outside
//! [`ALLOWLIST`]:
//!
//! - `Instant::now(`
//! - `SystemTime::now(`
//! - `RandomState`
//! - `getrandom`
//! - `rand::rng(`
//! - `thread_rng(`
//!
//! Every entry in [`ALLOWLIST`] states the reason that file is exempt (the
//! blocking side, `fulmar-compio`, `fulmar-tls`'s default clock, or an item
//! awaiting runtime migration). Any hit in an unlisted production file fails,
//! naming `file:line` and the pattern; any allowlist entry whose file no longer
//! contains a hit also fails, so retired exemptions are deleted promptly.
//!
//! # How it reads the source
//!
//! By tokens, sharing [`unsafe_check`](crate::unsafe_check)'s lexer so comments
//! and string literals are ignored. Each production library crate (every
//! workspace library whose manifest is not under `tests/`) is walked from its
//! root following rustc's module rules. Items and modules gated solely on
//! `test` (`#[test]`, `#[cfg(test)]`, `#[cfg(all(test, …))]`, `#![cfg(test)]`)
//! are skipped for hits while their submodules are still marked test-only so
//! they are not mistaken for unreached production files. Any `.rs` file under a
//! crate's `src/` directory reached by neither production nor test modules is
//! scanned as production code.

use crate::{
  Error,
  report::Report,
  unsafe_check::{
    Package, Tok, Token, attribute_at, call, canonical, closing, is_word, packages, path_value,
    read, rust_files, shown, split_commas, tokenize, word_at,
  },
};
use std::{
  collections::BTreeSet,
  path::{Path, PathBuf},
};

/// One production file allowed to reach system time or randomness, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Allowed {
  /// Repo-relative `/`-separated path to the file.
  file: &'static str,
  /// Why this file is exempt from the check.
  reason: &'static str,
}

/// Production library files permitted to use system time or randomness.
///
/// Every entry must carry a non-empty reason and match at least one production
/// hit; stale entries fail the check.
const ALLOWLIST: &[Allowed] = &[
  Allowed {
    file: "fulmar-compio/src/conn/mod.rs",
    reason: "fulmar-compio runs on compio's own runtime and clock and cannot be simulated",
  },
  Allowed {
    file: "fulmar-compio/src/conn/split.rs",
    reason: "fulmar-compio runs on compio's own runtime and clock and cannot be simulated",
  },
  Allowed {
    file: "fulmar-compio/src/handshake/mod.rs",
    reason: "fulmar-compio runs on compio's own runtime and clock and cannot be simulated",
  },
  Allowed {
    file: "fulmar-h1/src/blocking/conn.rs",
    reason: "blocking HTTP/1.1 connection runs on caller OS threads without an async runtime",
  },
  Allowed {
    file: "fulmar-h1/src/driver/conn.rs",
    reason: "abandon may run on a plain OS thread without an active async runtime",
  },
  Allowed {
    file: "fulmar-h2/src/driver/server.rs",
    reason: "temporary: connection-age jitter uses RandomState until migrated to runtime randomness",
  },
  Allowed {
    file: "fulmar-http/src/blocking/client.rs",
    reason: "blocking HTTP client runs on caller OS threads without an async runtime",
  },
  Allowed {
    file: "fulmar-http/src/blocking/pool.rs",
    reason: "blocking connection pool runs on caller OS threads without an async runtime",
  },
  Allowed {
    file: "fulmar-http/src/decode.rs",
    reason: "temporary: checks Instant::now() against a deadline until migrated to the clock that created the deadline",
  },
  Allowed {
    file: "fulmar-net/src/blocking/dial.rs",
    reason: "blocking dialer runs on caller OS threads without an async runtime",
  },
  Allowed {
    file: "fulmar-net/src/blocking/stream.rs",
    reason: "blocking transport runs on caller OS threads without an async runtime",
  },
  Allowed {
    file: "fulmar-net/src/pool/sync.rs",
    reason: "RandomState hashes the origin map outside fulmar_loom; map iteration order is not relied on",
  },
  Allowed {
    file: "fulmar-proto/src/date.rs",
    reason: "temporary: reads SystemTime::now() until callers pass runtime Unix time into with_date",
  },
  Allowed {
    file: "fulmar-reactor/src/conn/mod.rs",
    reason: "temporary: uses Instant::now() and rand::rng() until migrated to runtime clock and randomness",
  },
  Allowed {
    file: "fulmar-reactor/src/handshake/mod.rs",
    reason: "temporary: uses rand::rng() for the client key until migrated to runtime randomness",
  },
  Allowed {
    file: "fulmar-tls/src/clock.rs",
    reason: "default SystemClock for TLS callers that do not pass a custom clock",
  },
];

/// Runs the check across the workspace and prints what it examined.
pub fn run() -> Result<(), Error> {
  let workspace = crate::workspace_root()?;
  let all_packages = packages(&workspace)?;
  let mut report = Report::new("outside-check");
  check(&workspace, &all_packages, ALLOWLIST, &mut report)?;
  report.finish(false)
}

/// Checks every production library crate in `all_packages` against `allowlist`.
fn check(
  workspace: &Path,
  all_packages: &[Package],
  allowlist: &[Allowed],
  report: &mut Report,
) -> Result<(), Error> {
  let mut listed_paths = BTreeSet::new();
  for entry in allowlist {
    if entry.reason.trim().is_empty() {
      report.fail(format!(
        "outside-check allowlist: `{}` has an empty reason.\n  Every exempt file must explain why \
         it may ask the system for time or randomness.",
        entry.file
      ));
    }
    if !listed_paths.insert(entry.file) {
      report.fail(format!(
        "outside-check allowlist: `{}` is listed more than once.",
        entry.file
      ));
    }
  }

  let mut prod_libraries: Vec<&Path> = Vec::new();
  let mut skipped_test_crates = 0usize;
  for package in all_packages {
    let Some(lib) = package.lib.as_deref() else {
      continue;
    };
    if shown(workspace, &package.dir).starts_with("tests/") {
      skipped_test_crates += 1;
      continue;
    }
    prod_libraries.push(lib);
  }

  let mut used = vec![false; allowlist.len()];
  let mut prod_files = 0usize;
  let mut test_files = 0usize;
  let mut unreached_files = 0usize;
  let mut allowed_hits = 0usize;
  let mut unlisted_hits = 0usize;

  for lib in &prod_libraries {
    let walked = walk(workspace, lib)?;
    prod_files += walked.prod_files;
    test_files += walked.test_files;
    unreached_files += walked.unreached_files;
    for why in &walked.unresolved {
      report.fail(format!(
        "{why}\n  The module walk cannot follow this declaration, so it cannot verify what that \
         module calls."
      ));
    }
    for (file, hit) in &walked.hits {
      let rel = shown(workspace, file);
      if let Some(index) = allowlist.iter().position(|entry| entry.file == rel) {
        used[index] = true;
        allowed_hits += 1;
      } else {
        unlisted_hits += 1;
        report.fail(format!(
          "{rel}:{}: production code uses `{}` outside the allowlist.\n  Take time and randomness \
           from the runtime or caller so simulated runs stay deterministic; if this file cannot be \
           simulated, list it in `xtask/src/outside_check.rs` with its reason.",
          hit.line, hit.pattern
        ));
      }
    }
  }

  for (entry, was_used) in allowlist.iter().zip(&used) {
    if !was_used {
      report.fail(format!(
        "outside-check allowlist: `{}` is listed (reason: {}), and no production hit was found \
         there.\n  Remove the stale entry so the file cannot silently start asking the system \
         again.",
        entry.file, entry.reason
      ));
    }
  }

  report.checked(format!(
    "crates: {} production library crate(s) ({skipped_test_crates} test harness crate(s) under \
     tests/ skipped)",
    prod_libraries.len()
  ));
  report.checked(format!(
    "files: {prod_files} production file(s) walked, {unreached_files} unreached under src/ \
     scanned, {test_files} test-only file(s) skipped"
  ));
  report.checked(format!(
    "hits: {allowed_hits} allowed across {} listed file(s), {unlisted_hits} unlisted",
    allowlist.len()
  ));
  Ok(())
}

/// One forbidden token sequence found in production code.
#[derive(Debug, PartialEq, Eq)]
struct Hit {
  line: usize,
  pattern: &'static str,
}

/// One library crate's source, as [`walk`] found it.
struct Walked {
  hits: Vec<(PathBuf, Hit)>,
  unresolved: Vec<String>,
  prod_files: usize,
  test_files: usize,
  unreached_files: usize,
}

/// Walks one crate's module tree from `crate_root`, skipping test-only modules
/// for hits while tracking their files, then scans any unreached `.rs` file
/// under the root's directory as production code.
fn walk(workspace: &Path, crate_root: &Path) -> Result<Walked, Error> {
  let mut walked = Walked {
    hits: Vec::new(),
    unresolved: Vec::new(),
    prod_files: 0,
    test_files: 0,
    unreached_files: 0,
  };
  let mut seen_prod: BTreeSet<PathBuf> = BTreeSet::new();
  let mut seen_test: BTreeSet<PathBuf> = BTreeSet::new();
  let mut queue: Vec<(PathBuf, bool, bool)> = vec![(crate_root.to_path_buf(), true, false)];

  while let Some((file, owns_dir, in_test)) = queue.pop() {
    let key = canonical(&file);
    if in_test {
      if seen_prod.contains(&key) || !seen_test.insert(key) {
        continue;
      }
    } else if !seen_prod.insert(key) {
      continue;
    }

    let scanned = scan(&tokenize(&read(&file)?), in_test);
    if scanned.file_is_test {
      walked.test_files += 1;
    } else {
      walked.prod_files += 1;
      for hit in scanned.hits {
        walked.hits.push((file.clone(), hit));
      }
    }

    for declared in &scanned.declared {
      match resolve(&file, owns_dir, declared) {
        Ok((child, child_owns_dir)) => {
          queue.push((child, child_owns_dir, declared.test));
        }
        Err(why) => {
          if !declared.test {
            walked.unresolved.push(format!(
              "{}:{}: {why}",
              shown(workspace, &file),
              declared.line
            ));
          }
        }
      }
    }
  }

  if let Some(dir) = crate_root.parent() {
    let mut files = Vec::new();
    rust_files(dir, &mut files)?;
    files.sort();
    for file in files {
      let key = canonical(&file);
      if seen_prod.contains(&key) || seen_test.contains(&key) {
        continue;
      }
      walked.unreached_files += 1;
      let scanned = scan(&tokenize(&read(&file)?), false);
      if !scanned.file_is_test {
        for hit in scanned.hits {
          walked.hits.push((file.clone(), hit));
        }
      }
    }
  }

  walked.hits.sort_by(|(a_file, a_hit), (b_file, b_hit)| {
    a_file
      .cmp(b_file)
      .then_with(|| a_hit.line.cmp(&b_hit.line))
      .then_with(|| a_hit.pattern.cmp(b_hit.pattern))
  });
  Ok(walked)
}

/// The file `declared`, a `mod name;` in `file`, names, and whether that file
/// keeps its own submodules beside it.
fn resolve(file: &Path, owns_dir: bool, declared: &Declared) -> Result<(PathBuf, bool), String> {
  let dir = file.parent().unwrap_or(Path::new(""));
  if let Some(path) = &declared.path {
    if !declared.inline.is_empty() {
      return Err(format!(
        "`#[path]` on `mod {}` inside an inline module, which outside-check does not follow",
        declared.name
      ));
    }
    return Ok((dir.join(path), true));
  }
  let mut base = dir.to_path_buf();
  if !owns_dir {
    base.push(file.file_stem().unwrap_or_default());
  }
  base.extend(&declared.inline);
  let flat = base.join(format!("{}.rs", declared.name));
  if flat.is_file() {
    return Ok((flat, false));
  }
  let nested = base.join(&declared.name).join("mod.rs");
  if nested.is_file() {
    return Ok((nested, true));
  }
  Err(format!(
    "`mod {}` is neither {} nor {}",
    declared.name,
    flat.display(),
    nested.display()
  ))
}

/// What one file contains, as [`scan`] reads it.
struct Scan {
  declared: Vec<Declared>,
  hits: Vec<Hit>,
  file_is_test: bool,
}

/// An out-of-line `mod name;` declaration.
struct Declared {
  inline: Vec<String>,
  name: String,
  path: Option<String>,
  line: usize,
  test: bool,
}

/// What opened an enclosing delimiter.
#[derive(PartialEq, Eq)]
enum FrameKind {
  Module(String),
  Macro,
  Other,
}

/// One open delimiter frame and whether it is gated on `test`.
struct Frame {
  kind: FrameKind,
  test: bool,
}

/// Scans `tokens` for forbidden patterns outside test-only items and modules,
/// and collects out-of-line `mod` declarations.
fn scan(tokens: &[Token], mut file_is_test: bool) -> Scan {
  let mut out = Scan {
    declared: Vec::new(),
    hits: Vec::new(),
    file_is_test,
  };
  let mut frames: Vec<Frame> = Vec::new();
  let mut pending_test = false;
  let mut pending_path: Option<String> = None;
  let mut i = 0;

  while let Some(token) = tokens.get(i) {
    if let Some((attribute, inner, next)) = attribute_at(tokens, i) {
      if inner {
        if is_test_only_attr(attribute) {
          if frames.is_empty() {
            file_is_test = true;
            out.file_is_test = true;
          } else if let Some(last) = frames.last_mut() {
            last.test = true;
          }
        }
      } else {
        if is_test_only_attr(attribute) {
          pending_test = true;
        }
        if let Some(path) = path_value(attribute) {
          pending_path = Some(path);
        }
      }
      i = next;
      continue;
    }

    if is_word(token, "pub") {
      i += 1;
      if tokens
        .get(i)
        .is_some_and(|next| next.tok == Tok::Punct('('))
      {
        i = closing(tokens, i).map_or(tokens.len(), |close| close + 1);
      }
      continue;
    }

    if is_word(token, "mod")
      && let Some(name) = word_at(tokens, i + 1)
    {
      let in_test = file_is_test || frames.iter().any(|frame| frame.test) || pending_test;
      let item_level = frames.iter().all(|frame| frame.kind != FrameKind::Other);
      let inline = inline_modules(&frames);
      let path = pending_path.take();
      pending_test = false;
      match tokens.get(i + 2).map(|next| &next.tok) {
        Some(Tok::Punct(';')) => {
          if item_level {
            out.declared.push(Declared {
              inline,
              name,
              path,
              line: token.line,
              test: in_test,
            });
          }
          i += 3;
        }
        Some(Tok::Punct('{')) => {
          frames.push(Frame {
            kind: FrameKind::Module(name),
            test: in_test,
          });
          i += 3;
        }
        _ => i += 2,
      }
      continue;
    }

    if pending_test {
      let item_level = frames.iter().all(|frame| frame.kind != FrameKind::Other);
      pending_test = false;
      pending_path = None;
      i = skip_test_annotated(tokens, i, item_level);
      continue;
    }
    pending_path = None;

    let in_test = file_is_test || frames.iter().any(|frame| frame.test);
    if !in_test && let Some(pattern) = match_pattern(tokens, i) {
      out.hits.push(Hit {
        line: token.line,
        pattern,
      });
    }

    match &token.tok {
      Tok::Punct('{' | '(' | '[') => {
        let invoked = i > 0 && tokens[i - 1].tok == Tok::Punct('!');
        frames.push(Frame {
          kind: if invoked {
            FrameKind::Macro
          } else {
            FrameKind::Other
          },
          test: false,
        });
      }
      Tok::Punct('}' | ')' | ']') => {
        frames.pop();
      }
      _ => {}
    }
    i += 1;
  }

  out
}

/// Whether an attribute gates its target exclusively to `test` builds.
fn is_test_only_attr(attribute: &[Token]) -> bool {
  if matches!(
    attribute,
    [Token {
      tok: Tok::Ident(word),
      ..
    }] if word == "test"
  ) {
    return true;
  }
  call(attribute, "cfg").is_some_and(cfg_requires_test)
}

/// Whether a `cfg(…)` predicate can only be satisfied when `cfg(test)` holds.
fn cfg_requires_test(tokens: &[Token]) -> bool {
  if matches!(
    tokens,
    [Token {
      tok: Tok::Ident(word),
      ..
    }] if word == "test"
  ) {
    return true;
  }
  if let Some(inner) = call(tokens, "all") {
    return split_commas(inner).into_iter().any(cfg_requires_test);
  }
  if let Some(inner) = call(tokens, "any") {
    let parts = split_commas(inner);
    return !parts.is_empty() && parts.into_iter().all(cfg_requires_test);
  }
  false
}

/// Whether `token` starts a Rust item declaration rather than an expression,
/// struct field, or call argument.
fn is_item_opener(token: &Token) -> bool {
  matches!(
    &token.tok,
    Tok::Ident(word)
      if matches!(
        word.as_str(),
        "fn" | "struct" | "enum" | "union" | "trait" | "impl" | "extern" | "async" | "unsafe"
          | "default" | "macro_rules"
      )
  )
}

/// Skips the non-`mod` item, statement, field, or argument starting at `start`
/// after a test-only outer attribute.
fn skip_test_annotated(tokens: &[Token], start: usize, item_level: bool) -> usize {
  let mut i = start;
  let mut is_item = item_level;
  let mut semi_only = false;
  if let Some(first) = tokens.get(i) {
    if is_word(first, "use") || is_word(first, "type") || is_word(first, "static") {
      is_item = true;
      semi_only = true;
    } else if is_word(first, "const") {
      is_item = true;
      let next_is_fn = tokens
        .get(i + 1)
        .is_some_and(|t| is_word(t, "fn") || is_word(t, "unsafe") || is_word(t, "extern"));
      semi_only = !next_is_fn;
    } else if is_item_opener(first) {
      is_item = true;
    }
  }

  let mut depth = 0usize;
  while let Some(token) = tokens.get(i) {
    match &token.tok {
      Tok::Punct('{') if depth == 0 && !semi_only => {
        let after = closing(tokens, i).map_or(tokens.len(), |close| close + 1);
        if tokens.get(after).is_some_and(|next| is_word(next, "else")) {
          i = after + 1;
          continue;
        }
        return after;
      }
      Tok::Punct('(' | '[' | '{') => {
        depth += 1;
        i += 1;
      }
      Tok::Punct(')' | ']' | '}') => {
        if depth == 0 {
          return i;
        }
        depth -= 1;
        i += 1;
      }
      Tok::Punct(';') if depth == 0 => return i + 1,
      Tok::Punct(',') if depth == 0 && !is_item => return i + 1,
      _ => i += 1,
    }
  }
  tokens.len()
}

/// Matches any of the six forbidden patterns starting at `index`.
fn match_pattern(tokens: &[Token], index: usize) -> Option<&'static str> {
  let Tok::Ident(word) = &tokens.get(index)?.tok else {
    return None;
  };
  match word.as_str() {
    "RandomState" => Some("RandomState"),
    "getrandom" => Some("getrandom"),
    "thread_rng" => tokens
      .get(index + 1)
      .is_some_and(|t| t.tok == Tok::Punct('('))
      .then_some("thread_rng("),
    "Instant" => is_colon_call(tokens, index + 1, "now").then_some("Instant::now("),
    "SystemTime" => is_colon_call(tokens, index + 1, "now").then_some("SystemTime::now("),
    "rand" => is_colon_call(tokens, index + 1, "rng").then_some("rand::rng("),
    _ => None,
  }
}

/// Whether `tokens[start..start + 4]` is `:: <method> (`.
fn is_colon_call(tokens: &[Token], start: usize, method: &str) -> bool {
  matches!(
    tokens.get(start..start + 4),
    Some([
      Token {
        tok: Tok::Punct(':'),
        ..
      },
      Token {
        tok: Tok::Punct(':'),
        ..
      },
      Token {
        tok: Tok::Ident(name),
        ..
      },
      Token {
        tok: Tok::Punct('('),
        ..
      },
    ]) if name == method
  )
}

/// The names of the inline modules in `frames`, outermost first.
fn inline_modules(frames: &[Frame]) -> Vec<String> {
  frames
    .iter()
    .filter_map(|frame| match &frame.kind {
      FrameKind::Module(name) => Some(name.clone()),
      FrameKind::Macro | FrameKind::Other => None,
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
  };

  static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

  fn temp_dir(label: &str) -> PathBuf {
    let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
      "xtask-outside-check-{label}-{}-{n}",
      std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
  }

  fn hits(source: &str) -> Vec<(usize, &'static str)> {
    scan(&tokenize(source), false)
      .hits
      .into_iter()
      .map(|hit| (hit.line, hit.pattern))
      .collect()
  }

  #[test]
  fn all_six_patterns_are_detected_and_comments_or_literals_are_ignored() {
    let source = r###"
// Instant::now() SystemTime::now() RandomState getrandom rand::rng() thread_rng()
/* nested /* Instant::now() */ getrandom */
/// `SystemTime::now()` and `rand::rng()`
const A: &str = "Instant::now() RandomState getrandom rand::rng() thread_rng()";
const B: &str = r#"SystemTime::now()"#;
const C: &[u8] = b"Instant::now()";
fn runtime_ok() {
  let _ = LazyTimer::<R>::now();
  let _ = R::now();
  let _ = Instant::checked_add;
  let _ = thread_rng;
}
fn bad() {
  let _ = Instant::now();
  let _ = std::time::Instant::now();
  let _ = SystemTime::now();
  let _ = std::collections::hash_map::RandomState::new();
  let _ = getrandom::fill(&mut []);
  let _ = r#getrandom();
  let _ = rand::rng();
  let _ = rand::thread_rng();
}
"###;
    assert_eq!(
      hits(source),
      vec![
        (15, "Instant::now("),
        (16, "Instant::now("),
        (17, "SystemTime::now("),
        (18, "RandomState"),
        (19, "getrandom"),
        (20, "getrandom"),
        (21, "rand::rng("),
        (22, "thread_rng("),
      ]
    );
  }

  #[test]
  fn test_only_items_and_modules_are_skipped_while_mixed_cfg_still_counts() {
    let source = "\
#[cfg(test)]
use std::collections::hash_map::RandomState;

#[cfg(test)]
const TEST_ONLY: usize = { let _ = Instant::now(); 1 };

#[cfg(test)]
mod inline_tests {
  fn helper() {
    let _ = Instant::now();
  }
}

#[cfg(all(test, feature = \"std\"))]
fn gated_helper() {
  let _ = SystemTime::now();
}

#[test]
fn bare_test() {
  let _ = rand::rng();
}

struct S;
impl S {
  #[cfg(test)]
  pub fn test_method<A, B>() {
    let _ = Instant::now();
  }

  pub fn prod_method() {
    foo(
      1,
      #[cfg(all(test, fulmar_loom))]
      bar(Instant::now()),
      2,
    );
    #[cfg(test)]
    if cond() {
      let _ = Instant::now();
    } else {
      let _ = SystemTime::now();
    }
    let _ = getrandom::fill(&mut []);
  }
}

#[cfg(any(test, feature = \"net\"))]
fn also_in_non_test_builds() {
  let _ = Instant::now();
}

#[cfg(not(test))]
fn prod_only() {
  let _ = SystemTime::now();
}
";
    assert_eq!(
      hits(source),
      vec![
        (44, "getrandom"),
        (50, "Instant::now("),
        (55, "SystemTime::now("),
      ]
    );

    let whole_test_file = "#![cfg(test)]\nfn f() { let _ = Instant::now(); }\n";
    let scanned = scan(&tokenize(whole_test_file), false);
    assert!(scanned.file_is_test);
    assert!(scanned.hits.is_empty());
  }

  #[test]
  fn the_walk_skips_test_submodules_and_scans_unreached_files() {
    let dir = temp_dir("walk");
    let src = dir.join("src");
    for (file, text) in [
      (
        "lib.rs",
        "mod prod;\n#[cfg(test)]\nmod tests;\n#[cfg(all(test, feature = \"std\"))]\nmod testing;\n",
      ),
      ("prod.rs", "pub fn f() { let _ = Instant::now(); }\n"),
      (
        "tests.rs",
        "mod nested;\nfn t() { let _ = Instant::now(); }\n",
      ),
      ("tests/nested.rs", "fn n() { let _ = SystemTime::now(); }\n"),
      ("testing.rs", "fn h() { let _ = rand::rng(); }\n"),
      (
        "orphan.rs",
        "fn o() { let _ = getrandom::fill(&mut []); }\n",
      ),
    ] {
      let target = src.join(file);
      fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
      fs::write(target, text).expect("write");
    }

    let walked = walk(&dir, &src.join("lib.rs"));
    let _ = fs::remove_dir_all(&dir);
    let walked = walked.expect("walk");

    let found: Vec<(String, usize, &'static str)> = walked
      .hits
      .iter()
      .map(|(file, hit)| (shown(&dir, file), hit.line, hit.pattern))
      .collect();
    assert_eq!(
      found,
      vec![
        ("src/orphan.rs".to_string(), 1, "getrandom"),
        ("src/prod.rs".to_string(), 1, "Instant::now("),
      ]
    );
    assert_eq!(walked.prod_files, 2);
    assert_eq!(walked.test_files, 3);
    assert_eq!(walked.unreached_files, 1);
    assert!(walked.unresolved.is_empty());
  }

  #[test]
  fn allowlist_rejects_unlisted_hits_stale_entries_duplicates_and_empty_reasons() {
    let dir = temp_dir("policy");
    for (file, text) in [
      ("demo/src/lib.rs", "mod bad;\nmod clean;\n"),
      (
        "demo/src/bad.rs",
        "pub fn f() { let _ = Instant::now(); }\n",
      ),
      ("demo/src/clean.rs", "pub fn g() {}\n"),
      (
        "tests/harness/src/lib.rs",
        "pub fn h() { let _ = Instant::now(); }\n",
      ),
    ] {
      let target = dir.join(file);
      fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
      fs::write(target, text).expect("write");
    }

    let pkgs = vec![
      Package::library_for_test("demo", dir.join("demo"), dir.join("demo/src/lib.rs")),
      Package::library_for_test(
        "harness",
        dir.join("tests/harness"),
        dir.join("tests/harness/src/lib.rs"),
      ),
    ];

    // Unlisted hit fails, while tests/harness is skipped.
    let mut report = Report::new("outside-check");
    check(&dir, &pkgs, &[], &mut report).expect("check");
    assert_eq!(report.failures.len(), 1, "{:#?}", report.failures);
    assert!(report.failures[0].contains("demo/src/bad.rs:1"));
    assert!(report.failures[0].contains("Instant::now("));

    // Allowlisted file with a reason passes.
    let valid = [Allowed {
      file: "demo/src/bad.rs",
      reason: "test exemption",
    }];
    let mut report = Report::new("outside-check");
    check(&dir, &pkgs, &valid, &mut report).expect("check");
    assert!(report.failures.is_empty(), "{:#?}", report.failures);

    // Stale entry, empty reason, and duplicate all fail.
    let bad_list = [
      Allowed {
        file: "demo/src/bad.rs",
        reason: "   ",
      },
      Allowed {
        file: "demo/src/bad.rs",
        reason: "duplicate",
      },
      Allowed {
        file: "demo/src/clean.rs",
        reason: "no longer needed",
      },
    ];
    let mut report = Report::new("outside-check");
    check(&dir, &pkgs, &bad_list, &mut report).expect("check");
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("has an empty reason")),
      "{:#?}",
      report.failures
    );
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("listed more than once")),
      "{:#?}",
      report.failures
    );
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("demo/src/clean.rs") && f.contains("no production hit")),
      "{:#?}",
      report.failures
    );

    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn this_workspace_meets_its_own_outside_policy() {
    let root = crate::workspace_root().expect("workspace root");
    let all_packages = packages(&root).expect("cargo metadata");
    let mut report = Report::new("outside-check");
    check(&root, &all_packages, ALLOWLIST, &mut report).expect("the check runs");
    assert!(report.failures.is_empty(), "{:#?}", report.failures);

    for workflow in [".github/workflows/docs.yml", ".github/workflows/ci.yml"] {
      let text = fs::read_to_string(root.join(workflow)).expect("read workflow");
      assert!(
        text.contains("cargo run -p xtask -- outside-check"),
        "{workflow} must run `xtask outside-check`"
      );
    }
  }
}
