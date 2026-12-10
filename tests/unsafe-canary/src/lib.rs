//! Deliberate memory and aliasing defects, one per `unsafe` gate, that CI runs
//! to prove each gate can fail.
//!
//! A gate that runs over no `unsafe` passes by construction: green over
//! nothing. This crate's [`defects`] module is the first entry of
//! `xtask/unsafe-allowlist.txt`, so the gates have `unsafe` to run over from
//! the day they land, and every gate job also runs one defect here and passes
//! only when the tool REPORTS it, matched against the tool's own report text:
//!
//! | Feature | Defect | Reported by |
//! |---|---|---|
//! | `canary-oob` | a read one byte past a heap block | ASan, in `sanitizers` and in `fuzz-smoke` |
//! | `canary-uninit` | a branch on heap memory nothing wrote | MSan in `sanitizers`, memcheck in `valgrind` |
//! | `canary-alias` | a write through a `&mut` that a second `&mut` invalidated | miri under Stacked and under Tree Borrows, in `miri-gates` |
//!
//! A defect compiles only while its feature is the ONE canary feature on
//! (`build.rs`). So `--all-features` compiles none of them, which is what lets
//! every gate loop over its crates with `--all-features`, this one included,
//! and with no feature on the tests pass and execute no `unsafe`.
//!
//! Nothing depends on this crate, and it is never published.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

// The one module of this crate allowed to lower `unsafe_code`, because
// `xtask/unsafe-allowlist.txt` lists it; `xtask unsafe-check` holds every such
// attribute in the workspace to that file.
#[allow(unsafe_code)]
pub mod defects;

#[cfg(test)]
mod tests {
  // `--all-features` is the case this exists for: three features on, so no
  // defect may be compiled. With no feature on none may be either, and with
  // one on, exactly that one. The test compiles in each of those
  // configurations and asserts whichever one it is in.
  #[test]
  fn a_defect_is_armed_by_its_own_feature_alone() {
    let features = [
      cfg!(feature = "canary-oob"),
      cfg!(feature = "canary-uninit"),
      cfg!(feature = "canary-alias"),
    ];
    let armed = [
      cfg!(canary = "oob"),
      cfg!(canary = "uninit"),
      cfg!(canary = "alias"),
    ];
    let alone = features.iter().filter(|on| **on).count() == 1;
    for (on, armed) in features.into_iter().zip(armed) {
      assert_eq!(armed, alone && on);
    }
  }
}
