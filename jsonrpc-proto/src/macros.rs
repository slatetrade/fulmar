//! Internal `cfg` macros that bundle a feature gate with its matching docs.rs
//! `doc(cfg(...))` badge, so each tier predicate lives in one place.

/// Items that require the `alloc` or `std` feature (excludes bare `no_std`).
macro_rules! cfg_alloc {
  ($($item:item)*) => {
    $(
      #[cfg(any(feature = "std", feature = "alloc"))]
      #[cfg_attr(docsrs, doc(cfg(any(feature = "std", feature = "alloc"))))]
      $item
    )*
  };
}
