//! Internal `cfg` macro that bundles a feature gate with its matching docs.rs
//! `doc(cfg(...))` badge, so the two cannot drift apart.

/// Items that need a heap allocator: the `alloc` / `std` / `no-atomic` tiers.
macro_rules! cfg_heap {
  ($($item:item)*) => {
    $(
      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "alloc", feature = "std", feature = "no-atomic")))
      )]
      $item
    )*
  };
}
