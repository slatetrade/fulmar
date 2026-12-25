//! What the plain structs of settings have in common.

/// For each setting of a plain struct a getter and a `with_` that replaces it.
macro_rules! settings {
  ($($(#[$doc:meta])* $name:ident, $with:ident: $value:ty;)+) => {
    $(
      $(#[$doc])*
      #[inline]
      pub const fn $name(&self) -> $value {
        self.$name
      }

      #[doc = concat!("Sets [`", stringify!($name), "`](Self::", stringify!($name), ").")]
      #[must_use]
      #[inline]
      pub const fn $with(mut self, $name: $value) -> Self {
        self.$name = $name;
        self
      }
    )+
  };
}
