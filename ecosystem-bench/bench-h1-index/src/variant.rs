//! What this build measures. Each run of the experiment changes one thing.

/// On AVX-512, stage 1 stores all positions of a block with one compression, instead of eight scalar
/// writes and a loop.
pub const VECTOR_FLATTEN: bool = true;
