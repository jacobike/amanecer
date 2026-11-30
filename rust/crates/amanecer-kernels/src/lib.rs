// SPDX-License-Identifier: GPL-3.0-or-later
#![deny(unsafe_op_in_unsafe_fn)]

//! Kernels shared with the optional Python extension. Putting the library in
//! this workspace keeps absolute checkout paths out of Cargo's crate IDs.

#[rustfmt::skip]
#[allow(clippy::if_same_then_else, clippy::manual_div_ceil, clippy::manual_is_multiple_of)]
#[path = "../../../../native/src/kernels.rs"]
pub mod kernels;

#[cfg(feature = "salvage-zlib")]
pub mod salvage_zlib;
