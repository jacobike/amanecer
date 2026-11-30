// SPDX-License-Identifier: BSD-3-Clause AND Zlib
// Copyright (c) 2026 Dani Sarfati and contributors.
// Derived from zlib 1.3.1, copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler.
// Adapted for use in amanecer. The original licence notices are in LICENSE.

//! Adapted from zlib-bitexact-rs 0.131.1. See the adjacent LICENSE.

#![forbid(unsafe_code)]

mod bitwriter;
mod deflate;
mod longest_match;
mod trees;

pub(super) use deflate::encode;
