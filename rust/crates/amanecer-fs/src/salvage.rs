// SPDX-License-Identifier: GPL-3.0-or-later
//! Recover surviving parts of damaged files.

mod deflate;
mod jpeg;
mod keystream;
mod pdf;
mod pdf_writer;
mod png;
mod sqlite;
mod text;
mod zip;
mod zip_writer;

pub use jpeg::{jpeg, JpegReport};
pub use keystream::candidates as keystream_candidates;
pub use pdf::{collect_pdf, random_damage_runs, sqlite_random_window};
pub use pdf_writer::{rebuild_pdf, PdfReport};
pub use png::{native_png, png, PngReport};
pub use sqlite::{
    native_sqlite_page, native_sqlite_record, sqlite_page, sqlite_record, SqliteCell, SqlitePage,
    SqliteValue,
};
pub use text::{
    is_text_window, random_text_sample, render_text, standalone_text_damage, text_damage,
};
pub use zip::{collect_zip, native_zip, ZipBody};
pub use zip_writer::write_zip;

fn fraction(numerator: usize, denominator: usize) -> f64 {
    format!("{:.4}", numerator as f64 / denominator as f64)
        .parse()
        .expect("formatted fraction")
}
