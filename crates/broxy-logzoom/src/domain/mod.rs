//! Pure domain modules for LogZoom (zero I/O, clocks, or RNG).

pub mod ansi;
pub mod archive;
pub mod command;
mod diagnostics;
pub mod digest;
pub mod error;
pub mod json;
mod progress;
mod sections;
pub mod store;
pub mod triage;
pub mod window;
pub use diagnostics::fold_diagnostics;
