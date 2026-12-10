//! KF-05 performance-baseline method for the KeyNexus admission gates in
//! `Docs/27` §4 and `Docs/07` (performance budget).
//!
//! Nothing here measures KeyNexus: no SDK code exists yet. The crate supplies
//! the measuring method (per-operation allocation counts, separate latency
//! rounds, nearest-rank percentiles, environment capture) and a stand-in
//! subject that exercises it. Stand-in numbers calibrate the harness only and
//! must never be reported as KeyNexus results.
#![deny(unsafe_code)]

pub mod alloc_count;
pub mod cli;
pub mod environment;
pub mod latency;
pub mod stand_in;

mod contention;
