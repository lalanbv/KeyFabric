#![forbid(unsafe_code)]

//! Optional provider adapters of KeyNexus.
//!
//! The host decides who may use which key, for which destination and for how long. This crate
//! makes one verified HTTPS connection per attempt, asks the host for the key only then, sends
//! one request in the named dialect and reduces the response to a fixed result code or a typed
//! model page. It never follows redirects, retries, reads proxy settings, picks another key or
//! keeps one.
//!
//! Status: an unfrozen candidate, tested against synthetic loopback upstreams only.

mod anthropic;
mod client;
mod dialect;
mod gemini;
mod http;
mod json;
mod net;
mod openai;

pub use client::{FetchError, ProviderClient, SettingTarget};
pub use net::{ResolveHost, SystemResolver};
