//! ClickGuard engine: detection rules, real-time guards, scanner, cleaner,
//! Defender integration and hardening. Used by the CLI and the desktop app.

pub mod clean;
pub mod clipboard;
pub mod defender;
pub mod guard;
pub mod harden;
pub mod procwatch;
pub mod rules;
pub mod scan;
pub mod store;
