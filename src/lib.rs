//! ClickGuard engine: detection rules, real-time guards (clipboard, process, network,
//! credential tripwire, tamper watch), scanner, cleaner, Defender integration,
//! firewall blocking and hardening. Used by the CLI and the desktop app.

pub mod clean;
pub mod clipboard;
pub mod defender;
pub mod firewall;
pub mod guard;
pub mod harden;
pub mod incidents;
pub mod intel;
pub mod net;
pub mod procwatch;
pub mod rules;
pub mod scan;
pub mod secrets;
pub mod store;
pub mod tamper;
pub mod tripwire;
pub mod util;
pub mod procscan;
