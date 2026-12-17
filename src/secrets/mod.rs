//! Local secret discovery, ACL hardening and (in later phases) encrypted vault.
//!
//! Security rules enforced across this module:
//! - No network I/O of any kind.
//! - Secret values are never logged, never placed in `Debug` output, and never
//!   returned in discovery payloads (only key names, file paths, and masks).

pub mod broker;
pub mod discover;
pub mod dotenv;
pub mod import;
pub mod patterns;
pub mod run;
pub mod shell;
pub mod vault;
pub mod watch;
