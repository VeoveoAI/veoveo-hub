//! The installation's MCP Apps host, a web host by MCP Apps `2026-01-26`: each App's
//! direct URL and host page on the issuer's origin, the sandbox proxy on its own origin,
//! the App's policy from its validated declaration, and the bridge, which runs a view's
//! requests as the person through the Hub's ordinary MCP path.
mod admission;
pub(crate) mod bridge;
mod csp;
mod listen;
mod mcp;
mod origins;
pub(crate) mod pages;
mod route;
mod sandbox;
mod server_origin;
#[cfg(test)]
pub(crate) mod tests;

pub use admission::AppCaller;
pub use bridge::AppsService;
pub use csp::{AppPolicy, PolicyError};
pub use listen::ListenLimits;
pub use origins::{AppOrigins, SandboxOrigin};
pub use pages::host_script_path;
pub use route::{AppView, SANDBOX_SLUG};
pub use sandbox::SandboxProxy;
pub use server_origin::{OriginLimits, ServerOrigins, entry_from_path};
