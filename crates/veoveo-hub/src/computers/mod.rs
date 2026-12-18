//! Owner-scoped browser admission and native Computer lifecycle.
//! Browser cache namespaces are convenience; this module owns server-side authority.
mod identity;
mod lore_client;
mod spec;
pub use identity::{ComputerId, is_native_name};
pub use lore_client::{ComputerOwner, lore_client};
pub use spec::ComputerProvisionSpec;
mod session;
pub use session::{ADMISSION_READ_TIMEOUT, BrowserSession, STREAM_ADMISSION_INTERVAL};
mod version;
pub use version::{
    ComputerFailure, ComputerVersion, ImageChange, NetworkRule, RELEASE_NOTE, UpdateNotice,
    VersionInfo, WhatsNew,
};

mod agent_sessions;
pub use agent_sessions::{AgentSession, AgentSessions};
mod api;
mod collection;
pub use collection::{Stop, stop_owned};
mod gateway;
pub(crate) use gateway::connect as connect_gateway;
mod lifecycle;
pub use lifecycle::{ComputerStatus, RestartStatus};
mod oauth;
pub(crate) use oauth::{
    app_session, family_session, session_cookie, session_digest, sign_in_for_entry,
};
mod pages;
mod provisioning;
pub use provisioning::{HUB_PROVIDER, LORE_PROVIDER, MODEL_PROVIDER};
mod proxy;
pub(crate) mod runtime;
#[cfg(test)]
pub(crate) mod test_fixture;
pub use runtime::{ComputerRuntime, ComputerService};
