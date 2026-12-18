//! Console administration surfaces that the Hub owns: Audit reads and their stream limits.
//! Console snapshots and change streams belong to the Console's own service.
pub(crate) mod audit;
mod limits;
pub(crate) mod observability;

pub(crate) use limits::ConsoleStreamLimits;
